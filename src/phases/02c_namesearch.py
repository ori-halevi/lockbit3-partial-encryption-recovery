"""Phase 2c - solve the compressed-name region of each keystream by search.

The anchors of Phase 2 start at the first metadata block, so the keystream
below that - the region covering every file's compressed filename - stays
unknown, and the holes it leaves are what stop most keys from being readable.

Recovering it does NOT need an aPLib compressor. We know what every blob must
decompress to: the filename, which is still on disk. So we can search the
keystream one byte at a time and keep only the values under which EVERY file
in the group still depacks to a prefix of its own name. A wrong byte breaks
almost every file at once, so the search stays narrow - usually a single
surviving candidate per position - and each solved byte is corroborated by
hundreds of independent files rather than assumed.

Bytes already solved by earlier phases are kept and re-checked, which makes
this an independent audit of those phases too.

Usage: python 02c_namesearch.py <footers.pickle> <keys_in.pickle> <keys_out.pickle>
"""
import collections
import importlib.util
import os
import pickle
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aplib_depack as ap     # noqa: E402
import lb3_common as C        # noqa: E402

C.utf8_console()

MAX_WITNESS = 120     # files consulted per candidate byte
TOP_LONG = 40         # of those, how many are the longest names


def load_solver():
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(
        "solver", os.path.join(here, "02_solve_keystream.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def expected_blob(name):
    """What the compressed name must depack to: UTF-16LE plus a NUL NUL."""
    return name.encode("utf-16-le") + b"\x00\x00"


def basename_of(relpath, ext):
    b = os.path.basename(relpath)
    return b[:-len(ext)] if b.endswith(ext) else b


def pick_witnesses(records, ext):
    """Longest names constrain furthest; the rest add breadth."""
    usable = []
    for r in records:
        name = basename_of(r["relpath"], ext)
        try:
            exp = expected_blob(name)
        except UnicodeEncodeError:
            continue
        usable.append((r["fnsize"], r["fei"], exp))
    usable.sort(key=lambda t: -t[0])
    chosen = usable[:TOP_LONG]
    step = max(1, len(usable) // max(MAX_WITNESS - TOP_LONG, 1))
    chosen += usable[TOP_LONG::step][:MAX_WITNESS - TOP_LONG]
    return chosen


def solve_names(ks, records, ext, limit):
    """Extend the keystream upward from offset 0 using the filename oracle."""
    witnesses = pick_witnesses(records, ext)
    if not witnesses:
        return 0, 0
    gained = 0
    ambiguous = 0
    pos = 0
    while pos < limit:
        if ks.known[pos] or ks.poisoned[pos]:
            pos += 1
            continue
        survivors = []
        for cand in range(256):
            ks.buf[pos] = cand
            ks.known[pos] = 1
            ok = True
            informative = False
            for fnsize, fei, exp in witnesses:
                n = min(fnsize, pos + 1)
                if n <= pos:
                    continue                      # this file ends before pos
                if not all(ks.known[:n]):
                    continue                      # a hole below: cannot judge
                blob = bytes(c ^ k for c, k in zip(fei[:n], ks.buf[:n]))
                status, _ = ap.check_prefix(blob, exp)
                if status in (ap.MISMATCH, ap.ERROR):
                    ok = False
                    break
                if status == ap.OK:
                    informative = True
            ks.known[pos] = 0
            if ok:
                survivors.append((cand, informative))
        if len(survivors) == 1:
            ks.buf[pos] = survivors[0][0]
            ks.known[pos] = 1
            gained += 1
        elif len(survivors) > 1:
            ambiguous += 1
        pos += 1
    return gained, ambiguous


def main(cache_path, keys_in, keys_out):
    solver = load_solver()
    with open(cache_path, "rb") as fh:
        cache = pickle.load(fh)
    with open(keys_in, "rb") as fh:
        prev = pickle.load(fh)

    records, ext = cache["records"], cache["ext"]
    gid = prev["gid"]
    groups = collections.defaultdict(list)
    for r in records:
        groups[gid[r["key_blob"]]].append(r)

    group_ks = {}
    for g, saved in prev["keystreams"].items():
        buf, known = saved[0], saved[1]
        poisoned = saved[2] if len(saved) > 2 else bytes(len(buf))
        ks = solver.Keystream(len(buf))
        ks.buf, ks.known = bytearray(buf), bytearray(known)
        ks.poisoned = bytearray(poisoned)
        group_ks[g] = ks

    before_keys = len(prev["keys"])
    print(f"{len(records)} files, {len(groups)} groups, starting from "
          f"{before_keys} keys\n")
    print(f"{'grp':>4} {'files':>6} {'K before':>9} {'solved':>7} "
          f"{'ambig':>6} {'K after':>8} {'keys':>6}")

    total_keys = {}
    total_meta = {}
    for g in sorted(groups, key=lambda g: -len(groups[g])):
        recs = groups[g]
        ks = group_ks[g]
        name_limit = max(r["fnsize"] for r in recs)
        k0 = sum(ks.known)
        gained, ambig = solve_names(ks, recs, ext, name_limit)
        # new name-region bytes let the metadata bootstrap climb further
        solver.bootstrap(ks, recs)
        keys = solver.harvest(ks, recs)
        print(f"{g:>4} {len(recs):6d} {k0:9d} {gained:7d} {ambig:6d} "
              f"{sum(ks.known):8d} {len(keys):6d}")
        for rel, key in keys.items():
            total_keys[rel] = key
        for r in recs:
            fn = r["fnsize"]
            if r["relpath"] in keys and ks.covered(fn, C.META):
                b = ks.xor(fn, r["fei"][fn:fn + C.META])
                total_meta[r["relpath"]] = (
                    int.from_bytes(b[2:10], "little"),
                    int.from_bytes(b[10:14], "little"),
                    int.from_bytes(b[14:18], "little"))

    sizes = {r["relpath"]: r["size"] for r in records}
    conflicts = sum(ks.conflicts for ks in group_ks.values())
    print(f"\nkeys: {before_keys} -> {len(total_keys)} "
          f"({100*len(total_keys)/len(records):.1f}% of all files), "
          f"{sum(sizes[k] for k in total_keys)/2**30:.2f} GiB")
    print(f"keystream conflicts: {conflicts}")

    with open(keys_out, "wb") as fh:
        pickle.dump({"keys": total_keys, "meta": total_meta,
                     "root": prev["root"], "ext": ext,
                     "keystreams": {g: (bytes(k.buf), bytes(k.known),
                                        bytes(k.poisoned))
                                    for g, k in group_ks.items()},
                     "gid": gid}, fh, protocol=4)
    print(f"written: {keys_out}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3])
