"""Phase 8 - solve a group's filename keystream region by climbing lengths.

Worth running only on groups the payoff check flags: most groups have no file
with a long enough name for this to unlock anything, and brute force has
already pushed past the ceiling elsewhere.

Method. Every blob in the group must depack to a filename that is still on
disk, so the keystream is pinned by what the output has to be. We extend it
one byte at a time, and at length L the files whose compressed name is exactly
L bytes give the strongest test of all: their blob must depack to their name
completely and stop exactly there.

A single byte often cannot be judged on its own, because a tag byte emits no
output yet. So viable values are carried forward as a frontier and resolved a
few bytes later, when output finally appears and contradicts all but one.
Positions already solved by earlier phases are forced, which keeps the
frontier from growing.

Nothing is accepted on a guess: a position is only written when exactly one
candidate survives against every witness.

Usage:
  python 08_namesolve.py <cache.pickle> <keys_in.pickle> <keys_out.pickle>
      [--groups 69,1] [--cap 3000] [--witnesses 24]
"""
import argparse
import collections
import importlib.util
import os
import pickle
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aplib_depack as ap     # noqa: E402
import lb3_common as C        # noqa: E402

C.utf8_console()


def load_solver():
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(
        "solver", os.path.join(here, "02_solve_keystream.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def basename_of(relpath, ext):
    b = os.path.basename(relpath)
    return b[:-len(ext)] if b.endswith(ext) else b


def commit(ks, prefix):
    """Write the agreed part of the frontier into the keystream."""
    gained = 0
    for i, v in enumerate(prefix):
        if not ks.known[i]:
            ks.buf[i] = v
            ks.known[i] = 1
            gained += 1
    return gained


def common_prefix(items):
    if not items:
        return b""
    first = items[0]
    for i in range(len(first)):
        b = first[i]
        if any(x[i] != b for x in items):
            return first[:i]
    return first


def build_witnesses(records, ext, per_length):
    """A few files at every compressed-name length, longest first.

    Files whose length equals the position being solved are the ones that can
    say "this is exactly right", so every length needs representation. Near
    the top of the range only the longest names are still in play, so those
    lengths are kept in full - that is exactly where the frontier grows.
    """
    by_len = collections.defaultdict(list)
    for r in records:
        name = basename_of(r["relpath"], ext)
        try:
            exp = name.encode("utf-16-le") + b"\x00\x00"
        except UnicodeEncodeError:
            continue
        by_len[r["fnsize"]].append((r["fnsize"], r["fei"], exp))
    lengths = sorted(by_len, reverse=True)
    top = set(lengths[:12])          # the tail of the range: keep everything
    wits = []
    for L in lengths:
        wits.extend(by_len[L] if L in top else by_len[L][:per_length])
    return wits, by_len


def survives(prefix, wits):
    """True if every witness still depacks consistently under this prefix."""
    n = len(prefix)
    for fnsize, fei, exp in wits:
        if fnsize < n:
            continue
        blob = bytes(c ^ k for c, k in zip(fei[:n], prefix))
        status, _ = ap.check_prefix(blob, exp)
        if status in (ap.MISMATCH, ap.ERROR):
            return False
        if fnsize == n and status != ap.OK:
            return False      # must finish exactly here
    return True


def solve_group(ks, records, ext, limit, cap, per_length, deadline):
    wits, _ = build_witnesses(records, ext, per_length)
    if not wits:
        return 0, "no witnesses"
    frontier = [b""]
    for pos in range(limit):
        if time.time() > deadline:
            return 0, f"time limit at offset {pos}"
        forced = ks.known[pos] and not ks.poisoned[pos]
        values = (ks.buf[pos],) if forced else range(256)
        nxt = []
        for pref in frontier:
            for v in values:
                cand = pref + bytes((v,))
                if survives(cand, wits):
                    nxt.append(cand)
                    if len(nxt) > cap:
                        break
            if len(nxt) > cap:
                break
        if not nxt:
            # Everything died: keep whatever the surviving prefixes agreed on
            # before this point rather than throwing the whole region away.
            pre = common_prefix(frontier)
            return commit(ks, pre), f"dead end at offset {pos}, kept {len(pre)}"
        if len(nxt) > cap:
            pre = common_prefix(nxt)
            return commit(ks, pre), f"over cap at offset {pos}, kept {len(pre)}"
        frontier = nxt
    if len(frontier) != 1:
        # Trailing bits of the last tag byte are often unconstrained by any
        # name. Commit the part every candidate agrees on.
        pre = common_prefix(frontier)
        return (commit(ks, pre),
                f"{len(frontier)} candidates, kept agreed {len(pre)}")
    return commit(ks, frontier[0]), "solved"


def main():
    ap_ = argparse.ArgumentParser()
    ap_.add_argument("cache")
    ap_.add_argument("keys_in")
    ap_.add_argument("keys_out")
    ap_.add_argument("--groups", default="",
                     help="comma-separated group ids; default = all that could gain")
    ap_.add_argument("--cap", type=int, default=3000)
    ap_.add_argument("--witnesses", type=int, default=3,
                     help="files kept per compressed-name length")
    ap_.add_argument("--minutes", type=float, default=20.0,
                     help="time budget per group")
    args = ap_.parse_args()

    solver = load_solver()
    with open(args.cache, "rb") as fh:
        cache = pickle.load(fh)
    with open(args.keys_in, "rb") as fh:
        prev = pickle.load(fh)
    records, ext, gid = cache["records"], cache["ext"], prev["gid"]

    groups = collections.defaultdict(list)
    for r in records:
        groups[gid[r["key_blob"]]].append(r)

    group_ks = {}
    for g, saved in prev["keystreams"].items():
        ks = solver.Keystream(len(saved[0]))
        ks.buf, ks.known = bytearray(saved[0]), bytearray(saved[1])
        ks.poisoned = bytearray(saved[2] if len(saved) > 2 else bytes(len(saved[0])))
        group_ks[g] = ks

    if args.groups:
        targets = [int(x) for x in args.groups.split(",")]
    else:
        targets = []
        for g, recs in groups.items():
            have = len(solver.harvest(group_ks[g], recs))
            mx = max(r["fnsize"] for r in recs)
            would = sum(1 for r in recs if r["fnsize"] + 82 <= mx + 18)
            if would > have:
                targets.append(g)
        targets.sort(key=lambda g: -(sum(
            1 for r in groups[g]
            if r["fnsize"] + 82 <= max(x["fnsize"] for x in groups[g]) + 18)
            - len(solver.harvest(group_ks[g], groups[g]))))
    print(f"targeting groups: {targets}\n")

    for g in targets:
        recs = groups[g]
        ks = group_ks[g]
        limit = max(r["fnsize"] for r in recs)
        before = len(solver.harvest(ks, recs))
        t0 = time.time()
        gained, why = solve_group(ks, recs, ext, limit, args.cap,
                                  args.witnesses, t0 + args.minutes * 60)
        solver.bootstrap(ks, recs)
        after = len(solver.harvest(ks, recs))
        print(f"group {g}: {len(recs)} files, region 0..{limit}, "
              f"+{gained} keystream bytes, keys {before} -> {after}, "
              f"{time.time()-t0:.0f}s [{why}]")
        if gained:
            ok = bad = 0
            for r in recs:
                fn = r["fnsize"]
                if not ks.covered(0, fn):
                    continue
                try:
                    got = ap.name_from_blob(ks.xor(0, r["fei"][:fn]))
                except Exception:
                    bad += 1
                    continue
                want = basename_of(r["relpath"], ext)
                if C.nfc(got) == C.nfc(want):
                    ok += 1
                else:
                    bad += 1
            print(f"   independent name check: {ok} exact, {bad} wrong")
            # `bad == 0` is satisfied trivially when NOTHING was checked -
            # which is the normal case, because the committed common prefix
            # is routinely shorter than any file's fnsize, so no file
            # satisfies `covered(0, fn)` and the loop body never runs. The
            # group was then accepted with zero independent confirmation,
            # and its bytes went on to become key bytes for every
            # shorter-named file in the group.
            if bad or ok == 0:
                print("   REFUSING this group: names did not reproduce")
                saved = prev["keystreams"][g]
                ks.buf, ks.known = bytearray(saved[0]), bytearray(saved[1])

    all_keys, all_meta = {}, {}
    for g, recs in groups.items():
        ks = group_ks[g]
        for r in recs:
            fn = r["fnsize"]
            off = fn + C.META
            if not ks.covered(off, C.KEYLEN):
                continue
            all_keys[r["relpath"]] = ks.xor(off, r["fei"][off:off + C.KEYLEN])
            if ks.covered(fn, C.META):
                b = ks.xor(fn, r["fei"][fn:fn + C.META])
                all_meta[r["relpath"]] = (
                    int.from_bytes(b[2:10], "little"),
                    int.from_bytes(b[10:14], "little"),
                    int.from_bytes(b[14:18], "little"))

    sizes = {r["relpath"]: r["size"] for r in records}
    print(f"\nkeys: {len(prev['keys'])} -> {len(all_keys)} "
          f"({sum(sizes[k] for k in all_keys)/2**30:.2f} GiB)")
    with open(args.keys_out, "wb") as fh:
        pickle.dump({"keys": all_keys, "meta": all_meta,
                     "root": prev["root"], "ext": ext,
                     "keystreams": {g: (bytes(k.buf), bytes(k.known),
                                        bytes(k.poisoned))
                                    for g, k in group_ks.items()},
                     "gid": gid}, fh, protocol=4)
    print(f"written: {args.keys_out}")


if __name__ == "__main__":
    main()
