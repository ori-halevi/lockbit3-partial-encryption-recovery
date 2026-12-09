"""Phase 5 - break through the keystream ceiling by brute-forcing a few bytes.

The known-plaintext anchors stop at the end of the longest metadata block in a
group, so files whose key sits just above that line are missing only a handful
of keystream bytes. Those can be guessed: 256^T candidates, each checked by
decrypting the file's first 64 bytes and testing the signature of its original
file type. A wrong guess produces random bytes, which match a signature with
probability around 2^-24, so a hit is conclusive.

A confirmed key is itself 64 bytes of known plaintext at the top of the solved
region, so every success raises the ceiling and can unlock further files
without any guessing. The script therefore loops: brute-force, feed the result
back, re-run the cheap passes, repeat.

Usage:
  python 05_extend.py <keys.pickle> <cache.pickle> <out_keys.pickle>
                      [--max-unknown 2] [--rounds 20] [--budget 40]
"""
import argparse
import collections
import importlib.util
import itertools
import os
import pickle
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C        # noqa: E402
import salsa20_variant as sv  # noqa: E402

C.utf8_console()

META = 18
KEYLEN = 64

MAGIC = {
    ".png": [b"\x89PNG\r\n\x1a\n"], ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"], ".gif": [b"GIF87a", b"GIF89a"],
    ".pdf": [b"%PDF-"], ".zip": [b"PK\x03\x04"], ".jar": [b"PK\x03\x04"],
    ".docx": [b"PK\x03\x04"], ".xlsx": [b"PK\x03\x04"], ".whl": [b"PK\x03\x04"],
    ".gz": [b"\x1f\x8b\x08"], ".ogg": [b"OggS"], ".wav": [b"RIFF"],
    ".webp": [b"RIFF"], ".ttf": [b"\x00\x01\x00\x00"], ".exe": [b"MZ\x90\x00"],
    ".dll": [b"MZ\x90\x00"], ".ico": [b"\x00\x00\x01\x00"],
    ".class": [b"\xca\xfe\xba\xbe"], ".sqlite": [b"SQLite format 3\x00"],
    ".db": [b"SQLite format 3\x00"],
}
STRONG = {e for e, ms in MAGIC.items() if max(len(m) for m in ms) >= 4}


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


def try_file(rec, ks, root, ext, rounds, max_unknown):
    """Brute-force the missing keystream bytes of one file's key region.

    Returns (result, attempted). `attempted` tells the caller whether real
    work was done, so the budget bounds brute-force sweeps rather than
    successes - a failed sweep is the expensive case, not a free one.

    Every candidate is enumerated and the search only succeeds when EXACTLY
    one matches the signature. A second match means the signature cannot
    distinguish them, and guessing would poison the whole group's keystream.
    """
    fn = rec["fnsize"]
    off = fn + META
    if off + KEYLEN > len(ks.buf):
        return None, False
    if any(ks.poisoned[off:off + KEYLEN]):
        return None, False
    missing = [i for i in range(KEYLEN) if not ks.known[off + i]]
    if not missing or len(missing) > max_unknown:
        return None, False
    name = basename_of(rec["relpath"], ext)
    e = os.path.splitext(name)[1].lower()
    if e not in STRONG:
        return None, False
    try:
        with open(C.long_path(os.path.join(root, rec["relpath"])), "rb") as fh:
            head = fh.read(64)
    except OSError:
        return None, False
    if len(head) < 16:
        return None, False
    sigs = MAGIC[e]
    base = bytearray(ks.xor(off, rec["fei"][off:off + KEYLEN]))
    hits = []
    for combo in itertools.product(range(256), repeat=len(missing)):
        cand = bytearray(base)
        for pos, val in zip(missing, combo):
            cand[pos] = rec["fei"][off + pos] ^ val
        plain = bytes(a ^ b for a, b in
                      zip(head, sv.first_block(bytes(cand), rounds=rounds)))
        if any(plain.startswith(m) for m in sigs):
            hits.append((bytes(cand), [(off + p, v)
                                       for p, v in zip(missing, combo)]))
            if len(hits) > 1:
                return None, True      # ambiguous: refuse to guess
    return (hits[0] if hits else None), True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("keys")
    ap.add_argument("cache")
    ap.add_argument("out")
    ap.add_argument("--max-unknown", type=int, default=2)
    ap.add_argument("--rounds", type=int, default=20)
    ap.add_argument("--sweeps", type=int, default=8,
                    help="how many brute-force/cascade rounds to run")
    ap.add_argument("--budget", type=int, default=40,
                    help="how many brute-force attempts to spend per sweep")
    args = ap.parse_args()

    solver = load_solver()
    with open(args.keys, "rb") as fh:
        blob = pickle.load(fh)
    with open(args.cache, "rb") as fh:
        cache = pickle.load(fh)

    root, ext = blob["root"], blob["ext"]
    gid = blob["gid"]
    groups = collections.defaultdict(list)
    for r in cache["records"]:
        groups[gid[r["key_blob"]]].append(r)

    group_ks = {}
    for g, saved in blob["keystreams"].items():
        buf, known = saved[0], saved[1]
        poisoned = saved[2] if len(saved) > 2 else bytes(len(buf))
        ks = solver.Keystream(len(buf))
        ks.buf = bytearray(buf)
        ks.known = bytearray(known)
        ks.poisoned = bytearray(poisoned)
        group_ks[g] = ks

    print(f"loaded {sum(len(v) for v in groups.values())} files in {len(groups)} groups")
    print(f"starting keys: {len(blob['keys'])}\n")

    total_cracked = 0
    for sweep in range(args.sweeps):
        cracked = 0
        for g, recs in groups.items():
            ks = group_ks[g]
            # highest offsets first: those raise the ceiling the most
            cands = sorted(recs, key=lambda r: -r["fnsize"])
            spent = 0
            for rec in cands:
                if spent >= args.budget:
                    break
                res, attempted = try_file(rec, ks, root, ext,
                                          args.rounds, args.max_unknown)
                if attempted:
                    spent += 1        # count the work, not just the wins
                if res is None:
                    continue
                key, ksbytes = res
                for pos, val in ksbytes:
                    ks.put(pos, bytes([val]))
                # the whole confirmed key is known plaintext
                off = rec["fnsize"] + META
                ks.put(off, bytes(c ^ k for c, k in
                                  zip(rec["fei"][off:off + KEYLEN], key)))
                cracked += 1
            solver.bootstrap(ks, recs)
        total_cracked += cracked
        got = sum(len(solver.harvest(group_ks[g], recs)) for g, recs in groups.items())
        print(f"sweep {sweep+1}: cracked {cracked}, keys now {got}")
        if cracked == 0:
            break

    all_keys, all_meta = {}, {}
    for g, recs in groups.items():
        ks = group_ks[g]
        for rec in recs:
            fn = rec["fnsize"]
            off = fn + META
            if not ks.covered(off, KEYLEN):
                continue
            all_keys[rec["relpath"]] = ks.xor(off, rec["fei"][off:off + KEYLEN])
            if ks.covered(fn, META):
                b = ks.xor(fn, rec["fei"][fn:fn + META])
                all_meta[rec["relpath"]] = (
                    int.from_bytes(b[2:10], "little"),
                    int.from_bytes(b[10:14], "little"),
                    int.from_bytes(b[14:18], "little"))

    sizes = {r["relpath"]: r["size"] for r in cache["records"]}
    print(f"\nbrute-forced {total_cracked} keys")
    print(f"total keys: {len(all_keys)} ({sum(sizes[k] for k in all_keys)/2**30:.2f} GiB)")
    with open(args.out, "wb") as fh:
        pickle.dump({"keys": all_keys, "meta": all_meta, "root": root, "ext": ext,
                     # THREE elements. Dropping `poisoned` here made this
                     # the only writer whose output un-poisons every
                     # contested position: a poisoned byte has known=0, so
                     # after the round trip it reads as merely unknown, and
                     # the next phase's bootstrap or brute force is free to
                     # write a value into the exact position where two
                     # independent derivations had contradicted each other.
                     # That is safety guarantee 4 in README, defeated by a
                     # tuple length.
                     "keystreams": {g: (bytes(k.buf), bytes(k.known),
                                        bytes(k.poisoned))
                                    for g, k in group_ks.items()},
                     "gid": gid}, fh, protocol=4)
    print(f"written: {args.out}")


if __name__ == "__main__":
    main()
