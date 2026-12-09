"""Phase 9 - seed every metadata block from the measured geometry table.

Phase 2 could only assume the parts of a metadata block that are zero for any
file: the high bytes of skipped_bytes and of the two chunk counts. The low
bytes depend on actual values, so they stayed unknown, and those holes are
what stop several groups cold - group 69 has its whole name region solved and
still yields nothing, because the gaps sit exactly at those offsets.

But the values are not per-file. Across the 9,118 files already recovered the
geometry takes only five distinct forms, each one a function of how many
128 KiB chunks the original file had:

      chunks        skipped_bytes   before   after
      0 ... 509         5373952        3       3
    533 ... 1752        15859712       39      3
   2049 ... 7544        31588352       39      7
   8192 ... 25536      104988672      119     19
          47039       524419072      119     39

So the whole 18-byte block of almost any file can be predicted from its size
alone, which turns every file in the group into 18 bytes of known plaintext
instead of 10 - and fills precisely the offsets that were missing.

File sizes between the observed bands are left alone rather than guessed, and
any prediction that contradicts keystream we already trust poisons that
position instead of overwriting it, so a wrong tier can only ever cost us
keys, never produce a bad one.

Usage: python 09_seed_geometry.py <cache.pickle> <keys_in.pickle> <keys_out.pickle>
"""
import collections
import importlib.util
import os
import pickle
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()

# (max_chunks_inclusive, (skipped, before, after)); None marks a band we have
# not observed, where nothing is assumed.
TIERS = [
    (509, (5373952, 3, 3)),
    (532, None),
    (1752, (15859712, 39, 3)),
    (2048, None),
    (7544, (31588352, 39, 7)),
    (8191, None),
    (25536, (104988672, 119, 19)),
    (47038, None),
    (47039, (524419072, 119, 39)),
]


def geometry_for(chunks):
    for limit, geo in TIERS:
        if chunks <= limit:
            return geo
    return None


def load_solver():
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(
        "solver", os.path.join(here, "02_solve_keystream.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def meta_bytes(fnsize, geo):
    skipped, before, after = geo
    return (fnsize.to_bytes(2, "little") + skipped.to_bytes(8, "little")
            + before.to_bytes(4, "little") + after.to_bytes(4, "little"))


def verify_table(prev, cache):
    """Re-derive the table from already-recovered files before trusting it."""
    body = {r["relpath"]: r["size"] - C.TRAILER - r["info_len"]
            for r in cache["records"]}
    wrong = checked = 0
    for rel, geo in prev["meta"].items():
        chunks = (body[rel] - 1) // C.CHUNK
        want = geometry_for(chunks)
        if want is None:
            continue
        checked += 1
        if tuple(geo) != want:
            wrong += 1
    return checked, wrong


def main(cache_path, keys_in, keys_out):
    solver = load_solver()
    with open(cache_path, "rb") as fh:
        cache = pickle.load(fh)
    with open(keys_in, "rb") as fh:
        prev = pickle.load(fh)
    records, ext, gid = cache["records"], cache["ext"], prev["gid"]

    checked, wrong = verify_table(prev, cache)
    print(f"table check against known files: {checked - wrong}/{checked} agree")
    if wrong:
        print(f"ABORT: {wrong} known files contradict the table")
        return
    if checked < 1000:
        print("ABORT: too few known files to trust the table")
        return

    groups = collections.defaultdict(list)
    for r in records:
        groups[gid[r["key_blob"]]].append(r)
    group_ks = {}
    for g, saved in prev["keystreams"].items():
        ks = solver.Keystream(len(saved[0]))
        ks.buf, ks.known = bytearray(saved[0]), bytearray(saved[1])
        ks.poisoned = bytearray(saved[2] if len(saved) > 2 else bytes(len(saved[0])))
        group_ks[g] = ks

    before_keys = len(prev["keys"])
    seeded = skipped_unknown = 0
    conflicts_before = sum(k.conflicts for k in group_ks.values())
    for g, recs in groups.items():
        ks = group_ks[g]
        for r in recs:
            body = r["size"] - C.TRAILER - r["info_len"]
            geo = geometry_for((body - 1) // C.CHUNK)
            if geo is None:
                skipped_unknown += 1
                continue
            fn = r["fnsize"]
            plain = meta_bytes(fn, geo)
            cipher = r["fei"][fn:fn + C.META]
            if len(cipher) == C.META:
                seeded += ks.put(fn, bytes(c ^ p for c, p in zip(cipher, plain)))
        solver.bootstrap(ks, recs)

    conflicts = sum(k.conflicts for k in group_ks.values()) - conflicts_before
    poisoned = sum(sum(k.poisoned) for k in group_ks.values())
    print(f"seeded {seeded} keystream bytes "
          f"({skipped_unknown} files in unobserved size bands, left alone)")
    print(f"new conflicts: {conflicts} (poisoned positions now {poisoned})")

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
    print(f"\nkeys: {before_keys} -> {len(all_keys)} "
          f"({sum(sizes[k] for k in all_keys)/2**30:.2f} GiB)")
    with open(keys_out, "wb") as fh:
        pickle.dump({"keys": all_keys, "meta": all_meta,
                     "root": prev["root"], "ext": ext,
                     "keystreams": {g: (bytes(k.buf), bytes(k.known),
                                        bytes(k.poisoned))
                                    for g, k in group_ks.items()},
                     "gid": gid}, fh, protocol=4)
    print(f"written: {keys_out}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3])
