"""Phase 11 - merge two independent cascade runs, and cross-validate them.

Two deep_extend runs happened to proceed in parallel from different snapshots.
They explored the groups in a different order and brute-forced different files,
so they are two independent derivations of the same keystreams. Merging them
through Keystream.put() therefore does more than add coverage: every offset
both runs solved is a direct check of one against the other. A single
disagreement would mean one of them accepted a wrong brute-force candidate,
which is the one failure mode the whole design is built to avoid - so the
merge reports conflicts loudly and refuses to write if there are any.

Usage: python 11_merge.py <cache.pickle> <out.pickle> <in1.pickle> <in2.pickle> ...
"""
import collections
import importlib.util
import os
import pickle
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()


def load_solver():
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(
        "solver", os.path.join(here, "02_solve_keystream.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(cache_path, out_path, *inputs):
    if len(inputs) < 2:
        sys.exit("need at least two key files to merge")
    solver = load_solver()

    with open(cache_path, "rb") as fh:
        cache = pickle.load(fh)
    blobs = []
    for p in inputs:
        with open(p, "rb") as fh:
            blobs.append((p, pickle.load(fh)))

    root = blobs[0][1]["root"]
    ext = blobs[0][1]["ext"]
    gid = blobs[0][1]["gid"]
    for p, b in blobs[1:]:
        if b["gid"] != gid:
            sys.exit(f"{p}: group map differs - refusing to merge")

    groups = collections.defaultdict(list)
    for r in cache["records"]:
        groups[gid[r["key_blob"]]].append(r)

    # Start from the first input, then overlay the rest byte by byte.
    group_ks = {}
    for g, saved in blobs[0][1]["keystreams"].items():
        ks = solver.Keystream(len(saved[0]))
        ks.buf, ks.known = bytearray(saved[0]), bytearray(saved[1])
        ks.poisoned = bytearray(saved[2] if len(saved) > 2 else bytes(len(saved[0])))
        group_ks[g] = ks

    for p, b in blobs:
        print(f"{os.path.basename(p):24s} {len(b['keys']):6d} keys")

    print()
    agreed = 0
    for p, b in blobs[1:]:
        added = 0
        inherited = 0        # per INPUT, not per group
        for g, saved in b["keystreams"].items():
            ks = group_ks.get(g)
            if ks is None:
                continue
            buf, known = saved[0], saved[1]
            # Inherit the OTHER input's poison array. `05_extend` was the
            # only writer that omitted it and that was fixed; this was the
            # only reader that dropped it, which is the same defect on the
            # other side. A poisoned position means "two independent
            # derivations contradicted each other here, never trust this
            # byte", and discarding that verdict let `merge A B` write a
            # value where `merge B A` refused - an order-dependent result
            # from a tool whose own docstring calls it a symmetric
            # cross-check. The `conflicts` guard below could not see it:
            # it counts conflicts created during THIS merge, not inherited
            # ones, so it printed `conflicts: 0` on the run that dropped a
            # verdict. All 24 pickles on disk have poisoned_bytes = 0, so
            # nothing has been corrupted - this closes it before it can be.
            poisoned = saved[2] if len(saved) > 2 else None
            for i in range(min(len(buf), len(ks.buf))):
                if poisoned is not None and poisoned[i]:
                    if not ks.poisoned[i]:
                        ks.poisoned[i] = 1
                        inherited += 1
                    ks.known[i] = 0      # a poisoned byte is never known
                    continue
                if not known[i]:
                    continue
                if ks.poisoned[i]:
                    continue             # already distrusted here
                if ks.known[i]:
                    if ks.buf[i] == buf[i]:
                        agreed += 1
                    else:
                        ks.put(i, bytes([buf[i]]))   # records the conflict
                else:
                    ks.put(i, bytes([buf[i]]))
                    added += 1
        print(f"  overlay {os.path.basename(p)}: +{added} new bytes"
              + (f", {inherited} poisoned positions inherited"
                 if inherited else ""))

    conflicts = sum(ks.conflicts for ks in group_ks.values())
    poison_tot = sum(sum(ks.poisoned) for ks in group_ks.values())
    print(f"\ncross-checked bytes agreeing: {agreed}")
    print(f"conflicts: {conflicts}")
    print(f"poisoned positions in the merged result: {poison_tot}")
    if conflicts:
        sys.exit("CONFLICT: the runs disagree - one accepted a wrong key. "
                 "Not writing anything.")

    # New bytes can unlock more metadata, so let the anchor solver run again.
    regained = 0
    for g, recs in groups.items():
        regained += solver.bootstrap(group_ks[g], recs)
    print(f"bootstrap after merge: +{regained} bytes")

    keys, meta = {}, {}
    for g, recs in groups.items():
        ks = group_ks[g]
        for r in recs:
            fn = r["fnsize"]
            off = fn + C.META
            if not ks.covered(off, C.KEYLEN):
                continue
            keys[r["relpath"]] = ks.xor(off, r["fei"][off:off + C.KEYLEN])
            if ks.covered(fn, C.META):
                b = ks.xor(fn, r["fei"][fn:fn + C.META])
                meta[r["relpath"]] = (
                    int.from_bytes(b[2:10], "little"),
                    int.from_bytes(b[10:14], "little"),
                    int.from_bytes(b[14:18], "little"))

    sizes = {r["relpath"]: r["size"] for r in cache["records"]}
    best = max(len(b["keys"]) for _, b in blobs)
    print(f"\nkeys: {best} (best input) -> {len(keys)} "
          f"({sum(sizes[k] for k in keys)/2**30:.2f} GiB)")
    with open(out_path, "wb") as fh:
        pickle.dump({"keys": keys, "meta": meta, "root": root, "ext": ext,
                     "keystreams": {g: (bytes(k.buf), bytes(k.known),
                                        bytes(k.poisoned))
                                    for g, k in group_ks.items()},
                     "gid": gid}, fh, protocol=4)
    print(f"written: {out_path}")


if __name__ == "__main__":
    main(*sys.argv[1:])
