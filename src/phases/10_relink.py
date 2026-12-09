"""Phase 10 - re-run cross-group linking now that some name regions are solved.

Phase 2b linked the groups when every keystream was still a scatter of
metadata anchors, so there was little to share. Since then Phase 8 has solved
whole filename regions in a few groups - group 75 is known across all 223
bytes - and that changes what the links are worth.

A file with the same name in two groups holds the same compressed bytes, so
wherever one group now knows its keystream the other can have it. A solved
group becomes a donor for every group it shares a filename with, which is
exactly what the stalled groups need: their gaps sit inside the filename
region, and someone else has already solved those offsets.

Usage: python 10_relink.py <cache.pickle> <keys_in.pickle> <keys_out.pickle>
"""
import collections
import importlib.util
import os
import pickle
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()


def load(name, fname):
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(name, os.path.join(here, fname))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(cache_path, keys_in, keys_out):
    solver = load("solver", "02_solve_keystream.py")
    xl = load("xl", "02b_crosslink.py")

    with open(cache_path, "rb") as fh:
        cache = pickle.load(fh)
    with open(keys_in, "rb") as fh:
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

    # Rebuild the links: one per pair of groups, using the shared name whose
    # compressed form is longest, since it covers the most offsets.
    byname = collections.defaultdict(dict)
    for g, recs in groups.items():
        for r in recs:
            byname[xl.basename_of(r["relpath"], ext)].setdefault(g, r)
    best_pair = {}
    for name, per_group in byname.items():
        if len(per_group) < 2:
            continue
        items = sorted(per_group.items())
        for i, (ga, ra) in enumerate(items):
            for gb, rb in items[i + 1:]:
                if ra["fnsize"] != rb["fnsize"]:
                    continue
                pair = (ga, gb)
                if pair not in best_pair or best_pair[pair][0] < ra["fnsize"]:
                    best_pair[pair] = (ra["fnsize"], ga, gb, ra["fei"], rb["fei"])
    links_by_len = collections.defaultdict(list)
    for fnsize, ga, gb, ca, cb in best_pair.values():
        links_by_len[fnsize].append((ga, gb, ca, cb))
    maxlen = max(r["info_len"] for r in records)
    print(f"{len(best_pair)} group-pair links, keystream span {maxlen}")

    before = sum(sum(k.known) for k in group_ks.values())
    before_keys = len(prev["keys"])
    print(f"keystream bytes known: {before}, keys: {before_keys}\n")

    for it in range(15):
        gained, contra = xl.crosslink_pass(group_ks, groups, links_by_len, maxlen)
        regained = 0
        for g, recs in groups.items():
            regained += solver.bootstrap(group_ks[g], recs)
        keys_now = sum(len(solver.harvest(group_ks[g], r))
                       for g, r in groups.items())
        print(f"  iter {it+1}: crosslink +{gained}, bootstrap +{regained}, "
              f"keys {keys_now}, contradictions {contra}")
        if gained == 0 and regained == 0:
            break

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
    poisoned = sum(sum(k.poisoned) for k in group_ks.values())
    print(f"\nkeys: {before_keys} -> {len(all_keys)} "
          f"({sum(sizes[k] for k in all_keys)/2**30:.2f} GiB)")
    print(f"poisoned positions: {poisoned}")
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
