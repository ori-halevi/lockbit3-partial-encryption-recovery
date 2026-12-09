"""Phase 2b - link the 89 groups' keystreams together using repeated filenames.

Each group has its own keystream K_g, and the anchors of Phase 2 leave gaps
wherever that group happens to have no file of the right name length. The gaps
differ from group to group, so one group can fill another's.

The bridge is the compressed filename. aPLib is deterministic, so two files
with the SAME original name hold the same plaintext at offsets [0, fnsize),
even in different groups:

    fei_A[j] XOR fei_B[j] = K_a[j] XOR K_b[j]        for j < fnsize

That is a constraint, not a value, so it is solved with a union-find over
groups that carries an XOR offset to the component root. As soon as any one
group in a component has a known byte at offset j, every other group in that
component gets it.

The result feeds back into the within-group metadata bootstrap, which exposes
more keystream, which activates more links. The two passes alternate until
nothing more is learned.

Usage: python 02b_crosslink.py <footers.pickle> <out_keys.pickle>
"""
import collections
import io
import os
import pickle
import sys

# Filenames here include Hebrew. The Windows console defaults to cp1252, where
# printing one raises UnicodeEncodeError, so force UTF-8 on our own output.
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

FIXED = 82
META = 18
KEYLEN = 64

solver = None  # filled in main(); reuses Phase 2's primitives


def load_solver():
    import importlib.util
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(
        "solver", os.path.join(here, "02_solve_keystream.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class XorUnionFind:
    """Union-find where each node carries the XOR delta to its root."""

    def __init__(self):
        self.parent = {}
        self.delta = {}

    def find(self, x):
        if x not in self.parent:
            self.parent[x] = x
            self.delta[x] = 0
            return x, 0
        root, acc = x, 0
        while self.parent[root] != root:
            acc ^= self.delta[root]
            root = self.parent[root]
        # path compression
        cur, curacc = x, acc
        while self.parent[cur] != cur:
            nxt, nxtd = self.parent[cur], self.delta[cur]
            self.parent[cur], self.delta[cur] = root, curacc
            curacc ^= nxtd
            cur = nxt
        return root, acc

    def union(self, a, b, d):
        """Assert value(a) XOR value(b) == d. Returns False on contradiction."""
        ra, da = self.find(a)
        rb, db = self.find(b)
        if ra == rb:
            return (da ^ db) == d
        self.parent[rb] = ra
        self.delta[rb] = da ^ db ^ d
        return True


def basename_of(relpath, ext):
    b = os.path.basename(relpath)
    return b[:-len(ext)] if b.endswith(ext) else b


def crosslink_pass(group_ks, group_recs, links_by_len, maxlen):
    """One cross-group propagation sweep. Returns bytes newly learned."""
    gained = 0
    contradictions = 0
    for j in range(maxlen):
        # links are valid only where both files still hold compressed-name bytes
        active = [l for L, ls in links_by_len.items() if L > j for l in ls]
        if not active:
            continue
        uf = XorUnionFind()
        ok = True
        for ga, gb, ca, cb in active:
            if not uf.union(ga, gb, ca[j] ^ cb[j]):
                contradictions += 1
                ok = False
        if not ok:
            continue
        # collect known values per component
        comp_val = {}
        for g, ks in group_ks.items():
            if j < len(ks.buf) and ks.known[j]:
                root, d = uf.find(g)
                if root in uf.parent or True:
                    val = ks.buf[j] ^ d
                    if root in comp_val and comp_val[root] != val:
                        contradictions += 1
                        comp_val[root] = None
                    elif root not in comp_val:
                        comp_val[root] = val
        for g, ks in group_ks.items():
            if g not in uf.parent:
                continue
            if j >= len(ks.buf) or ks.known[j]:
                continue
            root, d = uf.find(g)
            v = comp_val.get(root)
            if v is not None:
                gained += ks.put(j, bytes([v ^ d]))
    return gained, contradictions


def main(cache_path, out_path):
    global solver
    solver = load_solver()
    with open(cache_path, "rb") as fh:
        cache = pickle.load(fh)
    records, ext = cache["records"], cache["ext"]

    groups = collections.defaultdict(list)
    for r in records:
        groups[r["key_blob"]].append(r)
    gid = {blob: i for i, blob in enumerate(groups)}
    maxlen = max(r["info_len"] for r in records)
    print(f"{len(records)} files, {len(groups)} groups, keystream span {maxlen}")

    # --- sanity check: does the footer store the bare basename? -------------
    # Two files with the same basename in the SAME group must have identical
    # plaintext over the compressed-name region, so their ciphertexts match.
    same = diff = 0
    for blob, recs in groups.items():
        byname = collections.defaultdict(list)
        for r in recs:
            byname[basename_of(r["relpath"], ext)].append(r)
        for name, rs in byname.items():
            if len(rs) < 2:
                continue
            a, b = rs[0], rs[1]
            n = min(a["fnsize"], b["fnsize"])
            if a["fnsize"] != b["fnsize"]:
                diff += 1
            elif a["fei"][:n] == b["fei"][:n]:
                same += 1
            else:
                diff += 1
    print(f"basename check: identical prefixes {same}, mismatches {diff} "
          f"(mismatches should be ~0 if the stored name is the bare basename)")

    # --- build cross-group links -------------------------------------------
    byname = collections.defaultdict(dict)   # name -> group -> record
    for blob, recs in groups.items():
        for r in recs:
            byname[basename_of(r["relpath"], ext)].setdefault(gid[blob], r)
    # Keep, for each pair of groups, only the shared name with the longest
    # compressed form: it covers every offset the shorter ones would, so the
    # rest add nothing to connectivity and would only slow the sweep down.
    best_pair = {}
    shared_names = 0
    for name, per_group in byname.items():
        if len(per_group) < 2:
            continue
        shared_names += 1
        items = sorted(per_group.items())
        base_g, base_r = items[0]
        for g, r in items[1:]:
            if r["fnsize"] != base_r["fnsize"]:
                continue
            pair = (base_g, g)
            if pair not in best_pair or best_pair[pair][0] < base_r["fnsize"]:
                best_pair[pair] = (base_r["fnsize"], base_g, g,
                                   base_r["fei"], r["fei"])
    links_by_len = collections.defaultdict(list)
    for fnsize, ga, gb, ca, cb in best_pair.values():
        links_by_len[fnsize].append((ga, gb, ca, cb))
    nlinks = len(best_pair)
    print(f"cross-group links: {nlinks} (deduped) from {shared_names} shared names")

    # --- alternate within-group bootstrap and cross-group propagation -------
    group_ks = {}
    for blob, recs in groups.items():
        ks, _keys = solver.solve_group(recs)
        group_ks[gid[blob]] = ks
    group_recs = {gid[blob]: recs for blob, recs in groups.items()}

    before = sum(sum(ks.known) for ks in group_ks.values())
    print(f"\nkeystream bytes after within-group pass: {before}")

    for it in range(12):
        gained, contra = crosslink_pass(group_ks, group_recs, links_by_len, maxlen)
        regained = 0
        for g, recs in group_recs.items():
            regained += solver.bootstrap(group_ks[g], recs)
        total = sum(sum(ks.known) for ks in group_ks.values())
        print(f"  iter {it+1}: crosslink +{gained}, bootstrap +{regained}, "
              f"total {total}, contradictions {contra}")
        if gained == 0 and regained == 0:
            break

    # --- harvest keys and the chunk geometry each file needs ----------------
    all_keys = {}
    all_meta = {}
    no_meta = 0
    for g, recs in group_recs.items():
        ks = group_ks[g]
        for r in recs:
            fn = r["fnsize"]
            off = fn + META
            if not ks.covered(off, KEYLEN):
                continue
            all_keys[r["relpath"]] = ks.xor(off, r["fei"][off:off + KEYLEN])
            if ks.covered(fn, META):
                block = ks.xor(fn, r["fei"][fn:fn + META])
                all_meta[r["relpath"]] = (
                    int.from_bytes(block[2:10], "little"),
                    int.from_bytes(block[10:14], "little"),
                    int.from_bytes(block[14:18], "little"),
                )
            else:
                no_meta += 1

    sizes = {r["relpath"]: r["size"] for r in records}
    conflicts = sum(ks.conflicts for ks in group_ks.values())
    poisoned = sum(sum(ks.poisoned) for ks in group_ks.values())
    if conflicts:
        print(f"\nWARNING: {conflicts} keystream conflicts poisoned {poisoned} "
              f"byte positions. Keys spanning them were withheld, so what "
              f"remains is still safe, but the layout assumptions deserve "
              f"review.")
    print(f"\nfile keys recovered: {len(all_keys)} / {len(records)} "
          f"({100*len(all_keys)/len(records):.1f}%), "
          f"{sum(sizes[k] for k in all_keys)/2**30:.2f} GiB")
    print(f"with chunk geometry: {len(all_meta)} (missing on {no_meta})")
    print(f"keystream conflicts: {conflicts}")

    with open(out_path, "wb") as fh:
        pickle.dump({"keys": all_keys, "meta": all_meta,
                     "root": cache["root"], "ext": ext,
                     "keystreams": {g: (bytes(ks.buf), bytes(ks.known),
                                        bytes(ks.poisoned))
                                    for g, ks in group_ks.items()},
                     "gid": {blob: gid[blob] for blob in groups}},
                    fh, protocol=4)
    print(f"keys written: {out_path}")

    # --- independent check: decompress stored names where we can ------------
    try:
        import aplib_depack
    except ImportError:
        return
    checked = ok = 0
    for g, recs in group_recs.items():
        ks = group_ks[g]
        for r in recs:
            fn = r["fnsize"]
            if not ks.covered(0, fn):
                continue
            checked += 1
            if checked > 500:
                break
            try:
                got = aplib_depack.name_from_blob(ks.xor(0, r["fei"][:fn]))
            except Exception:
                continue
            if got == basename_of(r["relpath"], ext):
                ok += 1
        if checked > 500:
            break
    if checked:
        print(f"\nname check: {ok}/{checked} stored names decompressed to the "
              f"exact original filename")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
