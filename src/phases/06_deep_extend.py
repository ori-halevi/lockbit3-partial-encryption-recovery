"""Phase 6 - deeper cascade, using the vectorised Salsa20.

Phase 5 stops once no file is within two unknown keystream bytes of a
readable key. Eleven groups here stall exactly there, with their nearest file
three bytes short, and between them they hold ~4,800 files that have no key at
all. Three bytes means 16.7 million candidates, which pure Python cannot
afford but numpy can do in well under a minute.

The safety rule from Phase 5 still holds and matters more at this width: every
candidate is enumerated and a key is accepted only when EXACTLY ONE of them
reproduces the file's type signature. A wrong key here would be injected as 64
bytes of "known" keystream and would corrupt the whole group, so an ambiguous
search is abandoned rather than guessed. Cheap widths are always tried first,
and the longest signatures are preferred.

Usage:
  python 06_deep_extend.py <keys_in.pickle> <cache.pickle> <keys_out.pickle>
      [--max-width 3] [--budget 4] [--sweeps 12]
"""
import argparse
import collections
import importlib.util
import io
import os
import pickle
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deep_checks as DC        # noqa: E402
import lb3_common as C          # noqa: E402
import salsa20_numpy as sn      # noqa: E402
import salsa20_variant as sv    # noqa: E402

C.utf8_console()

# How much evidence each file type can offer, in bits. A signature is worth
# 8 bits per byte; a structural parse is worth what deep_checks rates it.
# A brute force of width w burns 8*w bits of that, and we insist on 24 bits
# of margin left over, so a chance survivor is a 1-in-16-million event.
SAFETY_BITS = 24

# Prefilter alphabet for signature-less types: printable ASCII plus the three
# ordinary whitespace bytes. 98 of 256 values, so sixteen bytes of it cut
# 16.7M candidates to a handful. A file whose first sixteen bytes are not
# plain ASCII is simply skipped - we only need one usable oracle per group.
TEXT_BYTES = frozenset([9, 10, 13] + list(range(32, 127)))


def max_safe_width(kind, confirmable):
    """How wide a search this file's evidence can police.

    With an exact whole-file confirmation available (a git object's SHA-1),
    a surviving candidate is proved rather than merely plausible, so the
    evidence-bits cap does not apply and only the time budget limits us.
    """
    if confirmable:
        return C.KEYLEN
    return max(0, (kind.bits - SAFETY_BITS) // 8)


def deep_ok(kind, plain):
    if kind.check and not kind.check(plain):
        return False
    if kind.sigs and not any(plain.startswith(m) for m in kind.sigs):
        return False
    return bool(kind.check or kind.sigs)


def load_module(name, fname):
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(here, fname))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def basename_of(relpath, ext):
    b = os.path.basename(relpath)
    return b[:-len(ext)] if b.endswith(ext) else b


def candidate_files(recs, ks, ext, max_width):
    """Files worth attacking, cheapest first, strongest oracle first."""
    out = []
    for r in recs:
        off = r["fnsize"] + C.META
        if off + C.KEYLEN > len(ks.buf):
            continue
        if any(ks.poisoned[off:off + C.KEYLEN]):
            continue
        missing = [i for i in range(C.KEYLEN) if not ks.known[off + i]]
        if not missing or len(missing) > max_width:
            continue
        kind = DC.classify(r["relpath"], ext)
        if kind is None:
            continue
        # Confirming a candidate means decrypting the whole body, which needs
        # the chunk geometry; without it we are back to evidence bits only.
        confirmable = bool(kind.confirm) and ks.covered(r["fnsize"], C.META)
        if len(missing) > max_safe_width(kind, confirmable):
            continue          # too little evidence to police this width
        # Prefer a confirmable file: its acceptance is exact, not statistical.
        rank = -1000 if confirmable else -kind.bits
        out.append((len(missing), rank, -r["fnsize"], r, missing, kind,
                    confirmable))
    out.sort(key=lambda t: t[:3])
    return out


def full_body(rec, key, ks, root, dec):
    """Decrypt the whole file body, for an exact confirmation."""
    fn = rec["fnsize"]
    b = ks.xor(fn, rec["fei"][fn:fn + C.META])
    meta = (int.from_bytes(b[2:10], "little"),
            int.from_bytes(b[10:14], "little"),
            int.from_bytes(b[14:18], "little"))
    body = rec["size"] - C.TRAILER - rec["info_len"]
    out = io.BytesIO()
    with open(C.long_path(os.path.join(root, rec["relpath"])), "rb") as fh:
        dec.decrypt_stream(fh, body, key, meta, out)
    return out.getvalue()


def attack(rec, missing, kind, ks, root, rounds, ext="",
           confirmable=False, dec=None, max_confirm=8):
    """Fast signature sweep, then a structural parse on the few survivors."""
    off = rec["fnsize"] + C.META
    try:
        with open(C.long_path(os.path.join(root, rec["relpath"])), "rb") as fh:
            head = fh.read(kind.need)
    except OSError:
        return None
    if len(head) < 32:
        return None
    base = bytearray(ks.xor(off, rec["fei"][off:off + C.KEYLEN]))
    fei_at = [rec["fei"][off + p] for p in missing]
    if kind.sigs:
        hits = sn.search_candidates(bytes(base), missing, fei_at, head,
                                    kind.sigs, rounds=rounds, max_hits=4096)
    else:
        # No fixed signature (text and friends): prefilter on a byte class
        # instead. Enumerating in Python here would take hours per file.
        hits = sn.search_byteclass(bytes(base), missing, fei_at, head,
                                   TEXT_BYTES, nbytes=16, rounds=rounds)
    if len(hits) >= 4096:
        return None           # hopelessly ambiguous

    survivors = []
    for key in hits:
        # Some checks need more than one block; generating it costs nothing
        # here because only a handful of candidates ever reach this point.
        stream = (sv.first_block(key, rounds=rounds) if kind.need <= 64
                  else sn.keystream(key, kind.need, rounds=rounds))
        plain = bytes(a ^ b for a, b in zip(head, stream))
        if deep_ok(kind, plain):
            survivors.append(key)
            if len(survivors) > 1 and not confirmable:
                return None   # cannot tell them apart: never guess
            if len(survivors) >= max_confirm:
                break

    if confirmable:
        # Settle it exactly instead of statistically: decrypt the whole file
        # and demand that it hashes to its own name. Several candidates may
        # pass the header check; at most one can pass this.
        clean = rec["relpath"]
        if ext and clean.endswith(ext):
            clean = clean[:-len(ext)]
        proved = []
        for key in survivors:
            try:
                body = full_body(rec, key, ks, root, dec)
            except (OSError, IOError, ValueError):
                continue
            if kind.confirm(clean, body):
                proved.append(key)
        if len(proved) != 1:
            return None
        key = proved[0]
        ksbytes = [(off + p, key[p] ^ rec["fei"][off + p]) for p in missing]
        return key, ksbytes

    if len(survivors) != 1:
        return None
    key = survivors[0]
    ksbytes = [(off + p, key[p] ^ rec["fei"][off + p]) for p in missing]
    return key, ksbytes


def harvest_all(groups, group_ks):
    """Every readable key, plus the chunk geometry the decryptor needs."""
    keys, meta = {}, {}
    for g, recs in groups.items():
        ks = group_ks[g]
        for rec in recs:
            fn = rec["fnsize"]
            off = fn + C.META
            if not ks.covered(off, C.KEYLEN):
                continue
            keys[rec["relpath"]] = ks.xor(off, rec["fei"][off:off + C.KEYLEN])
            if ks.covered(fn, C.META):
                b = ks.xor(fn, rec["fei"][fn:fn + C.META])
                meta[rec["relpath"]] = (
                    int.from_bytes(b[2:10], "little"),
                    int.from_bytes(b[10:14], "little"),
                    int.from_bytes(b[14:18], "little"))
    return keys, meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("keys")
    ap.add_argument("cache")
    ap.add_argument("out")
    ap.add_argument("--max-width", type=int, default=3)
    ap.add_argument("--budget", type=int, default=4,
                    help="brute-force attempts per group per sweep")
    ap.add_argument("--sweeps", type=int, default=12)
    ap.add_argument("--rounds", type=int, default=C.ROUNDS)
    ap.add_argument("--sweep-seconds", type=float, default=900.0,
                    help="time budget per sweep before moving on")
    ap.add_argument("--groups", default="",
                    help="comma-separated group ids to attack; default all. "
                         "A width-4 search costs hours per file, so it is "
                         "only worth aiming at groups chosen deliberately.")
    args = ap.parse_args()

    solver = load_module("solver", "02_solve_keystream.py")
    # Reusing the real decryptor rather than a second copy of the chunk
    # geometry: one body-layout implementation, not two that can drift.
    dec = load_module("dec", "04_decrypt.py")
    with open(args.keys, "rb") as fh:
        blob = pickle.load(fh)
    with open(args.cache, "rb") as fh:
        cache = pickle.load(fh)
    root, ext, gid = blob["root"], blob["ext"], blob["gid"]

    groups = collections.defaultdict(list)
    for r in cache["records"]:
        groups[gid[r["key_blob"]]].append(r)

    group_ks = {}
    for g, saved in blob["keystreams"].items():
        ks = solver.Keystream(len(saved[0]))
        ks.buf, ks.known = bytearray(saved[0]), bytearray(saved[1])
        ks.poisoned = bytearray(saved[2] if len(saved) > 2 else bytes(len(saved[0])))
        group_ks[g] = ks

    wanted = {int(x) for x in args.groups.replace(",", " ").split()}
    if wanted:
        missing_groups = wanted - set(groups)
        if missing_groups:
            sys.exit(f"no such group(s): {sorted(missing_groups)}")

    print(f"starting from {len(blob['keys'])} keys, max width {args.max_width}"
          + (f", groups {sorted(wanted)}" if wanted else "") + "\n")

    def snapshot(path):
        keys, meta = harvest_all(groups, group_ks)
        with open(path, "wb") as fh:
            pickle.dump({"keys": keys, "meta": meta, "root": root, "ext": ext,
                         "keystreams": {g: (bytes(k.buf), bytes(k.known),
                                            bytes(k.poisoned))
                                        for g, k in group_ks.items()},
                         "gid": gid}, fh, protocol=4)
        return len(keys)

    # A file that failed at a given set of missing offsets will fail again
    # until its keystream changes, and a width-3 miss costs ~40s. Remember
    # them so each sweep spends its budget on something new.
    tried = set()

    cracked_total = 0
    for sweep in range(args.sweeps):
        t0 = time.time()
        cracked = 0
        for g, recs in groups.items():
            if wanted and g not in wanted:
                continue
            ks = group_ks[g]
            cands = candidate_files(recs, ks, ext, args.max_width)
            spent = 0
            for width, _s, _f, rec, missing, kind, conf in cands:
                if spent >= args.budget:
                    break
                if time.time() - t0 > args.sweep_seconds:
                    break
                mark = (g, rec["relpath"], tuple(missing))
                if mark in tried:
                    continue
                tried.add(mark)
                spent += 1
                res = attack(rec, missing, kind, ks, root, args.rounds,
                             ext=ext, confirmable=conf, dec=dec)
                if res is None:
                    continue
                key, ksbytes = res
                for pos, val in ksbytes:
                    ks.put(pos, bytes([val]))
                off = rec["fnsize"] + C.META
                ks.put(off, bytes(c ^ k for c, k in
                                  zip(rec["fei"][off:off + C.KEYLEN], key)))
                cracked += 1
                break            # one crack cascades; re-evaluate the group
            solver.bootstrap(ks, recs)
        cracked_total += cracked
        # Save after every sweep: these runs are long and a crash or a stop
        # should never cost the keys already found.
        got = snapshot(args.out)
        print(f"sweep {sweep+1}: cracked {cracked}, keys now {got} "
              f"({time.time()-t0:.0f}s) [saved]", flush=True)
        if cracked == 0:
            break

    sizes = {r["relpath"]: r["size"] for r in cache["records"]}
    conflicts = sum(ks.conflicts for ks in group_ks.values())
    total = snapshot(args.out)
    keys, _ = harvest_all(groups, group_ks)
    print(f"\nbrute-forced {cracked_total} keys this run")
    print(f"total keys: {total} "
          f"({sum(sizes[k] for k in keys)/2**30:.2f} GiB)")
    print(f"keystream conflicts: {conflicts}")
    print(f"written: {args.out}")


if __name__ == "__main__":
    main()
