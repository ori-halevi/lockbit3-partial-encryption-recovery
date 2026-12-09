"""Phase 21 - hand untrunc something it can actually open.

untrunc repairs an mp4 whose moov is missing by scanning its mdat and
re-deriving the index from a working reference file. It is the right shape of
tool for this job and it has one capability phase 17 does not: it recovers
the AUDIO as well, because it matches packets against the reference's codec
parameters rather than walking H.264 NAL lengths.

What it cannot do is open these files. A locked mp4 begins with ciphertext -
the first encrypted band is 15.6 MiB and swallows ftyp, moov and the start of
mdat - so untrunc finds no boxes at all and stops before it begins. untrunc
expects a file that was TRUNCATED: a valid beginning, then nothing.

So this builds exactly that: a synthetic mp4 whose header is valid and whose
mdat holds the plaintext this file is known to contain.

  ftyp (written here, 32 bytes)
  mdat (written here) + every plaintext span of the locked file, concatenated

The spans come from the measured geometry table, so no byte that the band map
calls ciphertext is included. Concatenating non-adjacent spans does not
mislead untrunc, because untrunc derives nothing from offsets - it scans. The
seams produce a few unparseable bytes and it resynchronises past them.

Output goes to the scratch directory, not into any results tree: these files
are inputs for an experiment, not recovered data.

Usage:
  python -I -X utf8 21_mp4_prep_for_untrunc.py <out_dir> [--only SUBSTR]
         [--limit N] [--max-gib 2.0]
"""
import argparse
import hashlib
import importlib.util
import os
import pickle
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()
HERE = os.path.dirname(os.path.abspath(__file__))


def load_module(name, fname):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(HERE, fname))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BM = load_module("bandmap", "14_bandmap.py")


def ftyp():
    """A minimal, valid ftyp box: isom, with the usual compatible brands."""
    brands = b"isom" + struct.pack(">I", 512) + b"isomiso2avc1mp41"
    return struct.pack(">I", 8 + len(brands)) + b"ftyp" + brands


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--only", default="")
    ap.add_argument("--limit", type=int, default=1)
    ap.add_argument("--max-gib", type=float, default=2.0,
                    help="stop a file's mdat at this size; the experiment "
                         "does not need the whole thing and a 7 GiB test "
                         "costs an hour before it says anything")
    ap.add_argument("--split", action="store_true",
                    help="one file per plaintext span instead of one file "
                         "holding all of them. untrunc walks a stream "
                         "forward and gives up at the first discontinuity "
                         "it cannot resynchronise past - measured: it "
                         "stopped at 6%% of a 28-span file, which is exactly "
                         "the first seam. Each span on its own is internally "
                         "continuous, so it runs to the end of each")
    ap.add_argument("--min-span-mib", type=float, default=8.0,
                    help="skip spans smaller than this; a short span costs "
                         "a whole untrunc run and yields seconds")
    args = ap.parse_args()

    with open(os.path.join(HERE, "keys_v19.pickle"), "rb") as fh:
        blob = pickle.load(fh)
    have, root, ext = set(blob["keys"]), blob["root"], blob["ext"]
    with open(os.path.join(HERE, "footers.pickle"), "rb") as fh:
        recs = pickle.load(fh)["records"]

    targets = []
    for r in recs:
        rel = r["relpath"]
        if rel in have:
            continue
        name = rel[:-len(ext)] if rel.endswith(ext) else rel
        if not name.lower().endswith((".mp4", ".mov")):
            continue
        if args.only and args.only.lower() not in name.lower():
            continue
        body = r["size"] - C.TRAILER - r["info_len"]
        meta = BM.geometry_for(body)
        if meta is None or BM.clear_bytes(body, meta) == 0:
            continue
        targets.append((r, name, body, meta))
    targets.sort(key=lambda t: -t[0]["size"])
    targets = targets[:args.limit]
    if not targets:
        print("no target matched")
        return 1

    # Every other tool in this project refuses to write onto the drive that
    # holds the evidence, and this one writes GiB-sized files - a mistyped
    # out_dir is exactly how a source tree gets damaged.
    C.assert_outside(args.out_dir, root)
    os.makedirs(args.out_dir, exist_ok=True)
    cap = int(args.max_gib * 2 ** 30)
    for r, name, body, meta in targets:
        src = C.long_path(os.path.join(root, r["relpath"]))
        spans = [(s, s + n) for s, n, enc in BM.spans(body, meta) if not enc]
        base = os.path.splitext(os.path.basename(name))[0]
        # ASCII only: these paths are handed to Docker, and a Hebrew name in
        # a bind mount is a fight nobody needs.
        # ...and never a leading '-'. Every command-line tool downstream
        # reads that as an option: ffprobe answered "Invalid argument" for
        # a perfectly good 104 MB file and the verification step reported
        # all 28 clips dead when 21 of them were fine.
        safe = "".join(ch if (ch.isascii() and (ch.isalnum() or ch in "-_"))
                       else "_" for ch in base)[:40].strip("-_") or "clip"
        # The basename alone is not unique: this data set already holds
        # video_1@12-10-2023_13-22-02.mp4 in two different folders, and one
        # would silently overwrite the other. A short digest of the full
        # relative path makes the name unique without making it unreadable.
        safe = "%s_%s" % (safe, hashlib.sha1(
            name.encode("utf-8", "replace")).hexdigest()[:8])
        dst = os.path.join(args.out_dir, safe + ".broken.mp4")
        print("  %s" % name[-72:])
        print("     %.2f GiB locked, %d plaintext spans, %.0f MiB clear"
              % (r["size"] / 2 ** 30, len(spans),
                 BM.clear_bytes(body, meta) / 2 ** 20))

        def write_one(path, pieces, limit):
            """ftyp + one mdat holding `pieces`, 32-bit box when it fits."""
            total = sum(min(h - l, limit) for l, h in pieces)
            wide = (16 + total) > 0xFFFFFFFF
            got = 0
            with open(src, "rb") as fh, open(path, "wb") as out:
                head = ftyp()
                out.write(head)
                # A 32-bit mdat whenever the payload fits. The first version
                # always wrote the 64-bit box (size=1 then an 8-byte length).
                # That is legal ISO-BMFF and untrunc - a 2016 tool - answered
                # "Mdat not found!" on all four of its search strategies.
                if wide:
                    out.write(struct.pack(">I", 1) + b"mdat"
                              + struct.pack(">Q", 0))
                else:
                    out.write(struct.pack(">I", 0) + b"mdat")
                for lo, hi in pieces:
                    left = min(hi - lo, limit)
                    fh.seek(lo)
                    while left > 0:
                        chunk = fh.read(min(8 << 20, left))
                        if not chunk:
                            break
                        out.write(chunk)
                        got += len(chunk)
                        left -= len(chunk)
                if wide:
                    out.seek(len(head) + 8)
                    out.write(struct.pack(">Q", 16 + got))
                else:
                    out.seek(len(head))
                    out.write(struct.pack(">I", 8 + got))
            return got

        if args.split:
            floor = int(args.min_span_mib * 2 ** 20)
            n = 0
            total = 0
            for i, (lo, hi) in enumerate(spans):
                if hi - lo < floor:
                    continue
                # --max-gib is the budget for the FILE. Applying it per span
                # meant a 7.8 GiB target with 28 spans wrote all ~7 GiB
                # while the flag said 2.
                if total >= cap:
                    print("     stopped at the %.1f GiB budget after %d "
                          "spans" % (cap / 2 ** 30, n))
                    break
                part = os.path.join(args.out_dir,
                                    "%s.span%02d.broken.mp4" % (safe, i))
                got = write_one(part, [(lo, hi)], cap - total)
                n += 1
                total += got
            print("     split into %d span files, %.2f GiB total"
                  % (n, total / 2 ** 30))
            continue

        payload = write_one(dst, spans, cap)
        print("     wrote %s  (%.2f GiB of plaintext in one mdat)"
              % (dst, payload / 2 ** 30))
    return 0


if __name__ == "__main__":
    sys.exit(main())
