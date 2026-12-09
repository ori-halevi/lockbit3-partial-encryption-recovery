"""Phase 14 - which bytes of a locked file are plaintext, and where.

The 59,219 files with no key are not uniformly lost. LockBit encrypts in
bands: a run of 128 KiB chunks, then a long skipped gap copied through
verbatim, repeating to the end of the file. Everything in a gap is sitting in
the encrypted file as plaintext right now, no key involved. For the large
files that is most of the data, and it is what makes content salvage possible
at all.

Everything downstream depends on this map being exactly right, so it is NOT
re-derived with arithmetic here. `spans()` walks the same state machine as
`04_decrypt.decrypt_stream`, in the same order with the same off-by-one
behaviour, and yields what that loop would have treated as encrypted or
copied. Two details are easy to get wrong and both matter:

  * the loop decrements `todo` AFTER encrypting a chunk and only switches to
    skipping when `todo` was already 0, so a band is `before + 1` chunks,
    not `before`. With this build's before=3 that is 512 KiB, not 384 KiB.
  * `skipped_bytes` is measured from the START of the last encrypted chunk,
    so the gap is `skipped - CHUNK`.

Get either wrong and the mask drifts, every salvaged file is quietly wrong,
and nothing complains. So `--verify` proves the map against the files that
WERE recovered: outside the mask the encrypted source and the decrypted
output must be byte-identical, and inside it they must differ. That is a
direct measurement on real data, not an argument.

Usage:
  python 14_bandmap.py --verify <recovered_dir> [--limit N]   # prove the map
  python 14_bandmap.py --report                               # what is salvageable
"""
import argparse
import collections
import os
import pickle
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()
HERE = os.path.dirname(os.path.abspath(__file__))


def spans(body_len, meta):
    """Yield (start, length, encrypted) covering [0, body_len).

    Mirrors 04_decrypt.decrypt_stream's loop exactly. Adjacent spans of the
    same kind are merged so a band comes out as one range.
    """
    skipped, before, after = meta
    gap = max(skipped - C.CHUNK, 0)
    todo = before
    is_skip = False
    pos = 0
    out = []
    while pos < body_len:
        if is_skip:
            n = min(gap, body_len - pos)
            if n <= 0:
                is_skip = False
                todo = after
                continue
            out.append((pos, n, False))
            pos += n
            todo = after
            is_skip = False
            continue
        n = min(C.CHUNK, body_len - pos)
        out.append((pos, n, True))
        pos += n
        if todo == 0:
            is_skip = True
        else:
            todo -= 1

    merged = []
    for start, n, enc in out:
        if merged and merged[-1][2] == enc:
            s, ln, e = merged[-1]
            merged[-1] = (s, ln + n, e)
        else:
            merged.append((start, n, enc))
    return merged


def clear_bytes(body_len, meta):
    return sum(n for _, n, enc in spans(body_len, meta) if not enc)


# The geometry is NOT one tuple for every file. Measured over the 25,160
# decrypted footers, it is a function of the chunk count, in disjoint ranges:
#
# The last column is the PERIOD - the distance from one encrypted band to
# the next - taken from `spans()`, not from `skipped`. It used to be printed
# as `skipped` in MiB, which is 0.38-4.5 MiB short of the truth, and that is
# where the "period = skipped + band" reading came from that produced a
# wrong finding of 4,041 chunks (the truth is 4,040 = 505.000 MiB exactly).
#
#      skipped  bef  aft   files   chunks         first band / later / period
#    5,373,952    3    3  25,088   0 - 509        0.5 MiB / 0.5 / 5.50 MiB
#   15,859,712   39    3      50   515 - 1,864      5 MiB / 0.5 / 15.50
#   31,588,352   39    7      14   2,049 - 7,544    5 MiB / 1.0 / 31.00
#  104,988,672  119   19       7   8,192 - 25,536  15 MiB / 2.5 / 102.50
#  524,419,072  119   39       1   47,039         15 MiB / 5.0 / 505.00
#
# `before` sizes only the band at the start of the file; every later band is
# `after` + 1 chunks. That is why a multi-gigabyte file is 97% readable and
# not 85%: the recurring band is 2.5 MiB out of every 100 MiB.
#
# Using the first row for every locked file - which this tool did until
# 2026-11-25 - was wrong for the large ones in both directions: it marked
# 6-8% of a multi-gigabyte file encrypted when it was readable (silent loss)
# and 2-3% readable when it was ciphertext (caught by the formats' own
# checksums). Graded against six decrypted files over 200 MiB: the right
# tuple agreed on 100% of samples, the common one on 96.8-98.8%.
#
# The earlier --verify PASS did not catch this because the sample was drawn
# from all files, and 25,088 of 25,160 are under 64 MiB: it tested the one
# place where the assumption holds.
GEOMETRY = (
    (0, 509, (5373952, 3, 3)),
    # Upper bound raised from 1,864 to 2,048 on 2026-11-30, by measurement.
    # The table's rows came from where key-solved files happened to land, so
    # 1,865-2,048 was a GAP, not a different mode: two locked files sat in it
    # (0.49 GiB, chunk counts 1,989 and 2,027) and geometry_for returned None,
    # so no tool touched them at all.
    #
    # The row was not picked for being adjacent - that is the mistake this
    # table exists to prevent. All four rows were graded against the bytes
    # with phase 23's oracle (a 128 KiB chunk holding >= 5 slice-header-
    # validated NAL candidates is plaintext; 0 of 4,006 known ciphertext
    # chunks reach it). Share of each candidate's PREDICTED-CIPHERTEXT chunks
    # that in fact hold plaintext:
    #
    #            MVI_9333.MOV   AI-explainer.mp4
    #   row 1        84.5%           59.8%          ruled out
    #   row 2         0.0%            0.0%          CONSISTENT
    #   row 3        26.9%           19.8%          ruled out
    #   row 4        66.2%           40.0%          ruled out
    #
    # A misplaced band shows up as plaintext where the row predicts cipher,
    # and only row 2 is clean on both files. 1,989 and 2,027 are the measured
    # points; the bound is carried to 2,048 only because row 3 begins at
    # 2,049 and pins it there, so nothing is extrapolated past a boundary.
    (515, 2048, (15859712, 39, 3)),
    (2049, 7544, (31588352, 39, 7)),
    (8192, 25536, (104988672, 119, 19)),
    (47039, 47039, (524419072, 119, 39)),
    # The same tuple, extended above its measured point, on evidence rather
    # than on the shape of the numbers.
    #
    # Row 5 was a single observed chunk count, so every larger file got None
    # - including the three 7.5 GiB recordings, 22.80 GiB of the user's own
    # footage and the only irreplaceable thing in the lost set. A statistical
    # classifier was built for them instead (phase 23), and what it measured
    # was the answer: an independent period of 505.50 MiB on two of the three
    # files, against this row's exact 4000 + 40 = 4040 chunks = 505.00 MiB.
    #
    # Checked before being trusted, because assuming the nearest row is the
    # mistake this table exists to prevent. Every chunk this row predicts as
    # ciphertext in the three giants was scored for valid H.264 NALs: 0 of
    # 720 accepted in the first file, 0 of 720 in the second, 1 of 720 in the
    # third. (The >= 5 threshold used for that test was separately calibrated
    # on 4,006 ciphertext chunks drawn from 275 OTHER files, where it
    # accepted none. The two populations are not the same 4,006 and an
    # earlier version of this comment ran them together and then claimed a
    # total of zero while reporting the 1 - both wrong.) A misplaced band
    # would spoil all 40 of its chunks, not one, so that single chunk is the
    # classifier's false positive rather than a map error.
    #
    # The RANGE is the three files that were actually measured and nothing
    # else. The tier boundaries below climb roughly x4 (512, 2048, 8192
    # chunks), so the next real boundary probably sits near 131,072 and
    # extending this row past its evidence would have guessed at it.
    #
    # Worth the care: it takes these files from 62-68% readable under the
    # statistical classifier to 98.8% under the geometry.
    (61341, 62787, (524419072, 119, 39)),
)


def geometry_for(body_len):
    """The measured geometry for a body length, or None if unmeasured.

    None is a real answer and must not be papered over with the nearest
    row: 15 locked files holding 89.55 GiB - both giant MKVs and the 7.8 GiB
    MP4s - have chunk counts above every measured range. Their bands have to
    be found in the file itself, through the format's own checksums.
    """
    chunks = body_len // C.CHUNK
    for lo, hi, meta in GEOMETRY:
        if lo <= chunks <= hi:
            return list(meta)
    return None


def load(name):
    with open(os.path.join(HERE, name), "rb") as fh:
        return pickle.load(fh)


def verify(recovered_dir, limit):
    """Prove the map on files we hold both halves of."""
    blob = load("keys_v19.pickle")
    meta_map, root, ext = blob["meta"], blob["root"], blob["ext"]
    recs = load("footers.pickle")["records"]

    out_root = os.path.abspath(recovered_dir)
    checked = clear_ok = clear_bad = enc_same = enc_diff = 0
    missing = 0
    table_wrong = table_none = 0
    details = []
    for r in recs:
        if limit and checked >= limit:
            break
        rel = r["relpath"]
        meta = meta_map.get(rel)
        if meta is None:
            continue
        body = r["size"] - C.TRAILER - r["info_len"]
        if body < 2 * C.CHUNK:
            continue        # too small to have a gap at all; nothing to prove

        orig = os.path.basename(rel)
        if orig.endswith(ext):
            orig = orig[:-len(ext)]
        safe_rel, _ = C.safe_relpath(os.path.join(os.path.dirname(rel), orig))
        plain_path = None
        for bucket in ("", "_unverified", "_suspect"):
            p = os.path.join(out_root, bucket, safe_rel)
            if os.path.exists(C.long_path(p)):
                plain_path = p
                break
        if plain_path is None:
            missing += 1
            continue

        try:
            with open(C.long_path(os.path.join(root, rel)), "rb") as cf, \
                 open(C.long_path(plain_path), "rb") as pf:
                if os.path.getsize(C.long_path(plain_path)) != body:
                    missing += 1
                    continue
                want = geometry_for(body)
                if want is None:
                    table_none += 1
                elif list(want) != list(meta):
                    table_wrong += 1
                    if len(details) < 10:
                        details.append("TABLE %s: says %s, measured %s"
                                       % (rel[-50:], want, meta))
                for start, n, enc in spans(body, meta):
                    take = min(n, 1 << 16)
                    # BOTH ends of every span, not just the head. Sampling
                    # the head catches a map that is too SHORT on the clear
                    # side, because the next clear span then starts inside
                    # real ciphertext. It is blind to the error that actually
                    # corrupts output: a clear span whose TAIL runs into a
                    # band, which is plaintext at the head and ciphertext
                    # where the salvage tools keep reading. A 5 MiB span was
                    # being proven on its first 64 KiB - 1.2% of it - and
                    # this is the measurement the whole module rests on.
                    for off in {start, max(start, start + n - take)}:
                        cf.seek(off)
                        pf.seek(off)
                        a, b = cf.read(take), pf.read(take)
                        if enc:
                            if a == b:
                                enc_same += 1   # suspicious, not fatal
                            else:
                                enc_diff += 1
                        else:
                            if a == b:
                                clear_ok += 1
                            else:
                                clear_bad += 1
                                if len(details) < 10:
                                    details.append(f"{rel[-70:]} @ {off}")
        except OSError:
            missing += 1
            continue
        checked += 1

    print(f"files checked                        : {checked}")
    print(f"clear spans byte-identical  (MUST be): {clear_ok}")
    print(f"clear spans DIFFERENT     (must be 0): {clear_bad}")
    print(f"encrypted spans differ      (expected): {enc_diff}")
    print(f"encrypted spans identical   (odd)     : {enc_same}")
    print(f"skipped, output not found             : {missing}")
    # The TABLE, not just `spans()`. Until 2026-12-09 this verifier proved
    # `spans()` against the per-file meta stored in keys_v19.pickle - which
    # no downstream tool uses. They all call `geometry_for(body)`. So a table
    # edit changed nothing the verifier looked at, and it would still print
    # PASS: the 2026-11-27 regression that pulled a 20 GiB ZIP and a 10 GiB
    # MKV into row 5 passed exactly this check.
    print(f"table row disagrees with measurement  : {table_wrong}")
    print(f"table has no row (a real answer)      : {table_none}")
    for d in details:
        print("  mismatch:", d)
    if checked and clear_bad == 0 and table_wrong == 0:
        print("\nPASS - the band map is exact on every file tested.")
        return 0
    print("\nFAIL - do not salvage anything with this map.")
    return 1


def report():
    """What can salvage actually reach, by category."""
    blob = load("keys_v19.pickle")
    have, meta_map = set(blob["keys"]), blob["meta"]
    recs = load("footers.pickle")["records"]
    ext = blob["ext"]

    # The dominant triple is printed as a DESCRIPTION of the 25,088-file
    # majority. It is no longer applied to anything: the comment that used to
    # stand here - "geometry is build config, identical in every file" - is
    # the pre-2026-11-25 belief that this module's own comment at the table
    # refutes, and acting on it understated the plaintext in 53 files by
    # 3.20 GiB (worst: -0.609 GiB on `VIDEO-E.mp4`) while
    # crediting 60.24 GiB of plaintext to 10 files whose chunk counts this
    # table has NO row for - 54% of the total it printed, from a row the
    # table exists to forbid using there.
    dominant = collections.Counter(tuple(v) for v in meta_map.values())
    meta = list(dominant.most_common(1)[0][0])
    print(f"the majority geometry (description only): skipped={meta[0]} "
          f"before={meta[1]} after={meta[2]}  "
          f"({dominant.most_common(1)[0][1]} of {len(meta_map)} known files)")
    band = (meta[1] + 1) * C.CHUNK
    period = band + max(meta[0] - C.CHUNK, 0)
    print(f"  -> {band//1024} KiB encrypted every {period/2**20:.2f} MiB "
          f"= {band/period*100:.2f}% encrypted, "
          f"{(1-band/period)*100:.2f}% plaintext")
    print(f"  -> a file of {band//1024} KiB or less has NO plaintext\n")

    GROUPS = [
        ("archives/zip-family", (".zip", ".jar", ".apk", ".docx", ".xlsx",
                                 ".pptx", ".7z", ".rar", ".gz", ".tar",
                                 ".iso")),
        ("video", (".mp4", ".mov", ".mkv", ".avi", ".wmv", ".m4v", ".mpg",
                   ".3gp", ".flv", ".webm")),
        ("audio", (".mp3", ".wav", ".m4a", ".flac", ".ogg", ".wma", ".aac")),
        ("photos", (".jpg", ".jpeg", ".png", ".heic", ".gif", ".bmp", ".tif",
                    ".tiff", ".raw", ".cr2", ".nef", ".webp")),
        ("documents", (".doc", ".xls", ".ppt", ".pdf", ".rtf", ".odt")),
        ("code/text", (".py", ".js", ".ts", ".java", ".c", ".cpp", ".h",
                       ".cs", ".html", ".css", ".json", ".xml", ".yml",
                       ".yaml", ".sql", ".sh", ".ps1", ".txt", ".md", ".csv",
                       ".log", ".ini", ".cfg")),
    ]
    lookup = {e: name for name, exts in GROUPS for e in exts}

    dead = collections.defaultdict(lambda: [0, 0])
    live = collections.defaultdict(lambda: [0, 0, 0])
    unknown = collections.defaultdict(lambda: [0, 0])
    for r in recs:
        rel = r["relpath"]
        if rel in have:
            continue
        name = rel[:-len(ext)] if rel.endswith(ext) else rel
        body = r["size"] - C.TRAILER - r["info_len"]
        kind = lookup.get(os.path.splitext(name)[1].lower(), "other/binary")
        row = geometry_for(body)
        if row is None:
            # A third bucket, because there are three answers and only two
            # were being printed. These files are not "dead" and their
            # plaintext is not known; claiming a figure for them is the one
            # thing this table was built to prevent.
            unknown[kind][0] += 1
            unknown[kind][1] += body
            continue
        clear = clear_bytes(body, list(row))
        if clear == 0:
            dead[kind][0] += 1
            dead[kind][1] += body
        else:
            live[kind][0] += 1
            live[kind][1] += body
            live[kind][2] += clear

    G = 2 ** 30
    print("ENCRYPTED END TO END - unreachable by any means:")
    tn = ts = 0
    for k, (n, sz) in sorted(dead.items(), key=lambda kv: -kv[1][0]):
        print(f"  {k:22} {n:7d} files  {sz/G:7.2f} GiB")
        tn, ts = tn + n, ts + sz
    print(f"  {'TOTAL':22} {tn:7d} files  {ts/G:7.2f} GiB")

    print("\nHAS PLAINTEXT - salvage is possible:")
    tn = ts = tp = 0
    for k, (n, sz, pt) in sorted(live.items(), key=lambda kv: -kv[1][2]):
        print(f"  {k:22} {n:7d} files  {sz/G:7.2f} GiB  "
              f"-> {pt/G:7.2f} GiB clear ({pt/sz*100:.1f}%)")
        tn, ts, tp = tn + n, ts + sz, tp + pt
    print(f"  {'TOTAL':22} {tn:7d} files  {ts/G:7.2f} GiB  "
          f"-> {tp/G:7.2f} GiB clear")

    if unknown:
        print("\nGEOMETRY NOT MEASURED - plaintext unknown, no figure given:")
        tn = ts = 0
        for k, (n, sz) in sorted(unknown.items(), key=lambda kv: -kv[1][1]):
            print(f"  {k:22} {n:7d} files  {sz/G:7.2f} GiB")
            tn, ts = tn + n, ts + sz
        print(f"  {'TOTAL':22} {tn:7d} files  {ts/G:7.2f} GiB")
        print("  (their chunk counts fall outside every measured row. A tool"
              " that measures\n   its own bands - `16_mkv_salvage.py "
              "--scan-all` - reaches them anyway, and\n   the manifest "
              "already shows most of them recovered at 95-98%.)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", metavar="RECOVERED_DIR",
                    help="prove the band map against already-recovered files")
    ap.add_argument("--report", action="store_true",
                    help="what the map says is salvageable")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()
    if not args.verify and not args.report:
        ap.error("give --verify <dir> or --report")
    rc = 0
    if args.verify:
        rc = verify(args.verify, args.limit)
    if args.report:
        report()
    return rc


if __name__ == "__main__":
    sys.exit(main())
