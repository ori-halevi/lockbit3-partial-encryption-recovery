"""Phase 30 - does a salvaged file hold as much VIDEO as it holds BYTES?

WHY THIS EXISTS
---------------
`20_manifest.py` credits a salvaged media file with its output size once the
file decodes at all - its test reads the first 20 frames and asks whether any
came out. That test was written to catch the 107 outputs that decode NOTHING,
and it does. It cannot catch an output that decodes a little:

    VIDEO-B.mp4               345,842,919 bytes written   523 frames decoded
    VIDEO-C.mp4               25,990,028 bytes written    16 frames decoded

523 frames is about twenty seconds. The manifest counts those 345 MB as
recovered content and the headline includes them. 16 frames is half a second.
Both pass "it plays".

So the per-file question the accounting actually needs is not "does it play"
but "is the amount of picture in it consistent with the amount of bytes in
it". A real salvaged 720p stream runs tens of frames per MiB; an output built
from a handful of false-positive NALs runs a fraction of one.

WHAT TO MEASURE, AND TWO METRICS THAT DO NOT WORK
-------------------------------------------------
The first attempt counted container PACKETS and divided by size. It failed
on its own headline example: `VIDEO-B`, which decodes 523 frames out of
330 MiB, did not even reach the worst thirty. Its packet count is high - the
output is full of packets that never become a picture - so counting packets
measures the damage as health. Exactly the case the audit exists to find.

Dividing frames by MiB fails differently: bitrate legitimately varies more
than tenfold. `MVI_9334.MOV` sits at 4.5 frames/MiB and is perfectly good
Canon footage at ~45 Mbit/s, while a low-bitrate phone clip runs past 80.
A threshold on frames/MiB flags the camera and clears the ruin.

The metric that survives both is **decoded frames divided by container
packets**. A healthy file is near 1.0: nearly every packet is a picture. An
output assembled from false-positive NALs carries packets the decoder throws
away, and the ratio collapses. It is bitrate-independent, resolution-
independent and codec-independent, and it needs no model of what the source
was.

It costs a real decode of every file, which is the price of the answer.

The number is reported, not acted on. Changing the headline is a separate
decision and it needs the whole distribution first - a low ratio can also be
an honest slideshow of recovered keyframes, which IS content.

Usage:
  python -I -X utf8 30_decode_audit.py [--trees ...] [--limit N] [--decode]
"""
import argparse
import collections
import io
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()
HERE = os.path.dirname(os.path.abspath(__file__))

VIDEO_EXT = {".mp4", ".mov", ".mkv", ".m4v", ".avi", ".webm"}

DEFAULT_TREES = [
    r"J:\SALVAGED-LockBit-weave",
    r"J:\SALVAGED-LockBit-mp4",
    r"J:\SALVAGED-LockBit-untrunc-v3",
    r"J:\SALVAGED-LockBit-gap22",
    r"J:\SALVAGED-LockBit-av",
    r"J:\SALVAGED-LockBit-avi",
]


def probe(path):
    """(frames, packets, width, height) for the first video stream.

    One ffprobe call does both counts, so the decode is not paid twice.
    """
    p = subprocess.run(
        ["ffprobe", "-v", "error", "-select_streams", "v:0",
         "-count_frames", "-count_packets",
         "-show_entries", "stream=nb_read_frames,nb_read_packets,width,height",
         "-of", "json", C.long_path(path)],
        capture_output=True, timeout=7200)
    if p.returncode != 0:
        return None
    try:
        st = json.loads(p.stdout.decode("utf-8", "replace"))["streams"]
    except (ValueError, KeyError, IndexError):
        return None
    if not st:
        return None
    s = st[0]
    try:
        fr = int(s.get("nb_read_frames", 0))
        pk = int(s.get("nb_read_packets", 0))
    except (TypeError, ValueError):
        return None
    return fr, pk, s.get("width"), s.get("height")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trees", nargs="*", default=DEFAULT_TREES)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--min-mib", type=float, default=1.0)
    a = ap.parse_args()

    files = []
    for t in a.trees:
        if not os.path.isdir(t):
            continue
        for dp, dn, fn in os.walk(t):
            dn[:] = [d for d in dn if d.lower() != "_rejected"]
            for f in fn:
                if C.is_partial(f):
                    continue
                if os.path.splitext(f)[1].lower() not in VIDEO_EXT:
                    continue
                p = os.path.join(dp, f)
                try:
                    sz = os.path.getsize(C.long_path(p))
                except OSError:
                    continue
                if sz >= a.min_mib * 2 ** 20:
                    files.append((sz, p, t))
    files.sort(reverse=True)
    if a.limit:
        files = files[:a.limit]
    print("%d video outputs >= %.1f MiB across %d trees"
          % (len(files), a.min_mib, len(a.trees)))

    # Streamed, not collected-then-printed. A decode pass over this much
    # video runs for hours, and a run that only reports at the end is worth
    # nothing if it is interrupted - which is exactly how the .part bug
    # earlier today came about. Every row is also appended to a CSV as it is
    # measured, so a second run can resume from it by hand.
    csv_path = os.path.join(HERE, "DECODE-AUDIT.csv")
    # APPEND, not "w". A second run over different trees used to truncate the
    # CSV the first run spent hours producing - and it truncates it at startup,
    # before a single row of the new data exists, so there is no moment at
    # which a copy can be rescued. The header is written only for a new file.
    fresh = not os.path.exists(csv_path) or os.path.getsize(csv_path) == 0
    csv = io.open(csv_path, "a", encoding="utf-8", newline="\n")
    if fresh:
        csv.write("frames_per_packet,frames,packets,mib,width,height,"
                  "tree,path\n")
    print("streaming results to %s" % csv_path)
    print("\n%-8s %-8s %-8s %-9s %-11s %s"
          % ("fr/pkt", "frames", "packets", "MiB", "WxH", "file"))
    print("-" * 104)

    rows = []
    for i, (sz, p, t) in enumerate(files):
        r = probe(p)
        if r is None:
            print("  PROBE FAILED  %s" % os.path.basename(p)[:60])
            sys.stdout.flush()
            continue
        fr, pk, w, h = r
        mib = sz / 2 ** 20
        yield_ = fr / pk if pk else 0.0
        rows.append((yield_, fr, pk, mib, w, h, p, t))
        # Only the suspicious ones are worth a line on screen; the CSV keeps
        # all of them. A healthy file sits at 1.00 and says nothing new.
        if yield_ < 0.95:
            print("%-8.3f %-8d %-8d %-9.1f %-11s %s"
                  % (yield_, fr, pk, mib, "%sx%s" % (w, h),
                     os.path.basename(p)[:44]))
            sys.stdout.flush()
        # The path goes in last and quoted: it contains commas and Hebrew.
        csv.write("%.6f,%d,%d,%.2f,%s,%s,%s,%s\n"
                  % (yield_, fr, pk, mib, w, h,
                     os.path.basename(t), json.dumps(p, ensure_ascii=False)))
        csv.flush()
        if i and i % 20 == 0:
            print("  ... %d of %d measured" % (i, len(files)))
            sys.stdout.flush()
    csv.close()

    rows.sort()
    print("\n%-8s %-8s %-8s %-9s %-11s %s"
          % ("fr/pkt", "frames", "packets", "MiB", "WxH", "file"))
    print("-" * 104)
    for y, fr, pk, mib, w, h, p, t in rows[:40]:
        print("%-8.3f %-8d %-8d %-9.1f %-11s %s"
              % (y, fr, pk, mib, "%sx%s" % (w, h),
                 os.path.basename(p)[:44]))

    if rows:
        print("\n%d outputs measured" % len(rows))
        for cut in (0.5, 0.8, 0.95):
            bad = [r for r in rows if r[0] < cut]
            print("  frames/packets < %.2f : %3d outputs, %7.2f GiB"
                  % (cut, len(bad), sum(r[3] for r in bad) / 1024))
        worst = [r for r in rows if r[0] < 0.5]
        if worst:
            print("\n  where the sub-0.50 outputs live:")
            by = collections.Counter(os.path.basename(r[7]) for r in worst)
            for k, v in by.most_common():
                print("     %-36s %d" % (k, v))
    return 0


if __name__ == "__main__":
    sys.exit(main())
