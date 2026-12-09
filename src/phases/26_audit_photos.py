"""Independent audit of every 'clean' photo.

The salvage tool picked these geometries with its own score, so it cannot be
the thing that certifies them. Re-decode each one from scratch and report the
fraction of rows that are flat (std <= 6) - ffmpeg's filler. Anything above
half filler is not a photograph whatever the tool called it.
"""
import os
import subprocess
import sys

import numpy as np

ROOT = r"J:\PHOTOS-LockBit-v2"
rows = []
for dp, dns, fns in os.walk(ROOT):
    if os.sep + "_partial" in dp + os.sep:
        continue
    for fn in fns:
        if not fn.lower().endswith((".jpg", ".jpeg")):
            continue
        p = os.path.join(dp, fn)
        pr = subprocess.run(["ffprobe", "-v", "error", "-select_streams", "v:0",
                             "-show_entries", "stream=width,height",
                             "-of", "csv=p=0", p], capture_output=True,
                            text=True, encoding="utf-8", errors="replace")
        try:
            w, h = [int(x) for x in pr.stdout.strip().split(",")[:2]]
        except Exception:
            rows.append((1.0, fn, 0, 0, "probe failed"))
            continue
        d = subprocess.run(["ffmpeg", "-v", "error", "-i", p, "-f", "rawvideo",
                            "-pix_fmt", "gray", "-"], capture_output=True)
        a = np.frombuffer(d.stdout, np.uint8)
        if len(a) < w * h:
            rows.append((1.0, fn, w, h, "decode short"))
            continue
        a = a[:w * h].reshape(h, w)
        flat = float(np.count_nonzero(a.std(axis=1) <= 6.0)) / h
        rows.append((flat, fn, w, h, ""))

rows.sort(reverse=True)
bad = [r for r in rows if r[0] > 0.5]
print("audited %d 'clean' photos" % len(rows))
print("worst 8 by filler fraction:")
for flat, fn, w, h, note in rows[:8]:
    print("   %-28s %5dx%-5d filler %5.1f%%  %s" % (fn[:28], w, h,
                                                    100 * flat, note))
print("median filler %.1f%%" % (100 * np.median([r[0] for r in rows])))
print("OVER HALF FILLER: %d" % len(bad))
