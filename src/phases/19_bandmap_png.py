"""Phase 19 - draw the band map, for explaining the project in one picture.

Intermittent encryption is the whole story of this recovery and it is almost
impossible to explain in words: LockBit did not encrypt these files, it
encrypted stripes of them, and everything recovered without a key came out of
the gaps between the stripes. A single strip per file - ciphertext in red,
plaintext in green - says that immediately.

Nothing is read from disk. The geometry comes from the measured table in
14_bandmap.py and the file lengths from footers.pickle, so this runs in a
second and can be regenerated at any time.

Usage:
  python -I -X utf8 19_bandmap_png.py <out.png> [--only SUBSTR] [--top N]
"""
import argparse
import importlib.util
import os
import pickle
import sys

from PIL import Image, ImageDraw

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

W = 1600            # pixels across, the whole file
ROW = 26            # strip height
GAP = 10
PAD = 28
CLEAR = (56, 176, 104)
CIPHER = (196, 52, 52)
UNKNOWN = (112, 112, 112)
BG = (18, 18, 20)
FG = (228, 228, 232)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--only", default="")
    ap.add_argument("--top", type=int, default=8)
    ap.add_argument("--ext", default=".mkv,.mp4,.mov")
    args = ap.parse_args()
    wanted = set(e.strip().lower() for e in args.ext.split(",") if e.strip())

    with open(os.path.join(HERE, "keys_v19.pickle"), "rb") as fh:
        blob = pickle.load(fh)
    have, ext = set(blob["keys"]), blob["ext"]
    # The PNG is written wherever `out` points, and that was unguarded.
    C.assert_outside(os.path.dirname(os.path.abspath(args.out)) or ".",
                     blob["root"])
    with open(os.path.join(HERE, "footers.pickle"), "rb") as fh:
        recs = pickle.load(fh)["records"]

    rows = []
    for r in recs:
        rel = r["relpath"]
        if rel in have:
            continue
        name = rel[:-len(ext)] if rel.endswith(ext) else rel
        if os.path.splitext(name)[1].lower() not in wanted:
            continue
        if args.only and args.only.lower() not in name.lower():
            continue
        body = r["size"] - C.TRAILER - r["info_len"]
        rows.append((r["size"], name, body, BM.geometry_for(body)))
    # Prefer files whose geometry is known, because a grey strip says nothing
    # about intermittent encryption; keep one unmeasured file at the end so
    # the picture is honest about the part that is not known.
    rows.sort(reverse=True)
    known = [x for x in rows if x[3] is not None]
    unknown = [x for x in rows if x[3] is None]
    rows = known[:max(1, args.top - 1)] + unknown[:1]
    if not rows:
        print("nothing to draw")
        return 1

    h = PAD * 2 + len(rows) * (ROW + GAP + 14)
    img = Image.new("RGB", (W + PAD * 2, h), BG)
    d = ImageDraw.Draw(img)
    y = PAD
    for i, (size, name, body, meta) in enumerate(rows, 1):
        # No file names. Every path in this project is personal - Hebrew
        # folder names, private recordings, people's names - and the whole
        # point of this picture is that it can be published. The default
        # font cannot render Hebrew anyway, so a name would come out as
        # boxes and reversed.
        if meta is None:
            label = ("#%-2d  %6.2f GiB   %7s chunks   geometry NOT in the "
                     "measured table" % (i, size / 2 ** 30,
                                         format(body // C.CHUNK, ",")))
        elif body <= 0:
            # A zero-length body still gets a geometry row, and dividing by
            # it takes down the whole picture over one degenerate record.
            label = ("#%-2d  %6.2f GiB   empty body - nothing to draw"
                     % (i, size / 2 ** 30))
            d.text((PAD, y), label, fill=FG)
            y += 14
            d.rectangle([PAD, y, PAD + W, y + ROW], fill=UNKNOWN)
            y += ROW + GAP
            continue
        else:
            pct = 100.0 * BM.clear_bytes(body, meta) / body
            label = ("#%-2d  %6.2f GiB   %7s chunks   geometry %-22s   "
                     "%.1f%% plaintext"
                     % (i, size / 2 ** 30, format(body // C.CHUNK, ","),
                        str(meta), pct))
        d.text((PAD, y), label, fill=FG)
        y += 14
        if meta is None:
            # A file outside the measured table is drawn grey on purpose.
            # Guessing a geometry for it is the exact mistake that once
            # marked 6-8% of a multi-GiB file as encrypted, and a picture
            # that guesses would be a picture that lies.
            d.rectangle([PAD, y, PAD + W, y + ROW], fill=UNKNOWN)
        else:
            d.rectangle([PAD, y, PAD + W, y + ROW], fill=CLEAR)
            for s, n, enc in BM.spans(body, meta):
                if not enc:
                    continue
                # PAD belongs in the coordinate exactly once. Adding it to
                # x0 and then again to the max() made every band 28 px wide
                # instead of one or two, which overstated the encrypted
                # fraction by about twenty times - a picture that lies in the
                # alarming direction is still a picture that lies.
                x0 = PAD + int(W * s / body)
                x1 = PAD + int(W * (s + n) / body)
                if x1 <= x0:
                    x1 = x0 + 1
                d.rectangle([x0, y, x1, y + ROW], fill=CIPHER)
        y += ROW + GAP

    img.save(args.out)
    print("wrote %s  (%dx%d)" % (args.out, img.width, img.height))
    print("red = encrypted band, green = plaintext, grey = geometry not in "
          "the measured table")
    return 0


if __name__ == "__main__":
    sys.exit(main())
