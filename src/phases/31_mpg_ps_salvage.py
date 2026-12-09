"""Salvage MPEG files whose clear bands are Program Stream, not raw video.

What the first two attempts got wrong
-------------------------------------
These .mpg files are MPEG-1 Program Streams: pack headers (00 00 01 BA)
every couple of KB, video wrapped in PES packets (E0), audio in C0. The
prototype trimmed to a video start code and concatenated - which splices the
pack and PES headers INTO the video data as if they were part of it. For the
files that carry their own repeated sequence headers the decoder shrugged
that off and still returned 0.998; for the ones that do not, there was
nothing to anchor on and every candidate size returned zero packets.

So: unwrap first. Walk the pack/PES structure, keep only stream E0's
payload, and the result is a true elementary stream. Then, and only then,
does a synthesized sequence header mean anything.

Resync, not parse-from-the-start: each clear band begins in the middle of
the file, so the walk starts by finding the first pack header, and after any
inconsistency it searches forward for the next one rather than giving up.
That is the whole reason a Program Stream survives this kind of damage.
"""
import argparse
import collections
import importlib.util
import io
import json
import os
import pickle
import struct
import subprocess
import sys

# The phase lives in the project now, so it reads its own directory rather
# than a path typed into a scratchpad copy.
PROJ = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJ)
import lb3_common as C      # noqa: E402

spec = importlib.util.spec_from_file_location(
    "bm", os.path.join(PROJ, "14_bandmap.py"))
bm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bm)

EXTS = (".mpg", ".mpeg")
SEQ = b"\x00\x00\x01\xb3"
PACK = b"\x00\x00\x01\xba"

# In MPEG-1, `aspect_ratio_information` is a PEL aspect table, not MPEG-2's
# display-aspect table: 1 is square pixels, and 2 means 0.6735 - a 1.81:1
# squeeze, not 16:9. The old rule `1 if w <= h*2 else 2` therefore meant
# "square, else distort", and it was one lucky geometry away from firing:
# every width chosen in the 2026-12-09 run happened to satisfy w <= 2h, so
# all 53 outputs came out SAR 1:1, but any file with a short height would
# have taken the other branch. Pel aspect is not recoverable from the bytes,
# and square is both the common case and the only harmless guess.
ASPECT_SQUARE = 1
# The frame rate dies with the encrypted header and NOTHING in the clear
# bands carries it: the decoder's error count and the tearing metric are both
# indifferent to it, so there is no measurement that could choose. 25 is
# written, and every duration derived from these files is therefore an
# assumption, not a measurement - say so wherever minutes are reported.
RATE_ASSUMED = 3        # code 3 = 25 fps


def seq_header(w, h, aspect, rate):
    """12-byte MPEG-1 sequence header, verified byte-for-byte against a real
    one from this user's own files (first 8 bytes identical)."""
    if not (0 < w < 4096 and 0 < h < 4096):
        raise ValueError("size %dx%d does not fit the 12-bit fields" % (w, h))
    w1 = (w << 20) | (h << 8) | (aspect << 4) | rate
    w2 = (0x3FFFF << 14) | (1 << 13) | (0x3FF << 3) | 0
    return SEQ + struct.pack(">II", w1, w2)


def demux_video(buf, stream=0xE0):
    """Elementary-stream bytes for `stream`, pulled out of a PS fragment."""
    out = bytearray()
    n = len(buf)
    i = buf.find(PACK)
    if i < 0:
        return b""
    while i + 4 <= n:
        if buf[i:i + 3] != b"\x00\x00\x01":
            j = buf.find(PACK, i)
            if j < 0:
                break
            i = j
            continue
        sid = buf[i + 3]
        if sid == 0xBA:                      # pack header
            if i + 5 > n:
                break
            # MPEG-2 packs start 01xxxxxx, MPEG-1 packs start 0010xxxx.
            if (buf[i + 4] & 0xC0) == 0x40:
                if i + 14 > n:
                    break
                stuff = buf[i + 13] & 0x07
                i += 14 + stuff
            else:
                i += 12
            continue
        if sid == 0xB9:                      # end of stream
            break
        if i + 6 > n:
            break
        plen = struct.unpack(">H", buf[i + 4:i + 6])[0]
        body = i + 6
        end = body + plen
        if plen == 0 or end > n:
            j = buf.find(PACK, i + 4)
            if j < 0:
                break
            i = j
            continue
        if sid in (0xBB, 0xBC, 0xBE, 0xBF):  # system/padding/private
            i = end
            continue
        p = body
        if p < n and (buf[p] & 0xC0) == 0x80:        # MPEG-2 PES
            if p + 3 > n:
                break
            hdrlen = buf[p + 2]
            p += 3 + hdrlen
        else:                                        # MPEG-1 PES
            guard = 0
            while p < n and buf[p] == 0xFF and guard < 24:
                p += 1
                guard += 1
            if p < n and (buf[p] & 0xC0) == 0x40:
                p += 2
            if p < n and (buf[p] & 0xF0) == 0x20:
                p += 5
            elif p < n and (buf[p] & 0xF0) == 0x30:
                p += 10
            elif p < n and buf[p] == 0x0F:
                p += 1
            elif p < n:
                # No MPEG-1 PES header form matched. `p` is still pointing at
                # the header byte, and `body <= p < end` is satisfied, so the
                # header used to be emitted AS VIDEO - the exact splice this
                # module's docstring says was fixed. It survives for torn
                # packets, which is the normal case at a clear-band edge.
                # Measured: a first header byte of 0x00 prepended a stray
                # 00 to the elementary stream.
                i = end
                continue
        if sid == stream and body <= p < end:
            out += buf[p:end]
        i = end
    return bytes(out)


GOP = b"\x00\x00\x01\xb8"
PIC = b"\x00\x00\x01\x00"


def at_start_code(es):
    """Drop everything before the first GOP, or failing that, picture.

    A synthesized sequence header must be followed IMMEDIATELY by a start
    code: ffmpeg validates a sequence header by checking that the next 23
    bits are zero, and rejects it with "sequence header damaged" otherwise.
    Pasting the header onto mid-slice bytes therefore fails before a single
    picture is attempted - and it fails with a message that blames the
    header, which is why this cost three wrong diagnoses. The control passed
    only because the bytes that happened to follow its stripped header were
    a GOP start code.
    """
    i = es.find(GOP)
    if i < 0:
        i = es.find(PIC)
    return es[i:] if i >= 0 else b""


def slice_rows(es):
    """Macroblock rows per picture, read off the slice codes themselves.

    A slice start code is 00 00 01 NN with NN = slice_vertical_position, and
    an encoder that emits one slice per macroblock row makes the highest NN
    equal to the number of rows. So the HEIGHT does not have to be guessed at
    all - it is written in the stream, 16 pixels per row.

    Counting matters: long zero runs make `find` match overlapping offsets,
    so rare codes appear that no picture ever contained. A code is only
    believed if it occurs at least a third as often as the most common one.
    """
    counts = {}
    i = 0
    while True:
        i = es.find(b"\x00\x00\x01", i)
        if i < 0 or i + 3 >= len(es):
            break
        x = es[i + 3]
        if 0x01 <= x <= 0xAF:
            counts[x] = counts.get(x, 0) + 1
        i += 3
    # Contiguity, not a share of the maximum. The first rule here - "believe
    # a code that occurs at least a third as often as the most common one" -
    # produced height 16 for most files: code 0x01 is inflated by overlapping
    # matches inside long zero runs, it becomes the maximum, and every real
    # slice code falls under the threshold. A one-row picture then decodes
    # with almost no errors, so the width scan cannot catch it either.
    #
    # A real slice set is CONTIGUOUS - 1, 2, 3 ... N, one per macroblock row,
    # with near-equal counts. So anchor on code 2 (code 1 is the noisy one)
    # and walk up while the next code is still present at a comparable rate.
    if counts.get(2, 0) < 4:
        return 0
    base = counts[2]
    n = 2
    while counts.get(n + 1, 0) >= base * 0.3:
        n += 1
    return n if n >= 4 else 0


def errors(path):
    """How many lines the decoder complains on. This is what picks the WIDTH.

    Height comes out of the slice codes, but every width from 128 to 800
    yields the same frame count and the same frames/packets - 0.997 across
    the board - because width does not affect whether a slice decodes, only
    how many macroblocks it should have contained. Selecting on frames would
    therefore return the first candidate and silently produce a geometrically
    wrong picture that passes every numeric test.

    The decoder does know: at the right width a slice ends exactly where it
    should, and at any other width it reports "end mismatch" or "overread"
    on nearly every slice. Measured on CLIP-H.mpg: 2 lines at 352x288, and
    724-845 lines at all twelve other widths tried.
    """
    try:
        r = subprocess.run(
            ["ffmpeg", "-v", "error", "-i", C.long_path(path),
             "-f", "null", "-"],
            capture_output=True, timeout=3600)
    except subprocess.TimeoutExpired:
        # A hung decode is the worst possible candidate, not the end of the
        # run. Uncaught, one of them killed the whole phase mid-scan - and
        # the 2-D path runs hundreds of decodes per file.
        return 10 ** 9
    return r.stderr.decode("utf-8", "replace").count("\n")


def tearing(path, w, h, frames=6):
    """Mean absolute difference between vertically adjacent pixel rows.

    This is what separates geometries the DECODER cannot separate. With one
    slice per picture it validates only the total macroblock count, so every
    factorisation of that count scores zero errors: 320x240, 240x320,
    480x160 and 160x480 are all 300 macroblocks. Choosing among them by
    aspect ratio looked principled and was wrong - it picked 288x160 for a
    clip that is not 16:9, and the frame came out shredded into bands.

    A picture read at the wrong width wraps each row into the next, so
    neighbouring rows stop resembling each other. Real footage is vertically
    smoother than that.

    **This is only valid among candidates of EQUAL macroblock count**, which
    is the tie set it is called on and nothing else. It is not scale-free:
    a too-large geometry decodes few macroblocks and the decoder fills the
    rest with mid-grey, which is smoother than any real picture, so across
    unequal areas the raw figure points the WRONG way -

        352x288  0 errors    7.45   <- the correct width
        800x288  109 errors  3.55   <- the worst width

    - and the guard against that is the flat-frame rejection below, not a
    normalisation. Dividing by the horizontal roughness was tried on
    2026-12-09 to make it scale-free and measured USELESS: across widths
    176-800 on one file the ratio ran 1.68-1.95 with the correct width at
    1.72, i.e. it does not separate right from wrong at all, while
    error-lines-per-frame separated them 0.000 from 2.000. The error count
    is the discriminator; this is only a tie-break.
    """
    try:
        p = subprocess.run(
            ["ffmpeg", "-v", "error", "-i", C.long_path(path),
             "-frames:v", str(frames), "-pix_fmt", "gray",
             "-f", "rawvideo", "-"],
            capture_output=True, timeout=600)
    except subprocess.TimeoutExpired:
        return 1e9, "timeout"
    buf = p.stdout
    per = w * h
    if len(buf) < per * 2:
        return 1e9, "short"
    vert = horz = 0.0
    nv = nh = 0
    flat = 0
    seen = 0
    for f in range(min(frames, len(buf) // per)):
        if f == 0:
            continue              # first frame is often a partial I-frame
        img = buf[f * per:(f + 1) * per]
        seen += 1
        # How much of the frame is one single value? A decoder that could not
        # decode a macroblock fills it with mid-grey, and a frame that is
        # mostly fill is not evidence about geometry at all - it is evidence
        # that this geometry decoded almost nothing.
        hist = collections.Counter(img)
        val, cnt = hist.most_common(1)[0]
        # MID-GREY specifically, not "mostly one value". A decoder fills a
        # macroblock it could not decode with mid-grey, so the fill has a
        # value, and testing the modal share alone rejects flat CONTENT.
        # Measured 2026-12-09 on six outputs this gate had just thrown away:
        # their modal values are 0 (black title cards, 95.7% of the frame),
        # 14, 15 and 252 - while a geometry known to be wrong fills with
        # 130 at 25%. Titles on black are not a failed decode.
        if 126 <= val <= 130 and cnt > 0.15 * per:
            flat += 1
        for y in range(1, h):
            a = img[(y - 1) * w:y * w]
            b = img[y * w:(y + 1) * w]
            vert += sum(abs(x - z) for x, z in zip(a, b))
            nv += w
        for y in range(h):
            row = img[y * w:(y + 1) * w]
            horz += sum(abs(row[x] - row[x - 1]) for x in range(1, w))
            nh += w - 1
    if not nv or not nh or not seen:
        return 1e9, "empty"
    if flat * 2 > seen:
        # Mostly concealment fill. This is the whole cross-area bias, caught
        # at its source instead of being normalised away: a too-large
        # geometry decodes few macroblocks and fills the rest with mid-grey,
        # which is smoother than any real picture, so it would otherwise
        # WIN. Measured on CLIP-I: widths 256 and 320 are rejected
        # here, and the correct 352 is not.
        return 1e9, "fill"
    if horz / nh < 0.5:
        # Disqualifying among COMPETING candidates only. As a verdict on a
        # finished output it is a false rejection, and it cost a real file:
        # `GTAtitles.mpg` (640x480, 1,625 frames, 0.005 err/frame) is a title
        # card FADING OUT, and 4% of each frame carries the content. Measured
        # 2026-12-09 over 40 frames: modal value 0 at 95.7%, but 110 distinct
        # grey levels and a monotonic fade, peak 127 -> 3. Mean adjacent-pixel
        # difference is 0.52 falling to 0.03 - under the floor for reasons
        # that are the picture, not a failed decode. The caller must treat
        # this reason differently from "fill".
        return 1e9, "flat-horz"
    return vert / nv, "ok"


def probe(path):
    try:
        p = subprocess.run(
            ["ffprobe", "-v", "error", "-select_streams", "v:0",
             "-count_frames", "-count_packets", "-show_entries",
             "stream=nb_read_frames,nb_read_packets,width,height",
             "-of", "json", C.long_path(path)],
            capture_output=True, timeout=3600)
    except subprocess.TimeoutExpired:
        return 0, 0
    try:
        s = json.loads(p.stdout.decode("utf-8", "replace"))["streams"][0]
        return (int(s.get("nb_read_frames", 0) or 0),
                int(s.get("nb_read_packets", 0) or 0))
    except Exception:
        return 0, 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--scratch", required=True)
    ap.add_argument("--name", default="")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--trial-mib", type=float, default=16.0)
    a = ap.parse_args()

    out_dir = os.path.abspath(a.out_dir)
    scratch = os.path.abspath(a.scratch)
    C.assert_outside_source(out_dir)
    C.assert_outside_source(scratch)
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(scratch, exist_ok=True)

    with open(os.path.join(PROJ, "footers.pickle"), "rb") as fh:
        blob = pickle.load(fh)
    root, ext, recs = blob["root"], blob["ext"], blob["records"]
    with open(os.path.join(PROJ, "keys_v19.pickle"), "rb") as fh:
        have = set(pickle.load(fh)["keys"])

    todo = []
    for r in recs:
        rel = r["relpath"]
        if rel in have:
            continue
        name = rel[:-len(ext)] if rel.endswith(ext) else rel
        if os.path.splitext(name)[1].lower() not in EXTS:
            continue
        if a.name and a.name not in name:
            continue
        body = r["size"] - C.TRAILER - r["info_len"]
        m = bm.geometry_for(body)
        if not m:
            continue
        clear = [(s, n) for s, n, enc in bm.spans(body, m) if not enc]
        if clear:
            todo.append((body, rel, name, clear))
    todo.sort(reverse=True)
    if a.limit:
        todo = todo[:a.limit]

    done = bad = 0
    for body, rel, name, clear in todo:
        src = C.long_path(os.path.join(root.replace("/", os.sep), rel))
        base = os.path.basename(name)
        with io.open(src, "rb") as fh:
            fh.seek(clear[0][0])
            head = fh.read(min(clear[0][1], int(a.trial_mib * 2 ** 20)))
        trial = demux_video(head)
        raw_es = False
        if not trial:
            # No pack header anywhere: this is not a Program Stream, it is a
            # raw ELEMENTARY stream, and giving up on it threw away real
            # video. Measured 2026-12-09 on the eight files this branch had
            # abandoned: zero `00 00 01 BA` codes, but 26 sequence headers,
            # 26 GOPs, 215 picture start codes and 3,232 slice codes in one
            # of them. Taking the band as the stream recovers them.
            trial = bytes(head)
            raw_es = True
            window = trial[:1 << 20]
            if (SEQ not in window and GOP not in window
                    and PIC not in window):
                print("%-40s  no MPEG start code at all" % base[:40])
                continue
            print("   not a program stream - reading the band as an "
                  "elementary stream")
        own = SEQ in trial
        print("%s  (%.1f MiB ES from %.1f MiB PS; own seq header: %s)"
              % (base, len(trial) / 2 ** 20, len(head) / 2 ** 20,
                 "yes" if own else "NO"))

        best = None
        if own:
            tp = os.path.join(scratch, "trial-%d.m1v" % os.getpid())
            with io.open(tp, "wb") as out:
                out.write(trial[trial.find(SEQ):])
            fr, pk = probe(tp)
            if pk and fr / pk >= 0.5:
                best = (fr / pk, None)
                print("   own header decodes: %d/%d = %.3f" % (fr, pk, fr / pk))
        if best is None:
            rows = slice_rows(trial)
            if rows:
                # Height is known from the stream; only the width is open,
                # and it is always a multiple of 16. Scanning it beats a
                # table of standard sizes, which is what failed here: this
                # file is 11 rows = 176 lines, a height no standard size has.
                # One row either way as well. `slice_rows` is anchored on a
                # single count and a row whose slices are clipped at a band
                # boundary truncates the height - which no later stage can
                # see, because the error scan varies only the width. Giving
                # the decoder the neighbouring heights costs two more passes
                # and lets it reject a wrong one.
                cand = [(w, (rows + d) * 16, ASPECT_SQUARE, RATE_ASSUMED)
                        for d in (0, -1, 1)
                        for w in range(128, 801, 16)
                        if rows + d >= 1]
                print("   %d slice rows -> height %d (+/-16); scanning width"
                      % (rows, rows * 16))
            else:
                # No usable slice codes: this encoder wrote ONE slice per
                # picture, so slice_vertical_position is always 1 and the
                # height is not written anywhere we can read. MPEG-1 allows a
                # slice to span macroblock rows, which is easy to forget
                # because the common encoders do one slice per row.
                #
                # Both dimensions are open, so scan both. The standard-size
                # table was the wrong fallback: it returned 720x576 for files
                # that are nothing like it, and the picture came out torn
                # into strips while every numeric test still read 1.000.
                cand = [(w, h, ASPECT_SQUARE, RATE_ASSUMED)
                        for h in (112, 120, 128, 144, 160, 176, 192, 208,
                                  224, 240, 256, 272, 288, 320, 352, 384,
                                  480, 576)
                        for w in (160, 176, 192, 208, 224, 240, 256, 272,
                                  288, 320, 352, 384, 416, 448, 480, 512,
                                  576, 640, 704, 720)]
                print("   one slice per picture - scanning %d sizes"
                      % len(cand))
            # Keep the trial short: this now runs a full decode per width.
            # A 2-D scan runs hundreds of decodes, so the trial has to be
            # small; 512 KiB is tens of pictures, which is already far more
            # than the error count needs to separate right from wrong.
            short = at_start_code(trial)[:(3 << 20) if rows else (1 << 19)]
            # Collect EVERY candidate and form the tie set afterwards,
            # against a FIXED baseline. The previous shape kept a running
            # `fewest` list that a new strict minimum REBUILT - discarding
            # every earlier near-tie, including ones inside the tolerance it
            # was then measured against. Widths are scanned ascending, so a
            # correct narrow geometry that loses by one error line to a wider
            # wrong one was dropped before the tie-break could see it: the
            # exact failure the tolerance was added to prevent, surviving in
            # one scan direction. A tie set must not depend on scan order.
            all_c = []
            for w, h, asp, rate in cand:
                tp = os.path.join(scratch, "trial-%d.m1v" % os.getpid())
                with io.open(tp, "wb") as out:
                    out.write(seq_header(w, h, asp, rate))
                    out.write(short)
                fr, pk = probe(tp)
                if fr <= 10:
                    continue
                # Errors PER FRAME, not in total. A raw count rewards a
                # candidate that makes the decoder give up early: 11 frames
                # with one complaint beat 500 frames with two. On the files
                # measured so far the frame count happened to be constant
                # across candidates, so the raw count never bit - nothing
                # enforced that.
                e = errors(tp) / float(max(fr, 1))
                # Keep EVERY tie, not just the first, and treat NEAR-equal as
                # equal. With one slice per picture the decoder validates
                # only the total macroblock count, so 480x160 (30x10) and
                # 320x240 (20x15) are both 300 macroblocks and both score
                # zero errors. Taking the first minimum silently returned a
                # 3:1 picture - and exact equality reopened that door, since
                # one artefact at a band junction is enough to make the
                # correct geometry lose outright to a wrong one.
                all_c.append((e, (w, h, asp, rate), fr / pk if pk else 0.0))
            if all_c:
                # Deterministic order first: lowest error, then narrowest, so
                # the baseline candidate never depends on scan order.
                all_c.sort(key=lambda c: (c[0], c[1][0], c[1][1]))
                emin = all_c[0][0]
                fewest = [c for c in all_c if c[0] <= emin * 1.05 + 0.01]
                # `tearing()` states in its own docstring, in bold, that it is
                # valid ONLY among candidates of EQUAL macroblock count, and
                # gives the direction it fails in across unequal areas: a
                # too-large geometry decodes few macroblocks, the decoder
                # fills the rest, and the fill is SMOOTHER than any real
                # picture, so the wrong geometry WINS. Nothing enforced that
                # precondition. The tie set is built from error rate alone
                # over a 1-D width scan of 128..800 at three heights, so
                # macroblock counts across it vary ~50-fold - exactly the
                # shape the docstring warns about - and the line below used
                # to let MAD reorder the whole set, overriding the metric
                # this module calls the discriminator.
                #
                # So MAD now ranks only the equal-area subset, and every
                # other candidate keeps its error-rate position behind it.
                def _mb(c):
                    return (c[1][0] // 16) * (c[1][1] // 16)
                mb0 = _mb(fewest[0])
                same = [c for c in fewest if _mb(c) == mb0]
                rest = [c for c in fewest if _mb(c) != mb0]
                if len(same) > 1:
                    scored = []
                    for c in same:
                        w, h = c[1][0], c[1][1]
                        tp = os.path.join(scratch,
                                          "tear-%d.m1v" % os.getpid())
                        with io.open(tp, "wb") as out:
                            out.write(seq_header(*c[1]))
                            out.write(short)
                        scored.append((tearing(tp, w, h)[0], c))
                    scored.sort(key=lambda x: x[0])
                    print("   %d geometries tie at %.3f err/frame, %d of them "
                          "at %d macroblocks; vertical MAD: %s"
                          % (len(fewest), emin, len(same), mb0,
                             ", ".join("%dx%d=%.2f" % (c[1][0], c[1][1], t)
                                       for t, c in scored[:5])))
                    same = [c for _, c in scored]
                elif len(fewest) > 1:
                    print("   %d geometries tie at %.3f err/frame but only "
                          "one at %d macroblocks - MAD not applicable, "
                          "error rate decides"
                          % (len(fewest), emin, mb0))
                fewest = same + rest
                e, geom, y = fewest[0]
                print("   -> %dx%d  (%.3f decoder error lines per frame, "
                      "fr/pkt=%.3f)" % (geom[0], geom[1], e, y))
                best = (y, geom)
        if best is None or best[0] < 0.5:
            print("   nothing decodes - left alone\n")
            continue

        safe, _ = C.safe_relpath(name)
        dst = os.path.join(out_dir, safe)
        with C.atomic_out(dst) as out:
            if best[1]:
                out.write(seq_header(*best[1]))
                need_sc = True
            first = True
            with io.open(src, "rb") as fh:
                for st, n in clear:
                    fh.seek(st)
                    band = fh.read(n)
                    es = band if raw_es else demux_video(band)
                    if not es:
                        continue
                    if first:
                        if not best[1]:
                            j = es.find(SEQ)
                            if j < 0:
                                # `find` returning -1 would have sliced from
                                # the LAST byte. Unreachable today, but
                                # at_start_code guards the same case and this
                                # did not.
                                continue
                            es = es[j:]
                        else:
                            es = at_start_code(es)
                        first = False
                    out.write(es)
        # Judge the FILE, not the trial. Until now the only number reported
        # per finished file was `fr/pkt` from the 512 KiB trial - the very
        # metric lesson 52 records as blind to the parameter being chosen -
        # and `done` was incremented unconditionally, so a final file that
        # decoded nothing was still counted as rebuilt. The chosen geometry
        # is re-measured on the whole output, and an output that fails is
        # moved aside instead of being left where a later tool would count
        # its bytes.
        fr, pk = probe(dst)
        got = os.path.getsize(C.long_path(dst))
        epf = errors(dst) / float(max(fr, 1))
        tear, tear_why = (tearing(dst, *best[1][:2]) if best[1]
                          else (0.0, "ok"))
        print("   -> %s  %s B, %s frames, fr/pkt=%.3f, %.3f err/frame, "
              "vert-MAD %.2f"
              % ("%dx%d" % best[1][:2] if best[1] else "own header",
                 format(got, ","), format(fr, ","), fr / pk if pk else 0.0,
                 epf, tear))
        # The floors are measured, not guessed: across the 53 outputs of the
        # 2026-12-09 run the worst error rate was 0.01 lines per frame and
        # every roughness ratio was far below 1.0, so 0.10 and 1.00 reject
        # only what is genuinely torn.
        why = ""
        if fr == 0:
            why = "no frames decode"
        elif epf > 0.10:
            why = "%.2f decoder error lines per frame" % epf
        elif best[1] and tear >= 1e9 and tear_why == "fill":
            # ONLY the measured reason rejects. `tearing` used to answer 1e9
            # for four different conditions - timeout, a short rawvideo
            # buffer, mid-grey fill and no horizontal detail - and this line
            # printed "concealment fill" for all of them. That is an error
            # message blaming the wrong place, the failure class this project
            # has paid for repeatedly, and here it cost 1,625 real frames.
            why = "every frame is mostly decoder concealment fill"
        elif best[1] and tear >= 1e9:
            note = "  (vert-MAD unavailable: %s)" % tear_why
            sys.stdout.write("  " + note.strip() + "\n")
        if why:
            rej = os.path.join(out_dir, "_rejected", safe)
            os.makedirs(os.path.dirname(C.long_path(rej)), exist_ok=True)
            os.replace(C.long_path(dst), C.long_path(rej))
            print("   !! REJECTED (%s) -> _rejected\\\n" % why)
            bad += 1
            continue
        print()
        done += 1
    print("rebuilt %d, rejected %d" % (done, bad))
    return 0


if __name__ == "__main__":
    sys.exit(main())
