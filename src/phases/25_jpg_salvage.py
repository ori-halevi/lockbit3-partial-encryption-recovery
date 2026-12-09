"""Phase 25 - JPEG salvage through a header transplant and a restart marker.

A locked photo begins with ciphertext, and the first encrypted band is at
least 0.5 MiB - which swallows SOI, the EXIF, the quantisation and Huffman
tables, the SOF that states the image size, and the start of the scan. What
survives is entropy-coded scan data in the middle of the file.

Entropy-coded data cannot be entered at an arbitrary byte: the Huffman
decoder has no synchronisation and a wrong bit offset produces noise. The one
exception is the restart marker. A camera that sets DRI emits FF D0..FF D7
every DRI MCUs, and at that marker the decoder resets its DC predictors and
bit buffer - so a marker is a legal entry point, and the markers are the ONLY
reason any of this is possible. Measured: 136 of 1228 locked photos carry at
least 8 of them in their plaintext. The other 1092 are not reachable this
way, and that is a real answer rather than a gap in the tool.

The header has to come from somewhere, because the file's own is gone and
with it the image dimensions. Donors are ranked by how likely they are to be
the SAME CAMERA AT THE SAME SETTING, not by similarity of content:

  1. a recovered photo from the same directory - a folder of holiday photos
     is one camera on one trip, and its DQT, DHT, DRI and size all match;
  2. the same filename prefix (100_0023.JPG next to 100_0017.JPG is one
     Kodak's sequence);
  3. the majority header among all recovered photos.

The output is graded, not assumed: it is decoded, and a result that is a
uniform grey rectangle - which is what a wrong header or a false restart
marker produces - is rejected rather than written. The top of each image is
grey, because the MCUs before the entry point were never recovered; the
bottom is the photograph.

Usage:
  python -I -X utf8 25_jpg_salvage.py <out_dir> [--apply] [--only SUBSTR]
         [--limit N] [--skip-done] [--survey]
         [--recovered DIR] [--min-markers 8]
"""
import argparse
import collections
import importlib.util
import os
import pickle
import struct
import subprocess
import sys

import numpy as np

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

SOI = b"\xff\xd8"
EOI = b"\xff\xd9"
# Markers that carry no payload length and so must be stepped over by 2.
BARE = {0x01} | set(range(0xD0, 0xD9))


def split_header(blob):
    """(header_through_SOS, width, height, dri, sampling) or None.

    The header is everything up to and including the SOS segment, which is
    exactly what a transplant needs: the receiving file supplies only the
    entropy-coded bytes that follow.
    """
    if not blob.startswith(SOI):
        return None
    i = 2
    n = len(blob)
    w = h = dri = 0
    samp = b""
    while i + 4 <= n:
        if blob[i] != 0xFF:
            return None
        m = blob[i + 1]
        if m in BARE:
            i += 2
            continue
        seg = struct.unpack(">H", blob[i + 2:i + 4])[0]
        if seg < 2 or i + 2 + seg > n:
            return None
        body = blob[i + 4:i + 2 + seg]
        if m in (0xC0, 0xC1, 0xC2):
            h = struct.unpack(">H", body[1:3])[0]
            w = struct.unpack(">H", body[3:5])[0]
            ncomp = body[5]
            samp = bytes(body[6:6 + 3 * ncomp])
        elif m == 0xDD:
            dri = struct.unpack(">H", body[:2])[0]
        elif m == 0xDA:
            # SOS: the scan starts right after this segment
            return blob[:i + 2 + seg], w, h, dri, samp
        i += 2 + seg
    return None


def index_donors(recovered):
    """Every recovered photo's header, keyed for the ranking rules."""
    donors = []
    for dp, _dn, fn in os.walk(recovered):
        for f in fn:
            if not f.lower().endswith((".jpg", ".jpeg")):
                continue
            p = os.path.join(dp, f)
            try:
                with open(C.long_path(p), "rb") as fh:
                    blob = fh.read(128 << 10)
            except OSError:
                continue
            try:
                got = split_header(blob)
            except (struct.error, IndexError):
                continue
            if got is None:
                continue
            head, w, h, dri, samp = got
            if not (w and h and dri):
                # No DRI means no restart markers, and a transplant onto
                # scan data that HAS them would desynchronise at the first
                # one. Such a donor is useless here, not merely worse.
                continue
            donors.append({
                "path": p, "head": head, "w": w, "h": h, "dri": dri,
                "samp": samp,
                "dir": os.path.basename(os.path.dirname(p)).lower(),
                "prefix": os.path.splitext(f)[0][:4].lower(),
            })
    return donors


def pick_donors(donors, name, limit=6):
    """Candidate headers for one locked photo, best guess first."""
    d = os.path.basename(os.path.dirname(name)).lower()
    pre = os.path.splitext(os.path.basename(name))[0][:4].lower()
    majority = collections.Counter(
        (x["w"], x["h"], x["dri"], x["samp"]) for x in donors)

    def rank(x):
        return (
            0 if x["dir"] == d else 1,
            0 if x["prefix"] == pre else 1,
            -majority[(x["w"], x["h"], x["dri"], x["samp"])],
        )

    out = []
    seen = set()
    for x in sorted(donors, key=rank):
        key = (x["w"], x["h"], x["dri"], x["samp"])
        if key in seen:
            continue
        seen.add(key)
        out.append(x)
        if len(out) >= limit:
            break
    return out


def first_marker(buf, skip=0):
    """Offset of a restart marker in buf, at or after skip, or -1.

    A restart marker is FF Dn with n in 0..7. FF 00 is a stuffed byte and
    FF D8/D9 are image start and end, so the range matters.
    """
    b = np.frombuffer(buf, np.uint8)
    if len(b) < 2:
        return -1
    ff = np.flatnonzero(b[:-1] == 0xFF)
    if skip:
        ff = ff[ff >= skip]
    if not len(ff):
        return -1
    nxt = b[ff + 1]
    hit = ff[(nxt >= 0xD0) & (nxt <= 0xD7)]
    return int(hit[0]) if len(hit) else -1


def count_markers(buf):
    b = np.frombuffer(buf, np.uint8)
    if len(b) < 2:
        return 0
    ff = np.flatnonzero(b[:-1] == 0xFF)
    if not len(ff):
        return 0
    nxt = b[ff + 1]
    return int(np.count_nonzero((nxt >= 0xD0) & (nxt <= 0xD7)))


def mcu_count(w, h, samp, hv=None):
    """How many MCUs an image of this geometry has.

    The MCU is 16x16 when the chroma is subsampled 2x2 (what most cameras
    write), 16x8 for 4:2:2, 8x8 for 4:4:4.
    """
    if hv is None:
        hv = samp[1] if len(samp) >= 2 else 0x22
    mw = 8 * max(1, (hv >> 4) & 0xF)
    mh = 8 * max(1, hv & 0xF)
    return max(1, -(-w // mw)) * max(1, -(-h // mh))


def plausible(d, scan_len, markers):
    """Could this donor's geometry possibly describe this scan? (cheap)

    Two arithmetic tests, both of which the first version of this tool
    skipped - and it then reported all 136 photos "recovered" at 283x113 with
    byte-identical scores, which is the signature of an output that does not
    depend on its input at all.

      * bytes per MCU. A 283x113 image is 144 MCUs; against 2 MiB of scan
        that is 14,500 bytes per MCU, where real JPEG is roughly 5 to 300.
      * restart markers. markers x DRI counts the MCUs the scan covers, and
        that cannot exceed the MCUs the image has (with a little slack for a
        scan that spans more than one image's worth of data).
    """
    mcus = mcu_count(d["w"], d["h"], d["samp"])
    per = scan_len / mcus
    if not (3.0 <= per <= 400.0):
        return False, "%.0f bytes/MCU" % per
    covered = markers * d["dri"]
    if covered > 4 * mcus:
        return False, "%d MCUs of restarts vs %d in the image" % (covered,
                                                                  mcus)
    return True, ""


# Sensor sizes these cameras actually wrote. The search needs candidates
# because the SOF that stated the real one is inside the first encrypted
# band; it does not need many, because a digital camera picks from a short
# menu and the aspect ratio is almost always 4:3.
# Luma H/V bytes: 4:2:0 (the donors), 4:2:2 (the Samsung group), 4:4:4.
SAMPLING = (0x22, 0x21, 0x11)

# Geometries established by measurement on this data set, tried before the
# blind search. The search can in principle find these, but its scoring is
# noisy near the answer and it repeatedly preferred a mostly-empty frame;
# a geometry that has been confirmed by looking at the decoded photograph is
# better evidence than any score. (width, height, DRI, luma H/V)
KNOWN_GEOMETRIES = (
    # The school Purim photos, 20150303_* and 20220606_*: 4:2:2, which no
    # donor in the pool uses, with a restart interval of 3. Verified by eye:
    # a clear photograph of a child in costume on artificial grass.
    (2448, 3264, 3, 0x21),
    (3264, 2448, 4, 0x21),
    # The Kodak set, 100_00xx: found by the search and confirmed the same way.
    (1664, 1248, 104, 0x22),
    (1600, 1200, 100, 0x22),
    (3264, 2448, 204, 0x22),
)

RESOLUTIONS = (
    (4032, 3024), (4032, 2268), (4000, 3000), (3264, 2448), (3072, 2304),
    (2592, 1944), (2560, 1920), (2304, 1728), (2048, 1536), (1600, 1200),
    (1280, 960), (1024, 768), (640, 480),
)


def patch_header(head, w, h, dri, hv=None):
    if not (1 <= dri <= 0xFFFF) or not (1 <= w <= 0xFFFF)             or not (1 <= h <= 0xFFFF):
        # A restart interval is a u16. A large frame with very few markers
        # implies a DRI far past that, and struct.pack_into raised rather
        # than the candidate simply being skipped - which killed a run that
        # had already written 45 photos.
        return None
    """The donor's header with only its size and restart interval changed.

    Patching in place rather than rebuilding is deliberate: the component
    ids, the sampling factors and the table assignments in SOS all have to
    agree with the DQT and DHT segments, and rewriting them from scratch is
    how a transplant silently produces a decodable picture in the wrong
    colours. The two numbers being searched over are the only two that the
    encrypted header took away.
    """
    b = bytearray(head)
    i = 2
    n = len(b)
    did_sof = did_dri = False
    while i + 4 <= n:
        if b[i] != 0xFF:
            return None
        m = b[i + 1]
        if m in BARE:
            i += 2
            continue
        seg = struct.unpack(">H", bytes(b[i + 2:i + 4]))[0]
        if seg < 2 or i + 2 + seg > n:
            return None
        if m in (0xC0, 0xC1, 0xC2):
            struct.pack_into(">H", b, i + 5, h)
            struct.pack_into(">H", b, i + 7, w)
            if hv is not None:
                # The luma H/V byte, and the chroma forced to 1x1. Every
                # donor here is 4:2:0; a 4:2:2 photo decodes to nothing
                # under 4:2:0 whatever its Huffman tables are, because the
                # MCU holds a different number of blocks.
                if b[i + 9] != 3:
                    return None
                b[i + 11] = hv
                b[i + 14] = 0x11
                b[i + 17] = 0x11
            did_sof = True
        elif m == 0xDD:
            struct.pack_into(">H", b, i + 4, dri)
            did_dri = True
        elif m == 0xDA:
            break
        i += 2 + seg
    if not (did_sof and did_dri):
        return None
    return bytes(b)


def measure(path, w, h):
    """Decode and return the three numbers the geometry search needs.

    'ratio' is the point of it. A sheared picture - the signature of a wrong
    WIDTH, because every row then starts a little further along - has rows
    that do not line up, so vertical neighbours differ much more than
    horizontal ones. At the right width the two are equal and the ratio is 1.
    'dark' catches the opposite failure: an enormous frame is perfectly
    smooth because it is 99.5% empty, and scoring smoothness alone chose
    exactly that.
    """
    p = subprocess.run(
        ["ffmpeg", "-v", "error", "-i", C.long_path(path),
         "-f", "rawvideo", "-pix_fmt", "gray", "-"], capture_output=True)
    if p.returncode != 0:
        return None
    a = np.frombuffer(p.stdout, np.uint8)
    if len(a) < w * h:
        return None
    a = a[:w * h].reshape(h, w).astype(np.int16)
    vert = float(np.abs(np.diff(a, axis=0)).mean())
    horz = float(np.abs(np.diff(a, axis=1)).mean())
    if horz <= 0.01:
        return None
    live = int(np.count_nonzero(a.std(axis=1) > 6.0))
    # Emptiness measured as FLAT ROWS, not as black pixels. ffmpeg fills
    # macroblocks it never decoded with mid-grey, so the old test
    # (pixel < 3) could not see them: a 4064x5424 decode that was 69.7%
    # grey filler reported "3% empty" and was chosen over the geometry that
    # actually produced the photograph.
    return {"vert": vert, "horz": horz, "ratio": vert / horz,
            "live_rows": live,
            "dark": 1.0 - live / float(max(1, a.shape[0]))}


def try_geometry(base, scan, dst, w, h, dri, hv=None):
    head = patch_header(base["head"], w, h, dri, hv)
    if head is None:
        return None
    cand = dst + ".try"
    os.makedirs(os.path.dirname(C.long_path(cand)), exist_ok=True)
    with open(C.long_path(cand), "wb") as out:
        out.write(build(head, scan))
    g = measure(cand, w, h)
    try:
        os.remove(C.long_path(cand))
    except OSError:
        pass
    return g


def search_geometry(base, scan, dst, est_markers, max_dark, max_rough,
                    lo=1024, hi=4800):
    """Find the width and restart interval that make a picture.

    Coarse pass in steps of 64 pixels, then a fine pass in steps of 16
    around the winner - 16 because that is the MCU width, so nothing finer
    changes the layout. The restart interval is tried at the estimate and at
    half and double it, since the estimate comes from scaling the markers
    seen in the plaintext and can be out by a factor.
    """
    def sweep(widths, step):
        out = []
        for hv in SAMPLING:
            for w in widths:
                for portrait in (False, True):
                    h = int(round(w * 4 / 3 / 16)) * 16 if portrait \
                        else int(round(w * 3 / 4 / 16)) * 16
                    mcus = mcu_count(w, h, base["samp"], hv)
                    # The estimate, and a small ladder beside it. The
                    # estimate is derived through the MCU shape, so when the
                    # sampling guess is wrong it is wrong by that factor -
                    # the Samsung group needed DRI 3 where the estimate said
                    # 1, and no amount of width searching could fix that.
                    est_dri = max(1, int(round(mcus / max(1.0, est_markers))))
                    cand = {est_dri, est_dri * 2, max(1, est_dri // 2),
                            1, 2, 3, 4, 6, 8}
                    for dri in sorted(d for d in cand if 1 <= d <= 0xFFFF):
                        g = try_geometry(base, scan, dst, w, h, dri, hv)
                        if g is None or g["dark"] > max_dark:
                            continue
                        if g["horz"] > max_rough:
                            continue
                        if g["live_rows"] < 200:
                            continue
                        out.append((abs(g["ratio"] - 1.0), w, h, dri, hv, g))
        out.sort()
        return out

    coarse = sweep(range(lo, hi, 256), 256)
    if not coarse:
        return None
    bw = coarse[0][1]
    fine = sweep(range(max(lo, bw - 256), min(hi, bw + 257), 32), 32)
    best = (fine or coarse)[0]
    return best[1], best[2], best[3], best[4], best[5]


def build(head, scan):
    """A JPEG a decoder will accept: donor header, the scan, then EOI."""
    body = scan
    if body.endswith(EOI):
        body = body[:-2]
    return head + body + EOI


def grade(path, w, h):
    """Decode it and say whether a picture came out.

    The failure this has to catch is not a crash. A wrong donor, or a false
    restart marker, yields a clean decode of a uniform grey rectangle - so
    the test is on the PIXELS: how much of the image is not flat. Decoded to
    8-bit grey so one number answers it.
    """
    p = subprocess.run(
        ["ffmpeg", "-v", "error", "-i", C.long_path(path),
         "-f", "rawvideo", "-pix_fmt", "gray", "-"],
        capture_output=True)
    if p.returncode != 0 or not p.stdout:
        return None
    a = np.frombuffer(p.stdout, np.uint8)
    if w and h and len(a) >= w * h:
        a = a[:w * h].reshape(h, w)
    else:
        return None
    rows = a.std(axis=1)
    live = int(np.count_nonzero(rows > 6.0))
    # Detail alone does not mean a picture. A donor with the wrong DRI makes
    # the decoder reset at the wrong MCU boundaries, and that decodes to
    # NOISE - which has plenty of detail and passed the first version of
    # this test: it accepted a 4 MiB Kodak photo as a 283x113 image.
    # A photograph is spatially correlated and noise is not, so the
    # discriminator is the mean absolute difference between neighbouring
    # pixels: roughly 3-15 for real images, 40-80 for decoded noise.
    live_mask = rows > 6.0
    if live:
        sub = a[live_mask].astype(np.int16)
        rough = float(np.abs(np.diff(sub, axis=1)).mean())
    else:
        rough = 255.0
    return {
        "std": float(a.std()),
        "live_rows": live,
        "rows": int(a.shape[0]),
        "rough": rough,
        "errs": len([ln for ln in p.stderr.decode("utf-8", "replace")
                     .splitlines() if ln.strip()]),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--only", default="")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--skip-done", action="store_true")
    ap.add_argument("--survey", action="store_true",
                    help="report the donors and the reachable set, write "
                         "nothing")
    ap.add_argument("--recovered", default="M:/RECOVERED-LockBit",
                    help="where to look for donor photos")
    ap.add_argument("--min-markers", type=int, default=8,
                    help="a photo needs at least this many restart markers "
                         "in its plaintext to be worth attempting")
    ap.add_argument("--search", action="store_true",
                    help="synthesise the size and restart interval from the "
                         "data instead of taking them from a donor, keeping "
                         "only the donor's DQT/DHT tables. The donor pool "
                         "here holds 43 photos in 30 geometries and not one "
                         "of them is arithmetically possible for the Kodak "
                         "or the Samsung sets, so a transplant alone cannot "
                         "reach them")
    ap.add_argument("--max-dark", type=float, default=0.60,
                    help="reject a decode this empty. A wrong restart "
                         "interval leaves black bands where MCUs were never "
                         "written - but so does a photo whose plaintext "
                         "covers only part of the frame, and that is a "
                         "partial recovery worth keeping. 0.15 threw away "
                         "two photos from the same camera whose siblings "
                         "came out perfectly; the degenerate empty frames "
                         "this exists to stop measure 99.5%")
    ap.add_argument("--max-rough", type=float, default=22.0,
                    help="reject a decode whose neighbouring pixels differ "
                         "by more than this on average. A photograph is "
                         "spatially correlated (3-15); a wrong restart "
                         "interval decodes to noise (40-80) that has plenty "
                         "of detail and fooled the first version of the "
                         "grade")
    ap.add_argument("--min-live-rows", type=float, default=0.10,
                    help="reject the result unless this fraction of its "
                         "rows carry detail; a wrong header decodes to flat "
                         "grey without failing")
    args = ap.parse_args()

    with open(os.path.join(HERE, "keys_v19.pickle"), "rb") as fh:
        blob = pickle.load(fh)
    have, root, ext = set(blob["keys"]), blob["root"], blob["ext"]
    with open(os.path.join(HERE, "footers.pickle"), "rb") as fh:
        recs = pickle.load(fh)["records"]
    C.assert_outside(args.out_dir, root)

    print("indexing donor photos under %s ..." % args.recovered)
    donors = index_donors(args.recovered)
    if not donors:
        print("!! no recovered photo carries both a header and a DRI; "
              "without a restart interval a transplant cannot work")
        return 2
    geo = collections.Counter((d["w"], d["h"], d["dri"]) for d in donors)
    print("%d usable donors, %d distinct geometries" % (len(donors), len(geo)))
    for (w, h, dri), n in geo.most_common(6):
        print("   %5dx%-5d DRI %-5d %4d donors" % (w, h, dri, n))

    targets = []
    for r in recs:
        rel = r["relpath"]
        if rel in have:
            continue
        name = rel[:-len(ext)] if rel.endswith(ext) else rel
        if os.path.splitext(name)[1].lower() not in (".jpg", ".jpeg"):
            continue
        if args.only and args.only.lower() not in name.lower():
            continue
        body = r["size"] - C.TRAILER - r["info_len"]
        meta = BM.geometry_for(body)
        if meta is None or BM.clear_bytes(body, meta) == 0:
            continue
        if args.skip_done:
            safe_rel, _ = C.safe_relpath(os.path.splitext(name)[0] + ".jpg")
            dp = C.long_path(os.path.join(
                os.path.abspath(args.out_dir), safe_rel))
            if os.path.exists(dp) and os.path.getsize(dp) > 0:
                continue
        targets.append((r, name, body, meta))
    targets.sort(key=lambda t: -t[0]["size"])
    if args.limit:
        targets = targets[:args.limit]
    print("\n%d locked photos with plaintext\n" % len(targets))

    tot = collections.Counter()
    geom_cache = {}
    for r, name, body, meta in targets:
        src = C.long_path(os.path.join(root, r["relpath"]))
        spans = [(s, s + n) for s, n, enc in BM.spans(body, meta) if not enc]
        if not spans:
            continue
        try:
            with open(src, "rb") as fh:
                fh.seek(spans[0][0])
                buf = fh.read(min(2 << 20, spans[0][1] - spans[0][0]))
        except OSError:
            tot["unopenable"] += 1
            continue
        nm = count_markers(buf)
        if nm < args.min_markers:
            tot["no_markers"] += 1
            continue
        tot["reachable"] += 1
        if args.survey:
            if tot["reachable"] <= 12:
                print("   %4d markers  %s" % (nm, os.path.basename(name)[:48]))
            continue

        at = first_marker(buf)
        if at < 0:
            tot["no_markers"] += 1
            continue
        # Everything from the first restart marker to the end of the first
        # plaintext span. Later spans are not appended: the gap between them
        # is a whole encrypted band, and resuming after it would need the MCU
        # count that the band destroyed.
        # AFTER the marker, not at it. A decoder reaching FF Dn where it
        # expects entropy data at MCU 0 answers "overread 8" and emits a
        # blank frame: std 0.9 and nothing visible. Entering on the byte
        # after the marker is also the correct thing to do, because that is
        # exactly where the DC predictors and the bit buffer were reset.
        # Measured on the same photo: std 0.9 -> 78.0, errors 1 -> 0.
        with open(src, "rb") as fh:
            fh.seek(spans[0][0] + at + 2)
            scan = fh.read(spans[0][1] - spans[0][0] - at - 2)

        safe_rel, _ = C.safe_relpath(os.path.splitext(name)[0] + ".jpg")
        dst = os.path.join(os.path.abspath(args.out_dir), safe_rel)
        os.makedirs(os.path.dirname(C.long_path(dst)), exist_ok=True)
        if args.search:
            # Width and restart interval are CAMERA SETTINGS, so they are
            # searched once per camera and then reused. 136 photos come from
            # a handful of cameras, and the search costs a few hundred
            # decodes - doing it per photo would cost hours for an answer
            # that does not change.
            key = (os.path.basename(os.path.dirname(name)).lower(),
                   os.path.basename(name)[:4].lower())
            est = max(1.0, nm * (len(scan) / max(1, len(buf))))
            base = max(donors, key=lambda x: x["w"] * x["h"])
            got = None
            # Measured geometries first.
            for (gw, gh, gdri, ghv) in KNOWN_GEOMETRIES:
                g = try_geometry(base, scan, dst, gw, gh, gdri, ghv)
                if (g and g["dark"] <= args.max_dark
                        and g["horz"] <= args.max_rough
                        and g["live_rows"] >= 200
                        and abs(g["ratio"] - 1.0) <= 0.35):
                    if got is None or g["dark"] < got[4]["dark"]:
                        got = (gw, gh, gdri, ghv, g)
            if got is not None:
                tot["geometry_known"] += 1
            if got is None and key in geom_cache:
                w, h, dri, hv = geom_cache[key]
                g = try_geometry(base, scan, dst, w, h, dri, hv)
                if (g and g["dark"] < args.max_dark
                        and g["horz"] <= args.max_rough
                        and abs(g["ratio"] - 1.0) <= 0.35):
                    got = (w, h, dri, hv, g)
                    tot["geometry_reused"] += 1
            if got is None:
                got = search_geometry(base, scan, dst, est,
                                      args.max_dark, args.max_rough)
                if got:
                    geom_cache[key] = got[:4]
                    tot["geometry_found"] += 1
            if got is None:
                print("  %-46s no geometry produced a picture"
                      % os.path.basename(name)[:46])
                tot["search_failed"] += 1
                continue
            w, h, dri, hv, g = got
            clean = g["ratio"] <= 1.15 and g["dark"] <= 0.25
            print("  %-46s %dx%d DRI %d samp %02X  lines up %.2f, "
                  "%.0f%% empty  %s"
                  % (os.path.basename(name)[:46], w, h, dri, hv,
                     g["ratio"], 100 * g["dark"],
                     "CLEAN" if clean else "partial"))
            tot["recovered" if clean else "partial"] += 1
            if args.apply:
                out_path = dst
                if not clean:
                    rel_in = os.path.relpath(
                        dst, os.path.abspath(args.out_dir))
                    out_path = os.path.join(
                        os.path.abspath(args.out_dir), "_partial", rel_in)
                    os.makedirs(os.path.dirname(C.long_path(out_path)),
                                exist_ok=True)
                head = patch_header(base["head"], w, h, dri, hv)
                with open(C.long_path(out_path), "wb") as out:
                    out.write(build(head, scan))
                tot["written"] += 1
            continue

        best = None
        skipped = []
        for d in pick_donors(donors, name, limit=24):
            ok, why = plausible(d, len(scan), nm)
            if not ok:
                skipped.append(why)
                continue
            cand = dst + ".try"
            with open(C.long_path(cand), "wb") as out:
                out.write(build(d["head"], scan))
            g = grade(cand, d["w"], d["h"])
            try:
                os.remove(C.long_path(cand))
            except OSError:
                pass
            if g is None:
                continue
            frac = g["live_rows"] / max(1, g["rows"])
            # Rank on detail, but only among results that look like
            # photographs. A noisy decode can cover the whole frame.
            score = frac if g["rough"] <= args.max_rough else -1.0
            if best is None or score > best[0]:
                best = (score, d, g, frac)
            if score >= 0.5:
                break
        if best is None:
            if skipped:
                print("  %-46s no donor is arithmetically possible (%s)"
                      % (os.path.basename(name)[:46], skipped[0]))
                tot["no_donor_fits"] += 1
            else:
                print("  %-46s no donor produced a decodable image"
                      % os.path.basename(name)[:46])
                tot["undecodable"] += 1
            continue
        score, d, g, frac = best
        if score < 0:
            print("  %-46s best decode is noise (roughness %.1f, limit "
                  "%.1f) - rejected"
                  % (os.path.basename(name)[:46], g["rough"], args.max_rough))
            tot["noise"] += 1
            continue
        if frac < args.min_live_rows:
            print("  %-46s decoded flat (%.0f%% live rows) - rejected"
                  % (os.path.basename(name)[:46], 100 * frac))
            tot["flat"] += 1
            continue
        print("  %-46s %dx%d via %s, %.0f%% rows with detail, "
              "roughness %.1f"
              % (os.path.basename(name)[:46], d["w"], d["h"],
                 os.path.basename(d["path"])[:18], 100 * frac, g["rough"]))
        tot["recovered"] += 1
        if args.apply:
            with open(C.long_path(dst), "wb") as out:
                out.write(build(d["head"], scan))
            tot["written"] += 1

    print("\n" + "=" * 70)
    for k in ("reachable", "recovered", "partial", "written",
              "geometry_known", "geometry_found",
              "geometry_reused", "noise", "flat", "no_donor_fits",
              "search_failed", "undecodable", "no_markers", "unopenable"):
        if tot[k]:
            print("%-14s %s" % (k, format(tot[k], ",")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
