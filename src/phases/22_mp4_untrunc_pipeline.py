"""Phase 22 - rebuild locked mp4/mov through untrunc, one plaintext span at
a time, and get the audio back.

Phase 17 walks the H.264 NAL length chain and writes the video it can prove.
That works, and it has two hard limits: it cannot separate the AAC packets
from the video without the sample table, so every output is silent, and the
chain breaks at every audio chunk, so it keeps only the runs it can link.
Measured against a known-good file, that ceiling is 31-38% of the plaintext.

untrunc does the same job the other way round: it takes a working file from
the same encoder, learns its codec parameters, and then DECODES candidate
packets to find the real boundaries. It recovers audio for the same reason -
an AAC packet either decodes against the reference's configuration or it
does not. Measured head to head on one recording:

                      phase 17        this
    duration          21.0 min        44.6 min
    audio             none            all of it
    decoder errors    106             0

What untrunc cannot do is survive a discontinuity: it walks forward and
stops at the first seam it cannot resynchronise past. On a file whose
plaintext spans are concatenated it stopped at 6%, exactly the first seam.
So the spans are handed to it ONE AT A TIME, and the results concatenated
afterwards. 21 of 28 spans came back usable on the test file; the other 7
fail with "Mdat not found" and cost nothing but their run.

Needs Docker, because untrunc wants Libav 12 from 2016 and that does not
build against a modern toolchain - three configure variants failed on
GCC 15. The project's own Dockerfile pins ubuntu:bionic, which does build.
Build it once with:

    docker build -t untrunc https://github.com/ponchio/untrunc.git

Reads the locked files; writes under <out_dir> and a scratch work directory
that is cleaned as it goes.

Usage:
  python -I -X utf8 22_mp4_untrunc_pipeline.py <out_dir> [--only SUBSTR]
         [--limit N] [--skip-done] [--work DIR] [--keep-temp]
"""
import argparse
import collections
import hashlib
import importlib.util
import os
import pickle
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()
HERE = os.path.dirname(os.path.abspath(__file__))
IMAGE = "untrunc"


def load_module(name, fname):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(HERE, fname))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BM = load_module("bandmap", "14_bandmap.py")
M17 = load_module("mp4salvage", "17_mp4_salvage.py")
MP = load_module("mp4salv", "17_mp4_salvage.py")


# ------------------------------------------------------------------ helpers

def probe(path, entries, stream=None):
    """ffprobe output as key -> LIST of values.

    A dict with setdefault was wrong in a way that quietly disabled this
    whole tool: ffprobe prints one `codec_type=` line per stream, so a file
    with video and audio emits `codec_type=video` then `codec_type=audio`,
    and keeping only the first made "does this have audio" permanently
    False. That killed the audio weighting in reference selection, killed
    the early exit, and reported audio=False on outputs that have a perfectly
    good AAC track. Repeated keys are the normal case here, not an edge one.
    """
    cmd = ["ffprobe", "-v", "error"]
    if "nb_read_frames" in entries:
        # without this the field is always N/A and every caller silently
        # fell through to its slow path
        cmd += ["-count_frames"]
    if stream:
        cmd += ["-select_streams", stream]
    cmd += ["-show_entries", entries, "-of", "default=nw=1",
            C.long_path(path)]
    r = subprocess.run(cmd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    out = collections.defaultdict(list)
    for line in (r.stdout or "").strip().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k].append(v)
    return out


def one(d, key, default=""):
    """The first value for a key, or the default."""
    v = d.get(key)
    return v[0] if v else default


def has_audio(path):
    return "audio" in probe(path, "stream=codec_type").get("codec_type", [])


def duration_of(path):
    d = one(probe(path, "format=duration"), "duration")
    try:
        return float(d)
    except ValueError:
        return 0.0


def safe_name(name):
    """ASCII, and never a leading dash.

    Docker bind mounts and Hebrew do not mix, and a filename that starts
    with '-' is read as an option by every tool downstream - ffprobe called
    a perfectly good 104 MB clip "Invalid argument" and a whole verification
    pass reported 28 dead files when 21 were fine.
    """
    base = os.path.splitext(os.path.basename(name))[0]
    s = "".join(ch if (ch.isascii() and (ch.isalnum() or ch in "-_"))
                else "_" for ch in base)
    # A Hebrew-only basename maps to underscores and strips to nothing, so
    # EVERY such file became "clip" - one work directory shared between
    # them, and a leftover clip from the previous file concatenated into
    # this one's output and counted as recovered. The digest of the full
    # relative path makes it unique whatever the script.
    return "%s_%s" % (s[:40].strip("-_") or "clip",
                      hashlib.sha1(name.encode("utf-8", "replace")
                                   ).hexdigest()[:10])


def ftyp_box():
    brands = b"isom" + struct.pack(">I", 512) + b"isomiso2avc1mp41"
    return struct.pack(">I", 8 + len(brands)) + b"ftyp" + brands


def write_span(src, lo, hi, dst, cap):
    """ftyp + a single 32-bit mdat holding one plaintext span.

    32-bit on purpose: untrunc is a 2016 tool and does not recognise the
    extended 64-bit mdat (size=1 plus an 8-byte length). Given one, all four
    of its mdat-location strategies answer "Mdat not found!".
    """
    n = min(hi - lo, cap)
    got = 0
    with open(C.long_path(src), "rb") as fh, open(C.long_path(dst),
                                                  "wb") as out:
        head = ftyp_box()
        out.write(head)
        out.write(struct.pack(">I", 0) + b"mdat")
        fh.seek(lo)
        left = n
        while left > 0:
            chunk = fh.read(min(8 << 20, left))
            if not chunk:
                break
            out.write(chunk)
            got += len(chunk)
            left -= len(chunk)
        out.seek(len(head))
        out.write(struct.pack(">I", 8 + got))
    return got


def entry_points(fh, lo, hi, search=32 << 20):
    """(first NAL offset, first IDR offset) inside a span.

    untrunc needs a parseable sample boundary, not a keyframe - measured, see
    the module docstring. The IDR is kept as the retry position for a clip
    that returns nothing, because a two-NAL chain can be a coincidence.
    """
    import numpy as np
    fh.seek(lo)
    raw = fh.read(min(search, hi - lo))
    if not raw:
        return 0, 0
    b = np.frombuffer(raw, np.uint8)
    nals = M17.walk_nals(b, 2)
    if not nals:
        return 0, 0
    idr = 0
    for off, ln, typ in nals:
        if typ == 5:
            idr = off
            break
    return nals[0][0], idr


def first_idr(fh, lo, hi, search=32 << 20):
    """Offset of the first chain-validated IDR inside a span, or 0.

    An mp4 mdat is AVCC - every NAL carries a 4-byte big-endian length - and
    has no Annex-B start codes, so searching for 00 00 01 here finds only
    byte coincidences inside compressed video. Phase 17's walk_nals follows
    the length chain and is the thing that actually knows where a frame
    begins, so reuse it rather than writing a second, worse one.

    Returns None when no IDR is found in the window. That is NOT the same
    as offset 0, and conflating them put the keyframeless span first.
    """
    import numpy as np
    fh.seek(lo)
    raw = fh.read(min(search, hi - lo))
    if not raw:
        return 0
    b = np.frombuffer(raw, np.uint8)
    for off, ln, typ in M17.walk_nals(b, 2):
        if typ == 5:
            return off
    # None, not 0. Returning 0 meant both "the IDR is at offset 0" and "no
    # IDR anywhere in this window", so a span with no keyframe sorted ahead
    # of a span whose real IDR sits at 1 MiB, and the probe clip was then cut
    # from the span START - mid-frame, which is exactly the condition the
    # 2026-11-30 entry-point fix removed.
    return None


def references(root):
    """One recovered mp4 per distinct (width, height, fps), smallest first.

    untrunc copies the reference's codec configuration into the result, so
    the one thing that must match is the geometry. Trying fifty files that
    share a configuration is trying the same answer fifty times; an earlier
    run picked a PORTRAIT reference for a landscape recording and produced
    1080x1920 video full of decode errors while the audio came out fine -
    the audio configuration happened to match and the video one did not.
    """
    seen = {}
    for dp, dn, fn in os.walk(root):
        for f in fn:
            if not f.lower().endswith((".mp4", ".mov")):
                continue
            p = os.path.join(dp, f)
            try:
                sz = os.path.getsize(C.long_path(p))
            except OSError:
                continue
            if sz < (2 << 20):
                # The recovered tree holds salvage output too, and the
                # smallest file of a geometry is the one most likely to be a
                # truncated or zero-frame result. A reference has to be a
                # real recording.
                continue
            v = probe(p, "stream=width,height,r_frame_rate", "v:0")
            if not one(v, "width"):
                continue
            # Cheap integrity check. Counting frames here meant decoding
            # every candidate in full - including a 5.88 GiB recording -
            # once per run, and the reference indexing never finished. A
            # readable duration is enough to tell a real recording from the
            # truncated salvage output this tree also holds.
            dur = one(probe(p, "format=duration"), "duration", "")
            try:
                if float(dur) < 2.0:
                    continue
            except ValueError:
                continue
            # The audio codec belongs in the key. A Canon .MOV and an OBS
            # .mp4 can share 1920x1080 and be useless to each other: the MOV
            # carries PCM, the mp4 AAC, and untrunc matches audio packets
            # against the reference's configuration. Picking on geometry
            # alone chose the MOV and produced a silent result.
            a = one(probe(p, "stream=codec_name", "a:0"), "codec_name",
                    "none")
            key = (one(v, "width"), one(v, "height", "?"),
                   one(v, "r_frame_rate", "?"), a)
            if key not in seen or sz < seen[key][0]:
                seen[key] = (sz, p)
    return [(k, v[1], v[0]) for k, v in seen.items()]


def run_untrunc(work_dir, ref_name, span_names):
    """One container, every span inside it. Returns the stdout text."""
    script = ("cd /work; for f in %s; do echo \"=====$f\"; "
              "/untrunc \"%s\" \"$f\" 2>&1 | tail -4; done"
              % (" ".join('"%s"' % s for s in span_names), ref_name))
    r = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "bash",
         "-v", "%s:/work" % work_dir.replace("\\", "/"), IMAGE, "-c", script],
        capture_output=True, text=True, encoding="utf-8", errors="replace")
    return (r.stdout or "") + (r.stderr or "")


def concat(clips, dst):
    """Join the per-span clips. Same reference, so a stream copy is valid."""
    d = os.path.dirname(dst)
    if d:
        os.makedirs(C.long_path(d), exist_ok=True)
    lst = dst + ".concat.txt"
    with open(C.long_path(lst), "w", encoding="utf-8") as fh:
        for c in clips:
            fh.write("file '%s'\n" % c.replace("\\", "/").replace("'", "'\\''"))
    want = sum(os.path.getsize(C.long_path(c)) for c in clips)
    p = subprocess.run(
        ["ffmpeg", "-v", "error", "-y", "-f", "concat", "-safe", "0",
         "-i", C.long_path(lst), "-c", "copy", C.long_path(dst)],
        capture_output=True, text=True, encoding="utf-8", errors="replace")
    try:
        os.remove(C.long_path(lst))
    except OSError:
        pass
    ok = p.returncode == 0 and os.path.exists(C.long_path(dst))
    if ok:
        # Same rule phases 16 and 17 both had to learn: ffmpeg can exit 0
        # and still leave a stub. 16 lost 5.11 GiB to a 577-byte file that
        # replaced it. This is a stream COPY, so a healthy result is the
        # sum of the inputs; half of it is not a generous floor, it is a
        # floor that accepts an ffmpeg which died at the midpoint and
        # still exited 0 - the measured behaviour behind that incident.
        got = os.path.getsize(C.long_path(dst))
        if got < want * 0.9:
            ok = False
            p = type("R", (), {"stderr": "concat produced %s bytes from %s"
                               % (format(got, ","), format(want, ","))})()
    if not ok:
        try:
            if os.path.exists(C.long_path(dst)):
                os.remove(C.long_path(dst))
        except OSError:
            pass
    return ok, getattr(p, "stderr", "")



def target_geometry(src, span, recovered, ext=".mp4",
                    donors=None, cache=None):
    """(width, height) this file really is, asked of the file itself.

    Reuses phase 17: take a sample of NALs out of the first plaintext span,
    try each distinct recovered parameter set against them, and keep the one
    a decoder gets the most frames from. Cheap - it decodes a few hundred
    KiB - and it turns reference selection from a search into a lookup.
    """
    import numpy as np
    lo, hi = span
    try:
        with open(C.long_path(src), "rb") as fh:
            fh.seek(lo)
            raw = fh.read(min(hi - lo, 8 << 20))
    except OSError:
        return None
    b = np.frombuffer(raw, np.uint8)
    sample = MP.walk_nals(b, 2)[:120]
    if not sample:
        return None
    # donors and cache come from the caller: rebuilding them per target
    # walked the whole recovered tree once per file and re-read 16 MiB of
    # each donor, ~190 times over.
    if donors is None:
        donors = MP.find_donors(recovered)
    if cache is None:
        cache = {}
    best = (0, None)
    scratch = os.environ.get("TEMP", ".")
    for p_, got_, _fam in MP.distinct_donors(donors, ext, cache)[:10]:
        fr, w, h = MP.probe_donor(sample, b, got_[0], got_[1], got_[2],
                                  scratch)
        if fr > best[0]:
            best = (fr, (str(w), str(h)))
        if fr >= 5:
            break
    return best[1]



def implied_fps(path):
    """The real frame rate, taken from the audio clock rather than assumed.

    The true rate died with the moov, and untrunc simply adopts whatever the
    reference file declares - so a 25 fps reference makes a 30 fps recording
    play slow and drift against its own sound, with no error anywhere to say
    so. The audio is an independent clock: AAC-LC carries 1024 samples per
    frame, so audio_frames * 1024 / sample_rate is real elapsed time no
    matter what the video track claims. Measured on three span clips of one
    recording, all three agreed: 29.80, 29.83, 29.83 - against the 25/1 the
    file declared.

    Returns 0.0 when either stream is missing, which is the honest answer.
    """
    def count(stream, entries):
        r = subprocess.run(
            ["ffprobe", "-v", "error", "-count_frames", "-select_streams",
             stream, "-show_entries", entries, "-of", "default=nw=1",
             C.long_path(path)], capture_output=True, text=True, encoding="utf-8",
             errors="replace")
        d = collections.defaultdict(list)
        for ln in (r.stdout or "").strip().splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                d[k].append(v)
        return d

    v = count("v:0", "stream=nb_read_frames")
    a = count("a:0", "stream=nb_read_frames,sample_rate,codec_name")
    # 1024 samples per frame is an AAC-LC fact. For PCM a "frame" is one
    # sample, and the arithmetic below would be nonsense - and because the
    # estimator takes the MINIMUM across probes, one nonsense low value
    # would win and drag the whole choice with it.
    if one(a, "codec_name") != "aac":
        return 0.0
    try:
        vf = int(one(v, "nb_read_frames", "0"))
        af = int(one(a, "nb_read_frames", "0"))
        sr = int(one(a, "sample_rate", "0"))
    except ValueError:
        return 0.0
    if not (vf and af and sr):
        return 0.0
    return vf / (af * 1024.0 / sr)


def fps_value(text):
    """'30000/1001' -> 29.97. Returns 0.0 for anything unparseable."""
    try:
        if "/" in text:
            a, b = text.split("/")
            return float(a) / float(b) if float(b) else 0.0
        return float(text)
    except ValueError:
        return 0.0


# --------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--only", default="")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--skip-done", action="store_true")
    ap.add_argument("--work", default="")
    ap.add_argument("--keep-temp", action="store_true")
    ap.add_argument("--max-span-gib", type=float, default=1.0,
                    help="cap each span file; spans here measure ~100 MiB "
                         "so this only bounds a pathological one")
    ap.add_argument("--min-usable-span-mib", type=float, default=10.0,
                    help="skip a FILE unless at least one of its plaintext "
                         "spans reaches this. Measured, not guessed: a file "
                         "whose spans are ~5 MiB returned 'no reference "
                         "produced anything', spans of 11-30 MiB recovered "
                         "5 of 12, and spans of 65-100 MiB recovered 21 of "
                         "28. Below the threshold the run costs its probes "
                         "and yields nothing")
    ap.add_argument("--min-span-mib", type=float, default=1.0,
                    help="skip spans smaller than this. The default was 8, "
                         "which is LARGER than the 5 MiB plaintext band of "
                         "the commonest geometry - it filtered every span "
                         "out of 267 of 284 targets and reported them as "
                         "'0 usable spans' without a word")
    ap.add_argument("--recovered",
                    default=r".\RECOVERED-LockBit")
    args = ap.parse_args()

    r = subprocess.run(["docker", "image", "inspect", IMAGE],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    if r.returncode != 0:
        print("!! the '%s' image is not built. Run:\n"
              "   docker build -t %s https://github.com/ponchio/untrunc.git"
              % (IMAGE, IMAGE))
        return 1

    with open(os.path.join(HERE, "keys_v19.pickle"), "rb") as fh:
        blob = pickle.load(fh)
    have, root, ext = set(blob["keys"]), blob["root"], blob["ext"]
    with open(os.path.join(HERE, "footers.pickle"), "rb") as fh:
        recs = pickle.load(fh)["records"]
    C.assert_outside(args.out_dir, root)

    work = args.work or os.path.join(
        os.environ.get("TEMP", "."), "untrunc_pipeline")
    C.assert_outside(work, root)
    os.makedirs(C.long_path(work), exist_ok=True)

    targets = []
    for rec in recs:
        rel = rec["relpath"]
        if rel in have:
            continue
        name = rel[:-len(ext)] if rel.endswith(ext) else rel
        if not name.lower().endswith((".mp4", ".mov")):
            continue
        if args.only and args.only.lower() not in name.lower():
            continue
        body = rec["size"] - C.TRAILER - rec["info_len"]
        meta = BM.geometry_for(body)
        if meta is None or BM.clear_bytes(body, meta) == 0:
            continue
        if args.skip_done:
            safe_rel, _ = C.safe_relpath(name)
            done = os.path.join(os.path.abspath(args.out_dir), safe_rel)
            dp = C.long_path(done)
            if os.path.exists(dp) and os.path.getsize(dp) > 0:
                continue
        targets.append((rec, name, body, meta))
    targets.sort(key=lambda t: -t[0]["size"])
    if args.limit:
        targets = targets[:args.limit]
    print("%d locked .mp4/.mov to rebuild through untrunc\n" % len(targets))
    if not targets:
        return 0

    print("indexing reference files ...")
    refs = references(args.recovered)
    # (built once; references() walks the whole recovered tree)
    refs.sort(key=lambda x: x[2])
    print("%d distinct geometries available as references:" % len(refs))
    for (w, h, fps, aud), p, sz in refs[:12]:
        print("   %sx%-6s %-11s %-5s %7.1f MiB  %s"
              % (w, h, fps, aud, sz / 2 ** 20, os.path.basename(p)[-34:]))
    print()

    # built once, shared by every target
    mp_donors = MP.find_donors(args.recovered)
    mp_cache = {}

    tot = collections.Counter()
    cap = int(args.max_span_gib * 2 ** 30)
    if cap >= 0xFFFFFFFF - 64:
        # The mdat written here is 32-bit on purpose (untrunc does not read
        # the 64-bit form), so the cap has to fit one. Failing now beats
        # raising struct.error after copying gigabytes.
        print("!! --max-span-gib must stay under 4; a 32-bit mdat cannot "
              "hold more and untrunc cannot read the 64-bit form")
        return 1
    floor = int(args.min_span_mib * 2 ** 20)
    usable_floor = int(args.min_usable_span_mib * 2 ** 20)

    for rec, name, body, meta in targets:
        src = os.path.join(root, rec["relpath"])
        spans = [(s, s + n) for s, n, enc in BM.spans(body, meta) if not enc]
        spans = [(lo, hi) for lo, hi in spans if hi - lo >= floor]
        print("  %s" % name[-72:])
        print("     %.2f GiB locked, %d usable spans"
              % (rec["size"] / 2 ** 30, len(spans)))
        if not spans:
            tot["no_spans"] += 1
            continue
        biggest = max(hi - lo for lo, hi in spans)
        if biggest < usable_floor:
            print("     -- largest span is %.1f MiB, under the %.0f MiB "
                  "untrunc needs; leaving this one to phase 17"
                  % (biggest / 2 ** 20, usable_floor / 2 ** 20))
            tot["too_fragmented"] += 1
            continue

        stem = safe_name(name)
        fdir = os.path.join(work, stem)
        if os.path.isdir(C.long_path(fdir)):
            shutil.rmtree(C.long_path(fdir), ignore_errors=True)
        os.makedirs(C.long_path(fdir), exist_ok=True)

        try:
            # --- pick the reference by running untrunc on the first span
            probe_name = "probe.mp4"
            try:
                # Start the probe at an IDR for the same reason the span
                # clips do, and pick the span with the EARLIEST one rather
                # than always span 0: on all three giants span 0's first IDR
                # is ~10 MiB in, which is most of a 32 MiB probe spent on
                # bytes untrunc cannot parse.
                with open(C.long_path(src), "rb") as pfh:
                    cands = []
                    for lo, hi in spans[:6]:
                        off = first_idr(pfh, lo, hi)
                        if off is not None:
                            cands.append((off, lo, hi))
                    cands.sort()
                if not cands:
                    # No keyframe in the first six spans. untrunc has nothing
                    # to base a picture on, and a probe cut mid-frame makes
                    # every reference score zero - the ranking is then
                    # decided by nothing at all.
                    print("     !! no IDR in the first six spans - skipping")
                    tot["no_idr"] += 1
                    continue
                probe_off, probe_lo, probe_hi = cands[0]
                write_span(src, probe_lo + probe_off, probe_hi,
                           os.path.join(fdir, probe_name), 32 << 20)
            except OSError as exc:
                # One unreadable sector on the source should cost this file,
                # not the queue behind it. Phase 17 counts and continues.
                print("     !! cannot read the source: %s" % exc)
                tot["unreadable"] += 1
                continue
            # Narrow the reference list BEFORE spending untrunc runs on
            # it. Phase 17 already knows how to ask this file which
            # parameter set decodes its own NALs, and that answer is the
            # geometry. Trying references smallest-first instead meant eight
            # wrong geometries at ~10 s each before reaching the right one -
            # two minutes a file, nine hours over the set.
            want = target_geometry(
                src, spans[0], args.recovered,
                ext=os.path.splitext(name)[1].lower(),
                donors=mp_donors, cache=mp_cache)
            if want is None:
                # `want = None` used to collapse the ordering (every
                # reference scores 1 on `geo`) AND skip the refusal below, so
                # the best-scoring reference of ANY geometry was written and
                # counted. The five outputs on record that report "N of N
                # spans recovered" and hold no picture - one decodes as flat
                # green - came through here.
                print("     !! the target's own geometry could not be "
                      "determined, so no reference can be checked against "
                      "it - refusing rather than writing a wrong picture")
                tot["geometry_unknown"] += 1
                continue
            ordered = refs
            if want:
                def geo(r):
                    return (r[0][0], r[0][1]) == want

                def aac(r):
                    return r[0][3] == "aac"

                ordered = ([r for r in refs if geo(r) and aac(r)]
                           + [r for r in refs if geo(r) and not aac(r)]
                           + [r for r in refs if not geo(r) and aac(r)]
                           + [r for r in refs if not geo(r) and not aac(r)])
                match = [r for r in refs if geo(r)]
                print("     target looks like %sx%s; %d reference(s) match"
                      % (want[0], want[1], len(match)))
            # First pass: one reference, only to learn the true frame
            # rate from the audio clock. Then re-order so a reference that
            # declares that rate is tried first, because untrunc copies the
            # rate across and nothing downstream will notice it is wrong.
            # The estimate is an UPPER bound, never a lower one: missing
            # audio shortens the clock and inflates the rate, while extra
            # audio is impossible. A single probe with a poor reference read
            # 57 fps on a recording that is really 29.8, because roughly
            # half its audio had not been recovered. So probe a few
            # references and keep the SMALLEST answer - each one can only
            # overshoot, and the best of them is closest to the truth.
            measured = 0.0
            seen_fps = []
            for _k, rp0, _s0 in ordered[:4]:
                shutil.copy2(C.long_path(rp0),
                             os.path.join(fdir, "ref.mp4"))
                run_untrunc(fdir, "ref.mp4", [probe_name])
                f0 = os.path.join(fdir, "probe_fixed.mp4")
                if os.path.exists(C.long_path(f0)):
                    got = implied_fps(f0)
                    if got > 5:
                        seen_fps.append(got)
                    try:
                        os.remove(C.long_path(f0))
                    except OSError:
                        pass
            if seen_fps:
                measured = min(seen_fps)
                print("     audio clock over %d probes: %s -> taking %.2f fps"
                      % (len(seen_fps),
                         ", ".join("%.1f" % x for x in seen_fps), measured))
                # Composite key, not a replacement. Re-sorting by frame
                # rate alone threw away the geometry preference and picked
                # a PORTRAIT 1080x1920 reference for a landscape recording
                # - right rate, wrong picture. Geometry first, then audio
                # codec, then how close the declared rate is.
                ordered = sorted(ordered, key=lambda r: (
                    0 if (r[0][0], r[0][1]) == want else 1,
                    0 if r[0][3] == "aac" else 1,
                    abs(fps_value(r[0][2]) - measured)))
            best = (0.0, None, None)
            for (w, h, fps, aud), rp, _sz in ordered:
                shutil.copy2(C.long_path(rp), os.path.join(fdir, "ref.mp4"))
                run_untrunc(fdir, "ref.mp4", [probe_name])
                fixed = os.path.join(fdir, "probe_fixed.mp4")
                # Frames, never duration. A reference with the wrong frame
                # rate stretches the timeline and scores HIGHER on duration
                # while decoding no better - that is how a 23.976 fps Canon
                # clip beat the correct 25 fps one and produced 126 minutes
                # of silent video out of 44 minutes of material.
                fr = 0
                has_a = False
                if os.path.exists(C.long_path(fixed)):
                    n = probe(fixed, "stream=nb_read_frames", "v:0")
                    txt = one(n, "nb_read_frames")
                    if not txt.isdigit():
                        r2 = subprocess.run(
                            ["ffprobe", "-v", "error", "-count_frames",
                             "-select_streams", "v:0", "-show_entries",
                             "stream=nb_read_frames", "-of",
                             "default=nw=1:nk=1", C.long_path(fixed)],
                            capture_output=True, text=True, encoding="utf-8",
                            errors="replace")
                        txt = (r2.stdout or "").strip().splitlines()
                        txt = txt[0] if txt else ""
                    fr = int(txt) if txt.isdigit() else 0
                    has_a = has_audio(fixed)
                score = fr * (3.0 if has_a else 1.0)
                if measured > 1:
                    # a rate that is off by more than 2% is a real defect,
                    # not a rounding difference
                    off = abs(fps_value(fps) - measured) / measured
                    if off > 0.02:
                        score *= 0.25
                if score > best[0]:
                    best = (score, rp, (w, h, fps, aud))
                # Only stop early on a reference that is ALSO close to the
                # measured rate. Breaking on frames-and-audio alone made the
                # 0.25 penalty unreachable: the first candidate that decoded
                # won whatever rate it declared, which is how a 25 fps
                # reference kept beating the 30 fps one on a 29.4 fps file.
                close = (measured <= 1 or
                         abs(fps_value(fps) - measured) / measured <= 0.02)
                if fr > 50 and has_a and close:
                    break
                try:
                    os.remove(C.long_path(fixed))
                except OSError:
                    pass
            if best[1] is None:
                print("     !! no reference produced anything")
                tot["no_reference"] += 1
                continue
            if want and (best[2][0], best[2][1]) != want:
                # Writing it anyway produces a file whose picture is wrong,
                # counts it as recovered, and --skip-done then protects it
                # from ever being retried. Refusing leaves the door open.
                print("     !! no reference matches this file's geometry "
                      "(%sx%s); best available is %sx%s - refusing rather "
                      "than writing a wrong picture"
                      % (want[0], want[1], best[2][0], best[2][1]))
                tot["geometry_mismatch"] += 1
                continue
            print("     reference: %s  (%sx%s @ %s)"
                  % (os.path.basename(best[1])[-34:], best[2][0], best[2][1],
                     "%s %s" % (best[2][2], best[2][3])))
            shutil.copy2(C.long_path(best[1]), os.path.join(fdir, "ref.mp4"))
            for f in ("probe.mp4", "probe_fixed.mp4"):
                try:
                    os.remove(C.long_path(os.path.join(fdir, f)))
                except OSError:
                    pass

            # --- write every span, then one container for all of them
            names = []
            with open(C.long_path(src), "rb") as sfh:
                pts = [entry_points(sfh, lo, hi) for lo, hi in spans]
            offs = [a for a, b in pts]
            for i, (lo, hi) in enumerate(spans):
                sn = "s%03d.mp4" % i
                write_span(src, lo + offs[i], hi, os.path.join(fdir, sn),
                           cap)
                names.append(sn)
            print("     %d clips aligned to a NAL boundary (skipping "
                  "%.1f MiB; the IDR would have cost %.1f MiB)"
                  % (len(spans), sum(offs) / 2 ** 20,
                     sum(b for a, b in pts) / 2 ** 20))
            run_untrunc(fdir, "ref.mp4", names)

            # A NAL boundary can be a coincidence. Any clip that came back
            # with nothing is rewritten from its keyframe and retried, so
            # this alignment can only add spans, never lose one.
            retry = []
            for i, sn in enumerate(names):
                fx = os.path.join(fdir, sn[:-4] + "_fixed.mp4")
                if os.path.exists(C.long_path(fx)):
                    continue
                lo, hi = spans[i]
                idr = pts[i][1]
                if idr <= offs[i]:
                    continue
                write_span(src, lo + idr, hi, os.path.join(fdir, sn), cap)
                retry.append(sn)
            if retry:
                print("     %d clip(s) returned nothing; retrying from the "
                      "keyframe" % len(retry))
                run_untrunc(fdir, "ref.mp4", retry)

            clips = []
            total = 0.0
            for sn in names:
                fx = os.path.join(fdir, sn[:-4] + "_fixed.mp4")
                if not os.path.exists(C.long_path(fx)):
                    continue
                d = duration_of(fx)
                if d > 1.0:
                    clips.append(fx)
                    total += d
            print("     %d of %d spans recovered, %.1f minutes"
                  % (len(clips), len(names), total / 60))
            if not clips:
                tot["nothing"] += 1
                continue

            safe_rel, _ = C.safe_relpath(name)
            dst = os.path.join(os.path.abspath(args.out_dir), safe_rel)
            ok, err = concat(clips, dst)
            if not ok:
                print("     !! concat failed: %s" % (err or "").strip()[:140])
                tot["concat_failed"] += 1
                continue
            sz = os.path.getsize(C.long_path(dst))
            print("     wrote %.2f GiB, %.1f min, audio=%s"
                  % (sz / 2 ** 30, duration_of(dst) / 60, has_audio(dst)))
            tot["files"] += 1
            tot["seconds"] += int(total)
            tot["bytes"] += sz
        finally:
            if not args.keep_temp:
                shutil.rmtree(C.long_path(fdir), ignore_errors=True)
        print()

    print("=" * 70)
    for k in ("files", "nothing", "no_spans", "no_reference",
              "geometry_mismatch", "too_fragmented", "unreadable",
              "concat_failed"):
        if tot[k]:
            print("%-16s %s" % (k, format(tot[k], ",")))
    if tot["seconds"]:
        print("%-16s %.1f hours" % ("video recovered", tot["seconds"] / 3600))
    if tot["bytes"]:
        print("%-16s %.2f GiB" % ("written", tot["bytes"] / 2 ** 30))
    return 0


if __name__ == "__main__":
    sys.exit(main())
