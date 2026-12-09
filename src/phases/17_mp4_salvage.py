"""Phase 17 - rebuild playable video out of the plaintext regions of .mp4.

The locked mp4 files are 33.63 GiB, of which 10.00 GiB is plaintext sitting in
271 files whose band geometry is in the measured table. Nothing had ever been
recovered from them, for a structural reason: mp4 keeps every offset, size and
timestamp in the moov atom, and moov is written at the FRONT of the file by
both ffmpeg and OBS - inside the first encrypted band. Measured on a recovered
recording from this machine: ftyp at 0, moov at 20 (6.6 MB), free, and mdat
only at 12,921,888. The first band is 15.6 MiB, so moov is gone in all of them.

What survives is the mdat payload, and mdat can be walked without any index:
H.264 in mp4 is AVCC-packaged, every NAL unit preceded by its own 4-byte
big-endian length (avcC lengthSizeMinusOne=3, confirmed on this machine's
files).

What does NOT work, and was measured before any of this was written: treating
that as a long self-proving chain. In mp4 the tracks are INTERLEAVED - a run
of video NALs, then a chunk of AAC, then video again - so a chain breaks every
two or three NALs. On a known-good recovered file the longest chain found
anywhere was 2. The oracle this project expected to use for mp4 does not
exist, and the note in CLAUDE.md that named it should be corrected.

Two consequences shape the code:

  * Inside a span the band map already proves is plaintext, a short chain is
    enough: the question there is only where the NAL boundaries are, not
    whether the bytes are real. The walk therefore resynchronises after every
    break instead of giving up, exactly as the MKV salvage does inside a
    clear span.
  * A file whose geometry is NOT in the table gets no such proof, and a
    2-chain is far too weak to accept bytes on its own. Those four files
    (23.04 GiB, three of them 7.5 GiB recordings) are out of scope here.

The parameter sets are the other missing piece: SPS and PPS normally live in
avcC inside moov. Some recordings also carry them in-band, and those are used
when present; otherwise they are transplanted from a recovered mp4 - the same
donor approach phase 16 used for the MKV header.

Output is an Annex-B elementary stream remuxed to mp4. It has no audio: the
AAC chunks cannot be separated from the video without the sample table, and
their decoder configuration is in moov. Video only is still the difference
between 10 GiB of unviewable bytes and 10 GiB of watchable footage.

Reads the locked files; writes only under <out_dir>. Dry run by default.

Usage:
  python -I -X utf8 17_mp4_salvage.py <out_dir> [--apply] [--limit N]
         [--only SUBSTR] [--verify] [--skip-done]
"""
import argparse
import collections
import importlib.util
import os
import pickle
import re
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

# A 1080p IDR runs to about a megabyte; 4 MiB is generous and it throws out
# the multi-megabyte "NAL" that uncompressed audio produces. That is not a
# hypothetical: the first .MOV attempt handed ffmpeg a 7,489,965-byte access
# unit built out of PCM, and ffmpeg answered "missing picture in access unit".
MAX_NAL = 4 << 20
MIN_SLICE = 64
# NAL types that occur in a recording. 1 non-IDR slice, 2-4 partitions,
# 5 IDR, 6 SEI, 7 SPS, 8 PPS, 9 AUD, 10-12 end markers.
VIDEO_TYPES = set(range(1, 13))
KEEP_TYPES = {1, 2, 3, 4, 5, 6, 7, 8, 9}
GOOD = np.zeros(32, bool)
for _t in VIDEO_TYPES:
    GOOD[_t] = True
START = b"\x00\x00\x00\x01"


# ------------------------------------------------------------------ finding

def candidates(b):
    """Positions in b where a 4-byte length is followed by a NAL header.

    Vectorised because the alternative is unusable: a byte-by-byte Python
    scan over the 10 GiB of plaintext here would run for days. A length below
    8 MiB has its top byte zero and its second byte <= 0x80, which is one
    position in ~32,000, so the mask discards almost everything before any
    arithmetic happens.
    """
    n = len(b) - 5
    if n <= 0:
        e = np.empty(0, np.int64)
        return e, e
    m = (b[0:n] == 0) & (b[1:n + 1] <= 0x80)
    idx = np.flatnonzero(m)
    if idx.size == 0:
        return idx, idx
    L = (b[idx + 1].astype(np.int64) << 16) | \
        (b[idx + 2].astype(np.int64) << 8) | b[idx + 3].astype(np.int64)
    head = b[idx + 4]
    # The whole NAL must fit inside the buffer, and the buffer is exactly one
    # plaintext span - so this is the same rule phase 16 applies to clusters:
    # a unit that runs past the end of the span runs into the encrypted band,
    # its tail is ciphertext, and it is rejected rather than truncated. The
    # last partial NAL of every span is lost on purpose.
    fits = (idx + 4 + L) <= len(b)
    ok = ((L >= 1) & (L <= MAX_NAL) & ((head & 0x80) == 0)
          & GOOD[head & 0x1f] & fits)
    return idx[ok], L[ok]


def _ue(val, nbits, pos):
    """One Exp-Golomb unsigned value. Returns (value, new_pos) or (None, pos)."""
    z = 0
    while pos < nbits and not (val >> (nbits - 1 - pos)) & 1:
        z += 1
        pos += 1
    if pos >= nbits or z > 20:
        return None, pos
    pos += 1
    if z == 0:
        return 0, pos
    if pos + z > nbits:
        return None, pos
    v = 0
    for _ in range(z):
        v = (v << 1) | ((val >> (nbits - 1 - pos)) & 1)
        pos += 1
    return (1 << z) - 1 + v, pos


def slice_ok(b, off, ln, typ):
    """Does this NAL's slice header actually parse?

    Needed because the two-link chain is not a strong enough filter on its
    own, and the reason is in the data: the Canon .MOV files carry
    UNCOMPRESSED PCM audio interleaved with the video, and quiet PCM is full
    of 00 00 pairs that read as a valid NAL length followed by a valid NAL
    header. The first run on a .MOV therefore fed ffmpeg audio samples as a
    picture and ffmpeg refused the whole stream.

    An H.264 slice header opens with three Exp-Golomb values -
    first_mb_in_slice, slice_type and pic_parameter_set_id - and random bits
    rarely give all three in range. An IDR additionally has to be an I or SI
    slice, which is another real constraint rather than a guess. Non-slice
    NALs are not judged here; they are small and harmless.
    """
    if typ not in (1, 2, 3, 4, 5):
        return True
    if ln < MIN_SLICE:
        return False
    head = bytes(b[off + 5:off + 13])
    if len(head) < 8:
        return False
    val = int.from_bytes(head, "big")
    first_mb, pos = _ue(val, 64, 0)
    if first_mb is None or first_mb > 8191:
        return False
    st, pos = _ue(val, 64, pos)
    if st is None or st > 9:
        return False
    pid, pos = _ue(val, 64, pos)
    if pid is None or pid > 31:
        return False
    if typ == 5 and st not in (2, 4, 7, 9):
        return False
    return True


def walk_nals(b, min_chain=2):
    """Every NAL in b that sits in a chain of at least min_chain.

    Returns [(offset, length, type)], non-overlapping and in file order.

    The sweep goes strictly left to right and jumps past whatever it accepts.
    That is not a detail, it is the correctness condition: a NAL's payload is
    compressed video, so by chance it contains positions that look like a
    length followed by a valid NAL header. Walking a chain from every
    candidate independently lets such a position inside an accepted NAL start
    a second chain over the same bytes, and the same media then gets counted
    and written twice. The first version did exactly that and reported 163%
    of the available plaintext as recovered media.

    The chain is strictly CONTIGUOUS, and it stays that way after the
    alternative was built and measured. Only ~31% of a known-good mdat comes
    out this way, which is frustrating given that its video is 7.58 Mbit/s of
    a 7.77 Mbit/s file - the video is ~99% of those bytes. The shortfall is
    the interleave: the muxer writes one or two frames, then a chunk of
    audio, so real NALs come in runs of one or two and a run of one has no
    companion to confirm it.

    The obvious fix - let the chain hop forward to the next validated NAL
    across the audio - was implemented and it REMOVED the oracle. Coverage
    jumped to 99.6% of the window, but from only 107 NALs, i.e. 610 KB each
    where a 1080p frame at this bitrate averages 38 KB. With ~109 candidate
    positions per 128 KiB, a 256 KiB look-ahead always finds somewhere to
    land, so "a chain of four" stops being a constraint and the walk simply
    swallows the window in bogus multi-megabyte NALs. The contiguous result
    is quantitatively consistent with the real stream instead: 1,122 NALs
    averaging 18 KB with 43 IDRs in 64 MiB, against ~34 keyframes expected.

    So 31-38% of the plaintext is what can actually be PROVEN here, and the
    frame counts from ffprobe bear it out. Recovering the isolated runs needs
    a per-NAL test strong enough to stand alone - the slice header alone is
    not - and that test has not been found.
    """
    idx, L = candidates(b)
    if idx.size == 0:
        return []
    lut = {int(p): int(l) for p, l in zip(idx, L)}
    starts = [int(p) for p in idx]
    out = []
    i = 0
    cur = 0
    n = len(starts)
    while i < n:
        p0 = starts[i]
        if p0 < cur:
            i += 1
            continue
        p, ch = p0, []
        while p in lut:
            t = int(b[p + 4]) & 0x1f
            if not slice_ok(b, p, lut[p], t):
                break
            ch.append((p, lut[p], t))
            p += 4 + lut[p]
        if len(ch) >= min_chain:
            out.extend(ch)
            cur = p
        else:
            cur = p0 + 1
        i += 1
    return out


def chain_density(b):
    """2-chains per MiB - the plaintext signal, kept for band measuring.

    In plaintext this runs ~15/MiB; in random bytes the expectation is
    ~0.2/MiB, because a candidate appears once per ~32,000 positions and the
    chance its successor is also one is the same again.
    """
    idx, L = candidates(b)
    if idx.size < 2:
        return 0.0
    s = set(int(p) for p in idx)
    hits = sum(1 for p, l in zip(idx, L) if int(p) + 4 + int(l) in s)
    return hits / (len(b) / 2 ** 20)


# ------------------------------------------------------------------ donors

def parse_avcc(blob):
    """SPS and PPS out of an avcC payload."""
    if len(blob) < 7:
        return None
    n_sps = blob[5] & 0x1f
    p = 6
    sps, pps = [], []
    for _ in range(n_sps):
        if p + 2 > len(blob):
            return None
        ln = struct.unpack(">H", blob[p:p + 2])[0]
        sps.append(blob[p + 2:p + 2 + ln])
        p += 2 + ln
    if p >= len(blob):
        return None
    n_pps = blob[p]
    p += 1
    for _ in range(n_pps):
        if p + 2 > len(blob):
            return None
        ln = struct.unpack(">H", blob[p:p + 2])[0]
        pps.append(blob[p + 2:p + 2 + ln])
        p += 2 + ln
    if not sps or not pps:
        return None
    return sps, pps


def probe_fps(path):
    p = subprocess.run(
        ["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries",
         "stream=r_frame_rate", "-of", "default=nw=1:nk=1",
         C.long_path(path)], capture_output=True, text=True, encoding="utf-8",
         errors="replace")
    txt = (p.stdout or "").strip().splitlines()
    txt = txt[0] if txt else ""
    if "/" in txt:
        a, b = txt.split("/")
        try:
            if float(b):
                return float(a) / float(b)
        except ValueError:
            pass
    return 0.0


def donor_param_sets(path):
    """SPS/PPS and the frame rate out of a working mp4."""
    try:
        with open(C.long_path(path), "rb") as fh:
            head = fh.read(16 << 20)
    except OSError:
        return None
    m = re.search(re.escape(b"avcC"), head)
    if not m:
        return None
    got = parse_avcc(head[m.end():m.end() + 4096])
    if not got:
        return None
    return got[0], got[1], probe_fps(path)


def find_donors(root):
    """Recovered files that can lend parameter sets, grouped by extension.

    Grouped rather than pooled because the two families on this machine have
    different parameter sets: the OBS .mp4 recordings are 1080p25, and the
    Canon .MOV clips are 1080p at 24000/1001 with PCM audio. Lending an mp4's
    SPS to a .MOV gives a stream whose declared frame rate is wrong, and
    nothing downstream complains about it.
    """
    out = {}
    for dp, dn, fn in os.walk(root):
        for f in fn:
            e = os.path.splitext(f)[1].lower()
            if e not in (".mp4", ".mov"):
                continue
            p = os.path.join(dp, f)
            try:
                out.setdefault(e, []).append((os.path.getsize(C.long_path(p)),
                                              p))
            except OSError:
                pass
    for e in out:
        out[e].sort(reverse=True)
    return out


def pick_donor(donors, ext, cache):
    """A donor for this extension, falling back to any other family."""
    order = [ext] + [e for e in donors if e != ext]
    for e in order:
        for sz, p in donors.get(e, []):
            if p in cache:
                got = cache[p]
            else:
                got = donor_param_sets(p)
                cache[p] = got
            if got:
                return p, got, e == ext
    return None, None, False


def distinct_donors(donors, ext, cache):
    """One donor per DISTINCT parameter set, same extension family first.

    Fifty recovered files from the same recorder carry the same SPS, so
    trying them in size order means trying the same answer fifty times. What
    matters is how many different parameter sets exist - here, the 1080p25
    OBS recordings and the 1080p 24000/1001 Canon clips are two, and the
    phone videos that came through Telegram are portrait and match neither.
    """
    out = []
    seen = set()
    order = [ext] + [e for e in sorted(donors) if e != ext]
    for e in order:
        for sz, p in donors.get(e, []):
            if p not in cache:
                cache[p] = donor_param_sets(p)
            got = cache[p]
            if not got:
                continue
            key = (got[0][0] if got[0] else b"", got[1][0] if got[1] else b"")
            if key in seen:
                continue
            seen.add(key)
            out.append((p, got, e == ext))
    return out


def probe_donor(sample, buf, sps, pps, fps, scratch):
    """Frames an actual decoder gets out of a few NALs with these sets.

    The point of ranking donors by decoding rather than by provenance: a
    wrong SPS does not fail loudly. ffmpeg writes "dimensions not set" and
    produces a file with no frames in it, and a run that does not check ends
    up with 169 such files - which is exactly what happened before this
    existed. Ranking costs a couple of MiB and a few ffprobe calls per file.
    """
    tmp = os.path.join(scratch, "mp4probe_%d.h264" % os.getpid())
    try:
        with open(C.long_path(tmp), "wb") as out:
            for s in sps:
                out.write(START + s)
            for p in pps:
                out.write(START + p)
            emit(out, sps, pps, sample, buf)
        p = subprocess.run(
            ["ffprobe", "-v", "error", "-count_frames", "-f", "h264",
             "-select_streams", "v:0", "-show_entries",
             "stream=nb_read_frames,width,height", "-of", "default=nw=1",
             C.long_path(tmp)], capture_output=True, text=True, encoding="utf-8",
             errors="replace")
        info = {}
        for kv in (p.stdout or "").strip().splitlines():
            if "=" in kv:
                k, v = kv.split("=", 1)
                info[k] = v
        n = info.get("nb_read_frames", "")
        frames = int(n) if n.isdigit() else 0
        return frames, info.get("width", "?"), info.get("height", "?")
    finally:
        try:
            os.remove(C.long_path(tmp))
        except OSError:
            pass


# ------------------------------------------------------------------ writing

def emit(out, sps, pps, nals, buf):
    """Append one span's NALs to the Annex-B stream. Returns (bytes, IDRs)."""
    wrote = 0
    n_idr = 0
    keep_sps = set(sps)
    keep_pps = set(pps)
    for off, ln, typ in nals:
        if typ not in KEEP_TYPES:
            continue
        if typ == 7 or typ == 8:
            # Pass through a parameter set only if it is one of the chosen
            # ones. The chosen sets are already written in front of every
            # IDR below, so any OTHER type 7/8 NAL here can only conflict
            # with them - and nearly all of them are coincidences rather
            # than parameter sets: a real SPS is re-emitted before each
            # keyframe, so it appears about as often as the IDRs do, while
            # the 7.66 GiB recording showed 18 type-7 and 14 type-8 NALs
            # against 1,940 IDRs. Emitting them produced an output whose
            # every frame failed: "sps_id 32 out of range", "pps_id
            # 3199971767 out of range", "no frame!" - 1.91 GiB of garbage
            # that the tool counted as a success.
            raw = bytes(buf[off + 4:off + 4 + ln])
            if raw not in (keep_sps if typ == 7 else keep_pps):
                continue
        if typ == 5:
            # A decoder that joins the stream at an IDR needs the parameter
            # sets in front of it, and after every gap where a band was, the
            # next IDR IS a join point.
            n_idr += 1
            for s in sps:
                out.write(START + s)
                wrote += 4 + len(s)
            for p in pps:
                out.write(START + p)
                wrote += 4 + len(p)
        payload = bytes(buf[off + 4:off + 4 + ln])
        out.write(START + payload)
        wrote += 4 + len(payload)
    return wrote, n_idr


def open_remux(dst, fps, scratch):
    """Start ffmpeg reading the Annex-B stream from a pipe.

    The first version wrote the elementary stream to a temp file and let
    ffmpeg read it back. That put a second full copy of every output through
    C: - 10 GiB of write-then-read on the volume that is currently reporting
    NTFS index corruption and has 44 GB free - and it made the salvage read
    H:, write C:, read C: and write M: for one file. Piping removes two of
    those four. The output still has to be a real file because mp4 needs a
    seekable destination to write its moov.
    """
    d = os.path.dirname(dst)
    if d:
        os.makedirs(C.long_path(d), exist_ok=True)
    cmd = ["ffmpeg", "-v", "error", "-y", "-f", "h264"]
    if fps and fps > 0:
        cmd += ["-r", "%.6f" % fps]
    cmd += ["-i", "pipe:0", "-c", "copy", C.long_path(dst)]
    # stderr goes to a FILE, never to a pipe. A pipe has a 64 KiB buffer and
    # nobody is reading it while the stream is being written, so as soon as
    # ffmpeg has that much to complain about - and a salvaged stream full of
    # broken frames does - ffmpeg blocks writing stderr, stops reading stdin,
    # and the writer blocks too. That deadlock stalled a run for 17 minutes
    # with ffmpeg on 0 seconds of CPU before it was understood.
    errf = os.path.join(scratch, "mp4salv_err_%d.txt" % os.getpid())
    fh = open(errf, "w+b")
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE,
                         stdout=subprocess.DEVNULL, stderr=fh)
    return p, fh, errf


def verify(path):
    """Frames decoded and decoder complaints - the honest measure."""
    p = subprocess.run(
        ["ffprobe", "-v", "error", "-count_frames", "-select_streams", "v:0",
         "-show_entries", "stream=nb_read_frames,width,height",
         "-of", "default=nw=1", C.long_path(path)],
        capture_output=True, text=True, encoding="utf-8",
        errors="replace")
    info = {}
    for kv in (p.stdout or "").strip().splitlines():
        if "=" in kv:
            k, v = kv.split("=", 1)
            info[k] = v
    errs = len([ln for ln in (p.stderr or "").splitlines() if ln.strip()])
    return info, errs


# ------------------------------------------------------------------ main

def measure_bands(fh, body, win=1 << 20, thr=3.0, trim=None, log=None):
    """Find the plaintext regions of a file whose geometry is NOT in the table.

    There is no CRC here to prove a region, and the NAL chain is too short to
    prove one either - so the proof has to come from DENSITY rather than from
    any single structure. Measured on this machine: a 1 MiB window of
    plaintext mp4 holds ~15 two-link NAL chains, while random bytes expect
    ~0.2, because a candidate turns up once per ~32,000 positions and the
    chance that its successor is also one is the same again. A 78x contrast
    is not a close call, and the threshold sits 15x above the noise and 5x
    below the signal.

    Nothing is extrapolated and no period is fitted: every window is read and
    classified on its own measurement, which is the same reason phase 16
    abandoned its band detector for a full scan. The cost is one full pass
    over the file, ~3.5 minutes per 8 GiB at the measured 37 MiB/s.

    The window size is the whole difficulty, and grading against files whose
    bands are already known is what exposed it. A window that straddles a
    boundary passes on the strength of its clear half, and worse, a band
    SMALLER than the window is invisible: on a file with 384 KiB bands every
    1 MiB window passed and 3.9 MiB of ciphertext landed inside the "clear"
    regions. Nothing in the density number warns of this.

    Two rules make that failure impossible instead of merely unlikely:

      * a full window is trimmed from each end of every accepted run, not one
        chunk, so the straddling window is discarded outright;
      * any measured gap shorter than two windows means bands at or below the
        window size, which is the regime where a band can hide inside a
        passing window - so the whole file is REFUSED rather than salvaged.

    Byte statistics were tried first as a way to classify a single 128 KiB
    chunk and would have removed the window problem entirely. They do not
    work: measured over 956 plaintext and 68 ciphertext chunks, the
    chi-square medians are 258.8 and 257.2, and a threshold with no leakage
    discards 93% of the plaintext. Compressed H.264 is not distinguishable
    from Salsa20 output at that size, and the same held for the count of
    zero bytes and of 00 00 pairs.
    """
    if trim is None:
        trim = win
    flags = []
    pos = 0
    while pos < body:
        n = min(win, body - pos)
        fh.seek(pos)
        raw = fh.read(n)
        if not raw:
            break
        b = np.frombuffer(raw, np.uint8)
        d = chain_density(b)
        flags.append((pos, len(raw), d))
        pos += len(raw)
        del b, raw
    regions = []
    start = None
    for off, n, d in flags:
        if d >= thr:
            if start is None:
                start = off
        else:
            if start is not None:
                regions.append((start, off))
                start = None
    if start is not None:
        regions.append((start, body))

    if len(regions) < 2:
        if log is not None:
            log.append("REFUSED: %d region(s) measured - with fewer than two "
                       "there is no band to check the window size against"
                       % len(regions))
        return []
    gaps = [regions[i + 1][0] - regions[i][1] for i in range(len(regions) - 1)]
    if min(gaps) < 2 * win:
        if log is not None:
            log.append("REFUSED: smallest measured band is %.2f MiB, under "
                       "two windows (%.2f MiB). A band that small can sit "
                       "inside a window that still passes, and ciphertext "
                       "would leak into the output unseen."
                       % (min(gaps) / 2 ** 20, 2 * win / 2 ** 20))
        return []

    out = []
    for lo, hi in regions:
        lo2, hi2 = lo + trim, hi - trim
        if hi2 - lo2 > C.CHUNK:
            out.append((lo2, hi2))
    if log is not None:
        clear = sum(h - l for l, h in out)
        hot = sum(1 for _, _, d in flags if d >= thr)
        log.append("%d windows, %d above threshold, %d regions, bands "
                   "%.1f-%.1f MiB, %.0f MiB accepted after trimming "
                   "(%.1f%% of the body)"
                   % (len(flags), hot, len(out), min(gaps) / 2 ** 20,
                      max(gaps) / 2 ** 20, clear / 2 ** 20,
                      clear / body * 100))
    return out


def check_nals(nals, lo, hi, n):
    """Fail loudly rather than report an impossible yield.

    Overlapping NALs double-count media and get written twice; the first
    version of walk_nals did exactly that and only the arithmetic gave it
    away - it claimed 163% of the available plaintext as recovered media. A
    check that cannot be satisfied by a wrong answer is worth more than the
    comment explaining why it is there.
    """
    end = 0
    for o, ln, _t in nals:
        if o < end:
            raise AssertionError(
                "overlapping NALs at %d in span %d-%d" % (o, lo, hi))
        if o + 4 + ln > n:
            raise AssertionError("NAL at %d runs past the span end" % o)
        end = o + 4 + ln


def scan_params(fh, spans, min_chain, budget=64 << 20, want=3):
    """In-band SPS/PPS from the start of the file, counted not collected.

    Only the beginning is read: a recording that emits parameter sets in-band
    emits them before its first keyframes, so a hit will be in there, and
    reading the whole file twice to find out would double the I/O on 10 GiB
    for no gain.

    The budget is in BYTES, not spans. It used to be the first 3 spans, which
    was fine while every span came from the geometry table and the first one
    alone was tens of MiB. A phase-23 map has thousands of ~1 MiB spans, so
    3 spans meant reading 3 MiB of a 5.4 GiB file: the 7.66 GiB recording
    carries 18 copies of its own SPS and this found none of them, fell back
    to a donor, and that donor decoded 0 frames. Counting bytes makes the
    amount read independent of how the spans happen to be cut.

    Stops early once some SPS and some PPS have each been seen `want` times,
    which is the test the caller applies - there is nothing to gain from
    reading further.
    """
    sps_c = collections.Counter()
    pps_c = collections.Counter()
    read = 0
    for lo, hi in spans:
        if read >= budget:
            break
        if (sps_c and pps_c
                and sps_c.most_common(1)[0][1] >= want
                and pps_c.most_common(1)[0][1] >= want):
            break
        hi = min(hi, lo + (budget - read))
        if hi <= lo:
            break
        fh.seek(lo)
        raw = fh.read(hi - lo)
        read += len(raw)
        b = np.frombuffer(raw, np.uint8)
        nals = walk_nals(b, min_chain)
        check_nals(nals, lo, hi, len(b))
        for off, ln, typ in nals:
            if typ == 7 and 4 <= ln <= 256:
                sps_c[bytes(b[off + 4:off + 4 + ln])] += 1
            elif typ == 8 and 1 <= ln <= 256:
                pps_c[bytes(b[off + 4:off + 4 + ln])] += 1
    return sps_c, pps_c


def run_spans(fh, spans, min_chain, out=None, sps=(), pps=()):
    """One streaming pass over the plaintext spans.

    Each span's buffer is released before the next is read. That is not an
    optimisation: holding every span of a 2.8 GiB file put 2.98 GB in RAM in
    the first version, and the largest targets here are three times that.
    """
    read = 0
    nal_bytes = 0
    wrote = 0
    n_idr = 0
    n_nal = 0
    types = collections.Counter()
    for lo, hi in spans:
        fh.seek(lo)
        raw = fh.read(hi - lo)
        read += len(raw)
        b = np.frombuffer(raw, np.uint8)
        nals = walk_nals(b, min_chain)
        if not nals:
            continue
        check_nals(nals, lo, hi, len(b))
        n_nal += len(nals)
        nal_bytes += sum(n[1] for n in nals)
        for n in nals:
            types[n[2]] += 1
        if out is not None:
            w, k = emit(out, sps, pps, nals, b)
            wrote += w
            n_idr += k
        del b, raw, nals
    if nal_bytes > read:
        raise AssertionError(
            "recovered %d media bytes from %d bytes read" % (nal_bytes, read))
    return n_nal, nal_bytes, types, read, wrote, n_idr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--only", default="")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--skip-done", action="store_true")
    ap.add_argument("--measure-bands", action="store_true",
                    help="also take the files whose geometry is NOT in the "
                         "measured table, finding their plaintext regions by "
                         "NAL-chain density instead. Three recordings of "
                         "7.5 GiB, 23.04 GiB in all, are only reachable this "
                         "way, and it costs one full read of each")
    ap.add_argument("--band-threshold", type=float, default=3.0,
                    help="two-link NAL chains per MiB above which a window "
                         "counts as plaintext (plaintext measures ~15, "
                         "random bytes ~0.2)")
    ap.add_argument("--min-chain", type=int, default=2,
                    help="how many linked NALs make a run acceptable inside "
                         "a span the band map already proved is plaintext")
    ap.add_argument("--giant-spans", default="",
                    help="a giant_spans.pickle from phase 23. Files listed "
                         "in it use ITS spans instead of the geometry table "
                         "or --measure-bands. This is the only way to reach "
                         "the three 7.5 GiB recordings: they are out of "
                         "table, and measure_bands refuses them because "
                         "their bands are smaller than its 1 MiB window. "
                         "Phase 23 classifies at 128 KiB instead and was "
                         "graded at 100%% recall with zero ciphertext "
                         "leaked, so its spans are safe to stream")
    ap.add_argument("--max-span-mib", type=float, default=0.0,
                    help="skip a file whose LARGEST plaintext span reaches "
                         "this. The exact complement of phase 22's "
                         "--min-usable-span-mib: above that floor untrunc "
                         "rebuilds a real container with audio and is the "
                         "better tool, below it untrunc writes undecoded "
                         "macroblocks and this is the only tool. Passing 10 "
                         "here and 10 there partitions the targets with no "
                         "overlap and no gap")
    ap.add_argument("--recovered",
                    default="./RECOVERED-LockBit",
                    help="where to look for an SPS/PPS donor")
    args = ap.parse_args()

    with open(os.path.join(HERE, "keys_v19.pickle"), "rb") as fh:
        blob = pickle.load(fh)
    have, root, ext = set(blob["keys"]), blob["root"], blob["ext"]
    with open(os.path.join(HERE, "footers.pickle"), "rb") as fh:
        recs = pickle.load(fh)["records"]
    C.assert_outside(args.out_dir, root)

    giant = {}
    if args.giant_spans:
        with open(args.giant_spans, "rb") as fh:
            gblob = pickle.load(fh)
        # Refuse a map built against a different source tree: the spans are
        # raw byte offsets, so applying them to another copy of a file would
        # silently stream ciphertext.
        if gblob.get("root") != root:
            print("!! --giant-spans was built against %r, not %r"
                  % (gblob.get("root"), root))
            return 2
        giant = gblob["files"]
        print("loaded %d mapped files from %s"
              % (len(giant), args.giant_spans))

    targets = []
    for r in recs:
        rel = r["relpath"]
        if rel in have:
            continue
        name = rel[:-len(ext)] if rel.endswith(ext) else rel
        # .mov is the same container with a different brand, and the locked
        # ones here are Canon camera clips carrying H.264 in AVCC exactly as
        # the mp4 files do - measured, not assumed: their plaintext walks
        # with the same NAL lengths. Their moov is NOT recoverable either;
        # QuickTime writes it at the end, and the end of the body sits in
        # the final encrypted band, which is why no atom name appears in
        # their last plaintext span. Including them here adds 1.13 GiB of
        # plaintext for no extra code.
        if not name.lower().endswith((".mp4", ".mov")):
            continue
        if args.only and args.only.lower() not in name.lower():
            continue
        body = r["size"] - C.TRAILER - r["info_len"]
        meta = BM.geometry_for(body)
        if meta is None:
            # A geometry of None is a real answer, not a gap to paper over
            # with the nearest row - that mistake once marked 6-8% of a
            # multi-GiB file as encrypted. Such a file is only taken when
            # --measure-bands is on, and then its bands are measured from
            # its own contents.
            if not args.measure_bands and rel not in giant:
                continue
        elif BM.clear_bytes(body, meta) == 0:
            continue
        if args.max_span_mib and meta is not None:
            widest = max((n for _s, n, enc in BM.spans(body, meta) if not enc),
                         default=0)
            if widest >= args.max_span_mib * 2 ** 20:
                continue
        if args.skip_done:
            safe_rel, _ = C.safe_relpath(name)
            done = os.path.join(os.path.abspath(args.out_dir), safe_rel)
            dp = C.long_path(done)
            if os.path.exists(dp) and os.path.getsize(dp) > 0:
                continue
        targets.append((r, name, body, meta))
    targets.sort(key=lambda t: -t[0]["size"])
    if args.limit:
        targets = targets[:args.limit]
    print("%d locked .mp4 in the measured table\n" % len(targets))

    donors = find_donors(args.recovered)
    print("donors available: %s"
          % {e: len(v) for e, v in sorted(donors.items())})
    donor_cache = {}
    if not donors:
        print("!! no recovered .mp4/.mov to take parameter sets from, "
              "stopping")
        return 1
    print()

    scratch = os.environ.get("TEMP") or os.path.abspath(args.out_dir)
    # %TEMP% is inherited, not chosen here, and this phase writes
    # diagnostics and probe clips into it. It gets the same guard as
    # the output directory: nothing this project runs may put bytes on
    # the evidence volume, however indirectly it was pointed there.
    C.assert_outside(scratch, root)
    tot = collections.Counter()
    for r, name, body, meta in targets:
        src = C.long_path(os.path.join(root, r["relpath"]))
        print("  %s" % name[-76:])
        try:
            fh = open(src, "rb")
        except OSError as exc:
            print("    !! %s" % exc)
            tot["unopenable"] += 1
            continue
        with fh:
            if meta is None and r["relpath"] in giant:
                g = giant[r["relpath"]]
                # The map is keyed on byte offsets inside the body, so a
                # body of a different length means a different file.
                if g["body"] != body:
                    print("    !! mapped body %s != %s; refusing"
                          % (format(g["body"], ","), format(body, ",")))
                    tot["stale_map"] += 1
                    continue
                spans = [(lo, hi) for lo, hi in g["spans"]]
                clear = sum(hi - lo for lo, hi in spans)
                print("    %.2f GiB, %s chunks, phase-23 map (thresh %d, "
                      "min-run %d), %d spans, plaintext %.0f MiB"
                      % (r["size"] / 2 ** 30, format(body // C.CHUNK, ","),
                         g["thresh"], g["min_run"], len(spans),
                         clear / 2 ** 20))
            elif meta is None:
                print("    %.2f GiB, %s chunks, geometry NOT in the table - "
                      "measuring the bands"
                      % (r["size"] / 2 ** 30, format(body // C.CHUNK, ",")))
                notes = []
                spans = measure_bands(fh, body, thr=args.band_threshold,
                                      log=notes)
                for ln in notes:
                    print("      %s" % ln)
                clear = sum(h - l for l, h in spans)
                if not spans:
                    print("    -- no plaintext region reached the threshold")
                    tot["no_bands"] += 1
                    continue
            else:
                spans = [(s, s + n)
                         for s, n, enc in BM.spans(body, meta) if not enc]
                clear = BM.clear_bytes(body, meta)
                print("    %.2f GiB, %s chunks, geometry %s, "
                      "plaintext %.0f MiB"
                      % (r["size"] / 2 ** 30, format(body // C.CHUNK, ","),
                         meta, clear / 2 ** 20))

            # Parameter sets are decided BEFORE the streaming pass, because
            # the stream has to be written with them already in hand.
            # Chosen by MAJORITY and never by first sighting: a real SPS is
            # re-emitted before keyframes and appears byte for byte identical
            # dozens of times, while a NAL that merely looks like an SPS
            # appears once, because it is a coincidence. Building a whole
            # file on that coincidence does not fail loudly - it decodes to
            # garbage at the wrong resolution.
            sps_c, pps_c = scan_params(fh, spans, args.min_chain)
            dext = os.path.splitext(name)[1].lower()
            cands = distinct_donors(donors, dext, donor_cache)
            if not cands:
                print("    !! no donor with a readable avcC")
                tot["no_donor"] += 1
                continue
            # Rank by what a decoder actually does with this file's own
            # bytes, using a sample from its first plaintext span.
            dpath, dgot, same_family = cands[0]
            probe_frames = -1
            if len(cands) > 1 and spans:
                # The sample must contain a keyframe. It used to be taken
                # from spans[0] unconditionally, which was fine while span 0
                # came from the geometry table and began at the start of the
                # file. A phase-23 map starts with a ~1 MiB span from the
                # middle of a GOP, and a decoder handed inter frames with no
                # IDR returns 0 frames however correct the parameter sets
                # are - so every donor scored 0 and the ranking was decided
                # by nothing at all.
                sbuf = None
                sample = None
                for lo, hi in spans[:40]:
                    fh.seek(lo)
                    cand_buf = np.frombuffer(
                        fh.read(min(hi - lo, 8 << 20)), np.uint8)
                    cand_all = walk_nals(cand_buf, args.min_chain)
                    has_idr = any(t == 5 for _, _, t in cand_all)
                    cand = cand_all[:120]
                    if has_idr:
                        sbuf, sample = cand_buf, cand
                        break
                    if sample is None and cand:
                        sbuf, sample = cand_buf, cand
                    del cand_buf
                if sbuf is None:
                    sbuf = np.frombuffer(b"", np.uint8)
                if sample:
                    best = (-1, None)
                    for p_, got_, fam_ in cands[:8]:
                        fr, w_, h_ = probe_donor(sample, sbuf, got_[0],
                                                 got_[1], got_[2], scratch)
                        if fr > best[0]:
                            best = (fr, (p_, got_, fam_, w_, h_))
                        if fr >= 5:
                            break
                    if best[1] is not None:
                        dpath, dgot, same_family = best[1][:3]
                        probe_frames = best[0]
                        print("    donor probe: %d of %d parameter sets "
                              "tried, best %d frames at %sx%s"
                              % (min(8, len(cands)), len(cands), best[0],
                                 best[1][3], best[1][4]))
                        if best[0] == 0:
                            tot["donor_probe_zero"] += 1
                del sbuf
            top_sps = sps_c.most_common(1)[0] if sps_c else (None, 0)
            top_pps = pps_c.most_common(1)[0] if pps_c else (None, 0)
            # Not one donor decoded a frame, and the cheap scan of the first
            # 64 MiB did not find enough in-band copies. Before falling back
            # to a donor that is known not to work, pay for a full scan: the
            # 7.66 GiB recording carries 18 copies of its own SPS, spread
            # across 5.4 GiB rather than concentrated at the start, and the
            # same situation on the seventh MKV giant was only solved by
            # using the file's own parameter sets.
            if probe_frames <= 0 and not (top_sps[1] >= 3 and top_pps[1] >= 3):
                print("    no donor decoded a frame and the first 64 MiB "
                      "held too few in-band sets - scanning the whole file")
                sps_c, pps_c = scan_params(fh, spans, args.min_chain,
                                           budget=body)
                top_sps = sps_c.most_common(1)[0] if sps_c else (None, 0)
                top_pps = pps_c.most_common(1)[0] if pps_c else (None, 0)
                print("    full scan: SPS best %dx of %d distinct, "
                      "PPS best %dx of %d"
                      % (top_sps[1], len(sps_c), top_pps[1], len(pps_c)))
            if top_sps[1] >= 3 and top_pps[1] >= 3:
                sps, pps = [top_sps[0]], [top_pps[0]]
                fps = dgot[2]
                print("    parameter sets: the file's own, in-band "
                      "(SPS seen %dx of %d distinct, PPS %dx of %d)"
                      % (top_sps[1], len(sps_c), top_pps[1], len(pps_c)))
                tot["own_params"] += 1
            else:
                sps, pps, fps = dgot
                print("    parameter sets: transplanted from %s (%s, "
                      "%.3f fps)"
                      % (os.path.basename(dpath)[-40:],
                         "same family" if same_family else "DIFFERENT family",
                         fps))
                tot["donor_params"] += 1
                if not same_family:
                    tot["cross_family"] += 1

            safe, _ = C.safe_relpath(name)
            dst = os.path.join(os.path.abspath(args.out_dir), safe)
            proc = errfh = errpath = None
            if args.apply:
                proc, errfh, errpath = open_remux(dst, fps, scratch)
            finalized = False
            out = proc.stdin if proc is not None else None
            err = ""
            try:
                if out is not None:
                    for s in sps:
                        out.write(START + s)
                    for p in pps:
                        out.write(START + p)
                n_nal, nal_bytes, types, read, wrote, n_idr = run_spans(
                    fh, spans, args.min_chain, out, sps, pps)
            except (BrokenPipeError, OSError) as exc:
                # ffmpeg rejected the stream and exited; its own message on
                # stderr says why, and it is worth more than this exception.
                print("    !! ffmpeg closed the pipe: %s" % exc)
                n_nal = 0
            finally:
                if proc is not None:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass
                    proc.wait()
                    try:
                        errfh.seek(0)
                        err = (errfh.read() or b"").decode("utf-8", "replace")
                    except OSError:
                        err = ""
                    errfh.close()
                    try:
                        os.remove(errpath)
                    except OSError:
                        pass
            if not n_nal:
                # These two exits - ffmpeg closed the pipe, or nothing was
                # found - also leave a half-written mp4 behind. The CR fix
                # only covered the remux-failure path, so junk still landed
                # in the tree, --skip-done then protected it and the
                # manifest counted it.
                if args.apply and os.path.exists(C.long_path(dst)):
                    try:
                        os.remove(C.long_path(dst))
                        print("    removed the partial output")
                    except OSError:
                        pass
                if err.strip():
                    # Distinguish the two reasons for an empty result: the
                    # plaintext really held no NAL runs, or ffmpeg refused
                    # the stream and the walk never got to finish. Reporting
                    # both as "nothing found" hides a tool bug behind a
                    # data finding.
                    print("    !! ffmpeg said: %s" % err.strip()[:300])
                    tot["remux_failed"] += 1
                else:
                    print("    -- no NAL runs found in the plaintext")
                    tot["nothing"] += 1
                continue
            print("    %s NALs, %.1f MiB of media (%.1f%% of the plaintext)"
                  % (format(n_nal, ","), nal_bytes / 2 ** 20,
                     nal_bytes / clear * 100))
            print("    NAL types: %s" % dict(types.most_common(6)))
            tot["files"] += 1
            tot["nals"] += n_nal
            tot["media"] += nal_bytes

            if not args.apply:
                print()
                continue
            # A failed remux must not leave its wreckage in the output tree.
            # ffmpeg writes the mp4 as it goes and only finalises the moov at
            # the end, so a run that dies partway leaves a file that opens to
            # nothing - and --skip-done would then skip it forever while the
            # manifest counted its bytes as recovered. Phase 16 learned this
            # the same way, with a 577-byte file replacing 5.11 GiB.
            finalized = True
            ok = proc.returncode == 0 and os.path.exists(C.long_path(dst))
            if ok:
                sz = os.path.getsize(C.long_path(dst))
                if sz < wrote * 0.9:
                    print("    !! remux produced %s bytes from %s streamed "
                          "- treating as failed" % (format(sz, ","),
                                                    format(wrote, ",")))
                    ok = False
            if not ok:
                print("    !! remux failed (rc=%s): %s"
                      % (proc.returncode, err.strip()[:160]))
                try:
                    if os.path.exists(C.long_path(dst)):
                        os.remove(C.long_path(dst))
                        print("       removed the partial output")
                except OSError as exc:
                    print("       could not remove the partial output: %s"
                          % exc)
                tot["remux_failed"] += 1
                continue
            sz = os.path.getsize(C.long_path(dst))
            print("    wrote %.1f MiB, %d IDR join points"
                  % (sz / 2 ** 20, n_idr))
            if n_idr == 0:
                # Every NAL recovered was a non-IDR slice, so no decoder can
                # start: the output is bytes without an entry point. Worth
                # saying out loud rather than leaving a file that opens to
                # nothing.
                print("    !! no IDR recovered - nothing can decode this")
                tot["no_idr"] += 1
            tot["written"] += sz
            if args.verify:
                info, errs = verify(dst)
                print("    verify: %s frames, %sx%s, %d decoder complaints"
                      % (info.get("nb_read_frames", "?"),
                         info.get("width", "?"), info.get("height", "?"),
                         errs))
                # .get(k, "0") makes the isdigit() test pass when the key is
                # absent, and then info[k] raises - which is exactly how this
                # run died after 20 good files. Read it once into a name.
                frames = info.get("nb_read_frames", "")
                if frames.isdigit() and int(frames) > 0:
                    tot["plays"] += 1
                else:
                    tot["no_frames"] += 1
        print()

    print("=" * 70)
    for k in ("files", "nals", "plays", "own_params", "donor_params",
              "nothing", "no_bands", "no_frames", "no_idr",
              "donor_probe_zero", "cross_family", "no_donor",
              "remux_failed", "unopenable"):
        if tot[k]:
            print("%-16s %s" % (k, format(tot[k], ",")))
    if tot["media"]:
        print("%-16s %.2f GiB" % ("media", tot["media"] / 2 ** 30))
    if tot["written"]:
        print("%-16s %.2f GiB" % ("written", tot["written"] / 2 ** 30))
    return 0


if __name__ == "__main__":
    sys.exit(main())
