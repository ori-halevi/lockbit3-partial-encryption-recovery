"""Phase 18 - salvage the formats that resynchronise by themselves.

After the video containers, what is left locked and reachable is 3.88 GiB
across 4,662 small audio and video files. They are worth taking not because
they are large but because they are cheap and certain: unlike mp4, these
formats were designed to be decodable from the middle of a damaged stream, so
the plaintext carries its own structure and needs no index and no donor index.

Handled here, with the measurement that justifies each one:

  .mpg .mpeg  MPEG program stream. Pack headers 00 00 01 BA and PES packets
              with their own 16-bit lengths, measured at 4,096 pack headers
              and 3,657 video PES per 8 MiB of plaintext. Walking start code
              to start code is self-proving: a run of valid packets whose
              declared lengths all land exactly on the next start code cannot
              be a coincidence. Players resynchronise on pack boundaries, so
              the concatenated runs play directly. 1.25 GiB.
  .mp3        MPEG audio frames. The header carries version, layer, bitrate
              and sample rate, and the frame length computed from them must
              land on the next frame's sync word. Measured chains of 2,184
              consecutive valid frames in a single plaintext span. 0.18 GiB.
  .wav        Raw PCM, which has no structure at all to verify - so this is
              the one case that rests on a transplant. The 44-byte RIFF
              header lives at offset 0, inside the first encrypted band, and
              is taken from a recovered .wav; the sample format of nine
              recovered files is checked for agreement first, because a wrong
              sample rate or channel count does not fail, it plays at the
              wrong speed. Every plaintext span is aligned down to a whole
              sample frame before it is emitted, since the span boundary has
              nothing to do with the audio. 0.37 GiB.

Not handled, and why: .avi (0.31 GiB) needs its stream-format header, which
sits at offset 0 with the codec description in it, so it needs a donor AND a
rebuilt idx1 - worth doing, not done here. .wmv/.wma (0.56 GiB) are ASF,
whose data packets are a fixed size declared in the encrypted header; the
packet size looks inferable from the spacing of the 0x82 lead bytes
(~7.9 KiB measured) but that is an inference, not a measurement, and it has
not been validated.

Reads the locked files; writes only under <out_dir>. Dry run by default.

Usage:
  python -I -X utf8 18_av_salvage.py <out_dir> [--apply] [--verify]
         [--only SUBSTR] [--limit N] [--skip-done] [--ext .mpg,.mp3,.wav]
"""
import argparse
import collections
import importlib.util
import os
import pickle
import struct
import subprocess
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


# ------------------------------------------------------------- MPEG program

def walk_mpegps(buf, min_run=16):
    """Runs of valid MPEG-PS packets. Returns [(offset, length)].

    A run must START at a pack header, because that is where a player can
    join; a run of PES packets with no pack header in front of it is not
    something a decoder will pick up.
    """
    n = len(buf)
    out = []
    i = 0
    while i < n - 6:
        if not (buf[i] == 0 and buf[i + 1] == 0 and buf[i + 2] == 1
                and buf[i + 3] == 0xBA):
            i += 1
            continue
        p = i
        count = 0
        while p < n - 6:
            if not (buf[p] == 0 and buf[p + 1] == 0 and buf[p + 2] == 1):
                break
            sid = buf[p + 3]
            if sid == 0xBA:
                if p + 14 > n:
                    break
                if (buf[p + 4] & 0xC0) == 0x40:        # MPEG-2 pack header
                    step = 14 + (buf[p + 13] & 7)
                else:                                   # MPEG-1
                    step = 12
            elif sid == 0xB9:
                p += 4
                count += 1
                break
            elif sid >= 0xBB:
                ln = struct.unpack(">H", buf[p + 4:p + 6])[0]
                step = 6 + ln
            else:
                break
            if step <= 0 or p + step > n:
                break
            p += step
            count += 1
        if count >= min_run:
            out.append((i, p - i))
            i = p
        else:
            i += 1
    return out


# ----------------------------------------------------------------- MPEG audio

_BITRATE = {
    # (version_index, layer) -> table.  version 3 = MPEG1, 2 = MPEG2, 0 = 2.5
    (3, 3): [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416,
             448, 0],
    (3, 2): [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
             384, 0],
    (3, 1): [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256,
             320, 0],
    (2, 3): [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224,
             256, 0],
    (2, 2): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0],
    (2, 1): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0],
}
# MPEG-2.5 (version index 0) uses the same bitrate tables as MPEG-2. Without
# these rows every 2.5 frame fails the lookup, the chain never forms, and the
# file is reported as "nothing validated" though its audio is intact.
_BITRATE[(0, 3)] = _BITRATE[(2, 3)]
_BITRATE[(0, 2)] = _BITRATE[(2, 2)]
_BITRATE[(0, 1)] = _BITRATE[(2, 1)]
_SRATE = {3: [44100, 48000, 32000], 2: [22050, 24000, 16000],
          0: [11025, 12000, 8000]}


def mp3_frame_len(buf, p):
    """Length of the MPEG audio frame at p, or 0 if p is not a frame."""
    if p + 4 > len(buf):
        return 0
    if buf[p] != 0xFF or (buf[p + 1] & 0xE0) != 0xE0:
        return 0
    ver = (buf[p + 1] >> 3) & 3
    layer = (buf[p + 1] >> 1) & 3
    if ver == 1 or layer == 0:
        return 0
    bri = (buf[p + 2] >> 4) & 0xF
    sri = (buf[p + 2] >> 2) & 3
    pad = (buf[p + 2] >> 1) & 1
    if bri in (0, 15) or sri == 3:
        return 0
    tab = _BITRATE.get((ver, layer))
    if not tab:
        return 0
    br = tab[bri] * 1000
    sr = _SRATE[ver][sri]
    if not br or not sr:
        return 0
    if layer == 3:                                  # Layer I
        ln = (12 * br // sr + pad) * 4
    else:
        # Samples per frame is NOT the same rule for both layers, and
        # treating it as one made every MPEG-2/2.5 Layer II frame come out
        # half length - the walk then never links two frames, the chain
        # never reaches min_run, and such a file is reported as "nothing
        # validated" when its audio was perfectly readable.
        #   Layer II  : 1152 always
        #   Layer III : 1152 on MPEG-1, 576 on MPEG-2 and MPEG-2.5
        if layer == 2:                              # Layer II
            spf = 1152
        else:                                       # Layer III
            spf = 1152 if ver == 3 else 576
        ln = spf // 8 * br // sr + pad
    return ln if ln >= 24 else 0


def walk_mp3(buf, min_run=20):
    """Runs of consecutive valid MPEG audio frames."""
    n = len(buf)
    out = []
    i = 0
    while i < n - 4:
        ln = mp3_frame_len(buf, i)
        if not ln:
            i += 1
            continue
        p = i
        count = 0
        while True:
            ln = mp3_frame_len(buf, p)
            if not ln or p + ln > n:
                break
            p += ln
            count += 1
        if count >= min_run:
            out.append((i, p - i))
            i = p
        else:
            i += 1
    return out


# ------------------------------------------------------------------ RIFF wave

def wav_format(path):
    """(channels, sample_rate, bits, block_align, header_bytes) of a wav."""
    try:
        with open(C.long_path(path), "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return None
    if head[:4] != b"RIFF" or head[8:12] != b"WAVE":
        return None
    p = 12
    fmt = None
    while p + 8 <= len(head):
        cid = head[p:p + 4]
        csz = struct.unpack("<I", head[p + 4:p + 8])[0]
        if cid == b"fmt ":
            tag, ch, sr, _br, ba, bits = struct.unpack(
                "<HHIIHH", head[p + 8:p + 24])
            # Only plain PCM is usable as a donor here. wav_header() writes a
            # 16-byte fmt chunk, which is only valid for WAVE_FORMAT_PCM;
            # copying a WAVE_FORMAT_EXTENSIBLE tag (0xFFFE) into it produces
            # a header that declares an extension it does not contain, and
            # every output built from that donor is malformed.
            if tag != 1:
                return None
            fmt = (tag, ch, sr, ba, bits)
        elif cid == b"data":
            if fmt is None:
                return None
            return fmt + (p + 8,)
        p += 8 + csz + (csz & 1)
    return None


def wav_header(fmt, data_bytes):
    tag, ch, sr, ba, bits = fmt[:5]
    byte_rate = sr * ba
    return (b"RIFF" + struct.pack("<I", 36 + data_bytes) + b"WAVEfmt "
            + struct.pack("<IHHIIHH", 16, tag, ch, sr, byte_rate, ba, bits)
            + b"data" + struct.pack("<I", data_bytes))


# ---------------------------------------------------------------------- shared

def verify(path):
    p = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries",
         "format=duration:stream=codec_name,channels,sample_rate",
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


HANDLERS = {
    ".mpg": "mpegps", ".mpeg": "mpegps", ".vob": "mpegps",
    ".mp3": "mp3",
    ".wav": "wav",
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--only", default="")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--skip-done", action="store_true")
    ap.add_argument("--ext", default=".mpg,.mpeg,.mp3,.wav",
                    help="which extensions to take")
    ap.add_argument("--recovered",
                    default="./RECOVERED-LockBit")
    args = ap.parse_args()
    wanted_ext = set(e.strip().lower() for e in args.ext.split(",") if
                     e.strip())

    with open(os.path.join(HERE, "keys_v19.pickle"), "rb") as fh:
        blob = pickle.load(fh)
    have, root, ext = set(blob["keys"]), blob["root"], blob["ext"]
    with open(os.path.join(HERE, "footers.pickle"), "rb") as fh:
        recs = pickle.load(fh)["records"]
    C.assert_outside(args.out_dir, root)

    targets = []
    for r in recs:
        rel = r["relpath"]
        if rel in have:
            continue
        name = rel[:-len(ext)] if rel.endswith(ext) else rel
        e = os.path.splitext(name)[1].lower()
        if e not in wanted_ext or e not in HANDLERS:
            continue
        if args.only and args.only.lower() not in name.lower():
            continue
        body = r["size"] - C.TRAILER - r["info_len"]
        meta = BM.geometry_for(body)
        if meta is None or BM.clear_bytes(body, meta) == 0:
            continue
        if args.skip_done:
            safe_rel, _ = C.safe_relpath(name)
            done = os.path.join(os.path.abspath(args.out_dir), safe_rel)
            dp = C.long_path(done)
            if os.path.exists(dp) and os.path.getsize(dp) > 0:
                continue
        targets.append((r, name, body, meta, HANDLERS[e]))
    targets.sort(key=lambda t: -t[0]["size"])
    if args.limit:
        targets = targets[:args.limit]
    kinds = collections.Counter(t[4] for t in targets)
    print("%d locked files to salvage  %s\n" % (len(targets), dict(kinds)))

    # One wav donor, agreed on by the recovered files rather than picked.
    wav_fmt = None
    if any(t[4] == "wav" for t in targets):
        fmts = collections.Counter()
        offsets = collections.defaultdict(list)
        for dp, dn, fn in os.walk(args.recovered):
            for f in fn:
                if f.lower().endswith(".wav"):
                    got = wav_format(os.path.join(dp, f))
                    if got:
                        # The whole tuple, including the measured data
                        # offset: it is the best available estimate of where
                        # this family of files puts its first sample.
                        # Vote on the FORMAT only. Including the data
                        # offset in the key split one real majority into
                        # several entries and produced a "do NOT agree"
                        # warning about files that agree perfectly.
                        fmts[got[:5]] += 1
                        offsets[got[:5]].append(got[5])
        if fmts:
            wav_fmt, n = fmts.most_common(1)[0]
            # and the most common data offset among the files that voted
            off_list = offsets[wav_fmt]
            wav_fmt = wav_fmt + (collections.Counter(off_list).most_common(
                1)[0][0] if off_list else 44,)
            print("wav format from %d recovered files: %d distinct, using "
                  "tag %d, %d ch, %d Hz, %d bits (%d of %d agree)"
                  % (sum(fmts.values()), len(fmts), wav_fmt[0], wav_fmt[1],
                     wav_fmt[2], wav_fmt[4], n, sum(fmts.values())))
            if len(fmts) > 1:
                print("   !! the recovered wavs do NOT agree on a format; "
                      "every output gets the majority one and a file that "
                      "was recorded differently will play at the wrong "
                      "speed. Formats seen: %s"
                      % [f[:5] for f in list(fmts)[:5]])
        else:
            print("!! no recovered .wav to take a header from - wav files "
                  "will be skipped")
        print()

    tot = collections.Counter()
    for r, name, body, meta, kind in targets:
        src = C.long_path(os.path.join(root, r["relpath"]))
        spans = [(s, s + n) for s, n, enc in BM.spans(body, meta) if not enc]
        clear = BM.clear_bytes(body, meta)
        print("  [%s] %s" % (kind, name[-70:]))
        if kind == "wav" and wav_fmt is None:
            tot["wav_no_donor"] += 1
            continue
        try:
            fh = open(src, "rb")
        except OSError as exc:
            print("    !! %s" % exc)
            tot["unopenable"] += 1
            continue
        pieces = []
        kept = 0
        with fh:
            for lo, hi in spans:
                fh.seek(lo)
                buf = fh.read(hi - lo)
                if kind == "mpegps":
                    runs = walk_mpegps(buf)
                elif kind == "mp3":
                    runs = walk_mp3(buf)
                else:
                    # PCM: nothing to validate, but the span has to be cut to
                    # whole sample frames or every channel swaps.
                    ba = wav_fmt[3] or 1
                    # Where the original's samples began is unknowable - its
                    # RIFF header died in the first encrypted band. 44 is the
                    # minimum possible header and was hardcoded here, but a
                    # wav with a LIST/INFO chunk starts its data later, and
                    # being wrong by an odd number of bytes swaps the
                    # channels and shifts every sample. The donor comes from
                    # the same program, so its measured offset is a better
                    # estimate than a constant; still an estimate.
                    data_at = wav_fmt[5] if len(wav_fmt) > 5 else 44
                    off = lo - data_at
                    pad = (-off) % ba
                    if hi - lo > pad + ba:
                        runs = [(pad, (hi - lo - pad) // ba * ba)]
                    else:
                        runs = []
                for off, ln in runs:
                    pieces.append(bytes(buf[off:off + ln]))
                    kept += ln
                del buf
        if not kept:
            print("    -- nothing validated in %.1f MiB of plaintext"
                  % (clear / 2 ** 20))
            tot["nothing"] += 1
            continue
        print("    %.2f MiB of %.2f MiB plaintext kept (%.1f%%), %d runs"
              % (kept / 2 ** 20, clear / 2 ** 20, kept / clear * 100,
                 len(pieces)))
        tot["files"] += 1
        tot["kept"] += kept
        if not args.apply:
            continue
        safe, _ = C.safe_relpath(name)
        dst = os.path.join(os.path.abspath(args.out_dir), safe)
        # Through a .part file: an interruption mid-write used to leave a
        # partial, non-empty file at the final path, which --skip-done then
        # protected from ever being redone. See C.atomic_out.
        with C.atomic_out(dst) as out:
            if kind == "wav":
                out.write(wav_header(wav_fmt, kept))
            for pc in pieces:
                out.write(pc)
        tot["written"] += os.path.getsize(C.long_path(dst))
        if args.verify:
            info, errs = verify(dst)
            print("    verify: %s, %s Hz, %s ch, %ss, %d complaints"
                  % (info.get("codec_name", "?"),
                     info.get("sample_rate", "?"), info.get("channels", "?"),
                     (info.get("duration", "?") or "?")[:6], errs))
            if info.get("codec_name"):
                tot["plays"] += 1

    print("=" * 70)
    for k in ("files", "plays", "nothing", "wav_no_donor", "unopenable"):
        if tot[k]:
            print("%-16s %s" % (k, format(tot[k], ",")))
    if tot["kept"]:
        print("%-16s %.2f GiB" % ("media kept", tot["kept"] / 2 ** 30))
    if tot["written"]:
        print("%-16s %.2f GiB" % ("written", tot["written"] / 2 ** 30))
    return 0


if __name__ == "__main__":
    sys.exit(main())
