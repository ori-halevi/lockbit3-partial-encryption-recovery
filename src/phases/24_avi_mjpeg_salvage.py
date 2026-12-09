"""Phase 24 - MJPEG AVI salvage.

The locked .avi files are camera clips (Kodak 100_21xx.AVI and friends) whose
video is Motion JPEG: the RIFF 'movi' list holds one '00dc' chunk per frame,
and each chunk's payload is a COMPLETE JPEG - its own DQT, DHT, SOF0 and SOS.

That makes these the easiest targets left in the set, for two reasons the
other formats do not share:

  * no donor is needed. Every other salvage here transplants headers from a
    recovered file of the same family, and ranking donors is where most of
    the mistakes happened. An MJPEG frame carries its own tables.
  * each frame validates itself. A JPEG starts FF D8 FF, ends FF D9, and the
    '00dc' chunk header states its length - so a frame that survived intact
    can be told apart from one cut by a band, and a frame assembled out of
    ciphertext cannot pass. The band map is not even trusted here: it only
    says where to look.

Measured in the first 4 MiB of three files: 84, 83 and 83 chunks where a
'00dc' header is followed by FF D8 FF at a sane length, and zero where it is
not.

What is NOT recovered: the audio. These cameras write it as '01wb' PCM, but
the sample rate and channel count live in the 'strf' of the encrypted header,
and a PCM stream carries no frame header to recover them from - a wrong rate
is a silent pitch error rather than a loud failure, so the audio is counted
and reported but not written. The video fps has the same problem and is
handled differently: it is ASKED FOR (--fps), defaults to a camera-typical
value, and is stated in the output, because a wrong frame rate on a silent
clip is visible and harmless rather than invisible and wrong.

Usage:
  python -I -X utf8 24_avi_mjpeg_salvage.py <out_dir> [--apply] [--verify]
         [--only SUBSTR] [--limit N] [--skip-done] [--fps 20.0]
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

SOI = b"\xff\xd8\xff"
EOI = b"\xff\xd9"
# '00dc' is stream 0, compressed. '01dc' appears when the camera numbers the
# video stream second. '00db' is the uncompressed variant and is included
# because the payload test, not the four-character code, decides.
VIDEO_CC = (b"00dc", b"01dc", b"00db", b"02dc")
AUDIO_CC = (b"01wb", b"00wb", b"02wb")
MIN_FRAME = 1024
MAX_FRAME = 8 << 20


def jpeg_frame(payload):
    """The complete JPEG inside this chunk payload, or None.

    Checks the markers a decoder needs rather than just the magic bytes: a
    frame whose SOF or SOS fell inside an encrypted band starts correctly and
    then decodes to nothing, and that is the failure that would be counted as
    a success.

    The end-of-image marker is SEARCHED FOR and the frame cut there, not
    required to be the payload's last two bytes. Requiring that cost 85% of
    the frames: a RIFF chunk is padded to an even length and these cameras
    also leave a few bytes of slack after EOI, so 195 frames were kept out of
    a span measured to hold about 1,400.
    """
    if len(payload) < MIN_FRAME or not payload.startswith(SOI):
        return None
    # SOF0/SOF1/SOF2 (baseline/extended/progressive) and the scan itself
    if not any(m in payload[:4096] for m in
               (b"\xff\xc0", b"\xff\xc1", b"\xff\xc2")):
        return None
    sos = payload.find(b"\xff\xda")
    if sos < 0:
        return None
    end = payload.rfind(EOI)
    if end <= sos:
        return None
    return payload[:end + 2]


def sof_geometry(payload):
    """(width, height) from the frame's own SOF, or None."""
    i = 2
    n = len(payload)
    while i + 9 < n:
        if payload[i] != 0xFF:
            i += 1
            continue
        m = payload[i + 1]
        if m in (0xC0, 0xC1, 0xC2):
            h = struct.unpack(">H", payload[i + 5:i + 7])[0]
            w = struct.unpack(">H", payload[i + 7:i + 9])[0]
            return w, h
        if m in (0xD8, 0x01) or 0xD0 <= m <= 0xD7:
            i += 2
            continue
        if i + 4 > n:
            break
        seg = struct.unpack(">H", payload[i + 2:i + 4])[0]
        if seg < 2:
            break
        i += 2 + seg
    return None


def harvest(fh, spans):
    """Every intact MJPEG frame in the plaintext, in file order.

    Scans each span for the four-character codes and tests the payload. The
    chunk header gives the length, so there is no need to guess where a frame
    ends - and when the stated length runs past the span, the frame is simply
    dropped rather than truncated, because a JPEG missing its tail decodes to
    a half-grey image that still counts as a frame.
    """
    frames = []
    audio = 0
    geoms = collections.Counter()
    for lo, hi in spans:
        fh.seek(lo)
        buf = fh.read(hi - lo)
        for cc in VIDEO_CC + AUDIO_CC:
            i = 0
            while True:
                i = buf.find(cc, i)
                if i < 0:
                    break
                if i + 8 > len(buf):
                    break
                size = struct.unpack("<I", buf[i + 4:i + 8])[0]
                if cc in AUDIO_CC:
                    if 0 < size <= MAX_FRAME:
                        audio += size
                    i += 4
                    continue
                if not (MIN_FRAME <= size <= MAX_FRAME) \
                        or i + 8 + size > len(buf):
                    i += 4
                    continue
                frame = jpeg_frame(buf[i + 8:i + 8 + size])
                if frame is not None:
                    g = sof_geometry(frame)
                    if g:
                        geoms[g] += 1
                    frames.append((lo + i, frame))
                    i += 8 + size
                else:
                    i += 4
        del buf
    frames.sort(key=lambda f: f[0])
    return frames, audio, geoms


def verify(path):
    p = subprocess.run(
        ["ffprobe", "-v", "error", "-select_streams", "v:0",
         "-count_frames", "-show_entries",
         "stream=nb_read_frames,width,height", "-of", "default=nw=1",
         C.long_path(path)],
        capture_output=True, text=True, encoding="utf-8",
        errors="replace")
    info = {}
    for kv in (p.stdout or "").strip().splitlines():
        if "=" in kv:
            k, v = kv.split("=", 1)
            info[k] = v
    errs = len([ln for ln in (p.stderr or "").splitlines() if ln.strip()])
    return info, errs


def write_mjpeg(dst, frames, fps, scratch):
    """Concatenate the frames and let ffmpeg wrap them into a playable mp4.

    ffmpeg demuxes concatenated JPEGs with -f mjpeg, so the frames go to a
    raw file first and are copied, not re-encoded: these are the camera's own
    frames and re-encoding them would only lose.

    stderr goes to a FILE, never a pipe. An unread stderr pipe deadlocked an
    ffmpeg in phase 17 for 17 minutes at 0% CPU.
    """
    raw = os.path.join(scratch, "frames.mjpeg")
    with open(raw, "wb") as out:
        for _, payload in frames:
            out.write(payload)
    log = os.path.join(scratch, "ffmpeg.log")
    tmp = dst + ".part"
    with open(log, "wb") as errf:
        rc = subprocess.run(
            # -f mp4 is not optional: the output is written to a '.part' file
            # first so a crash cannot leave a half mp4 that --skip-done would
            # then protect forever, and ffmpeg chooses its muxer from the
            # extension - it answered "Unable to choose an output format for
            # ...mp4.part" and wrote nothing on all four files.
            ["ffmpeg", "-y", "-hide_banner", "-f", "mjpeg",
             "-framerate", "%.6f" % fps, "-i", raw,
             "-c", "copy", "-f", "mp4", C.long_path(tmp)],
            stdout=subprocess.DEVNULL, stderr=errf).returncode
    try:
        os.remove(raw)
    except OSError:
        pass
    if rc != 0 or not os.path.exists(C.long_path(tmp)):
        # Never leave a partial file behind: --skip-done would protect it
        # forever and the run would look complete.
        try:
            os.remove(C.long_path(tmp))
        except OSError:
            pass
        return 0, rc
    size = os.path.getsize(C.long_path(tmp))
    # ffmpeg exits 0 after writing a 577-byte file. That is how 5.11 GiB was
    # destroyed in phase 16. The mp4 carries the same JPEG payloads plus a
    # container, so a healthy result is AT LEAST what went in - half of it
    # accepts a run that died at the midpoint and still exited 0.
    want = sum(len(p) for _, p in frames)
    if size < 0.9 * want:
        try:
            os.remove(C.long_path(tmp))
        except OSError:
            pass
        return -size, rc
    os.replace(C.long_path(tmp), C.long_path(dst))
    return size, rc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--only", default="")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--skip-done", action="store_true")
    ap.add_argument("--fps", type=float, default=20.0,
                    help="frame rate for the output. The real one is in the "
                         "encrypted 'avih' and cannot be recovered; these "
                         "cameras shoot 20-30 fps. Stated in the output so "
                         "it is never mistaken for measured")
    ap.add_argument("--ext", default=".avi",
                    help="also try .asf or others; the payload test decides, "
                         "not the extension")
    ap.add_argument("--scratch", default="")
    args = ap.parse_args()

    wanted = {e.strip().lower() for e in args.ext.split(",") if e.strip()}
    with open(os.path.join(HERE, "keys_v19.pickle"), "rb") as fh:
        blob = pickle.load(fh)
    have, root, ext = set(blob["keys"]), blob["root"], blob["ext"]
    with open(os.path.join(HERE, "footers.pickle"), "rb") as fh:
        recs = pickle.load(fh)["records"]
    C.assert_outside(args.out_dir, root)
    scratch = args.scratch or os.path.join(
        os.path.abspath(args.out_dir), "_scratch")
    # --scratch takes its own path and bypassed the check above entirely; the
    # scratch tree holds multi-GiB raw MJPEG dumps, so it is the LAST thing
    # that should land on the evidence volume.
    C.assert_outside(scratch, root)
    os.makedirs(scratch, exist_ok=True)

    targets = []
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
        meta = BM.geometry_for(body)
        if meta is None or BM.clear_bytes(body, meta) == 0:
            continue
        if args.skip_done:
            safe_rel, _ = C.safe_relpath(
                os.path.splitext(name)[0] + ".mp4")
            dp = C.long_path(os.path.join(
                os.path.abspath(args.out_dir), safe_rel))
            if os.path.exists(dp) and os.path.getsize(dp) > 0:
                continue
        targets.append((r, name, body, meta))
    targets.sort(key=lambda t: -t[0]["size"])
    if args.limit:
        targets = targets[:args.limit]
    if not targets:
        print("no target matched")
        return 1
    print("%d locked file(s) to salvage, fps %.3f (stated, not measured)\n"
          % (len(targets), args.fps))

    tot = collections.Counter()
    for r, name, body, meta in targets:
        src = C.long_path(os.path.join(root, r["relpath"]))
        spans = [(s, s + n) for s, n, enc in BM.spans(body, meta) if not enc]
        print("  %s" % name[-72:])
        print("     %.2f GiB locked, %d plaintext spans, %.0f MiB clear"
              % (r["size"] / 2 ** 30, len(spans),
                 BM.clear_bytes(body, meta) / 2 ** 20))
        try:
            fh = open(src, "rb")
        except OSError as exc:
            print("     !! %s" % exc)
            tot["unopenable"] += 1
            continue
        with fh:
            frames, audio, geoms = harvest(fh, spans)
        if not frames:
            print("     -- no intact MJPEG frame; this is not an MJPEG file")
            tot["not_mjpeg"] += 1
            continue
        mb = sum(len(p) for _, p in frames) / 2 ** 20
        top = geoms.most_common(1)[0] if geoms else ((0, 0), 0)
        print("     %d intact frames, %.1f MiB, %dx%d in %d of them"
              % (len(frames), mb, top[0][0], top[0][1], top[1]))
        if len(geoms) > 1:
            print("     note: %d frame sizes present %s - keeping only the "
                  "majority, because -c copy fixes the track size from the "
                  "first frame and the rest would render wrong"
                  % (len(geoms), dict(list(geoms.items())[:4])))
            frames = [(off, pay) for off, pay in frames
                      if sof_geometry(pay) == top[0]]
            if not frames:
                print("     -- no frame left after the geometry filter")
                tot["not_mjpeg"] += 1
                continue
        if audio:
            print("     plus %.1f MiB of PCM audio, NOT written - its sample "
                  "rate is in the encrypted header" % (audio / 2 ** 20))
            tot["audio_seen"] += 1
        tot["frames"] += len(frames)
        tot["files"] += 1
        if not args.apply:
            continue
        safe_rel, _ = C.safe_relpath(os.path.splitext(name)[0] + ".mp4")
        dst = os.path.join(os.path.abspath(args.out_dir), safe_rel)
        os.makedirs(os.path.dirname(C.long_path(dst)), exist_ok=True)
        size, rc = write_mjpeg(dst, frames, args.fps, scratch)
        if size <= 0:
            print("     !! ffmpeg rc=%d, output %s - kept nothing"
                  % (rc, "too small" if size < 0 else "missing"))
            tot["write_failed"] += 1
            continue
        print("     wrote %.1f MiB" % (size / 2 ** 20))
        tot["written_mib"] += size / 2 ** 20
        if args.verify:
            info, errs = verify(dst)
            n = info.get("nb_read_frames", "?")
            print("     verify: %s frames, %sx%s, %d decoder complaints"
                  % (n, info.get("width", "?"), info.get("height", "?"),
                     errs))
            if n.isdigit() and int(n) > 0:
                tot["plays"] += 1
            else:
                tot["no_frames"] += 1

    print("\n" + "=" * 70)
    for k in ("files", "frames", "plays", "no_frames", "not_mjpeg",
              "audio_seen", "write_failed", "unopenable"):
        if tot[k]:
            print("%-16s %s" % (k, format(tot[k], ",")))
    if tot["written_mib"]:
        print("%-16s %.2f GiB" % ("written", tot["written_mib"] / 1024))
    return 0


if __name__ == "__main__":
    sys.exit(main())
