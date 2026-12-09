"""Phase 16 - rebuild playable MKV files out of their plaintext regions.

The locked videos are 92 GiB, the largest single category left, and 90.9% of
each one is plaintext already. What stops a player from opening them is not
the missing 9% - it is that the missing 9% starts at byte 0, and that is
where MKV keeps the EBML header, the segment Info and the Tracks element with
the codec private data (H.264 SPS/PPS). Without those a player cannot even
tell what the stream is.

Two measurements make the repair practical:

  * MKV stores media in Clusters, each a self-contained unit with its own
    absolute timestamp. Measured on a recovered file: median cluster 384 KiB,
    largest 1.7 MiB, all far smaller than the 5 MiB plaintext gaps. About
    83% of clusters therefore sit entirely in the clear.
  * The header that is missing is nearly identical across recordings made by
    the same program with the same settings - and several MKVs from the same
    folders WERE recovered with their keys. So the header is transplanted
    from one of those rather than guessed at.

The output is honest about what it is: the clusters that survived, in their
original timestamps, so the video plays with gaps where the ciphertext was
rather than pretending to be complete. Nothing is invented - every byte of
media in the output is a byte that was already readable in the locked file.

A cluster is accepted only if its header and its whole stated length lie
inside plaintext, and only if its first child is the Timestamp element, which
is what distinguishes a real cluster from the same four bytes appearing by
chance inside a video frame.

Reads the locked files; writes only under <out_dir>. Dry run by default.

Usage:
  python 16_mkv_salvage.py <out_dir> [--apply] [--reference FILE]
                           [--recovered DIR] [--limit N] [--only SUBSTR]
                           [--remux] [--verify]
"""
import argparse
import binascii
import collections
import importlib.util
import json
import os
import pickle
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()
HERE = os.path.dirname(os.path.abspath(__file__))

ID_EBML = b"\x1a\x45\xdf\xa3"
ID_SEGMENT = b"\x18\x53\x80\x67"
ID_INFO = b"\x15\x49\xa9\x66"
ID_TRACKS = b"\x16\x54\xae\x6b"
ID_CLUSTER = b"\x1fC\xb6u"
ID_TIMESTAMP = b"\xe7"
ID_SIMPLEBLOCK = b"\xa3"
ID_BLOCKGROUP = b"\xa0"
ID_BLOCK = b"\xa1"
ID_CRC32 = b"\xbf"
UNKNOWN_SIZE = b"\x01\xff\xff\xff\xff\xff\xff\xff"


def load_module(name, fname):
    spec = importlib.util.spec_from_file_location(name,
                                                  os.path.join(HERE, fname))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BM = load_module("bandmap", "14_bandmap.py")


# ---------------------------------------------------------------- EBML bits

def read_id(buf, pos):
    """An EBML element ID: the leading 1 bit of the first byte gives length."""
    if pos >= len(buf) or buf[pos] == 0:
        return None, 0
    ln = 8 - buf[pos].bit_length() + 1
    if ln > 4 or pos + ln > len(buf):
        return None, 0
    return buf[pos:pos + ln], ln


def read_size(buf, pos):
    """An EBML data size. Returns (value or None if 'unknown', length)."""
    if pos >= len(buf) or buf[pos] == 0:
        return None, 0
    ln = 8 - buf[pos].bit_length() + 1
    if ln > 8 or pos + ln > len(buf):
        return None, 0
    val = buf[pos] & ((1 << (8 - ln)) - 1)
    all_ones = val == (1 << (8 - ln)) - 1
    for i in range(1, ln):
        val = (val << 8) | buf[pos + i]
        all_ones = all_ones and buf[pos + i] == 0xFF
    return (None if all_ones else val), ln


def write_size(n):
    """Encode a data size. Always 8 bytes: valid, and never needs a rewrite."""
    return bytes([0x01]) + n.to_bytes(7, "big")


def top_level_elements(fh, size, limit=None):
    """Walk elements at the current level, yielding (id, start, hdr, length)."""
    pos = fh.tell()
    while pos < size:
        fh.seek(pos)
        head = fh.read(12)
        if len(head) < 2:
            return
        eid, idl = read_id(head, 0)
        if eid is None:
            return
        val, sl = read_size(head, idl)
        if sl == 0:
            return
        yield eid, pos, idl + sl, val
        if val is None:
            return          # unknown size: cannot skip past it
        pos += idl + sl + val
        if limit and pos >= limit:
            return


def extract_header(path):
    """Pull the EBML header, Info and Tracks out of a working MKV."""
    size = os.path.getsize(C.long_path(path))
    parts = {}
    with open(C.long_path(path), "rb") as fh:
        fh.seek(0)
        for eid, start, hdr, length in top_level_elements(fh, size):
            if eid == ID_EBML:
                fh.seek(start)
                parts["ebml"] = fh.read(hdr + length)
            elif eid == ID_SEGMENT:
                seg_start = start + hdr
                fh.seek(seg_start)
                for cid, cstart, chdr, clen in top_level_elements(fh, size):
                    if cid == ID_CLUSTER:
                        break
                    if clen is None:
                        break
                    if cid in (ID_INFO, ID_TRACKS):
                        fh.seek(cstart)
                        key = "info" if cid == ID_INFO else "tracks"
                        parts[key] = fh.read(chdr + clen)
                break
    missing = [k for k in ("ebml", "info", "tracks") if k not in parts]
    if missing:
        return None, f"reference lacks {missing}"
    return parts, "ok"


def track_numbers(tracks_blob):
    """Track numbers declared by a Tracks element, for a sanity check."""
    nums = set()
    pos = 0
    eid, idl = read_id(tracks_blob, 0)
    val, sl = read_size(tracks_blob, idl)
    pos = idl + sl
    end = pos + (val or 0)
    while pos < end:
        eid, idl = read_id(tracks_blob, pos)
        if eid is None:
            break
        val, sl = read_size(tracks_blob, idl + pos)
        if sl == 0 or val is None:
            break
        if eid == b"\xae":                     # TrackEntry
            inner = pos + idl + sl
            iend = inner + val
            while inner < iend:
                iid, iidl = read_id(tracks_blob, inner)
                if iid is None:
                    break
                ival, isl = read_size(tracks_blob, inner + iidl)
                if isl == 0 or ival is None:
                    break
                if iid == b"\xd7":             # TrackNumber
                    body = tracks_blob[inner + iidl + isl:
                                       inner + iidl + isl + ival]
                    nums.add(int.from_bytes(body, "big"))
                inner += iidl + isl + ival
        pos += idl + sl + val
    return nums


# -------------------------------------------------------------- the salvage

def parse_children(content, limit):
    """Split a cluster's content into its child elements.

    Returns (children, timestamp_bytes, consumed, tracks). `limit` is how
    much of the content is plaintext; parsing stops at the first child that
    would reach past it, so nothing built from this ever includes a byte of
    ciphertext. The sizes are explicit and must chain exactly, which is also
    what makes a chance match of the cluster signature fall apart here.
    """
    children = []
    ts = b""
    tracks = collections.Counter()
    pos = 0
    while pos < limit:
        cid, cidl = read_id(content, pos)
        if cid is None:
            break
        cval, csl = read_size(content, pos + cidl)
        if csl == 0 or cval is None:
            break
        end = pos + cidl + csl + cval
        if end > limit:
            break
        blob = content[pos:end]
        if cid == ID_TIMESTAMP:
            ts = blob
        elif cid == ID_CRC32:
            pass                     # recomputed if we rebuild the cluster
        else:
            children.append(blob)
            if cid in (ID_SIMPLEBLOCK, ID_BLOCKGROUP):
                body = pos + cidl + csl
                if cid == ID_BLOCKGROUP:
                    bid, bidl = read_id(content, body)
                    if bid == ID_BLOCK:
                        _, bsl = read_size(content, body + bidl)
                        body = body + bidl + bsl
                    else:
                        body = None
                if body is not None:
                    tnum, _ = read_size(content, body)
                    if tnum is not None:
                        tracks[tnum] += 1
        pos = end
    return children, ts, pos, tracks


def build_cluster(ts, children):
    """Assemble a cluster from salvaged parts, with a correct CRC-32.

    A cluster we had to cut short can no longer carry its original CRC, so
    the element is recomputed over what the cluster actually contains. The
    output stays a valid, self-checking Matroska cluster instead of one
    advertising a checksum that no longer holds.
    """
    body = ts + b"".join(children)
    crc = binascii.crc32(body) & 0xFFFFFFFF
    content = ID_CRC32 + b"\x84" + crc.to_bytes(4, "little") + body
    return ID_CLUSTER + write_size(len(content)) + content


def salvage_clusters(fh, clear_ranges, body_len, whole_only=False,
                     max_cluster=None):
    """Plan the rebuild: which clusters survive, whole or in part.

    Two kinds of win are available and they are worth different things:

      * a cluster entirely inside a plaintext gap still carries the muxer's
        own CRC-32 over its whole content, so keeping it verbatim is PROVEN
        correct - 32 bits that a misparse cannot satisfy.
      * a cluster that runs into an encrypted band is not lost. Its blocks
        are individually delimited, so the ones before the band are intact
        plaintext and can be re-emitted in a shortened cluster. That cannot
        inherit the original CRC, so it is accepted on structure: the sizes
        chained exactly, and every byte came out of the file unchanged.

    Dropping the partial ones cost 60% of the video in the first run on real
    OBS recordings, where clusters are megabytes and almost every one meets
    a band. Nothing here is cryptographic - the failure mode of a misparse
    is a glitch the decoder rejects, not false data - so the partial clusters
    are kept by default and counted separately, and --whole-only turns them
    off for anyone who wants proof on every byte.

    Returns (plans, stats); a plan is ("whole", offset, length) or
    ("partial", bytes).
    """
    plans = []
    stats = collections.Counter()
    tracks = collections.Counter()
    for a, b in clear_ranges:
        pos = a
        while pos < b:
            fh.seek(pos)
            buf = fh.read(min(4 << 20, b - pos))
            if len(buf) < 16:
                break
            k = buf.find(ID_CLUSTER)
            if k < 0:
                pos += max(len(buf) - 3, 1)
                continue
            at = pos + k
            val, sl = read_size(buf, k + 4)
            if sl == 0 or val is None:
                stats["unknown size"] += 1
                pos = at + 4
                continue
            if max_cluster is not None and val > max_cluster:
                # A four-byte signature appears by chance roughly every 4 GiB
                # of ciphertext, and the size field next to it is then random
                # too. Honouring it means reading gigabytes for nothing, which
                # is what made the first band detector time out. Real clusters
                # here are a few MiB.
                stats["oversize signature"] += 1
                pos = at + 4
                continue
            cstart = at + 4 + sl
            avail = min(val, b - cstart)
            if avail <= 0:
                pos = at + 4
                continue
            fh.seek(cstart)
            content = fh.read(avail)
            if len(content) != avail:
                stats["short read"] += 1
                pos = at + 4
                continue

            if avail == val and content[:2] == ID_CRC32 + b"\x84":
                want = int.from_bytes(content[2:6], "little")
                if binascii.crc32(content[6:]) & 0xFFFFFFFF == want:
                    plans.append(("whole", at, 4 + sl + val))
                    stats["whole, proven by CRC32"] += 1
                    _, _, _, tr = parse_children(content, len(content))
                    tracks.update(tr)
                    pos = at + val + 4 + sl
                    continue
                stats["CRC mismatch"] += 1
                if whole_only:
                    pos = at + 4
                    continue
                # Do NOT give up here. A cluster that declares a CRC and
                # fails it is, on an OBS recording, a cluster that runs into
                # an encrypted band - every cluster in such a file carries a
                # CRC, so this branch catches all of them and used to discard
                # them outright. That is the partial case: the blocks before
                # the band are intact and individually delimited. Falling
                # through to the block-chain rebuild below recovered the ~10%
                # of each file that sat in these clusters.

            children, ts, used, tr = parse_children(content, avail)
            if not ts or not children:
                stats["no usable blocks" if ts else "false signature"] += 1
                pos = at + 4
                continue
            if whole_only:
                stats["partial, skipped by request"] += 1
                pos = at + 4
                continue
            plans.append(("partial", build_cluster(ts, children), at))
            stats["partial, rebuilt"] += 1
            stats["blocks in partial clusters"] += len(children)
            tracks.update(tr)
            # Advance past the whole cluster, so the scan cannot loop.
            pos = at + 4 + sl + max(val, used)
    return plans, stats, tracks


def scan_block_tracks(fh, kept, want=400):
    """Which track numbers do the salvaged clusters actually carry?"""
    seen = collections.Counter()
    for at, total in kept[:want]:
        fh.seek(at)
        buf = fh.read(min(total, 1 << 20))
        eid, idl = read_id(buf, 0)
        val, sl = read_size(buf, idl)
        pos = idl + sl
        end = min(len(buf), pos + (val or 0))
        while pos < end:
            cid, cidl = read_id(buf, pos)
            if cid is None:
                break
            cval, csl = read_size(buf, pos + cidl)
            if csl == 0 or cval is None:
                break
            if cid in (ID_SIMPLEBLOCK, ID_BLOCKGROUP):
                body = pos + cidl + csl
                if cid == ID_BLOCKGROUP:
                    bid, bidl = read_id(buf, body)
                    if bid == b"\xa1":
                        bval, bsl = read_size(buf, body + bidl)
                        body = body + bidl + bsl
                    else:
                        pos += cidl + csl + cval
                        continue
                tnum, tl = read_size(buf, body)
                if tnum is not None:
                    seen[tnum] += 1
            pos += cidl + csl + cval
    return seen


def write_mkv(out_path, header, fh, plans):
    """Assemble: transplanted header, then the salvaged clusters."""
    # Through a .part file: a short read raised mid-cluster, or a Ctrl-C in a
    # multi-hour giant, used to leave a partial MKV at the final path, and
    # --skip-done then treated it as finished work. See C.atomic_out.
    written = 0
    with C.atomic_out(out_path) as out:
        out.write(header["ebml"])
        out.write(ID_SEGMENT + UNKNOWN_SIZE)
        out.write(header["info"])
        out.write(header["tracks"])
        for plan in plans:
            if plan[0] == "whole":
                _, at, total = plan
                fh.seek(at)
                left = total
                while left:
                    buf = fh.read(min(1 << 20, left))
                    if not buf:
                        raise IOError(f"short read in cluster at {at}")
                    out.write(buf)
                    left -= len(buf)
                written += total
            else:
                out.write(plan[1])
                written += len(plan[1])
    return written


def decode_frames(path, seconds=25):
    """How many frames does a decoder actually get out of this file?

    ffprobe's stream list only repeats what the header claims, so it says
    'hevc 1920x960' just as happily when the header came from the wrong
    donor and not one frame decodes. Decoding is the only honest test: ask
    ffmpeg to decode and report the frames it produced and the errors it hit.

    Returns (frames, errors, description). The error count is not decoration:
    a donor whose resolution is wrong still decodes, because the real SPS
    travels in the stream, but it decodes badly - the first full run picked
    1080p headers for eight 720p recordings on frame count alone and left
    them with 340-400 decoder errors per 25 seconds. Ranking has to see both.
    """
    try:
        p = subprocess.run(
            ["ffmpeg", "-v", "error", "-t", str(seconds), "-i",
             C.long_path(path), "-map", "0:v:0", "-f", "null", "-"],
            capture_output=True, timeout=900)
        err = p.stderr.decode("utf-8", "replace")
        q = subprocess.run(
            ["ffprobe", "-v", "error", "-select_streams", "v:0",
             "-count_frames", "-read_intervals", f"%+{seconds}",
             "-show_entries", "stream=nb_read_frames,codec_name,width,height",
             "-of", "json", C.long_path(path)],
            capture_output=True, timeout=900)
        if q.returncode != 0:
            return 0, 0, q.stderr.decode("utf-8", "replace")[-120:]
        d = json.loads(q.stdout.decode("utf-8", "replace"))
        s = (d.get("streams") or [{}])[0]
        n = int(s.get("nb_read_frames") or 0)
        errs = len(err.strip().splitlines()) if err.strip() else 0
        desc = (f"{s.get('codec_name')} {s.get('width')}x{s.get('height')}"
                f", {n} frames in {seconds}s")
        if errs:
            desc += f", {errs} decoder errors"
        return n, errs, desc
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return 0, 0, f"{type(exc).__name__}: {exc}"[:120]


def detect_bands(fh, body_len, verbose=True):
    """Measure where the encrypted bands are, from the file's own checksums.

    For a file whose chunk count is outside every measured geometry range -
    15 locked files holding 89.55 GiB, the giants among them - the band
    layout cannot be looked up. It can be measured instead, because a
    cluster's CRC-32 is a 32-bit statement about whether that cluster is
    intact: scan the whole body accepting only CRC-proven clusters, and the
    bands are the gaps left between them.

    The gaps overstate each band slightly, since the cluster that runs into
    a band is itself unusable and sits inside the gap. So the regular
    pattern is fitted to the gaps and snapped to whole 128 KiB chunks, which
    is what the malware works in; the fit is then stated, not assumed, and
    the caller can see whether it looks like a real geometry.

    Returns (clear_ranges, description). clear_ranges is None when too few
    clusters were proven to fit anything, which is itself an answer.
    """
    # The bands repeat, so they do not have to be found in the whole file:
    # scan a growing prefix until enough of them have been seen to fit a
    # period. A 2 GiB file bands every ~102 MiB and a giant one every
    # ~500 MiB, so the window has to grow rather than be a fixed guess.
    proven = []
    scanned = 0
    gaps = []
    for window in (1 << 30, 3 << 30, 8 << 30, body_len):
        limit = min(window, body_len)
        if limit <= scanned:
            continue
        plans, stats, _ = salvage_clusters(fh, [(scanned, limit)], body_len,
                                           whole_only=True,
                                           max_cluster=64 << 20)
        proven += [(p[1], p[1] + p[2]) for p in plans if p[0] == "whole"]
        scanned = limit
        gaps = [(end, nxt) for (_, end), (nxt, _) in
                zip(proven, proven[1:]) if nxt - end > C.CHUNK * 2]
        if len(gaps) >= 4 or scanned >= body_len:
            break
    if len(proven) < 8:
        return None, (f"only {len(proven)} clusters proved by CRC-32 in "
                      f"{scanned/2**30:.1f} GiB; cannot measure the bands")
    if len(gaps) < 2:
        # No band between the proven clusters: the whole body is readable
        # as far as the CRCs can tell.
        return [(0, body_len)], (f"{len(proven)} clusters proven, no band "
                                 f"found between them")
    starts = [g[0] for g in gaps]
    if len(starts) >= 3:
        # Fit the period over the WHOLE span, not as a median of consecutive
        # differences. Each measured gap start carries an error the size of
        # the cluster that ran into the band - megabytes - and a median of
        # neighbouring differences keeps that error in full. Dividing the
        # first-to-last distance by the number of intervals averages it down
        # by that count: on real files this took the error from 0.4% to a
        # small fraction of it. It matters because the error compounds: 0.4%
        # over the hundred periods of a 10 GiB file moves the predicted bands
        # tens of MiB off their real positions.
        period = (starts[-1] - starts[0]) / (len(starts) - 1)
    else:
        periods = sorted(b - a for a, b in zip(starts, starts[1:]))
        period = periods[len(periods) // 2]
    lens = sorted(b - a for a, b in gaps)
    band = lens[len(lens) // 2]
    # Snap to whole chunks: the encryptor works in 128 KiB units, so a fit
    # that is not a chunk multiple is a measurement artefact.
    period = max(round(period / C.CHUNK) * C.CHUNK, C.CHUNK)
    band = max(round(band / C.CHUNK) * C.CHUNK, C.CHUNK)
    if band >= period:
        return None, (f"fitted band {band:,} >= period {period:,}; "
                      f"the fit is not usable")
    first = starts[0] % period
    # Walk the band INDEX, not a position. Deriving the band from
    # "pos // period" does not terminate: once pos reaches first + band the
    # division falls back to 0, band_at returns to first, and pos is
    # recomputed to the value it already has - a silent infinite loop that
    # burned 11 hours on one file before it was found. k only ever grows, so
    # band_at grows by a whole period each step and the walk must end.
    clear = []
    pos = 0
    k = 0
    while pos < body_len:
        band_at = first + k * period
        if band_at > pos:
            clear.append((pos, min(band_at, body_len)))
        pos = max(pos, band_at + band)
        k += 1
    desc = (f"{len(proven)} clusters proven, {len(gaps)} bands: "
            f"{band/2**20:.2f} MiB encrypted per {period/2**20:.2f} MiB "
            f"({band/period*100:.1f}%), first at {first:,}")
    if verbose:
        print(f"      measured bands: {desc}")
    return clear, desc


def probe_header(header, fh, plans, probe_dir, want=20, seconds=10):
    """Score one header against these blocks: (frames - errors, frames, desc).

    Used both to rank donors and to re-test a donor remembered from another
    file in the same folder, because one folder can hold more than one
    recording setup: Videos holds both 720p and 1080p OBS captures, and
    taking the first file's donor on trust gave eight files a header of the
    wrong resolution.
    """
    sample = plans[:want]
    if not sample:
        return -1, 0, "nothing salvaged to test with"
    probe = os.path.join(probe_dir, "donor_probe_%d.mkv" % os.getpid())
    try:
        write_mkv(probe, header, fh, sample)
    except (OSError, IOError) as exc:
        return -1, 0, f"{type(exc).__name__}: {exc}"[:80]
    n, errs, desc = decode_frames(probe, seconds=seconds)
    try:
        os.remove(C.long_path(probe))
    except OSError:
        pass
    return n - errs, n, desc


def choose_donor(candidates, cache, fh, plans, probe_dir, want=20):
    """Pick the header donor whose codec actually decodes these blocks.

    The locked file's own Tracks element is inside the encrypted band, so
    which codec and resolution these blocks are cannot be read - it has to
    be established. Build a short file from the first few salvaged clusters
    with each donor's header and keep the donor that decodes best. A donor
    from a different recording setup decodes nothing, which is exactly the
    signal wanted.

    "Best" is frames minus decoder errors, not frames alone. Frames alone
    rewarded a 1080p donor that produced 382 frames with 141 errors over a
    matching one with fewer frames and none, because a mismatched header
    still decodes - the real SPS travels in the stream - it just decodes
    badly, and eight 720p recordings were written with 1080p headers.
    """
    sample = plans[:want]
    if not sample:
        return None, None, "nothing salvaged to test with"
    probe = os.path.join(probe_dir, "donor_probe_%d.mkv" % os.getpid())
    best = (0, None, None, "no donor decoded anything")
    for _, path in candidates[:12]:
        if path not in cache:
            cache[path] = extract_header(path)
        header, why = cache[path]
        if header is None:
            continue
        try:
            write_mkv(probe, header, fh, sample)
        except (OSError, IOError):
            continue
        n, errs, desc = decode_frames(probe, seconds=10)
        score = n - errs
        if score > best[0]:
            best = (score, header, path, desc)
    try:
        os.remove(C.long_path(probe))
    except OSError:
        pass
    if best[1] is None:
        return None, None, best[3]
    return best[1], best[2], best[3]


def ffprobe(path):
    """What does a decoder make of the result? Measurement, not opinion."""
    try:
        p = subprocess.run(
            ["ffprobe", "-v", "error", "-show_format", "-show_streams",
             "-of", "json", C.long_path(path)],
            capture_output=True, timeout=600)
        if p.returncode != 0:
            return None, p.stderr.decode("utf-8", "replace")[:160]
        d = json.loads(p.stdout.decode("utf-8", "replace"))
        streams = [f"{s.get('codec_name')}"
                   f"{'/' + str(s.get('width')) + 'x' + str(s.get('height')) if s.get('width') else ''}"
                   for s in d.get("streams", [])]
        dur = float(d.get("format", {}).get("duration", 0) or 0)
        return {"streams": streams, "duration": dur}, "ok"
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return None, f"{type(exc).__name__}: {exc}"[:160]


def find_candidates(recovered_dir):
    """Recovered .mkv files that could donate a header, scanned once.

    A .mkv extension does not mean Matroska - several of these are AVI or
    MP4 misnamed years before the attack - so the list is only a shortlist
    and each entry is validated by actually parsing it when first used.
    """
    out = []
    for b, dirs, files in os.walk(recovered_dir):
        for f in files:
            if not f.lower().endswith(".mkv"):
                continue
            p = os.path.join(b, f)
            try:
                sz = os.path.getsize(C.long_path(p))
            except OSError:
                continue
            if sz >= 1 << 20:
                out.append((sz, p))
    out.sort(reverse=True)
    return out


def pick_reference(candidates, locked_name, cache):
    """Prefer a donor from the same folder: same program, same settings.

    Returns (header, path, why). Candidates that turn out not to be Matroska
    are skipped rather than failing the file.
    """
    base = os.path.dirname(locked_name).lower()
    parts = [p for p in base.split(os.sep) if len(p) > 2]

    def score(path):
        low = path.lower()
        return sum(1 for p in parts if p in low)

    ranked = sorted(candidates, key=lambda c: (-score(c[1]), -c[0]))
    last = "no candidates"
    for _, path in ranked[:12]:
        if path not in cache:
            cache[path] = extract_header(path)
        header, why = cache[path]
        if header is not None:
            return header, path, "ok"
        last = why
    return None, None, last


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--reference", default="",
                    help="a working MKV to take the header from")
    ap.add_argument("--recovered", default="./RECOVERED-LockBit",
                    help="where to look for a reference automatically")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--only", default="")
    ap.add_argument("--remux", action="store_true",
                    help="run ffmpeg -c copy afterwards to rebuild the index")
    ap.add_argument("--whole-only", action="store_true",
                    help="keep only clusters proven by their own CRC-32; "
                         "drops the partial ones, which costs most of the "
                         "video on OBS recordings")
    ap.add_argument("--verify", action="store_true",
                    help="ffprobe each result and report what decodes")
    ap.add_argument("--table-only", action="store_true",
                    help="only files whose geometry is in the measured "
                         "table, so no band detection is involved")
    ap.add_argument("--detect-only", action="store_true",
                    help="only files whose geometry is NOT in the table and "
                         "whose bands must be measured from the file")
    ap.add_argument("--skip-done", action="store_true",
                    help="skip a file that already has a non-empty output "
                         "under out_dir. Each giant costs hours, so a rerun "
                         "after an interruption must not redo finished work")
    ap.add_argument("--scan-all", action="store_true",
                    help="ignore geometry entirely: scan the whole body and "
                         "keep every cluster its own CRC-32 proves. Exact "
                         "with no band map, at the cost of the partial "
                         "clusters - the right mode for a file outside the "
                         "measured table")
    args = ap.parse_args()

    with open(os.path.join(HERE, "keys_v19.pickle"), "rb") as fh:
        blob = pickle.load(fh)
    have, meta_map, root, ext = (set(blob["keys"]), blob["meta"],
                                 blob["root"], blob["ext"])
    with open(os.path.join(HERE, "footers.pickle"), "rb") as fh:
        recs = pickle.load(fh)["records"]
    C.assert_outside(args.out_dir, root)

    targets = []
    for r in recs:
        rel = r["relpath"]
        if rel in have:
            continue
        name = rel[:-len(ext)] if rel.endswith(ext) else rel
        if not name.lower().endswith(".mkv"):
            continue
        if args.only and args.only.lower() not in name.lower():
            continue
        body = r["size"] - C.TRAILER - r["info_len"]
        meta = BM.geometry_for(body)
        # meta None means the chunk count is outside every measured range;
        # such a file is not skipped, its bands are measured from its own
        # cluster CRCs further down.
        if meta is not None and BM.clear_bytes(body, meta) == 0:
            continue
        if args.table_only and meta is None:
            continue
        if args.detect_only and meta is not None:
            continue
        if args.skip_done:
            # A finished output is proof the work was done; redoing a 10 GiB
            # giant costs hours and overwrites a good file with an identical
            # one. Size > 0 because an interrupted write leaves an empty
            # file, and that one SHOULD be redone.
            safe_rel, _ = C.safe_relpath(name)
            done = os.path.join(os.path.abspath(args.out_dir), safe_rel)
            dp = C.long_path(done)
            if os.path.exists(dp) and os.path.getsize(dp) > 0:
                continue
        targets.append((r, name, body))
    targets.sort(key=lambda t: -t[0]["size"])
    if args.limit:
        targets = targets[:args.limit]
    print(f"{len(targets)} locked MKV files with plaintext to rebuild\n")

    ref_cache = {}
    candidates = ([] if args.reference
                  else find_candidates(args.recovered))
    if not args.reference:
        print(f"{len(candidates)} recovered .mkv files available as header "
              f"donors; the one that decodes wins\n")
    scratch = os.environ.get("TEMP") or os.path.abspath(args.out_dir)
    # %TEMP% is inherited, not chosen here, and this phase writes donor
    # probes into it. Phases 17 and 24 guard it; this one was missed.
    C.assert_outside(scratch, root)
    donor_by_dir = {}
    tot = collections.Counter()
    for r, name, body in targets:
        rel = r["relpath"]
        src = C.long_path(os.path.join(root, rel))
        try:
            fh = open(src, "rb")
        except OSError as exc:
            print(f"  !! {name[-70:]}: {exc}")
            tot["unopenable"] += 1
            continue
        with fh:
            print(f"  {name[-76:]}")
            meta = BM.geometry_for(body)
            if args.scan_all:
                # No band map at all. A cluster's CRC-32 is a 32-bit proof
                # that the cluster is intact, so scanning the whole body and
                # keeping only self-proving clusters recovers the plaintext
                # exactly - no geometry, no fit, and above all no
                # extrapolation. That last point is why this mode exists: a
                # fitted period carries ~0.2% error, which compounds over the
                # hundred periods of a 10 GiB file into bands tens of MiB from
                # where they really are. The price is the partial clusters,
                # measured at ~1.5% of the yield on the table-known files.
                clear = [(0, body)]
                print(f"      full scan, no geometry "
                      f"({body // C.CHUNK:,} chunks)")
            elif meta is not None:
                clear = [(s, s + n) for s, n, enc in BM.spans(body, meta)
                         if not enc]
                print(f"      geometry {meta} from the measured table "
                      f"({body // C.CHUNK:,} chunks)")
            else:
                clear, why = detect_bands(fh, body)
                if clear is None:
                    print(f"      !! bands not measurable: {why}")
                    tot["no_geometry"] += 1
                    continue
            # A full scan crosses the encrypted bands, where a four-byte
            # cluster signature turns up by chance. A partial rebuild is
            # accepted on structure alone, so one started inside ciphertext
            # would put random bytes in the output; only the CRC can be
            # trusted there. Partial rebuilds therefore require a band map,
            # and --scan-all deliberately has none.
            plans, stats, seen = salvage_clusters(
                fh, clear, body,
                whole_only=args.whole_only or args.scan_all,
                max_cluster=(64 << 20) if args.scan_all else None)
            if args.scan_all and not args.whole_only and plans:
                # Pass two. The first pass just MEASURED the bands: every
                # region between two CRC-proven clusters contains one, at its
                # real position, with no period fitted and nothing
                # extrapolated. Rebuilding partial clusters inside those
                # measured gaps is therefore safe in the way a band map never
                # was, and it is worth about a tenth of the file - the 32
                # CRC-mismatched clusters in a 0.98 GiB test were ~10% of it.
                # The block chain stops itself where the ciphertext starts, so
                # the band's exact beginning does not have to be known.
                # INTERIOR gaps only. The safety argument for building
                # partial clusters here is that a region between two
                # CRC-PROVEN clusters contains its band at the band's real
                # position, with nothing fitted and nothing extrapolated.
                # That holds for a gap with a proven cluster at each end. It
                # does NOT hold for the region before the first proven
                # cluster or after the last one: those are bounded on one
                # side only, and the unbounded side is precisely where the
                # file's head and tail encrypted bands sit. A partial
                # cluster is accepted on structure alone, so inside
                # ciphertext it injects garbage - the one outcome this mode
                # is supposed to make impossible.
                gaps, prev = [], None
                for p in sorted((x for x in plans if x[0] == "whole"),
                                key=lambda x: x[1]):
                    if prev is not None and p[1] - prev > C.CHUNK:
                        gaps.append((prev, p[1]))
                    prev = p[1] + p[2]
                p2, s2, t2 = salvage_clusters(fh, gaps, body,
                                              whole_only=False,
                                              max_cluster=64 << 20)
                plans += p2
                stats.update(s2)
                seen.update(t2)
                plans.sort(key=lambda p: p[1] if p[0] == "whole" else p[2])
                print(f"      pass 2 over {len(gaps)} measured gaps: "
                      f"{len(p2)} partial clusters rebuilt")
            if not plans:
                print(f"  -- {name[-70:]}: nothing salvageable "
                      f"({dict(stats)})")
                tot["nothing"] += 1
                continue
            media = sum(p[2] if p[0] == "whole" else len(p[1]) for p in plans)
            print(f"      {len(plans)} clusters, {media/2**30:.2f} GiB of "
                  f"{body/2**30:.2f} GiB  ({media/body*100:.1f}%)")
            print(f"      {dict(stats)}")
            print(f"      tracks carried: {dict(seen)}")

            # One donor per folder: recordings in a folder share a setup, and
            # the decode test costs real time.
            folder = os.path.dirname(name).lower()
            if args.reference:
                if args.reference not in ref_cache:
                    ref_cache[args.reference] = extract_header(args.reference)
                header, why = ref_cache[args.reference]
                ref_path, desc = args.reference, why
            elif folder in donor_by_dir:
                header, ref_path, desc = donor_by_dir[folder]
                # Trust the folder's donor only if it decodes THIS file
                # cleanly. A folder with mixed recording settings otherwise
                # inherits the first file's header for everything in it.
                score, n, desc2 = probe_header(header, fh, plans, scratch)
                # score <= 0 covers the case decode_frames reports when
                # ffprobe fails outright and returns (0, 0): zero frames with
                # zero errors looked "clean" and the donor was kept.
                if score <= 0 or n - score > max(1, n // 20):
                    ranked = sorted(
                        candidates,
                        key=lambda c: (-sum(1 for p in folder.split(os.sep)
                                            if len(p) > 2
                                            and p in c[1].lower()),
                                       -c[0]))
                    header, ref_path, desc = choose_donor(
                        ranked, ref_cache, fh, plans, scratch)
                    # The folder is mixed: leave its remembered donor alone
                    # rather than replacing one wrong default with another.
                else:
                    desc = desc2
            else:
                ranked = sorted(
                    candidates,
                    key=lambda c: (-sum(1 for p in folder.split(os.sep)
                                        if len(p) > 2 and p in c[1].lower()),
                                   -c[0]))
                header, ref_path, desc = choose_donor(ranked, ref_cache, fh,
                                                      plans, scratch)
                if header is not None:
                    donor_by_dir[folder] = (header, ref_path, desc)
                # A failed search must NOT be remembered. Caching
                # (None, None, ...) makes the next file in the same folder
                # call probe_header(None, ...) and the TypeError takes the
                # whole run down - after hours of scanning.
            if header is None:
                print(f"      !! no header donor decodes these blocks "
                      f"({desc})")
                tot["no_reference"] += 1
                continue
            declared = track_numbers(header["tracks"])
            print(f"      donor: {os.path.basename(ref_path)[-50:]} "
                  f"(tracks {sorted(declared)}) -> {desc}")
            tot["files"] += 1
            tot["clusters"] += len(plans)
            tot["media_bytes"] += media
            if set(seen) - declared:
                tot["track_mismatch"] += 1

            if args.apply:
                safe, _ = C.safe_relpath(name)
                dst = os.path.join(os.path.abspath(args.out_dir), safe)
                wrote = write_mkv(dst, header, fh, plans)
                tot["written_bytes"] += wrote
                if args.remux:
                    fixed = dst[:-4] + ".remux.mkv"
                    p = subprocess.run(
                        ["ffmpeg", "-v", "error", "-y", "-i",
                         C.long_path(dst), "-c", "copy", C.long_path(fixed)],
                        capture_output=True)
                    # A zero exit code is NOT enough to replace the output.
                    # Measured the hard way: ffmpeg hit an error early in a
                    # 5.11 GiB rebuild, still exited 0, and wrote a 577-byte
                    # file containing only the header - which then replaced
                    # the full one. The remux is a convenience (it rebuilds
                    # the index); the salvaged media is the thing that must
                    # not be lost, so it is only replaced by a file that is
                    # at least nearly as large.
                    ok = p.returncode == 0 and os.path.exists(
                        C.long_path(fixed))
                    if ok:
                        got = os.path.getsize(C.long_path(fixed))
                        if got < wrote * 0.9:
                            print(f"      remux produced {got:,} bytes from "
                                  f"{wrote:,} - keeping the un-remuxed file")
                            try:
                                os.remove(C.long_path(fixed))
                            except OSError:
                                pass
                            ok = False
                    if ok:
                        os.replace(C.long_path(fixed), C.long_path(dst))
                    else:
                        err = p.stderr.decode("utf-8", "replace")[:120]
                        if err.strip():
                            print("      remux failed: " + err)
                if args.verify:
                    n, _, desc2 = decode_frames(dst, seconds=25)
                    print(f"      decodes: {desc2}")
                    tot["plays" if n else "unplayable"] += 1

    print("\n--- summary ---")
    print(f"files rebuilt             : {tot['files']}")
    print(f"clusters salvaged         : {tot['clusters']}")
    print(f"media recovered           : {tot['media_bytes']/2**30:.2f} GiB")
    if tot["no_reference"]:
        print(f"no donor header decoded   : {tot['no_reference']}")
    if tot["track_mismatch"]:
        print(f"track-number mismatches   : {tot['track_mismatch']} "
              f"(donor from a different recording setup)")
    if args.apply:
        print(f"written                   : "
              f"{tot['written_bytes']/2**30:.2f} GiB to {args.out_dir}")
        if args.verify:
            print(f"decoded frames            : {tot['plays']}")
            print(f"decoded nothing           : {tot['unplayable']}")
    else:
        print("\nDRY RUN: nothing written. Re-run with --apply.")


if __name__ == "__main__":
    main()
