"""Phase 29 - scan a volume's FREE clusters for traces of the attack.

WHY PHASE 28 WAS NOT ENOUGH
---------------------------
Phase 28 asked the $MFT whether any record, live or deleted, carries the
attack suffix. On I: the answer was zero, and I read that as "this is not the
volume". That inference is wrong in one specific and very likely case: a
QUICK FORMAT builds a fresh $MFT, and every old record - deleted ones
included - is gone. A reinstall over the top does the same. So "no records"
cannot distinguish

    (a) this volume never held the attacked files, from
    (b) it held them and its file table was rebuilt.

The file DATA is not rebuilt. A format marks clusters free; it does not
erase them. So the question is settled by reading the free clusters
themselves and looking for content that could only have come from the
attack.

WHAT IT LOOKS FOR
-----------------
  * the attack id as bytes - it appears in the ransom note text, in
    `fdJAa1rQB.README.txt`, and in renamed filenames stored in directory
    data, in both ASCII and UTF-16LE,
  * ransom-note phrases,
  * the victim's own filenames (Hebrew, UTF-16LE as NTFS stores them),
  * container magic at a cluster boundary (mp4/mkv/jpeg/png), which tells us
    whether the free space holds media at all.

Every hit is reported with its byte offset, so a find can be carved.

SAFETY: opens the volume O_RDONLY, reads only clusters $Bitmap marks free,
writes nothing to it.
"""
import argparse
import importlib.util
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "mft28", os.path.join(HERE, "28_mft_undelete.py"))
MFT = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(MFT)

ATTACK_ID = "fdJAa1rQB"

# Fill this in per incident: fragments that ONLY the victim's own files would
# carry - a series name, a project name, a nickname. Generic words produce
# false positives by the thousand. Each fragment is searched in ASCII and in
# UTF-16LE, because that is how NTFS stores names.
# The list used in the original incident is not published.
VICTIM_NAMES = []
NOTE_PHRASES = ["LockBit", "Restore-My-Files", "All your important files",
                "decryption", "~~~ LockBit 3.0"]

MAGIC = [
    (b"ftyp", 4, "mp4/mov"),
    (b"\x1aE\xdf\xa3", 0, "mkv/webm"),
    (b"\xff\xd8\xff\xe0", 0, "jpeg"),
    (b"\xff\xd8\xff\xe1", 0, "jpeg-exif"),
    (b"\x89PNG\r\n\x1a\n", 0, "png"),
    (b"RIFF", 0, "riff/avi/wav"),
    (b"PK\x03\x04", 0, "zip"),
    (b"%PDF-", 0, "pdf"),
]


def needles():
    """(bytes, label) for every string we search, in both encodings."""
    out = []
    for s in [ATTACK_ID]:
        out.append((s.encode("ascii"), "ATTACK-ID ascii %r" % s))
        out.append((s.encode("utf-16-le"), "ATTACK-ID utf16 %r" % s))
    for s in NOTE_PHRASES:
        out.append((s.encode("ascii"), "note %r" % s))
        out.append((s.encode("utf-16-le"), "note-utf16 %r" % s))
    for s in VICTIM_NAMES:
        out.append((s.encode("utf-16-le"), "NAME utf16 %r" % s))
        out.append((s.encode("utf-8"), "NAME utf8 %r" % s))
    return out


def free_ranges(vol, bm):
    """Contiguous runs of clusters that $Bitmap marks free."""
    total = vol.total_clusters
    start = None
    for c in range(total):
        idx = c >> 3
        if idx >= len(bm):
            break
        free = not (bm[idx] >> (c & 7)) & 1
        if free and start is None:
            start = c
        elif not free and start is not None:
            yield start, c - start
            start = None
    if start is not None:
        yield start, total - start


def carve_buf(buf, base, out_dir, state, cluster):
    """Write out any JPEG/PNG that starts at a cluster boundary in `buf`.

    Deliberately conservative: a header that is not cluster-aligned is almost
    always a thumbnail embedded inside another file rather than the start of
    a recoverable one, and accepting those fills the output with fragments.
    The tail is capped because without the file's length a run-on carve just
    swallows whatever follows it on the platter.
    """
    for pat, delta, kind in ((b"\xff\xd8\xff", 0, "jpg"),
                             (b"\x89PNG\r\n\x1a\n", 0, "png")):
        p = buf.find(pat)
        while p != -1:
            if (p - delta) % cluster == 0:
                blob = buf[p:p + state["maxlen"]]
                end = (blob.find(b"\xff\xd9") + 2 if kind == "jpg"
                       else blob.find(b"IEND") + 8)
                if end > 64:
                    blob = blob[:end]
                    if len(blob) >= state["minlen"]:
                        state["n"] += 1
                        q = os.path.join(
                            out_dir, "%06d_%d.%s"
                            % (state["n"], base + p, kind))
                        with open(q, "wb") as f:
                            f.write(blob)
            p = buf.find(pat, p + 1)


def scan(letter, chunk_mib=16, limit_gib=0.0, report_every=8.0,
         carve_to=None, min_kib=24, max_mib=24):
    vol = MFT.Volume(letter)
    cstate = None
    if carve_to:
        MFT.assert_outside(carve_to, letter)
        os.makedirs(carve_to, exist_ok=True)
        cstate = {'n': 0, 'minlen': min_kib * 1024,
                  'maxlen': max_mib * 2 ** 20}
    bm = vol.bitmap()
    if not bm:
        raise SystemExit("%s: cannot read $Bitmap" % letter)
    print("%s: %d clusters of %d bytes (%.1f GiB)"
          % (vol.letter, vol.total_clusters, vol.cluster,
             vol.total_clusters * vol.cluster / 2 ** 30))

    ranges = list(free_ranges(vol, bm))
    freecl = sum(n for _s, n in ranges)
    print("free: %d clusters in %d runs (%.2f GiB)"
          % (freecl, len(ranges), freecl * vol.cluster / 2 ** 30))
    sys.stdout.flush()

    nds = needles()
    hits = {}
    magic_hits = {}
    step = chunk_mib * 2 ** 20
    # Overlap so a needle split across two reads is still found.
    over = 4096
    done = 0
    cap = limit_gib * 2 ** 30 if limit_gib else 0
    t0 = last = time.time()

    for start, cnt in ranges:
        base = start * vol.cluster
        length = cnt * vol.cluster
        off = 0
        tail = b""
        tail_off = 0
        while off < length:
            n = min(step, length - off)
            buf = vol._read_at(base + off, n)
            if not buf:
                break
            hay = tail + buf
            hay_base = tail_off if tail else base + off
            for pat, label in nds:
                p = hay.find(pat)
                while p != -1:
                    e = hits.setdefault(label, [0, []])
                    e[0] += 1
                    if len(e[1]) < 5:
                        e[1].append(hay_base + p)
                    p = hay.find(pat, p + 1)
            for pat, delta, label in MAGIC:
                p = buf.find(pat)
                while p != -1:
                    if (p - delta) >= 0 and (p - delta) % vol.cluster == 0:
                        m = magic_hits.setdefault(label, [0, []])
                        m[0] += 1
                        if len(m[1]) < 5:
                            m[1].append(base + off + p - delta)
                    p = buf.find(pat, p + 1)
            if cstate is not None:
                carve_buf(buf, base + off, carve_to, cstate, vol.cluster)
            tail = buf[-over:]
            tail_off = base + off + len(buf) - len(tail)
            off += len(buf)
            done += len(buf)
            now = time.time()
            if now - last >= report_every:
                last = now
                print("  %.2f / %.2f GiB free scanned, %.1f MiB/s, "
                      "%d id-hits"
                      % (done / 2 ** 30, freecl * vol.cluster / 2 ** 30,
                         done / 2 ** 20 / max(now - t0, 1e-6),
                         sum(v[0] for k, v in hits.items()
                             if k.startswith("ATTACK-ID"))))
                sys.stdout.flush()
            if cap and done >= cap:
                break
        if cap and done >= cap:
            print("  stopped at the --limit-gib cap")
            break

    print("\nscanned %.2f GiB of free space in %.0f s"
          % (done / 2 ** 30, time.time() - t0))
    print("\n=== decisive: the attack id in free space")
    any_id = False
    for label in sorted(hits):
        if not label.startswith("ATTACK-ID"):
            continue
        any_id = True
        c, offs = hits[label]
        print("  %-28s %8d hits  e.g. %s"
              % (label, c, ", ".join(str(o) for o in offs)))
    if not any_id:
        print("  none. The attack id does not appear anywhere in free space.")

    print("\n=== ransom-note phrases")
    found = False
    for label in sorted(hits):
        if label.startswith("note"):
            found = True
            c, offs = hits[label]
            print("  %-34s %8d  e.g. %s"
                  % (label, c, ", ".join(str(o) for o in offs)))
    if not found:
        print("  none")

    print("\n=== the victim's own filenames")
    found = False
    for label in sorted(hits):
        if label.startswith("NAME"):
            found = True
            c, offs = hits[label]
            print("  %-34s %8d  e.g. %s"
                  % (label, c, ", ".join(str(o) for o in offs)))
    if not found:
        print("  none")

    print("\n=== file headers at cluster boundaries (is there media at all?)")
    for label in sorted(magic_hits, key=lambda x: -magic_hits[x][0]):
        c, offs = magic_hits[label]
        print("  %-12s %8d  e.g. %s"
              % (label, c, ", ".join(str(o) for o in offs[:3])))
    if not magic_hits:
        print("  none")
    vol.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--volume", default="I:")
    ap.add_argument("--chunk-mib", type=int, default=16)
    ap.add_argument("--limit-gib", type=float, default=0.0,
                    help="stop after this much free space, for a quick look")
    ap.add_argument("--carve-to",
                    help="also write out cluster-aligned JPEG/PNG found "
                         "in free space")
    ap.add_argument("--min-kib", type=int, default=24)
    ap.add_argument("--max-mib", type=int, default=24)
    a = ap.parse_args()
    scan(a.volume, a.chunk_mib, a.limit_gib, carve_to=a.carve_to,
         min_kib=a.min_kib, max_mib=a.max_mib)
    return 0


if __name__ == "__main__":
    sys.exit(main())
