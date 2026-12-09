"""Phase 28 - read a volume's $MFT directly and recover deleted files.

WHY THIS EXISTS
---------------
Every phase before this one worked on `H:\\<evidence tree>`, a
FILE-LEVEL copy of the attacked volume. A file-level copy holds only files
that still had a directory entry when it was made, so three classes of bytes
were never captured at all:

  * files deleted before the copy (editor temp files, intermediate renders,
    earlier cuts, anything emptied from the recycle bin),
  * files deleted after the copy - the user wiped the original volume,
  * everything in unallocated space.

The original volume is back as `I:`. Its $MFT still holds a record for every
file that lived there, and a deleted file's record keeps its name, its size,
its timestamps and - crucially - its data runs, the exact cluster ranges that
held its bytes. If those clusters were not reused, the file comes back whole.

WHAT THIS DOES NOT DO
---------------------
It does not undo the encryption. LockBit encrypted in place: the surviving
plaintext spans we recovered sit inside the same clusters as the ciphertext
bands, which proves the originals were overwritten rather than replaced. So
an undeleted copy of an attacked file is the same ciphertext we already hold.
The prize here is the OTHER classes above - bytes that predate the attack or
were never in the copy.

SAFETY
------
Opens the volume O_RDONLY and never writes to it. `--out` is refused on the
source volume (the only evidence) and on K: (ST4000LM024, 2,510 uncorrectable
sectors). Usage:

    python -I -X utf8 28_mft_undelete.py --volume I: --scan deleted.json
    python -I -X utf8 28_mft_undelete.py --volume I: --report deleted.json
    python -I -X utf8 28_mft_undelete.py --volume I: --load deleted.json \\
        --extract --out J:\\UNDELETE-I --min-mib 1 --ext .mp4,.mkv,.mov
"""
import argparse
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# This phase used to carry its own copy of the write guard and no import of
# the shared one, which is why the `\\?\` bypass fixed in lb3_common on
# 2026-11-27 was still live here on 2026-12-09.
import lb3_common as C      # noqa: E402

SECTOR = 512
FILE_MAGIC = b"FILE"
A_STANDARD_INFO = 0x10
A_FILE_NAME = 0x30
A_DATA = 0x80
F_IN_USE = 0x0001
F_DIRECTORY = 0x0002
ROOT_REF = 5
# A deleted record whose name is one of these is noise, not a find.
NOISE_EXT = {".tmp", ".log", ".etl", ".dmp", ".pf", ".db", ".cache", ".dat",
             ".manifest", ".cat", ".mum", ".evtx", ".bak", ".idx", ".ini"}


# ---------------------------------------------------------------- primitives

def filetime(v):
    """Windows FILETIME -> unix seconds, or 0 when unset/absurd."""
    if v < 116444736000000000 or v > 160000000000000000:
        return 0
    return (v - 116444736000000000) / 10000000.0


def fixup(rec):
    """Apply the update sequence array.

    NTFS steals the last two bytes of every sector in a record to detect torn
    writes and keeps the real values in the USA. Without putting them back,
    any field that lands on a sector boundary is garbage - and on a 1024-byte
    record with 512-byte sectors that is 2 fields in every record.

    The stride is DERIVED, not the volume's sector size. Measured on J: and
    K:, which report `bps=4096` yet hold 1024-byte records with `usa_cnt=3`,
    i.e. a 512-byte stride: using `self.bps` there would mangle every record
    and the tool would report "cannot read $MFT record 0" - a wrong answer
    rather than an error, the same class of failure as the "is not NTFS" bug.
    One USA entry covers each stride plus one for the record itself.
    """
    usa_ofs, usa_cnt = struct.unpack_from("<HH", rec, 4)
    if usa_cnt < 2 or usa_ofs + usa_cnt * 2 > len(rec):
        return rec
    stride = len(rec) // (usa_cnt - 1)
    if stride < 2 or stride * (usa_cnt - 1) != len(rec):
        return None
    usn = rec[usa_ofs:usa_ofs + 2]
    out = bytearray(rec)
    for i in range(usa_cnt - 1):
        end = (i + 1) * stride
        if end > len(out):
            break
        if bytes(out[end - 2:end]) != usn:
            return None                      # torn or not a real record
        src = usa_ofs + 2 + i * 2
        out[end - 2:end] = rec[src:src + 2]
    return bytes(out)


def runlist(buf, off, end):
    """Decode a data-run list into [(lcn, clusters), ...].

    A run is a header byte (low nibble = width of the length field, high
    nibble = width of the signed LCN delta), then those fields. A high nibble
    of 0 is a sparse run: it has no LCN and its clusters hold nothing, so it
    must be kept as a hole rather than skipped, or every later run lands at
    the wrong file offset.
    """
    runs = []
    lcn = 0
    while off < end:
        head = buf[off]
        if head == 0:
            break
        lf, of = head & 0x0F, head >> 4
        off += 1
        if lf == 0 or off + lf + of > end:
            break
        length = int.from_bytes(buf[off:off + lf], "little")
        off += lf
        if of:
            delta = int.from_bytes(buf[off:off + of], "little", signed=True)
            off += of
            lcn += delta
            runs.append((lcn, length))
        else:
            runs.append((None, length))      # sparse
    return runs


def attributes(rec):
    """Yield (type, non_resident, name, header_offset, header) per attribute."""
    off = struct.unpack_from("<H", rec, 0x14)[0]
    used = struct.unpack_from("<I", rec, 0x18)[0]
    used = min(used, len(rec))
    while off + 4 <= used:
        atype = struct.unpack_from("<I", rec, off)[0]
        if atype == 0xFFFFFFFF:
            break
        if off + 8 > used:
            break
        alen = struct.unpack_from("<I", rec, off + 4)[0]
        if alen < 24 or off + alen > used:
            break
        nonres = rec[off + 8]
        nlen = rec[off + 9]
        nofs = struct.unpack_from("<H", rec, off + 10)[0]
        name = ""
        if nlen:
            try:
                name = rec[off + nofs:off + nofs + nlen * 2].decode("utf-16-le")
            except UnicodeDecodeError:
                name = ""
        yield atype, nonres, name, off, alen
        off += alen


# -------------------------------------------------------------------- volume

class Volume(object):
    """Raw read-only access to an NTFS volume and its $MFT."""

    def __init__(self, letter):
        self.letter = letter.rstrip(":\\/")
        self.fd = os.open("\\\\.\\%s:" % self.letter,
                          os.O_RDONLY | os.O_BINARY)
        # _read_at aligns to self.bps, and the sector size is itself a field
        # in the boot sector, so it needs a value before the first read.
        # A 4Kn volume rejects a 512-byte read outright with EINVAL rather
        # than returning anything, which silently hid J: and K: from the
        # first sweep - a whole volume reported as "not NTFS". Probe instead
        # of assuming 512.
        boot = b""
        for cand in (512, 4096):
            self.bps = cand
            try:
                boot = self._read_at(0, cand)
            except OSError:
                continue
            if boot[3:7] == b"NTFS":
                break
        if boot[3:7] != b"NTFS":
            raise SystemExit("%s: is not NTFS" % self.letter)
        self.bps = struct.unpack_from("<H", boot, 11)[0]
        self.spc = boot[13]
        self.cluster = self.bps * self.spc
        self.total_clusters = (struct.unpack_from("<Q", boot, 0x28)[0]
                               // self.spc)
        cpr = struct.unpack_from("<b", boot, 0x40)[0]
        self.recsize = 2 ** -cpr if cpr < 0 else cpr * self.cluster
        mft_lcn = struct.unpack_from("<Q", boot, 0x30)[0]
        self.mft_runs = self._mft_runs(mft_lcn)
        self.mft_clusters = sum(n for _l, n in self.mft_runs)
        self.n_records = self.mft_clusters * self.cluster // self.recsize

    def _read_at(self, off, n):
        """Sector-aligned read. Raw volume handles reject anything else."""
        lo = off - (off % self.bps)
        hi = off + n
        hi += (-hi) % self.bps
        os.lseek(self.fd, lo, os.SEEK_SET)
        buf = b""
        while len(buf) < hi - lo:
            chunk = os.read(self.fd, hi - lo - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf[off - lo:off - lo + n]

    def _mft_runs(self, mft_lcn):
        """$MFT is itself fragmented, so read record 0 and take its runs."""
        raw = self._read_at(mft_lcn * self.cluster, self.recsize)
        rec = fixup(raw)
        if rec is None or rec[:4] != FILE_MAGIC:
            raise SystemExit("cannot read $MFT record 0")
        for atype, nonres, name, off, alen in attributes(rec):
            if atype == A_DATA and nonres and not name:
                ro = struct.unpack_from("<H", rec, off + 0x20)[0]
                return runlist(rec, off + ro, off + alen)
        raise SystemExit("$MFT record 0 has no non-resident $DATA")

    def record(self, n):
        """MFT record n, fixups applied, or None."""
        byte = n * self.recsize
        vcn, within = divmod(byte, self.cluster)
        seen = 0
        for lcn, cnt in self.mft_runs:
            if vcn < seen + cnt:
                if lcn is None:
                    return None
                off = (lcn + (vcn - seen)) * self.cluster + within
                raw = self._read_at(off, self.recsize)
                if len(raw) < self.recsize or raw[:4] != FILE_MAGIC:
                    return None
                return fixup(raw)
            seen += cnt
        return None

    def bitmap(self):
        """$Bitmap's contents: one bit per cluster, 1 = allocated.

        A deleted file's runs say where its bytes WERE. They say nothing
        about whether those clusters have since been handed to a live file
        and overwritten - and "the runs cover the size" was being reported as
        FULL, which is a claim about the record, not about the data. A cluster
        that is still free was not reallocated, so the bytes are very likely
        intact; a cluster that is allocated now belongs to something else.
        """
        if getattr(self, "_bm", None) is not None:
            return self._bm
        rec = self.record(6)
        if rec is None:
            self._bm = b""
            return self._bm
        for atype, nonres, name, off, alen in attributes(rec):
            if atype != A_DATA or name:
                continue
            if not nonres:
                cofs = struct.unpack_from("<H", rec, off + 0x14)[0]
                clen = struct.unpack_from("<I", rec, off + 0x10)[0]
                self._bm = rec[off + cofs:off + cofs + clen]
                return self._bm
            size = struct.unpack_from("<Q", rec, off + 0x30)[0]
            ro = struct.unpack_from("<H", rec, off + 0x20)[0]
            runs = runlist(rec, off + ro, off + alen)
            buf = bytearray()
            left = size
            for lcn, cnt in runs:
                if left <= 0:
                    break
                want = min(left, cnt * self.cluster)
                if lcn is None:
                    buf += b"\xff" * want      # unknown -> treat as in use
                else:
                    buf += self._read_at(lcn * self.cluster, want)
                left -= want
            self._bm = bytes(buf)
            return self._bm
        self._bm = b""
        return self._bm

    def free_fraction(self, runs):
        """Share of a run list's clusters that are still unallocated.

        Returns None when $Bitmap could not be read, so a caller can tell
        "not checked" from "nothing survives".
        """
        bm = self.bitmap()
        if not bm:
            return None
        total = freecnt = 0
        for lcn, cnt in runs:
            if lcn is None:
                continue
            for c in range(lcn, lcn + cnt):
                idx = c >> 3
                if idx >= len(bm):
                    continue
                total += 1
                if not (bm[idx] >> (c & 7)) & 1:
                    freecnt += 1
        if total == 0:
            return None
        return freecnt / float(total)

    def read_runs(self, runs, size, out, bufmib=8):
        """Write `size` bytes described by `runs` to the open file `out`.

        A sparse run writes zeros: the hole has to occupy its length or every
        byte after it sits at the wrong offset.
        """
        left = size
        step = bufmib * 2 ** 20
        for lcn, cnt in runs:
            if left <= 0:
                break
            want = min(left, cnt * self.cluster)
            if lcn is None:
                while want > 0:
                    n = min(want, step)
                    out.write(b"\0" * n)
                    want -= n
                    left -= n
                continue
            if lcn < 0 or lcn + cnt > self.total_clusters:
                return -(size - max(left, 0))   # stale run: refuse the file
            base = lcn * self.cluster
            done = 0
            while done < want:
                n = min(step, want - done)
                got = self._read_at(base + done, n)
                if not got:
                    # A short read means the volume ended or the sector is
                    # unreadable. Advancing by `n` anyway would shift every
                    # later byte and still report the full size as written.
                    return -(size - max(left, 0) + done)
                out.write(got)
                done += len(got)
                if len(got) < n:
                    return -(size - max(left, 0) + done)
            left -= want
        return size - max(left, 0)

    def close(self):
        os.close(self.fd)


# ---------------------------------------------------------------------- scan

def best_name(rec):
    """The Win32 name if there is one, else whatever $FILE_NAME we find.

    A file usually has two $FILE_NAME attributes, the long name and the 8.3
    DOS name. Taking the first one found hands back `NOVA20~1.MP4` for the
    file the user actually cares about, so prefer namespace 1 (Win32) or 3
    (Win32+DOS) and fall back only if neither exists.
    """
    cand = []
    for atype, nonres, name, off, alen in attributes(rec):
        if atype != A_FILE_NAME or nonres:
            continue
        clen = struct.unpack_from("<I", rec, off + 0x10)[0]
        cofs = struct.unpack_from("<H", rec, off + 0x14)[0]
        c = rec[off + cofs:off + cofs + clen]
        if len(c) < 0x42:
            continue
        parent = struct.unpack_from("<Q", c, 0)[0] & 0x0000FFFFFFFFFFFF
        nlen, ns = c[0x40], c[0x41]
        try:
            nm = c[0x42:0x42 + nlen * 2].decode("utf-16-le")
        except UnicodeDecodeError:
            continue
        cand.append((ns, nm, parent))
    if not cand:
        return None, None
    for ns in (1, 3, 0, 2):
        for s, nm, parent in cand:
            if s == ns:
                return nm, parent
    return cand[0][1], cand[0][2]


def scan(vol, out_json, progress=200000):
    """One pass over every MFT record. Collects the deleted ones, and the
    name+parent of every directory so paths can be rebuilt afterwards."""
    dirs = {}
    dele = []
    t0 = time.time()
    alive = 0
    for n in range(vol.n_records):
        if n and n % progress == 0:
            print("  %d/%d records, %d deleted, %.0fs"
                  % (n, vol.n_records, len(dele), time.time() - t0))
            sys.stdout.flush()
        rec = vol.record(n)
        if rec is None:
            continue
        flags = struct.unpack_from("<H", rec, 0x16)[0]
        base = struct.unpack_from("<Q", rec, 0x20)[0] & 0x0000FFFFFFFFFFFF
        if base:
            continue                        # extension record, not a file
        name, parent = best_name(rec)
        if name is None:
            continue
        if flags & F_DIRECTORY:
            dirs[n] = (name, parent)
            if flags & F_IN_USE:
                alive += 1
            continue
        if flags & F_IN_USE:
            alive += 1
            continue

        # deleted file: pull $DATA size and runs
        size = 0
        runs = []
        resident = None
        for atype, nonres, aname, off, alen in attributes(rec):
            if atype != A_DATA or aname:
                continue
            if nonres:
                size = struct.unpack_from("<Q", rec, off + 0x30)[0]
                ro = struct.unpack_from("<H", rec, off + 0x20)[0]
                runs = runlist(rec, off + ro, off + alen)
            else:
                clen = struct.unpack_from("<I", rec, off + 0x10)[0]
                cofs = struct.unpack_from("<H", rec, off + 0x14)[0]
                size = clen
                resident = rec[off + cofs:off + cofs + clen].hex()
            break
        mtime = ctime = 0
        for atype, nonres, aname, off, alen in attributes(rec):
            if atype == A_STANDARD_INFO and not nonres:
                cofs = struct.unpack_from("<H", rec, off + 0x14)[0]
                c = rec[off + cofs:off + cofs + 48]
                if len(c) >= 32:
                    ctime = filetime(struct.unpack_from("<Q", c, 0)[0])
                    mtime = filetime(struct.unpack_from("<Q", c, 8)[0])
                break
        dele.append({"rec": n, "name": name, "parent": parent, "size": size,
                     "runs": runs, "resident": resident,
                     "mtime": mtime, "ctime": ctime})

    print("  scanned %d records in %.0fs: %d live, %d deleted, %d dirs"
          % (vol.n_records, time.time() - t0, alive, len(dele), len(dirs)))
    data = {"volume": vol.letter, "cluster": vol.cluster,
            "records": vol.n_records, "live": alive,
            "dirs": {str(k): v for k, v in dirs.items()}, "deleted": dele}
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    print("  wrote %s (%.1f MiB)"
          % (out_json, os.path.getsize(out_json) / 2 ** 20))
    return data


def path_of(dirs, parent, depth=64):
    """Rebuild a path from parent references, flagging what we cannot."""
    parts = []
    cur = parent
    while cur and cur != ROOT_REF and depth > 0:
        e = dirs.get(str(cur)) or dirs.get(cur)
        if e is None:
            parts.append("?%d" % cur)
            break
        parts.append(e[0])
        cur = e[1]
        depth -= 1
    return "\\".join(reversed(parts))


# -------------------------------------------------------------------- report

def report(data, min_mib=0.0, exts=None, top=80, vol=None, min_free=0.999):
    """Select records and, when the volume is open, gate them on $Bitmap.

    `min_free` is the share of a record's clusters that must STILL BE FREE.
    Run coverage ("FULL") is a claim about the record; it says nothing about
    whether the bytes are still there, and on H: 13,900 of 15,010 records
    that reported FULL had been reallocated - 4.834 GiB that would have been
    extracted as garbage and reported as a find. Pass `min_free=0` to see
    everything, but then do not call the output recovered.
    """
    dirs = data["dirs"]
    dele = data["deleted"]
    cl = data["cluster"]
    tot = sum(d["size"] for d in dele)
    print("deleted file records: %d, %.2f GiB of named content"
          % (len(dele), tot / 2 ** 30))

    by_ext = {}
    for d in dele:
        e = os.path.splitext(d["name"])[1].lower()
        c, b = by_ext.get(e, (0, 0))
        by_ext[e] = (c + 1, b + d["size"])
    print("\nby extension (top 25 by bytes):")
    for e in sorted(by_ext, key=lambda x: -by_ext[x][1])[:25]:
        c, b = by_ext[e]
        print("  %-10s %7d files %10.2f GiB%s"
              % (e or "<none>", c, b / 2 ** 30,
                 "   <noise>" if e in NOISE_EXT else ""))

    sel = []
    for d in dele:
        if d["size"] < min_mib * 2 ** 20:
            continue
        e = os.path.splitext(d["name"])[1].lower()
        if exts and e not in exts:
            continue
        if not exts and e in NOISE_EXT:
            continue
        sel.append(d)

    # --- the $Bitmap gate
    gated = []
    if vol is not None and min_free > 0:
        dropped = dropped_bytes = 0
        unmeasured = 0
        for d in sel:
            if d.get("resident") is not None:
                d["free"] = 1.0               # body is inside the record
                gated.append(d)
                continue
            fr = vol.free_fraction(d.get("runs") or [])
            d["free"] = fr
            if fr is None:
                unmeasured += 1
                continue
            if fr >= min_free:
                gated.append(d)
            else:
                dropped += 1
                dropped_bytes += d["size"]
        print("\n$Bitmap gate at %.1f%% free clusters: kept %d, dropped %d "
              "(%.3f GiB reallocated since deletion), unmeasurable %d"
              % (100 * min_free, len(gated), dropped,
                 dropped_bytes / 2 ** 30, unmeasured))
        sel = gated
    elif min_free > 0:
        print("\nWARNING: $Bitmap NOT checked (no open volume). 'FULL' below "
              "means the runs cover the size, NOT that the bytes survive.")

    sel.sort(key=lambda d: -d["size"])
    print("\n%d selected, largest %d:" % (len(sel), min(top, len(sel))))
    print("  %12s %5s %6s %-19s %s"
          % ("bytes", "runs", "free", "modified", "path"))
    for d in sel[:top]:
        covered = sum(n for l, n in d["runs"] if l is not None) * cl
        frag = len(d["runs"])
        if d.get("resident") is not None:
            ok = "RESID"                      # extracts exactly, not PART
        else:
            ok = "FULL" if covered >= d["size"] else "PART"
        fr = d.get("free")
        frs = "-" if fr is None else "%5.1f%%" % (100 * fr)
        mt = (time.strftime("%Y-%m-%d %H:%M",
                            time.localtime(d["mtime"])) if d["mtime"] else "-")
        p = path_of(dirs, d["parent"])
        print("  %12d %5d %6s %-19s %s  %s\\%s"
              % (d["size"], frag, frs, mt, ok, p, d["name"]))
    return sel


# ------------------------------------------------------------------- extract

BAD_CHARS = '<>:"|?*\0'


def assert_outside(out, *volumes):
    """Refuse an output directory on ANY volume we are reading, or on K:.

    Taking only the index's recorded volume was a hole: `--load i_index.json
    --volume H: --out H:\\recovered` passed, because the index said I: while
    the bytes came from H: - the evidence copy. Every volume involved is
    checked, not just the one that happens to be written in the file.
    """
    # Resolve, THEN strip the `\\?\` / `\\.\` prefix - exactly as
    # `C.assert_outside` does, and for the same reason. This copy of the
    # logic never got the 2026-11-27 fix, so `splitdrive(r"\\?\H:\x")[0]`
    # returned `\\?\H:` and the drive compared as `\\?\H`, not `H`: measured
    # 2026-12-09, `--volume H: --out \\?\H:\pwned` was ALLOWED, and so was
    # `\\?\K:\out`. The volume loop below is the only part of this guard that
    # `C.assert_outside` cannot do, so the rest is delegated to it.
    out = C._unprefix(os.path.realpath(out))
    drive = os.path.splitdrive(out)[0].rstrip(":").upper()
    for v in volumes:
        if v and drive == str(v).rstrip(":\\/").upper():
            raise SystemExit("--out is on %s:, a volume this run reads. "
                             "It may be the only evidence. Choose another "
                             "drive." % drive)
    # The encrypted source tree is evidence even on a run that does not read
    # it: `--volume I: --out H:\recovered` passed every check here, because
    # H: was not in `volumes`. `assert_outside_source` refuses loudly when it
    # cannot find the root, and it carries the K: and UNC rules too.
    C.assert_outside_source(out)


def safe_component(s):
    """One path component that cannot escape the output directory.

    Names come from deleted records, including garbage ones: `..`, embedded
    backslashes and reserved characters all appear, and joining them raw let
    a path resolve ABOVE --out, past the check above.
    """
    s = s.replace("/", "_").replace("\\", "_")
    s = "".join("_" if c in BAD_CHARS or ord(c) < 32 else c for c in s)
    s = s.strip(" .")
    if s in ("", ".", ".."):
        s = "_"
    return s[:120]


def extract(vol, data, sel, out):
    assert_outside(out, data.get("volume"), vol.letter)
    if str(data.get("volume", "")).rstrip(":").upper() != vol.letter.upper():
        raise SystemExit(
            "the index was built from %s: but --volume is %s:. Run names "
            "would be read from the wrong disk, producing correctly named "
            "files full of someone else's bytes."
            % (data.get("volume"), vol.letter))
    if data.get("cluster") and data["cluster"] != vol.cluster:
        raise SystemExit("index cluster size %d != volume %d"
                         % (data["cluster"], vol.cluster))
    dirs = data["dirs"]
    os.makedirs(out, exist_ok=True)
    nok = nbytes = nshort = 0
    for i, d in enumerate(sel):
        sub = os.sep.join(safe_component(x)
                          for x in path_of(dirs, d["parent"]).split("\\") if x)
        dst = os.path.join(out, sub) if sub else out
        try:
            os.makedirs(dst, exist_ok=True)
        except OSError:
            dst = out
        name = "%06d_%s" % (d["rec"], safe_component(d["name"]))
        p = os.path.join(dst, name)
        if len(p) > 240:
            p = os.path.join(dst, "%06d%s"
                             % (d["rec"], os.path.splitext(d["name"])[1]))
        if d["resident"] is None and not d.get("runs"):
            continue              # nothing to read; a 0-byte file is not a find
        try:
            if d["resident"] is not None:
                with open(p, "wb") as f:
                    f.write(bytes.fromhex(d["resident"]))
                wrote = d["size"]
            else:
                with open(p, "wb") as f:
                    wrote = vol.read_runs(d["runs"], d["size"], f)
        except (OSError, ValueError) as e:
            # ValueError, not OSError, is what a NUL in a decoded name
            # raises - and it used to kill the whole run mid-way.
            print("  FAIL %s (%s)" % (d["name"][:60], e))
            continue
        if wrote < 0:
            # read_runs signals a short or out-of-range read by negating.
            nshort += 1
            wrote = -wrote
            try:
                os.replace(p, p + ".short")
            except OSError:
                pass
        nok += 1
        nbytes += wrote
        if (i + 1) % 50 == 0 or wrote > 50 * 2 ** 20:
            print("  %d/%d  %.2f GiB  %s"
                  % (i + 1, len(sel), nbytes / 2 ** 30, d["name"][:60]))
            sys.stdout.flush()
    print("extracted %d files, %.2f GiB to %s" % (nok, nbytes / 2 ** 30, out))
    if nshort:
        print("  %d were short or hit an out-of-range run; those are named "
              "`*.short` and are incomplete" % nshort)


# ---------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--volume", default="I:")
    ap.add_argument("--scan", metavar="JSON",
                    help="one full MFT pass, write the index here")
    ap.add_argument("--load", metavar="JSON", help="reuse an index")
    ap.add_argument("--report", metavar="JSON",
                    help="print a report from this index")
    ap.add_argument("--extract", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--min-mib", type=float, default=0.0)
    ap.add_argument("--ext", default="",
                    help="comma list, e.g. .mp4,.mkv,.mov")
    ap.add_argument("--top", type=int, default=80)
    ap.add_argument("--min-free", type=float, default=0.999,
                    help="share of a record's clusters that must still be "
                         "unallocated in $Bitmap. 0 disables the gate, and "
                         "then the output is not recovered data.")
    a = ap.parse_args()

    exts = set(e.strip().lower() for e in a.ext.split(",") if e.strip())
    vol = None
    data = None

    # Validate --out BEFORE a scan that can run for hours, not after.
    if a.extract:
        if not a.out:
            ap.error("--extract needs --out")
        assert_outside(a.out, a.volume)

    if a.scan:
        # `--scan` is a WRITER and no guard covered it: it takes an arbitrary
        # path and writes a multi-hundred-MiB JSON index there. `--volume I:
        # --scan K:\idx.json` wrote to the drive with 2,510 uncorrectable
        # sectors, and a path on the evidence volume wrote to the evidence.
        # Only `--out` was ever validated, and only when `--extract` was set.
        # The directory is what the guard must see - the file itself does not
        # exist yet, and `assert_outside` resolves its argument.
        assert_outside(os.path.dirname(os.path.abspath(a.scan)) or ".",
                       a.volume)
        vol = Volume(a.volume)
        print("%s: %d clusters of %d bytes, %d MFT records"
              % (vol.letter, vol.total_clusters, vol.cluster, vol.n_records))
        data = scan(vol, a.scan)
    src = a.report or a.load
    if data is None and src:
        with open(src, encoding="utf-8") as f:
            data = json.load(f)
    if data is None:
        ap.error("need --scan, --load or --report")
    # Catch an index/volume mismatch here rather than after the whole
    # report has been printed against the wrong volume's bitmap.
    if (a.extract and str(data.get("volume", "")).rstrip(":").upper()
            != a.volume.rstrip(":\\/").upper()):
        raise SystemExit("the index was built from %s: but --volume is %s:"
                         % (data.get("volume"), a.volume.rstrip(':\\/')))

    # The gate needs an open volume, so open it before reporting whenever we
    # are going to extract - otherwise the selection would be ungated and the
    # extract would write the 4.8 GiB of reallocated clusters all over again.
    if vol is None and (a.extract or a.min_free > 0):
        try:
            vol = Volume(a.volume)
        except (OSError, SystemExit) as e:
            if a.extract:
                raise
            print("note: %s: not open, $Bitmap gate skipped (%s)"
                  % (a.volume, e))

    sel = report(data, a.min_mib, exts, a.top, vol, a.min_free)

    if a.extract:
        extract(vol, data, sel, a.out)
    if vol is not None:
        vol.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
