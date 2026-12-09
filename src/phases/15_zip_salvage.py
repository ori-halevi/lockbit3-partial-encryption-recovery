"""Phase 15 - pull proven entries out of locked ZIP-family archives.

45 archives totalling 20.3 GiB have no key, but 90.8% of each one is sitting
there as plaintext (see 14_bandmap). A ZIP is the ideal shape for this: it is
a sequence of independently deflated members, each carrying its own CRC32,
and the index is at the end of the file rather than the start - which is
lucky, because the start of every locked file is encrypted.

So an entry whose bytes all fall in plaintext gaps can be decompressed and
then CHECKED, not guessed at. The CRC32 in the archive was written before the
attack, so a match is proof that the extracted member is the original member,
byte for byte, with no key anywhere in the process. Entries that straddle an
encrypted band are skipped, not half-written.

This covers .docx/.xlsx/.pptx/.jar/.apk too - they are all ZIPs. When every
member of such an archive verifies, --rebuild writes a fresh, valid archive
from the proven members, so the document opens normally again.

Reads the locked files; writes only under <out_dir>. Dry run by default.

Usage:
  python 15_zip_salvage.py <out_dir> [--apply] [--rebuild] [--limit N]
                                     [--max-entry-mib N] [--only SUBSTR]
"""
import argparse
import binascii
import collections
import importlib.util
import os
import pickle
import struct
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()
HERE = os.path.dirname(os.path.abspath(__file__))

ZIP_EXTS = (".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".odt",
            ".ods", ".odp", ".epub", ".whl", ".ipa", ".aar", ".war")

EOCD = b"PK\x05\x06"
EOCD64 = b"PK\x06\x06"
LOC64 = b"PK\x06\x07"
CEN = b"PK\x01\x02"
LOC = b"PK\x03\x04"


def load_module(name, fname):
    spec = importlib.util.spec_from_file_location(name,
                                                  os.path.join(HERE, fname))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BM = load_module("bandmap", "14_bandmap.py")


class Clear:
    """The plaintext regions of one locked file, as a queryable set."""

    def __init__(self, body_len, meta):
        self.body_len = body_len
        if meta is None:
            # No measured row for this chunk count. The honest map is "we do
            # not know where the bands are", and for a self-proving format
            # that means: try every member and let the CRC-32 decide. The
            # alternative - borrowing the majority row - is the one thing the
            # geometry table exists to forbid, and it measurably hid the
            # EOCD of the largest archive in the set.
            self.ranges = [(0, body_len)]
            self.measured = False
        else:
            self.ranges = [(s, s + n)
                           for s, n, enc in BM.spans(body_len, meta)
                           if not enc]
            self.measured = True

    def covers(self, start, length):
        """Is [start, start+length) entirely plaintext?"""
        if length <= 0:
            # A zero-length member must still SIT in a clear range. Without
            # that, covers(x, 0) was True for any x, read_at returned b"",
            # crc32(b"") == 0 matched a zero CRC field, and the entry counted
            # as "proven by CRC-32" - which can carry len(ok) == expect and
            # declare an archive fully recovered from entries holding no data.
            return any(a <= start <= b for a, b in self.ranges)
        end = start + length
        if start < 0 or end > self.body_len:
            return False
        for a, b in self.ranges:
            if a <= start and end <= b:
                return True
        return False

    def clear_total(self):
        return sum(b - a for a, b in self.ranges)


def decode_name(ent, fallback="cp862"):
    """Decode a ZIP member name.

    Bit 11 of the flags means UTF-8. Without it the name is in the OEM code
    page of the machine that wrote the archive, and this one was a Hebrew
    Windows, so that is cp862 - decoding those names as cp437 (the usual
    default) turns every Hebrew filename into mojibake like 'Çéâîè'.
    """
    raw = ent["name"]
    if ent["flags"] & 0x800:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            pass
    for enc in (fallback, "cp437"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("cp437", "replace")


def read_at(fh, start, length):
    fh.seek(start)
    data = fh.read(length)
    if len(data) != length:
        raise IOError(f"short read at {start}")
    return data


def find_eocd(fh, clear, body_len):
    """Locate the end-of-central-directory record, if it is readable."""
    window = min(1 << 16, body_len)
    start = body_len - window
    if not clear.covers(start, window):
        # Scan only the clear part of the tail.
        usable = [(max(a, start), b) for a, b in clear.ranges
                  if b > start and a < body_len]
        if not usable:
            return None
        start, end = usable[-1]
        window = end - start
        if window < 22:
            return None
    data = read_at(fh, start, window)
    idx = data.rfind(EOCD)
    if idx < 0:
        return None
    rec = data[idx:idx + 22]
    if len(rec) < 22:
        return None
    (_, _, _, n_this, n_total, cen_size, cen_off, _) = struct.unpack(
        "<IHHHHIIH", rec)

    # ZIP64: the 32-bit fields saturate and the real values live in a
    # separate record pointed at by a locator just before the EOCD.
    if 0xFFFFFFFF in (cen_size, cen_off) or n_total == 0xFFFF:
        lidx = data.rfind(LOC64, 0, idx)
        if lidx >= 0:
            # signature 4, disk holding the zip64 EOCD 4, its offset 8,
            # total disks 4 = 20 bytes.
            loc = data[lidx:lidx + 20]
            if len(loc) == 20:
                z64_off = struct.unpack("<IIQI", loc)[2]
                if clear.covers(z64_off, 56):
                    z = read_at(fh, z64_off, 56)
                    if z.startswith(EOCD64):
                        n_total = struct.unpack("<Q", z[32:40])[0]
                        cen_size = struct.unpack("<Q", z[40:48])[0]
                        cen_off = struct.unpack("<Q", z[48:56])[0]
    return {"count": n_total, "cen_size": cen_size, "cen_off": cen_off}


def parse_central(fh, clear, cen_off, cen_size):
    """Parse central-directory entries, resyncing past damaged stretches.

    The directory is a run of self-delimiting records that all begin with
    PK\\x01\\x02, so a band of ciphertext in the middle costs only the records
    it touches: scanning forward for the next signature picks the rest up.
    """
    entries = []
    pos = cen_off
    end = cen_off + cen_size
    while pos < end:
        if not clear.covers(pos, 46):
            # Jump to the start of the next clear range inside the directory.
            nxt = None
            for a, b in clear.ranges:
                if a > pos and a < end:
                    nxt = a
                    break
            if nxt is None:
                break
            pos = nxt
            continue
        head = read_at(fh, pos, 46)
        if not head.startswith(CEN):
            # Resync: look for the next record signature in this clear range.
            region_end = end
            for a, b in clear.ranges:
                if a <= pos < b:
                    region_end = min(b, end)
                    break
            chunk = read_at(fh, pos, min(1 << 20, region_end - pos))
            k = chunk.find(CEN, 1)
            if k < 0:
                pos += max(1, len(chunk))
                continue
            pos += k
            continue
        (_, _, _, flags, method, _, _, crc, csize, usize,
         nlen, elen, clen, _, _, _, loc_off) = struct.unpack("<IHHHHHHIIIHHHHHII",
                                                             head)
        tail_len = nlen + elen + clen
        if not clear.covers(pos + 46, tail_len):
            pos += 46 + tail_len
            continue
        tail = read_at(fh, pos + 46, tail_len)
        name = tail[:nlen]
        extra = tail[nlen:nlen + elen]

        # ZIP64 extra field (0x0001) carries the real sizes and offset.
        if 0xFFFFFFFF in (csize, usize, loc_off):
            i = 0
            while i + 4 <= len(extra):
                tag, ln = struct.unpack("<HH", extra[i:i + 4])
                body = extra[i + 4:i + 4 + ln]
                if tag == 0x0001:
                    vals = list(struct.unpack(
                        f"<{len(body)//8}Q", body[:len(body) // 8 * 8]))
                    it = iter(vals)
                    if usize == 0xFFFFFFFF:
                        usize = next(it, usize)
                    if csize == 0xFFFFFFFF:
                        csize = next(it, csize)
                    if loc_off == 0xFFFFFFFF:
                        loc_off = next(it, loc_off)
                    break
                i += 4 + ln
        entries.append({"name": name, "flags": flags, "method": method,
                        "crc": crc, "csize": csize, "usize": usize,
                        "loc_off": loc_off})
        pos += 46 + tail_len
    return entries


def scan_locals(fh, clear, body_len, limit=200000):
    """Fallback when the central directory is unreadable: find local headers.

    Only usable for entries whose local header carries real sizes; an entry
    written with a streaming data descriptor (flag bit 3) has zeros there and
    is skipped rather than guessed at.
    """
    entries = []
    for a, b in clear.ranges:
        pos = a
        while pos < b and len(entries) < limit:
            span = min(1 << 22, b - pos)
            buf = read_at(fh, pos, span)
            k = buf.find(LOC)
            if k < 0:
                pos += max(span - 3, 1)
                continue
            at = pos + k
            if not clear.covers(at, 30):
                pos = at + 4
                continue
            head = read_at(fh, at, 30)
            (_, _, flags, method, _, _, crc, csize, usize,
             nlen, elen) = struct.unpack("<IHHHHHIIIHH", head)
            if flags & 0x8 or csize == 0 or csize == 0xFFFFFFFF:
                pos = at + 4
                continue
            if clear.covers(at + 30, nlen + elen):
                name = read_at(fh, at + 30, nlen)
                entries.append({"name": name, "flags": flags,
                                "method": method, "crc": crc, "csize": csize,
                                "usize": usize, "loc_off": at})
            pos = at + 4
    return entries


def extract(fh, clear, ent, max_bytes):
    """Return the entry's data if it is fully readable and the CRC matches."""
    off = ent["loc_off"]
    if not clear.covers(off, 30):
        return None, "local header encrypted"
    head = read_at(fh, off, 30)
    if not head.startswith(LOC):
        return None, "no local header"
    nlen, elen = struct.unpack("<HH", head[26:30])
    data_at = off + 30 + nlen + elen
    csize = ent["csize"]
    if csize > max_bytes:
        return None, f"too big ({csize/2**20:.0f} MiB)"
    if not clear.covers(data_at, csize):
        return None, "data crosses an encrypted band"
    raw = read_at(fh, data_at, csize)
    if ent["method"] == 0:
        plain = raw
    elif ent["method"] == 8:
        try:
            plain = zlib.decompressobj(-15).decompress(raw)
        except zlib.error as exc:
            return None, f"inflate failed: {exc}"
    else:
        return None, f"method {ent['method']} unsupported"
    if binascii.crc32(plain) & 0xFFFFFFFF != ent["crc"]:
        return None, "CRC MISMATCH"
    if ent["usize"] not in (0, 0xFFFFFFFF) and len(plain) != ent["usize"]:
        return None, "size mismatch"
    return plain, "ok"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--apply", action="store_true",
                    help="write the salvaged members (default: report only)")
    ap.add_argument("--rebuild", action="store_true",
                    help="also write a fresh archive when every member "
                         "verified, so the document opens again")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--max-entry-mib", type=int, default=512)
    ap.add_argument("--only", default="",
                    help="only archives whose path contains this")
    ap.add_argument("--name-encoding", default="cp862",
                    help="code page for non-UTF-8 member names "
                         "(default cp862, DOS Hebrew)")
    args = ap.parse_args()

    with open(os.path.join(HERE, "keys_v19.pickle"), "rb") as fh:
        blob = pickle.load(fh)
    have, meta_map, root, ext = (set(blob["keys"]), blob["meta"],
                                 blob["root"], blob["ext"])
    with open(os.path.join(HERE, "footers.pickle"), "rb") as fh:
        recs = pickle.load(fh)["records"]

    C.assert_outside(args.out_dir, root)
    max_bytes = args.max_entry_mib << 20

    targets = []
    hopeless = 0
    for r in recs:
        rel = r["relpath"]
        if rel in have:
            continue
        name = rel[:-len(ext)] if rel.endswith(ext) else rel
        if os.path.splitext(name)[1].lower() not in ZIP_EXTS:
            continue
        if args.only and args.only.lower() not in name.lower():
            continue
        body = r["size"] - C.TRAILER - r["info_len"]
        # An archive that fits inside the first encrypted band holds no
        # plaintext at all. Reporting those as "index unreadable" would read
        # like a tooling failure when in fact there is nothing there to read.
        if Clear(body, BM.geometry_for(body)).clear_total() == 0:
            hopeless += 1
            continue
        targets.append((r, name))
    targets.sort(key=lambda t: -t[0]["size"])
    if args.limit:
        targets = targets[:args.limit]
    print(f"{len(targets)} locked ZIP-family archives have plaintext to read")
    print(f"{hopeless} are smaller than their first encrypted band "
          f"- encrypted end to end\n")

    tot = collections.Counter()
    bytes_out = 0
    perfect = []
    for r, name in targets:
        rel = r["relpath"]
        body = r["size"] - C.TRAILER - r["info_len"]
        clear = Clear(body, BM.geometry_for(body))
        if not clear.measured:
            print("  -- %s: no measured geometry row; reading the whole body "
                  "and letting each member's CRC-32 decide" % name[-60:])
        src = C.long_path(os.path.join(root, rel))
        try:
            fh = open(src, "rb")
        except OSError as exc:
            print(f"  !! {name[-70:]}: {exc}")
            tot["unopenable"] += 1
            continue
        with fh:
            eocd = find_eocd(fh, clear, body)
            entries = []
            how = "central directory"
            if eocd:
                entries = parse_central(fh, clear, eocd["cen_off"],
                                        eocd["cen_size"])
            if not entries:
                how = "local-header scan"
                entries = scan_locals(fh, clear, body)
            if not entries:
                print(f"  -- {name[-70:]}: no index recoverable")
                tot["no_index"] += 1
                continue

            ok, skipped = [], collections.Counter()
            for ent in entries:
                data, why = extract(fh, clear, ent, max_bytes)
                if data is None:
                    skipped[why.split(":")[0]] += 1
                    if why == "CRC MISMATCH":
                        tot["crc_mismatch"] += 1
                    continue
                ok.append((ent, data))
                tot["proven_bytes"] += len(data)

            expect = eocd["count"] if eocd and eocd["count"] else len(entries)
            print(f"  {name[-76:]}")
            print(f"      via {how}: {len(ok)} of {expect} members proven "
                  f"by CRC32" + (f", skipped: {dict(skipped)}" if skipped
                                 else ""))
            tot["archives"] += 1
            tot["members_ok"] += len(ok)
            tot["members_total"] += expect
            if ok and len(ok) == expect:
                perfect.append(name)

            if args.apply and ok:
                base = os.path.join(os.path.abspath(args.out_dir),
                                    *C.safe_relpath(name)[0].split(os.sep))
                for ent, data in ok:
                    ename = decode_name(ent, args.name_encoding)
                    if ename.endswith("/"):
                        continue
                    safe, _ = C.safe_relpath(ename.replace("/", os.sep))
                    dst = C.long_path(os.path.join(base, safe))
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    with open(dst, "wb") as out:
                        out.write(data)
                    bytes_out += len(data)
                if args.rebuild and len(ok) == expect:
                    import zipfile
                    rb = C.long_path(base + ".rebuilt" +
                                     os.path.splitext(name)[1])
                    os.makedirs(os.path.dirname(rb), exist_ok=True)
                    with zipfile.ZipFile(rb, "w",
                                         zipfile.ZIP_DEFLATED) as zf:
                        for ent, data in ok:
                            zf.writestr(decode_name(ent, args.name_encoding),
                                        data)

    print("\n--- summary ---")
    print(f"archives read            : {tot['archives']}")
    print(f"members proven by CRC32  : {tot['members_ok']} of "
          f"{tot['members_total']}")
    print(f"their uncompressed size  : "
          f"{tot['proven_bytes']/2**30:.2f} GiB")
    print(f"CRC mismatches (rejected): {tot['crc_mismatch']}")
    print(f"archives with no index   : {tot['no_index']}")
    print(f"fully recovered archives : {len(perfect)}")
    for p in perfect[:15]:
        print(f"    {p[-76:]}")
    if args.apply:
        print(f"\nAPPLIED: wrote {bytes_out/2**30:.2f} GiB to {args.out_dir}")
    else:
        print("\nDRY RUN: nothing written. Re-run with --apply.")


if __name__ == "__main__":
    main()
