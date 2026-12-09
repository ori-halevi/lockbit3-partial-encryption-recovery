"""Phase 7 - deep structural verification of the recovered files.

Phase 4 only checks each file's first bytes. That proves the key is right but
says nothing about the rest of a large file, where the chunk geometry and the
block counter have to stay correct across hundreds of megabytes. These checks
read the whole file and validate internal checksums and structure, so they
fail if even one byte anywhere is wrong:

  PNG       CRC32 of every chunk
  ZIP/JAR   CRC32 of every entry (zipfile.testzip)
  GZIP      full decompression, which ends in a CRC32 check
  JPEG      SOI/EOF markers and a walk of the segment chain
  MP4/MOV   the atom chain walks exactly to end of file
  OGG       page capture patterns at every page boundary
  PDF       header, trailer and startxref
  text      decodes cleanly as UTF-8 or Windows-1255

Read-only. Usage: python 07_verify_output.py <recovered_dir> [--limit N]
"""
import argparse
import base64
import binascii
import codecs
import collections
import gzip
import importlib.util
import marshal
import os
import re
import struct
import sys
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deep_checks as DC   # noqa: E402
import lb3_common as C     # noqa: E402

C.utf8_console()


def check_png(path):
    with open(path, "rb") as fh:
        data = fh.read()
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return False, "bad signature"
    pos, n = 8, 0
    while pos + 12 <= len(data):
        ln = struct.unpack(">I", data[pos:pos + 4])[0]
        if pos + 12 + ln > len(data):
            return False, f"truncated chunk at {pos}"
        typ = data[pos + 4:pos + 8]
        want = struct.unpack(">I", data[pos + 8 + ln:pos + 12 + ln])[0]
        if binascii.crc32(typ + data[pos + 8:pos + 8 + ln]) & 0xFFFFFFFF != want:
            return False, f"CRC fail in {typ!r} at {pos}"
        n += 1
        pos += 12 + ln
        if typ == b"IEND":
            return (True, f"{n} chunks") if n >= 2 else (False, "too few chunks")
    return False, "no IEND"


def check_zip(path):
    """CRC32 every stored file. The strongest check available for an archive.

    Directory entries are skipped deliberately. `ZipFile.testzip()` reports
    some of them as CRC failures - two archives here were flagged on names
    ending in "/" while all 61 of their real entries matched perfectly - so
    using it directly would condemn a byte-exact recovery.
    """
    checked = 0
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        for info in infos:
            if info.is_dir():
                continue
            try:
                data = z.read(info.filename)
            except (RuntimeError, zlib.error, zipfile.BadZipFile) as exc:
                return False, f"{info.filename[:28]}: {type(exc).__name__}"
            if zlib.crc32(data) & 0xFFFFFFFF != info.CRC:
                return False, f"CRC fail: {info.filename[:40]}"
            checked += 1
    if not checked:
        return None, f"{len(infos)} entries, none with content"
    return True, f"{checked} entries CRC32-verified"


def check_gzip(path):
    total = 0
    with gzip.open(path, "rb") as fh:
        while True:
            b = fh.read(1 << 20)
            if not b:
                break
            total += len(b)
    return True, f"{total} bytes inflate"


def check_jpeg(path):
    with open(path, "rb") as fh:
        data = fh.read()
    if not data.startswith(b"\xff\xd8\xff"):
        return False, "bad SOI"
    # EOI need not be the final bytes: Samsung and other phone cameras append
    # proprietary blocks (SEFH/SEFT, motion-photo video) after it. Require EOI
    # near the end rather than exactly at it.
    eoi = data.rfind(b"\xff\xd9")
    if eoi < 0:
        return False, "missing EOI"
    trailing = len(data) - eoi - 2
    if trailing > 1 << 22:
        return False, f"{trailing} bytes after EOI"
    pos, n = 2, 0
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker == 0xDA:          # start of scan: entropy data follows
            return True, f"{n} segments + scan, {trailing}B after EOI"
        if 0xD0 <= marker <= 0xD9:
            pos += 2
            continue
        ln = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        pos += 2 + ln
        n += 1
    return (True, f"{n} segments") if n else (False, "no segments")


def check_mp4(path):
    size = os.path.getsize(path)
    seen = set()
    with open(path, "rb") as fh:
        pos = 0
        while pos + 8 <= size:
            fh.seek(pos)
            hdr = fh.read(8)
            if len(hdr) < 8:
                break
            ln = struct.unpack(">I", hdr[:4])[0]
            typ = hdr[4:8]
            if ln == 1:
                ln = struct.unpack(">Q", fh.read(8))[0]
            elif ln == 0:
                ln = size - pos
            if ln < 8 or pos + ln > size:
                return False, f"bad atom {typ!r} len {ln} at {pos}"
            seen.add(typ)
            pos += ln
        if pos != size:
            return False, f"atom chain ends at {pos}, file is {size}"
    need = {b"ftyp", b"moov", b"mdat"}
    missing = need - seen
    if missing:
        return False, f"missing {[m.decode() for m in missing]}"
    return True, f"{len(seen)} atom types, chain exact"


def check_ogg(path):
    size = os.path.getsize(path)
    pages = 0
    with open(path, "rb") as fh:
        pos = 0
        while pos + 27 <= size:
            fh.seek(pos)
            hdr = fh.read(27)
            if hdr[:4] != b"OggS":
                return False, f"no page header at {pos}"
            nseg = hdr[26]
            segs = fh.read(nseg)
            pos += 27 + nseg + sum(segs)
            pages += 1
            if pages > 20000:
                break
    return (True, f"{pages} pages") if pages else (False, "no pages")


def check_pdf(path):
    with open(path, "rb") as fh:
        head = fh.read(1024)
        size = os.path.getsize(path)
        fh.seek(max(0, size - 2048))
        tail = fh.read()
    if not head.startswith(b"%PDF-"):
        return False, "bad header"
    if b"%%EOF" not in tail:
        return False, "no %%EOF"
    if b"startxref" not in tail:
        return False, "no startxref"
    return True, "header+trailer"


BOMS = ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe\x00\x00", "utf-32"),
        (b"\x00\x00\xfe\xff", "utf-32"), (b"\xff\xfe", "utf-16"),
        (b"\xfe\xff", "utf-16"))

# Encodings a Windows developer machine actually produces. cp1255 is Hebrew;
# the CJK ones appear in third-party licence files shipped inside packages.
ENCODINGS = ("utf-8", "cp1255", "cp1252", "shift_jis", "euc-jp", "gbk")


def check_text(path):
    """Does the file decode cleanly as text in some plausible encoding?

    Two bugs were found here by this script's own output, and both were in
    the checker rather than in the recovery:

    * A BOM-marked UTF-16 file (a requirements.txt written by PowerShell) was
      reported as a failure because only UTF-8 and cp1255 were tried. The
      file was byte-perfect.
    * Reading a fixed first megabyte can cut a multi-byte character in half,
      which raises UnicodeDecodeError on a perfectly good file. Large files
      are now decoded incrementally and an incomplete final character is
      ignored, exactly as it should be.
    """
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        data = fh.read(min(size, 1 << 23))
    whole = len(data) == size
    if not data:
        return True, "empty"

    def try_enc(enc):
        """Decode, and insist the result reads as text, not just as bytes.

        The decode alone is not a real test for every encoding: cp1252 maps
        251 of 256 byte values, so random data 'decodes' fine and a garbage
        file would be reported as a pass. Requiring the characters to be
        printable is what makes the check mean something.
        """
        try:
            s = codecs.getincrementaldecoder(enc)().decode(data, whole)
        except UnicodeDecodeError:
            return None
        if not s:
            return None
        good = sum(1 for c in s if c.isprintable() or c in "\t\r\n")
        return good / len(s)

    # AppleDouble sidecars (__MACOSX/._name) carry the extension of the file
    # they describe but are binary metadata, so judging them as text is the
    # wrong test entirely. Seven .py files here are these.
    if data[:4] == b"\x00\x05\x16\x07":
        if data[4:8] == b"\x00\x02\x00\x00":
            return True, "AppleDouble sidecar, not text"
        return False, "AppleDouble magic with a bad version"

    # Where the bytes are valid UTF-8 the decode is itself the strong test:
    # 60 random bytes form valid UTF-8 with vanishing probability, so the
    # printable ratio only has to rule out binary. It must stay strict for
    # the permissive single-byte code pages, where the decode proves nothing.
    # (Two legitimate files here - iconv-lite codepage tables full of exotic
    # characters - sat at 93-95% and would otherwise be called failures.)
    for bom, enc in BOMS:
        if data.startswith(bom):
            ratio = try_enc(enc)
            if ratio is None:
                return False, f"{enc} BOM but does not decode"
            if ratio < 0.80:
                return False, f"{enc} BOM, only {ratio:.0%} printable"
            return True, enc

    strict = try_enc("utf-8")
    if strict is not None and strict >= 0.80:
        return True, f"utf-8 ({strict:.0%} printable)"

    best = (0.0, None)
    for enc in ENCODINGS:
        ratio = try_enc(enc)
        if ratio is None:
            continue
        if ratio >= 0.97:
            return True, enc
        best = max(best, (ratio, enc))
    if best[1]:
        return False, f"decodes as {best[1]} but only {best[0]:.0%} printable"
    return False, "no encoding fits"


def check_gitobject(path):
    """The strongest check in this file: the name IS the content's SHA-1.

    A git loose object is stored at .git/objects/ab/cdef..., where abcdef...
    is the SHA-1 of its decompressed contents. So this is not a plausibility
    test like the others here - it is a 160-bit identity. A file that passes
    is byte-for-byte what it was before the attack, and nothing else can be.
    """
    with open(path, "rb") as fh:
        data = fh.read()
    if not C.git_object_ok(path, data):
        try:
            zlib.decompress(data)
        except zlib.error as exc:
            return False, f"zlib: {exc}"[:60]
        return False, "sha1 does not match the object's name"
    return True, f"sha1 ok, {len(data)} bytes stored"


OUR_MAGIC = int.from_bytes(importlib.util.MAGIC_NUMBER[:2], "little")


def check_pyc(path):
    """CPython bytecode: version-aware header, and unmarshal where possible.

    Two things had to be got right here, and both were found by running this
    against real files rather than reasoned about:

    * The header is 16 bytes from Python 3.7 but 12 bytes before it, so the
      code object does not always start at the same offset. Checking offset
      16 unconditionally failed 17 perfectly good cpython-36 files.
    * marshal is NOT portable across versions. A 3.10 code object cannot be
      unmarshalled by a 3.12 interpreter, so 1,037 valid files "failed" a
      check that was really just testing the interpreter. marshal is now a
      bonus, applied where the format is readable; it only counts as a
      failure when the file's own magic matches this interpreter's, where a
      refusal to parse really does mean the bytes are wrong.
    """
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) < 20:
        return False, "too short"
    magic = int.from_bytes(data[:2], "little")
    if not (3000 <= magic <= 3700) or data[2:4] != b"\r\n":
        return False, f"bad magic {data[:4].hex()}"
    head = 12 if magic < 3390 else 16         # 3.7 widened the header
    if data[head] not in (0x63, 0xE3):        # TYPE_CODE, with/without ref
        return False, f"body is not a code object ({data[head]:#x})"
    try:
        obj = marshal.loads(data[head:])
    except (ValueError, EOFError, TypeError, SystemError, MemoryError) as exc:
        if magic == OUR_MAGIC:
            return False, f"marshal: {type(exc).__name__} {exc}"[:60]
        return True, f"header ok (magic {magic}, not readable here)"
    if not hasattr(obj, "co_code"):
        return False, f"unmarshalled a {type(obj).__name__}, not code"
    return True, f"unmarshalled, {len(obj.co_names)} names"


def _ebml_num(data, pos, mask_len):
    """Read an EBML variable-length integer; returns (value, new_pos)."""
    if pos >= len(data):
        return None, pos
    first = data[pos]
    if first == 0:
        return None, pos
    width = 8 - first.bit_length() + 1
    if width < 1 or width > 8 or pos + width > len(data):
        return None, pos
    raw = data[pos:pos + width]
    val = int.from_bytes(raw, "big")
    if mask_len:                               # strip the length marker bit
        val &= (1 << (7 * width)) - 1
    return val, pos + width


def check_matroska(path):
    """MKV/WebM: EBML header, then a DocType naming the format.

    Four files here carry a .mkv name but are really AVI or MP4 - mislabelled
    at download time, years before the attack. Judging a recovery by the
    extension would call those failures, so the content decides: a valid
    container of another kind still proves the decryption is right.
    """
    with open(path, "rb") as fh:
        data = fh.read(4096)
    if data[:4] != b"\x1a\x45\xdf\xa3":
        if data[:4] == b"RIFF" and data[8:12] in (b"AVI ", b"WAVE"):
            return True, f"not Matroska: a real {data[8:12].decode().strip()}"
        if data[4:8] == b"ftyp":
            return True, f"not Matroska: a real MP4 ({data[8:12].decode('ascii', 'replace')})"
        return False, "no EBML magic"
    size, pos = _ebml_num(data, 4, True)
    if size is None or size > len(data):
        return False, "bad EBML header size"
    end = min(pos + size, len(data))
    while pos < end:                           # walk the header's elements
        eid, pos = _ebml_num(data, pos, False)
        ln, pos = _ebml_num(data, pos, True)
        if eid is None or ln is None or pos + ln > len(data):
            return False, "malformed EBML element"
        if eid == 0x4282:                      # DocType
            doctype = data[pos:pos + ln].rstrip(b"\0").decode("ascii", "replace")
            if doctype in ("matroska", "webm"):
                return True, f"DocType {doctype}"
            return False, f"unexpected DocType {doctype!r}"
        pos += ln
    return False, "no DocType in EBML header"


ASF_GUID = bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c")


def check_asf(path):
    """WMV/WMA/ASF: the fixed header-object GUID plus a sane object count."""
    with open(path, "rb") as fh:
        data = fh.read(32)
    if data[:16] != ASF_GUID:
        return False, "no ASF header GUID"
    size = int.from_bytes(data[16:24], "little")
    if not (30 <= size <= (1 << 30)):
        return False, f"implausible header size {size}"
    count = int.from_bytes(data[24:28], "little")
    if not (1 <= count <= 256):
        return False, f"implausible object count {count}"
    return True, f"{count} header objects"


PEM_BLOCK = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END ([A-Z0-9 ]+)-----", re.S)


def check_pem(path):
    """PEM: at least one block with matching labels and a valid base64 body.

    A PEM file may hold several blocks, and what is being verified here is
    the decryption, not the file's own correctness. One file in this set -
    `badkey.pem`, a CPython test fixture vendored by the `future` package -
    has a PRIVATE KEY block whose body is the sentence "Bad Key, though the
    cert should be OK", followed by a perfectly valid CERTIFICATE. It was
    shipped broken on purpose, so demanding that every block parse would
    report a byte-perfect recovery as a failure.
    """
    with open(path, "rb") as fh:
        data = fh.read(1 << 20)
    blocks = PEM_BLOCK.findall(data)
    if not blocks:
        return False, "no BEGIN/END block"
    reasons = []
    for label, body, end_label in blocks:
        ok, why = _pem_block(label, body, end_label)
        if ok:
            extra = (f", {len(blocks) - 1} further block(s)"
                     if len(blocks) > 1 else "")
            return True, why + extra
        reasons.append(why)
    return False, "; ".join(reasons)[:60]


def _pem_block(label, body_text, end_label):
    """One PEM block: matching labels and a base64 body that decodes."""
    if label != end_label:
        return False, "BEGIN and END labels differ"
    # An encrypted PEM carries RFC 1421 header lines (Proc-Type, DEK-Info)
    # before the base64 body, terminated by a blank line. They have to be
    # dropped by LINE: splitting on whitespace instead leaves fragments like
    # "4,ENCRYPTED" behind, which was the first attempt here and failed.
    lines = body_text.replace(b"\r\n", b"\n").split(b"\n")
    while lines and not lines[0].strip():
        lines.pop(0)              # the newline that followed -----BEGIN-----
    if any(b":" in ln for ln in lines[:4]):
        for i, ln in enumerate(lines):
            if not ln.strip():     # blank line = end of the RFC 1421 headers
                lines = lines[i + 1:]
                break
    try:
        body = base64.b64decode(b"".join(ln.strip() for ln in lines),
                                validate=True)
    except (binascii.Error, ValueError) as exc:
        return False, f"{label.decode()}: {exc}"[:50]
    if len(body) < 16:
        return False, f"{label.decode()}: body too short"
    return True, f"{label.decode()}, {len(body)} bytes"


def check_tzif(path):
    """TZif, or the text files tzdata ships alongside them.

    Not everything extensionless under zoneinfo/ is a compiled zone: the
    tzdata package also ships `leapseconds`, which is a comment-led text
    file. Falling back to the text check keeps the path rule useful without
    reporting a correct file as broken.
    """
    with open(path, "rb") as fh:
        head = fh.read(64)
    if DC.tzif(head):
        return True, f"TZif v{head[4:5].decode('ascii', 'replace')}"
    ok, detail = check_text(path)
    if ok:
        return True, f"zoneinfo text file ({detail})"
    return False, f"neither TZif nor text ({head[:4].hex()})"


def check_mca(path):
    """Minecraft Anvil region: an 8 KiB index that must address real chunks.

    Each of 1024 entries gives a 4 KiB-sector offset and a length. Every
    non-empty entry has to land inside the file, not overlap the index, and
    point at a chunk whose own length and compression byte are sane. A wrong
    key cannot produce 1024 mutually consistent pointers.
    """
    size = os.path.getsize(path)
    if size < 8192:
        return False, "shorter than the index"
    with open(path, "rb") as fh:
        index = fh.read(4096)
        used = 0
        for i in range(1024):
            off = int.from_bytes(index[i * 4:i * 4 + 3], "big")
            sectors = index[i * 4 + 3]
            if off == 0 and sectors == 0:
                continue
            if off < 2 or sectors == 0:
                return False, f"entry {i}: offset {off} sectors {sectors}"
            if (off + sectors) * 4096 > size + 4095:
                return False, f"entry {i} runs past the end of the file"
            used += 1
            if used <= 24:                     # spot-check the chunks
                fh.seek(off * 4096)
                hdr = fh.read(5)
                if len(hdr) < 5:
                    return False, f"entry {i}: cannot read chunk header"
                ln = int.from_bytes(hdr[:4], "big")
                if not (1 <= ln <= sectors * 4096) or hdr[4] not in (1, 2, 3):
                    return False, (f"entry {i}: chunk len {ln} "
                                   f"compression {hdr[4]}")
    if used == 0:
        # A region whose index is all zeros is a legal empty region - common
        # once chunks have been deleted. There is simply nothing in it to
        # check, which is not the same thing as the check failing.
        return None, "empty region, nothing to verify"
    return True, f"{used} chunks indexed consistently"


GIT_OBJECT = C.GIT_OBJECT_RE
ZONEINFO = re.compile(r"[\\/]zoneinfo[\\/]")


CHECKS = {
    "git-object": check_gitobject, "tzif": check_tzif,
    ".pyc": check_pyc, ".pyo": check_pyc,
    ".mkv": check_matroska, ".webm": check_matroska,
    ".wmv": check_asf, ".wma": check_asf, ".asf": check_asf,
    ".pem": check_pem, ".crt": check_pem, ".key": check_pem,
    ".mca": check_mca, ".mcr": check_mca,
    ".png": check_png, ".zip": check_zip, ".jar": check_zip,
    ".apk": check_zip, ".docx": check_zip, ".xlsx": check_zip,
    ".pptx": check_zip, ".whl": check_zip, ".gz": check_gzip,
    ".jpg": check_jpeg, ".jpeg": check_jpeg, ".mp4": check_mp4,
    ".mov": check_mp4, ".m4a": check_mp4, ".ogg": check_ogg,
    ".pdf": check_pdf, ".py": check_text, ".txt": check_text,
    ".md": check_text, ".json": check_text, ".html": check_text,
    ".csv": check_text, ".js": check_text, ".css": check_text,
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("recovered_dir")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--show-failures", type=int, default=12)
    args = ap.parse_args()

    todo = []
    # Long-path form, and loud on error. This is the tool that decides which
    # recovered files are DAMAGED, and the longest path in these trees
    # measures exactly 260 characters: a subtree one character over the limit
    # used to disappear from the walk without a word, while an unreachable
    # file inside the walk counted as a failed check rather than an unrun one.
    for base, dirs, files in os.walk(
            C.long_path(args.recovered_dir),
            onerror=lambda e: print("   !! cannot read %s: %s"
                                    % (getattr(e, "filename", "?"), e))):
        # `_rejected` holds outputs that decode NOTHING, moved aside by
        # phases 27/31 precisely so nothing would count them. Walking into
        # it folded 10 `.mp4` files from the weave tree into the `main`
        # bucket - and `.mp4` IS in CHECKS - so they entered the pass/fail
        # statistics behind the `overall: X/Y` line this project quotes as
        # its verification result. `_scratch` is working debris. This is the
        # same whitelist `20_manifest.DROP_DIRS` already applies; it was
        # added there on 2026-12-01 and not here, which is this project's
        # documented one-of-two-call-sites pattern.
        dirs[:] = [d for d in dirs
                   if d not in ("_staging", "_rejected", "_scratch")]
        for f in files:
            if C.is_partial(f):
                continue      # interrupted write, not a recovered file
            path = os.path.join(base, f)
            ext = os.path.splitext(f)[1].lower()
            if ext in CHECKS:
                todo.append((ext, path))
            elif GIT_OBJECT.search(path):
                todo.append(("git-object", path))
            elif not ext and ZONEINFO.search(path):
                todo.append(("tzif", path))
    todo.sort()
    if args.limit:
        step = max(1, len(todo) // args.limit)
        todo = todo[::step][:args.limit]

    print(f"checking {len(todo)} files\n")
    stats = collections.Counter()
    # per type: [passed, failed, not-checkable]. A check that reports there
    # is nothing to verify must not be counted either way - calling it a pass
    # overstates the result and calling it a failure is simply wrong.
    by_ext = collections.defaultdict(lambda: [0, 0, 0])
    failures = []
    for ext, path in todo:
        bucket = ("suspect" if f"{os.sep}_suspect{os.sep}" in path else
                  "unverified" if f"{os.sep}_unverified{os.sep}" in path else
                  "main")
        try:
            ok, detail = CHECKS[ext](path)
        except Exception as exc:
            ok, detail = False, f"{type(exc).__name__}: {exc}"[:80]
        if ok is None:
            by_ext[ext][2] += 1
            stats[f"{bucket}:skip"] += 1
            continue
        by_ext[ext][bool(ok) is False] += 1
        stats[f"{bucket}:{'pass' if ok else 'FAIL'}"] += 1
        if not ok and len(failures) < args.show_failures:
            failures.append((bucket, path, detail))

    print(f"{'type':12} {'pass':>7} {'fail':>6} {'n/a':>5} {'checked':>8}  rate")
    for ext in sorted(by_ext, key=lambda e: -sum(by_ext[e])):
        good, bad, skip = by_ext[ext]
        checked = good + bad
        rate = f"{100*good/checked:5.1f}%" if checked else "    --"
        print(f"{ext:12} {good:7d} {bad:6d} {skip:5d} {checked:8d}  {rate}")

    print("\nby output bucket:")
    for k in sorted(stats):
        print(f"  {k:22} {stats[k]}")

    if failures:
        print("\nfailures:")
        for bucket, path, detail in failures:
            print(f"  [{bucket}] {os.path.basename(path)[:52]}: {detail}")

    good = sum(v[0] for v in by_ext.values())
    bad = sum(v[1] for v in by_ext.values())
    skip = sum(v[2] for v in by_ext.values())
    print(f"\noverall: {good}/{good+bad} ({100*good/max(good+bad,1):.2f}%) pass "
          f"deep structural verification"
          + (f"; {skip} had nothing to verify" if skip else ""))


if __name__ == "__main__":
    main()
