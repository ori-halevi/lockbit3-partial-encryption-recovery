"""Shared constants, path safety and output verification.

The footer layout lives here in one place: five copies of the same offsets is
exactly the kind of drift that produces silently wrong keys.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import sys
import unicodedata
import zlib

# --- footer layout -------------------------------------------------------
TRAILER = 0x86      # [info_len u16][checksum u32][RSA key blob 128]
FIXED = 82          # filename_size(2) skipped(8) before(4) after(4) key(64)
META = 18           # filename_size + skipped + before + after
KEYLEN = 64
CHUNK = 0x20000     # 128 KiB body chunk

# --- verified crypto parameters -----------------------------------------
# Established empirically against this data set, not assumed:
#   * 20 rounds, no byte swap, the 64-byte file key IS the Salsa20 state
#     (97.5% of 600 files decrypt to their correct type signature)
#   * block counter in words 8/9, continuing across encrypted chunks and not
#     advancing across skipped ones
#   * skipped_bytes is measured from the START of the last decrypted chunk,
#     so the gap after it is (skipped_bytes - CHUNK)
# Confirmed by CRC32: 60/60 PNG files and ZIP archives up to 827 MiB.
ROUNDS = 20
COUNTER = "words8_9"
BYTESWAP = False


def utf8_console():
    """Hebrew filenames crash a cp1252 console or a redirected stdout."""
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        try:
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
        except (AttributeError, ValueError):
            setattr(sys, name, io.TextIOWrapper(
                stream.buffer, encoding="utf-8", errors="backslashreplace"))


# --- Windows path handling ----------------------------------------------
RESERVED = {"CON", "PRN", "AUX", "NUL", "CLOCK$"}
RESERVED |= {f"COM{i}" for i in range(1, 10)}
RESERVED |= {f"LPT{i}" for i in range(1, 10)}
BAD_CHARS = '<>:"|?*'


def long_path(p):
    """Prefix so Windows accepts paths over 260 characters."""
    p = os.path.abspath(p)
    if os.name != "nt" or p.startswith("\\\\?\\"):
        return p
    if p.startswith("\\\\"):
        return "\\\\?\\UNC\\" + p[2:]
    return "\\\\?\\" + p


def safe_component(name):
    """Make one path component safe on Windows. Returns (name, changed)."""
    original = name
    name = "".join("_" if c in BAD_CHARS or ord(c) < 32 else c for c in name)
    stem = name.split(".")[0].upper()
    if stem in RESERVED:
        name = "_" + name
    name = name.rstrip(" .")
    if not name:
        name = "_unnamed"
    return name, name != original


def safe_relpath(rel):
    parts = []
    changed = False
    for part in rel.replace("\\", "/").split("/"):
        if part in ("", ".", ".."):
            changed = True
            continue
        p, ch = safe_component(part)
        changed |= ch
        parts.append(p)
    return os.path.join(*parts) if parts else "_unnamed", changed


def _unprefix(p):
    r"""Drop a Windows extended-length prefix before comparing paths.

    os.path.realpath KEEPS a \\?\ prefix, and os.path.splitdrive reports the
    drive of \\?\H:\x as '\\?\H:' rather than 'H:'. So a path spelled with
    the prefix defeated BOTH halves of the guard below at once - measured:
    assert_outside(r'\\?\H:\<evidence tree>\out', <that root>)
    returned without raising, and so did the source root itself. Every tool
    here passes long_path()-style strings around, so that spelling is one
    typo away rather than hypothetical.
    """
    if p.startswith("\\\\?\\UNC\\"):
        return "\\\\" + p[8:]
    if p.startswith("\\\\?\\"):
        return p[4:]
    return p


PART_SUFFIX = ".part"


def is_partial(name):
    """Is this the leftover of an interrupted `atomic_out` write?

    `atomic_out` has to keep its temporary beside the final file, because
    `os.replace` is only atomic within one volume. So an interrupted salvage
    now leaves a `.part` file inside the OUTPUT tree, and every tool that
    walks that tree would otherwise treat it as a recovered file: the
    verifier would report it as corrupt, revalidate would quarantine it, and
    the manifest would index it. It is none of those things - it is debris.
    """
    return name.lower().endswith(PART_SUFFIX)


@contextlib.contextmanager
def atomic_out(dst, suffix=PART_SUFFIX):
    """Write to `dst` through a .part file that is renamed only on success.

    WHY THIS EXISTS, measured rather than assumed. A salvage writes media in
    1 MiB chunks straight to the final path, so an interruption - a crash, a
    short read raised mid-loop, Ctrl-C, a full disk - leaves a file that is
    PARTIAL and NON-EMPTY at exactly the name a finished file would have.
    `--skip-done` then treats it as proof the work was done, because its test
    is `size > 0`, and every later rerun skips it. The result is a truncated
    output that looks finished, in a tree whose whole purpose is to be
    trustworthy. That is the worst failure mode this project can have: not
    losing data, but reporting data as recovered when it is not.

    A crash now leaves `dst.part`, which no `--skip-done` test matches, so
    the next run redoes the file. `os.replace` is atomic on NTFS, so the
    final path only ever holds a complete file.

    Yields the open binary handle. On an exception the .part file is removed
    and the exception propagates - a partial salvage must never be kept.
    """
    tmp = long_path(dst + suffix)
    d = os.path.dirname(tmp)
    if d:
        os.makedirs(d, exist_ok=True)
    fh = open(tmp, "wb")
    try:
        yield fh
    except BaseException:
        # BaseException, not Exception: KeyboardInterrupt and SystemExit are
        # exactly the interruptions that produced the partial files.
        fh.close()
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    # `close()` is where a deferred write error surfaces - a full disk is
    # discovered on flush, not on write - so it belongs inside the guarded
    # region. Outside it, a failing close left the `.part` file behind. No
    # false success either way (`is_partial` excludes it everywhere), but
    # the cleanup is the whole point of the helper.
    try:
        fh.close()
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, long_path(dst))


_SOURCE_ROOT = None


def source_root():
    """The encrypted source tree's root, read from the project's own data.

    Several phases take only an output or scratch directory and never open
    the key store, so they had nothing to pass to `assert_outside` and
    skipped the guard entirely - which is how `13_dedupe.py --apply` could
    be pointed at the evidence tree on H: and start deleting inside it.
    Reading the root here closes that gap without making every phase load a
    key store it does not need.

    The smaller store is tried first: both carry the same `root`, and
    footers.pickle is 34 MiB. Returns None if neither is present, and the
    caller must then decide - see `assert_outside_source`.
    """
    global _SOURCE_ROOT
    if _SOURCE_ROOT is not None:
        return _SOURCE_ROOT or None
    import pickle
    here = os.path.dirname(os.path.abspath(__file__))
    for name in ("keys_v19.pickle", "footers.pickle"):
        p = os.path.join(here, name)
        if not os.path.exists(p):
            continue
        try:
            with open(p, "rb") as fh:
                root = pickle.load(fh).get("root")
        except Exception:
            continue
        if root:
            _SOURCE_ROOT = root
            return root
    _SOURCE_ROOT = ""      # looked, found nothing; do not look again
    return None


def assert_outside_source(out_dir):
    """`assert_outside` for a phase that was never given the source root.

    Refuses loudly when the root cannot be determined, rather than passing
    silently: a guard that disables itself when its input is missing is the
    same as no guard, and this one stands between `--apply` and the only
    copy of the evidence.
    """
    root = source_root()
    if not root:
        raise SystemExit(
            "cannot determine the encrypted source root (no keys_v19.pickle "
            "or footers.pickle next to the scripts), so the guard that keeps "
            "writes off the evidence volume cannot run. Refusing.")
    assert_outside(out_dir, root)


# K: is an ST4000LM024 with 2,510 uncorrectable sectors (measured
# 2026-11-21). Safety rule 4 forbids it as a target, and until now that rule
# lived only inside `28_mft_undelete.py` - the other fifteen writers in this
# pipeline would have accepted it in silence.
FORBIDDEN_DRIVES = {"k:"}


def assert_outside(out_dir, source_root):
    """Refuse to write anywhere inside the volume we are recovering from."""
    # RESOLVE first, strip the prefix second. The other order looks
    # equivalent and is not: `_unprefix` turns `\\?\Volume{GUID}\x` into the
    # RELATIVE path `Volume{GUID}\x`, which `realpath` then resolves against
    # the current directory - so the guard concluded "this is on C:" for a
    # path that names the evidence volume by its GUID, while every writer got
    # the original string and landed on H:. Measured 2026-12-09: that path
    # was ALLOWED; resolving first yields `H:\pwned` and it is refused.
    a = _unprefix(os.path.realpath(out_dir)).rstrip("\\/").lower()
    b = _unprefix(os.path.realpath(source_root)).rstrip("\\/").lower()
    # A UNC path can name the same volume under a share - `\\localhost\H$\x`
    # resolved and compared as ALLOWED - and `splitdrive` hands back
    # `\\localhost\H$`, which no drive-letter comparison can match. This
    # project has no legitimate UNC target, so the whole shape is refused
    # rather than compared. Same failure class as the `\\?\` bypass of
    # 2026-11-27, under a different spelling.
    for name, p in (("output", a), ("source", b)):
        if p.startswith("\\\\"):
            raise SystemExit(
                f"refusing to run: the {name} path {out_dir!r} is a UNC path. "
                f"It can name the evidence volume under a share name that "
                f"this guard cannot compare with a drive letter. Use a "
                f"drive-letter path.")
    if os.path.splitdrive(a)[0].lower() in FORBIDDEN_DRIVES:
        raise SystemExit(
            f"refusing to run: {out_dir!r} is on a drive this project "
            f"forbids as a target (2,510 uncorrectable sectors).")
    if a == b or a.startswith(b + os.sep) or b.startswith(a + os.sep):
        raise SystemExit(
            f"refusing to run: output {out_dir!r} is inside the source tree "
            f"{source_root!r}. The source must stay untouched.")
    da, db = os.path.splitdrive(a)[0], os.path.splitdrive(b)[0]
    if da and da == db:
        raise SystemExit(
            f"refusing to run: output is on the same drive ({da}) as the "
            f"encrypted source. Write recovered data to a different disk.")


# --- output verification -------------------------------------------------
MAGIC = {
    ".png": [b"\x89PNG\r\n\x1a\n"], ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"], ".gif": [b"GIF87a", b"GIF89a"],
    ".bmp": [b"BM"], ".pdf": [b"%PDF-"], ".zip": [b"PK\x03\x04", b"PK\x05\x06"],
    ".jar": [b"PK\x03\x04"], ".docx": [b"PK\x03\x04"], ".xlsx": [b"PK\x03\x04"],
    ".pptx": [b"PK\x03\x04"], ".whl": [b"PK\x03\x04"], ".apk": [b"PK\x03\x04"],
    ".gz": [b"\x1f\x8b"], ".7z": [b"7z\xbc\xaf\x27\x1c"], ".rar": [b"Rar!"],
    ".ogg": [b"OggS"], ".wav": [b"RIFF"], ".webp": [b"RIFF"], ".avi": [b"RIFF"],
    ".mp3": [b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"],
    ".flac": [b"fLaC"], ".ttf": [b"\x00\x01\x00\x00", b"true"],
    ".otf": [b"OTTO"], ".exe": [b"MZ"], ".dll": [b"MZ"], ".pyd": [b"MZ"],
    ".sys": [b"MZ"], ".ico": [b"\x00\x00\x01\x00"],
    ".class": [b"\xca\xfe\xba\xbe"], ".sqlite": [b"SQLite format 3\x00"],
    ".db": [b"SQLite format 3\x00"], ".psd": [b"8BPS"],
    ".mp4": [b"ftyp"], ".mov": [b"ftyp"], ".m4a": [b"ftyp"],
}
TEXTY = {".py", ".txt", ".md", ".json", ".js", ".html", ".htm", ".css", ".csv",
         ".ini", ".xml", ".ts", ".qml", ".bat", ".ps1", ".yml", ".yaml", ".log",
         ".srt", ".sql", ".c", ".h", ".cpp", ".java", ".cfg", ".conf", ".pyi"}


def looks_texty(data):
    """Plausible text, including UTF-8 and Windows-1255 Hebrew."""
    if not data:
        return False
    if data[:3] == b"\xef\xbb\xbf" or data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return True

    def ratio(text):
        if not text:
            return 0.0
        good = sum(1 for c in text
                   if c in "\t\r\n" or 32 <= ord(c) <= 126
                   or "֐" <= c <= "׿" or "‎" <= c <= "‏")
        return good / len(text)

    for cut in range(4):                      # tolerate a cut multibyte char
        chunk = data[:len(data) - cut] if cut else data
        try:
            return ratio(chunk.decode("utf-8")) > 0.90
        except UnicodeDecodeError:
            continue
    try:
        return ratio(data.decode("cp1255")) > 0.90
    except UnicodeDecodeError:
        return False

    # Deliberately NOT extended to shift_jis / gbk / cp1252. Doing that was
    # tried and measured: 8.4% of random 64-byte blocks passed, because in a
    # CJK code page almost every high byte pair decodes to a printable
    # ideograph, so the printable-ratio test stops filtering anything. The
    # cost was a gate that would bucket wrong keys as "ok"; the benefit was
    # one Japanese licence file landing in the clean output instead of
    # _suspect. 07_verify_output does recognise those encodings, where a
    # whole file rather than a 64-byte head makes the test meaningful.


def verify_head(original_name, head):
    """Return 'ok', 'bad' or 'unknown' for a decrypted file's first bytes."""
    ext = os.path.splitext(original_name)[1].lower()
    if ext in MAGIC:
        sigs = MAGIC[ext]
        if ext in (".mp4", ".mov", ".m4a"):
            return "ok" if b"ftyp" in head[:16] else "bad"
        return "ok" if any(head.startswith(m) for m in sigs) else "bad"
    if ext in TEXTY:
        return "ok" if looks_texty(head) else "bad"
    return "unknown"


# --- git objects: the one file type that proves its own correctness -------
#
# A git loose object lives at .git/objects/ab/cdef... where abcdef... is the
# SHA-1 of its decompressed contents. That makes it a 160-bit identity check
# rather than a plausibility test: a file that passes is byte-for-byte the
# original. It lives here, not in deep_checks, because the brute-force
# search, the decryptor and the output verifier all need the same one.
GIT_OBJECT_RE = re.compile(
    r"[\\/]\.git[\\/]objects[\\/][0-9a-f]{2}[\\/][0-9a-f]{38}$", re.I)


def git_object_ok(original_relpath, body):
    """True if `body` decompresses to something hashing to its own name."""
    try:
        full = zlib.decompress(body)
    except zlib.error:
        return False
    parts = original_relpath.replace("\\", "/").rstrip("/").split("/")
    if len(parts) < 2:
        return False
    want = (parts[-2] + parts[-1]).lower()
    return hashlib.sha1(full).hexdigest() == want


def sanity_meta(skipped, before, after, body_len):
    """Reject metadata that cannot describe a real file.

    These three fields are build-time configuration, identical in every file
    the same payload encrypted (here: skipped=5373952, before=after=3). They
    are NOT scaled to the individual file, so a 2 KiB text file still carries
    skipped=5373952 - it simply ends before the first gap is reached. Bounding
    them against this file's own length would reject perfectly good metadata,
    so only absolute implausibility counts as corruption.
    """
    if before > 0xFFFF or after > 0xFFFF:
        return False
    if skipped and (skipped % CHUNK or skipped > 1 << 40):
        return False
    return True


def write_manifest(out_dir, data):
    path = os.path.join(out_dir, "_recovery_manifest.json")
    with open(long_path(path), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)


def read_manifest(out_dir):
    path = os.path.join(out_dir, "_recovery_manifest.json")
    try:
        with open(long_path(path), "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def nfc(s):
    return unicodedata.normalize("NFC", s)
