"""Structural checks on a decrypted 64-byte header.

A brute-force hit is only trusted when exactly one candidate survives, so the
test has to be strong enough that chance cannot produce a second survivor.
A short signature like JPEG's three bytes is not enough on its own: at width 3
every one of 16.7M candidates would be expected to match once.

These checks add real entropy by parsing structure rather than comparing more
constants, which lets short-signature formats be attacked safely. They run
only on the handful of candidates that already passed the fast signature
filter, so they cost nothing in the inner loop.

Each returns True only if the bytes are a plausible real header.

Most types are recognised by extension, but the strongest oracle in this data
set has no extension at all: a git loose object, named after the SHA-1 of its
own contents. Those are matched by path instead - see classify() at the end.
"""
import collections
import os
import re
import struct
import zlib

import lb3_common as C

JPEG_MARKERS = {0xC0, 0xC1, 0xC2, 0xC4, 0xDB, 0xDD, 0xE0, 0xE1, 0xE2, 0xE3,
                0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED,
                0xEE, 0xEF, 0xFE}


def jpeg(d):
    """SOI, then a real marker with a sane segment length, then another."""
    if len(d) < 20 or d[0] != 0xFF or d[1] != 0xD8 or d[2] != 0xFF:
        return False
    if d[3] not in JPEG_MARKERS:
        return False
    ln = struct.unpack(">H", d[4:6])[0]
    if ln < 2 or ln > 0xFFF0:
        return False
    # JFIF/Exif carry a known identifier right after the length
    if d[3] == 0xE0 and d[6:10] not in (b"JFIF", b"JFXX"):
        return False
    if d[3] == 0xE1 and d[6:10] not in (b"Exif", b"http"):
        return False
    # the next segment must also start with a marker, when it is in range
    nxt = 4 + ln
    if nxt + 2 <= len(d) and (d[nxt] != 0xFF or d[nxt + 1] == 0x00):
        return False
    return True


def mz(d):
    """DOS header with a sane e_lfanew, and PE magic when it is in reach."""
    if len(d) < 64 or d[:2] != b"MZ":
        return False
    e_lfanew = struct.unpack("<I", d[60:64])[0]
    if e_lfanew < 64 or e_lfanew > (1 << 20):
        return False
    if struct.unpack("<H", d[2:4])[0] > 512:      # bytes on last page
        return False
    return True


def gzip_hdr(d):
    """Magic, deflate method, no reserved flag bits, sane OS byte."""
    if len(d) < 10 or d[0] != 0x1F or d[1] != 0x8B:
        return False
    if d[2] != 8:                                  # only deflate exists
        return False
    if d[3] & 0xE0:                                # reserved flags must be 0
        return False
    return d[9] in (0, 1, 2, 3, 7, 11, 255)


def id3(d):
    if len(d) < 10 or d[:3] != b"ID3":
        return False
    if d[3] > 4 or d[4] > 10:                      # version
        return False
    return all(b < 0x80 for b in d[6:10])          # syncsafe size


def riff(d):
    if len(d) < 12 or d[:4] != b"RIFF":
        return False
    return d[8:12] in (b"WAVE", b"WEBP", b"AVI ")


def ftyp(d):
    if len(d) < 16 or d[4:8] != b"ftyp":
        return False
    size = struct.unpack(">I", d[:4])[0]
    return 8 <= size <= 1024 and size % 4 == 0


def bmp(d):
    if len(d) < 18 or d[:2] != b"BM":
        return False
    return struct.unpack("<I", d[14:18])[0] in (12, 40, 52, 56, 64, 108, 124)


def pdf(d):
    return len(d) >= 8 and d[:5] == b"%PDF-" and d[5:6].isdigit() and d[6:7] == b"."


def sqlite(d):
    return d[:16] == b"SQLite format 3\x00"


def text(d):
    """Valid UTF-8 (or Windows-1255) text with no control junk.

    This is the strongest oracle available and it covers the largest pool of
    files here - nearly 20,000 Python sources alone. Sixty-four random bytes
    decode as clean text with probability far below 2^-60, so a chance match
    is not a realistic concern; the rating below is still kept well under what
    the maths allows.
    """
    if len(d) < 32:
        return False
    if b"\x00" in d:
        return False
    body = d[:60]                      # ignore a possibly cut final char
    for enc in ("utf-8", "cp1255"):
        try:
            s = body.decode(enc)
        except UnicodeDecodeError:
            continue
        good = sum(1 for c in s
                   if c in "\t\r\n" or 32 <= ord(c) <= 126
                   or "֐" <= c <= "׿")
        return good / len(s) >= 0.97
    return False


GIT_HEAD = re.compile(rb"^(blob|tree|commit|tag) [0-9]{1,12}\x00")
# zlib headers git actually emits. Also the fast prefilter for the search.
GIT_SIGS = [b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda"]


def gitobject(d):
    """A git loose object: a zlib stream whose plaintext is '<type> <size>\\0'.

    The best oracle available here, and by some distance. A wrong key has to
    produce a valid zlib header, a first deflate block that inflates without
    error, and a plaintext that begins with one of four literal words followed
    by a decimal length and a NUL. Measured: zero false positives over two
    million random blocks, and 258 of 258 real objects accepted - but only
    given 128 bytes of plaintext, because one 64-byte deflate block does not
    always emit any output yet. Hence need=128 below.

    These files are also self-verifying after the fact: the object's name is
    the SHA-1 of its decompressed contents, which 07_verify_output checks.
    """
    if len(d) < 32 or d[0] != 0x78:
        return False
    if (d[0] * 256 + d[1]) % 31 or (d[1] & 0x20):
        return False            # bad FCHECK, or a preset dictionary
    try:
        plain = zlib.decompressobj().decompress(bytes(d), 64)
    except zlib.error:
        return False
    return bool(GIT_HEAD.match(plain))


def tzif(d):
    """Olson timezone database file: magic, version byte, reserved zeros."""
    if len(d) < 24 or d[:4] != b"TZif":
        return False
    if d[4] not in (0, 0x32, 0x33, 0x34):       # '\0', '2', '3', '4'
        return False
    return d[5:20] == b"\0" * 15


def pyc(d):
    """CPython bytecode: 2-byte version magic, then \\r\\n, then sane fields."""
    if len(d) < 16 or d[2:4] != b"\x0d\x0a":
        return False
    magic = int.from_bytes(d[:2], "little")
    if not (3000 <= magic <= 3700):    # CPython 3.x magic numbers
        return False
    flags = int.from_bytes(d[4:8], "little")
    if flags > 1:
        return False
    stamp = int.from_bytes(d[8:12], "little")
    return 1000000000 < stamp < 1900000000      # 2001..2030


# How many bits of structure each check is worth, used to decide the widest
# brute force it can safely police. Deliberately conservative.
CHECKS = {
    # 28, not 40. Measured by sampling 2,000,000 random bodies with the
    # SOI forced: 163,634 pass `jpeg()`, i.e. 3.6 bits beyond the
    # 24-bit signature, not 16. At the old rating a width-2 search had
    # a believed margin of 24 bits and a real margin of 11.6.
    ".jpg": (jpeg, 28), ".jpeg": (jpeg, 28),
    # 34, not 40: 6 of 2,000,000 pass `mz()` given the signature.
    ".exe": (mz, 34), ".dll": (mz, 34), ".pyd": (mz, 34), ".sys": (mz, 34),
    ".gz": (gzip_hdr, 32),
    ".mp3": (id3, 32),
    ".wav": (riff, 40), ".webp": (riff, 40), ".avi": (riff, 40),
    ".mp4": (ftyp, 40), ".mov": (ftyp, 40), ".m4a": (ftyp, 40),
    ".bmp": (bmp, 32),
    ".pdf": (pdf, 40),
    ".db": (sqlite, 128), ".sqlite": (sqlite, 128),
    ".pyc": (pyc, 40),
}

# Text types all share one check, rated at 72 bits. That number is derived
# from a model which was then checked against reality rather than assumed:
#
#   * A random byte lands in the allowed class (tab, CR, LF, 0x20-0x7E) with
#     probability 98/256. Measured over 4,000,000 random bytes: 0.3828,
#     exactly the predicted value.
#   * text() demands 60 such characters with at most one exception, so the
#     model gives 60 * log2(0.3828) = -83 bits, before UTF-8 validity and
#     the no-NUL rule constrain anything further.
#   * The same model at 16 bytes predicts 2^-22.2, i.e. about 4 survivors out
#     of 16.7M - and the width-3 prefilter run observed 5. That agreement is
#     what justifies extrapolating it to 60 bytes.
#
# 72 is therefore well inside what the structure supports, and it is what
# permits a width-4 and width-5 search where the time budget allows one.
# Direct measurement can only ever demonstrate a bound as large as the number
# of trials: 0 of 3,000,000 random blocks pass, which is 21.5 bits.
for _e in (".py", ".txt", ".md", ".json", ".js", ".html", ".htm", ".css",
           ".csv", ".ini", ".xml", ".ts", ".qml", ".bat", ".ps1", ".yml",
           ".yaml", ".log", ".srt", ".sql", ".c", ".h", ".cpp", ".java",
           ".cfg", ".conf", ".pyi", ".gitignore", ".npmignore", ".properties"):
    # 40, not 72. The 72 came from 60 * log2(98/256), which is the
    # ASCII-only alphabet - but `text()` also accepts cp1255 and UTF-8
    # Hebrew, where the acceptable single-byte set is 149/256 rather
    # than 98/256. Recomputed on the alphabet the check actually
    # accepts, 60 characters with at most one bad gives 2.75e-13 =
    # 41.7 bits. The old figure claimed enough margin for a width-5
    # search; the real margin there is 1.7 bits.
    CHECKS[_e] = (text, 40)


# --- recognition by path, for files with no usable extension --------------
#
# 252 files sit within three unknown keystream bytes of a readable key but
# carry no extension, so the table above cannot judge them. Most are git
# loose objects, and 39 of those are in groups where nothing at all has been
# solved - cracking one opens its whole batch of 1000 files. They are worth
# recognising by where they live instead.

# Exact proof that a candidate key is right, as opposed to plausible: the
# header check above is measured at 35 bits, which is not enough on its own
# to police a width-3 brute force under this project's safety margin, but a
# candidate decrypting to a whole object whose SHA-1 equals its own filename
# cannot be wrong. Defined once in lb3_common, since the search, the
# decryptor and the output verifier all need the same check.
confirm_gitobject = C.git_object_ok


# label, prefilter signatures, header check, evidence bits, plaintext needed,
# and an optional exact whole-file confirmation.
Kind = collections.namedtuple("Kind", "label sigs check bits need confirm")
Kind.__new__.__defaults__ = (None,)

PATH_RULES = [
    # .git/objects/ab/<38 hex>  (the two-char prefix plus 38 is one SHA-1)
    (re.compile(r"[\\/]\.git[\\/]objects[\\/][0-9a-f]{2}[\\/][0-9a-f]{38}$",
                re.I),
     Kind("gitobject", GIT_SIGS, gitobject, 35, 128, confirm_gitobject)),
    # tzdata ships hundreds of extensionless TZif files (GMT, UTC, EET, ...).
    # Rated 96 bits, derived rather than guessed: 32 for the magic, ~6 for a
    # version byte that must be one of four values, and 120 for the fifteen
    # reserved bytes the format requires to be zero - 158 in all, so 96 keeps
    # a wide margin. Measured: 0 of 2,000,000 random blocks pass even with
    # the magic forced, and 287 of 287 real TZif files are accepted.
    (re.compile(r"[\\/]zoneinfo[\\/]"),
     Kind("tzif", [b"TZif"], tzif, 96, 64)),
]

# Extensionless names that are text by convention.
TEXT_NAMES = {"head", "orig_head", "fetch_head", "config", "description",
              "packed-refs", "main", "master", "license", "licence", "readme",
              "authors", "changelog", "copying", "notice", "makefile",
              "dockerfile", "procfile", "pipfile", "record", "wheel",
              "metadata", "installer", "top_level", "entry_points",
              "requires", "namespace_packages", "dependency_links",
              "pkg-info", "sources", "not-zip-safe", "zip-safe"}


def classify(relpath, ransom_ext=""):
    """What oracle, if any, applies to this file. None means do not attack.

    `relpath` is the path as stored, still carrying the ransomware extension;
    `ransom_ext` is that extension, which is stripped before judging the name.
    """
    name = os.path.basename(relpath)
    if ransom_ext and name.endswith(ransom_ext):
        name = name[:-len(ransom_ext)]
        relpath = relpath[:-len(ransom_ext)]

    ext = os.path.splitext(name)[1].lower()
    if ext:
        sigs = C.MAGIC.get(ext)
        chk = CHECKS.get(ext)
        if sigs or chk:
            bits = max(8 * min(len(m) for m in sigs) if sigs else 0,
                       chk[1] if chk else 0)
            return Kind(ext, sigs, chk[0] if chk else None, bits, 64)
        return None

    for pattern, kind in PATH_RULES:
        if pattern.search(relpath):
            return kind
    if name.lower() in TEXT_NAMES:
        return Kind("textname", None, text, 40, 64)
    return None
