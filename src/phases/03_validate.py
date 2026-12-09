"""Phase 3 - prove a recovered key is real by decrypting the first 64 bytes.

The first keystream block is block 0, so this test is independent of the
block-counter convention and isolates one question: is the key schedule
"the 64-byte file key IS the Salsa20 state"?

Scoring is statistical. A wrong schedule produces random bytes, which match a
file-type signature essentially never; the right one matches on nearly every
file whose original extension we know.

Usage: python 03_validate.py <keys.pickle> [max_files]
"""
import collections
import io
import os
import pickle
import sys

# Run with -I so nothing is importable from the encrypted data directory; add
# only this script's own folder back, never the working directory.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import salsa20_variant as sv  # noqa: E402
import lb3_common as C        # noqa: E402  - for the configured schedule

# Paths in this data set include Hebrew; the Windows console is cp1252.
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

MAGIC = {
    ".png": [b"\x89PNG\r\n\x1a\n"],
    ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"],
    ".gif": [b"GIF87a", b"GIF89a"],
    ".webp": [b"RIFF"],
    ".pdf": [b"%PDF-"],
    ".zip": [b"PK\x03\x04", b"PK\x05\x06"],
    ".jar": [b"PK\x03\x04"],
    ".docx": [b"PK\x03\x04"],
    ".xlsx": [b"PK\x03\x04"],
    ".whl": [b"PK\x03\x04"],
    ".gz": [b"\x1f\x8b"],
    ".wav": [b"RIFF"],
    ".ogg": [b"OggS"],
    ".mp3": [b"ID3", b"\xff\xfb"],
    ".mp4": [b"\x00\x00\x00"],
    ".mov": [b"\x00\x00\x00"],
    ".ttf": [b"\x00\x01\x00\x00", b"true"],
    ".exe": [b"MZ"],
    ".dll": [b"MZ"],
    ".pyd": [b"MZ"],
    ".pyc": [b"\x42\x0d\x0d\x0a", b"\x55\x0d\x0d\x0a", b"\x6f\x0d\x0d\x0a",
             b"\xa7\x0d\x0d\x0a", b"\xcb\x0d\x0d\x0a"],
    ".ico": [b"\x00\x00\x01\x00"],
    ".sqlite": [b"SQLite format 3\x00"],
    ".db": [b"SQLite format 3\x00"],
    ".class": [b"\xca\xfe\xba\xbe"],
}

TEXTY = {".py", ".txt", ".md", ".json", ".js", ".html", ".css", ".csv",
         ".ini", ".xml", ".ts", ".qml", ".bat", ".ps1", ".yml", ".yaml"}


def orig_name(relpath, ext):
    base = os.path.basename(relpath)
    return base[:-len(ext)] if base.endswith(ext) else base


def looks_texty(data):
    """True for plausible text, including Hebrew.

    Text files in this data set are a mix of ASCII, UTF-8 Hebrew and
    Windows-1255 Hebrew, so an ASCII-only test would reject real plaintext and
    make a correct key look wrong. We only ever see the first 64 bytes, which
    can cut a multi-byte character in half, so the tail is allowed to be
    undecodable.
    """
    if not data:
        return False

    def printable_ratio(text):
        if not text:
            return 0.0
        good = sum(1 for c in text
                   if c in "\t\r\n" or 32 <= ord(c) <= 126
                   or "֐" <= c <= "׿"      # Hebrew
                   or "‎" <= c <= "‏")     # bidi marks
        return good / len(text)

    # UTF-8 (with or without BOM), tolerating a truncated final character
    for cut in range(0, 4):
        chunk = data[:len(data) - cut] if cut else data
        try:
            text = chunk.decode("utf-8")
        except UnicodeDecodeError:
            continue
        return printable_ratio(text) > 0.92

    # Windows-1255: legacy Hebrew, decodes almost anything, so require that it
    # be mostly ASCII-or-Hebrew to count.
    try:
        text = data.decode("cp1255")
    except UnicodeDecodeError:
        return False
    return printable_ratio(text) > 0.92


def main(keys_path, limit=400):
    with open(keys_path, "rb") as fh:
        blob = pickle.load(fh)
    keys, root, ext = blob["keys"], blob["root"], blob["ext"]
    print(f"{len(keys)} recovered keys; testing up to {limit}\n")

    # Keep candidates whose original type gives us something to check against.
    cands = []
    for rel, key in keys.items():
        name = orig_name(rel, ext)
        e = os.path.splitext(name)[1].lower()
        if e in MAGIC or e in TEXTY:
            cands.append((rel, key, e))
    cands.sort()
    cands = cands[:limit]
    print(f"{len(cands)} candidates with a checkable type")
    if not cands:
        return

    heads = []
    for rel, key, e in cands:
        try:
            with open(os.path.join(root, rel), "rb") as fh:
                heads.append((rel, key, e, fh.read(64)))
        except OSError:
            pass
    print(f"{len(heads)} heads read\n")
    if not heads:
        # `except OSError: pass` above swallows every unreadable file, so a
        # locked volume, a missing tree or a wrong root gave `0 heads read`
        # -> `rate = 0.0` -> the "No schedule matched" message -> exit 0.
        # "I tested nothing" was indistinguishable from "the crypto is
        # broken", in the tool whose output gets quoted as confirmation.
        sys.exit("TESTED NOTHING: every candidate head failed to read. "
                 "This is not a result about the key schedule.")

    best = None
    for rounds in (20, 12, 8):
        for swap in (False, True):
            hits = 0
            tested = 0
            per_ext = collections.Counter()
            for rel, key, e, head in heads:
                k = key
                if swap:
                    k = b"".join(key[i:i + 4][::-1] for i in range(0, 64, 4))
                try:
                    ks = sv.first_block(k, rounds=rounds)
                except ValueError:
                    continue
                plain = bytes(a ^ b for a, b in zip(head, ks))
                tested += 1
                ok = False
                if e in MAGIC:
                    ok = any(plain.startswith(m) for m in MAGIC[e])
                else:
                    ok = looks_texty(plain)
                if ok:
                    hits += 1
                    per_ext[e] += 1
            rate = hits / tested if tested else 0
            tag = f"rounds={rounds} byteswap={swap}"
            print(f"{tag:26} {hits:5d}/{tested:5d}  {100*rate:5.1f}%")
            if best is None or rate > best[0]:
                best = (rate, rounds, swap, per_ext)

    rate, rounds, swap, per_ext = best
    print(f"\nbest: rounds={rounds} byteswap={swap} -> {100*rate:.1f}%")
    if rate > 0.5:
        print("KEY SCHEDULE CONFIRMED: the 64-byte file key is the Salsa20 state.")
        print("matches by type:", dict(per_ext.most_common(15)))
        # show one decrypted header as concrete evidence
        for rel, key, e, head in heads:
            k = b"".join(key[i:i + 4][::-1] for i in range(0, 64, 4)) if swap else key
            plain = bytes(a ^ b for a, b in zip(head, sv.first_block(k, rounds=rounds)))
            if e in MAGIC and any(plain.startswith(m) for m in MAGIC[e]):
                print(f"\nexample: {rel}")
                print(f"  encrypted: {head[:24].hex()}")
                print(f"  decrypted: {plain[:24].hex()}  {plain[:16]!r}")
                break
        # The sweep below is this tool's blind spot and is worth stating in
        # its own output: `rounds`/`byteswap` are swept HERE and the argmax
        # is taken, so the tool never reads `C.ROUNDS`/`C.COUNTER`/
        # `C.BYTESWAP`. Changing any of them in `lb3_common` is invisible to
        # this check. It confirms that A schedule fits, not that the one the
        # pipeline uses fits.
        if (rounds, swap) != (C.ROUNDS, C.BYTESWAP):
            print("\n!! the fitting schedule is NOT the configured one: "
                  "this run fits rounds=%d byteswap=%s while lb3_common "
                  "uses rounds=%d byteswap=%s"
                  % (rounds, swap, C.ROUNDS, C.BYTESWAP))
            sys.exit(1)
    else:
        print("No schedule matched. The variant differs from the assumption;")
        print("the recovered keys themselves may still be correct.")
        # A non-zero exit, so a caller cannot read failure as success. This
        # function had no `assert` and no `sys.exit` on any path: a broken
        # Salsa20 core printed `0.3%` and returned 0.
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 400)
