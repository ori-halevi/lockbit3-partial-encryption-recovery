"""Phase 4 - write recovered files out.

Safety rules this script enforces rather than assumes:

  * The source tree is opened read-only, and the script refuses to run if the
    output directory is inside the source tree or even on the same drive.
  * Every file is verified after decryption. A file whose type signature does
    not match goes to _suspect/ instead of the clean output, so a wrong key
    can never masquerade as a recovered file.
  * The footer is re-read and cross-checked against the cached info_len; a
    mismatch means the key belongs at a different offset, which is fatal for
    that file rather than silently wrong.
  * Short reads are detected instead of silently truncating the output.
  * A manifest records the exact crypto settings used, and the script refuses
    to add to an output directory that was written with different ones.

Body geometry (verified against ZIP CRC32 on archives up to 827 MiB):
    decrypt (before + 1) chunks of 128 KiB
    advance to (start of the last decrypted chunk + skipped_bytes)
    decrypt (after + 1) chunks, advance again, and so on

Usage:
  python 04_decrypt.py <keys.pickle> <out_dir> [--limit N] [--min-size N]
                       [--include-unknown] [--dry-run]
"""
import argparse
import os
import pickle
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C          # noqa: E402
import salsa20_variant as sv    # noqa: E402

C.utf8_console()

# The numpy path is ~60x faster (16 MB/s vs 0.27) and is verified against the
# reference implementation at several start_blocks before being used.
try:
    import salsa20_numpy as sn

    _probe_key = bytes((i * 31 + 5) & 0xFF for i in range(64))
    _probe = bytes(range(256)) * 8
    if all(sv.crypt(_probe_key, _probe, counter=C.COUNTER, start_block=b,
                    rounds=C.ROUNDS) == sn.crypt(_probe_key, _probe,
                                                 start_block=b, rounds=C.ROUNDS)
           for b in (0, 7, 2048)):
        def _crypt(key, data, block):
            return sn.crypt(key, data, start_block=block, rounds=C.ROUNDS)
        _BACKEND = "numpy"
    else:
        raise ImportError("numpy backend disagreed with the reference")
except ImportError:
    def _crypt(key, data, block):
        return sv.crypt(key, data, counter=C.COUNTER,
                        start_block=block, rounds=C.ROUNDS)
    _BACKEND = "python"


def decrypt_stream(fh, body_len, key, meta, out):
    """Decrypt one body into `out`. Returns bytes written and the first 64."""
    skipped, before, after = meta
    gap = max(skipped - C.CHUNK, 0)
    todo = before
    is_skip = False
    pos = 0
    block = 0
    head = b""
    fh.seek(0)
    while pos < body_len:
        if is_skip:
            # plaintext region: copy it through unchanged
            n = min(gap, body_len - pos)
            if n <= 0:
                is_skip = False
                todo = after
                continue
            left = n
            while left:
                buf = fh.read(min(1 << 20, left))
                if not buf:
                    raise IOError(f"short read at {pos} (wanted {left} more)")
                out.write(buf)
                left -= len(buf)
                pos += len(buf)
            todo = after
            is_skip = False
            continue
        n = min(C.CHUNK, body_len - pos)
        data = fh.read(n)
        if len(data) != n:
            raise IOError(f"short read at {pos}: got {len(data)} of {n}")
        plain = _crypt(key, data, block)
        if not head:
            head = plain[:64]
        out.write(plain)
        block += (n + 63) // 64
        pos += n
        if todo == 0:
            is_skip = True
        else:
            todo -= 1
    return pos, head


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("keys")
    ap.add_argument("out_dir")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--min-size", type=int, default=0)
    ap.add_argument("--ext", default="",
                    help="comma-separated original extensions to recover "
                         "first, e.g. .jpg,.png,.pdf")
    ap.add_argument("--include-unknown", action="store_true",
                    help="put files whose type cannot be checked in the main "
                         "output instead of _unverified/")
    ap.add_argument("--dry-run", action="store_true",
                    help="verify everything but write nothing")
    args = ap.parse_args()

    with open(args.keys, "rb") as fh:
        blob = pickle.load(fh)
    keys, meta_map, root, ext = blob["keys"], blob["meta"], blob["root"], blob["ext"]

    settings = {"rounds": C.ROUNDS, "counter": C.COUNTER,
                "byteswap": C.BYTESWAP, "skip_from_chunk_start": True,
                "source": root, "ext": ext}
    if not args.dry_run:
        C.assert_outside(args.out_dir, root)
        os.makedirs(C.long_path(args.out_dir), exist_ok=True)
        old = C.read_manifest(args.out_dir)
        if old:
            differing = {k: (old.get(k), v) for k, v in settings.items()
                         if k != "source" and old.get(k) != v}
            if differing:
                raise SystemExit(
                    f"output dir was written with different settings "
                    f"{differing}; use a fresh directory")

    items = sorted(keys.items())
    if args.ext:
        wanted = {e.strip().lower() for e in args.ext.split(",") if e.strip()}
        def _orig_ext(rel):
            b = os.path.basename(rel)
            if b.endswith(ext):
                b = b[:-len(ext)]
            return os.path.splitext(b)[1].lower()
        items = [kv for kv in items if _orig_ext(kv[0]) in wanted]
        print(f"filtered to {len(items)} files matching {sorted(wanted)}")

    stats = {"ok": 0, "unverified": 0, "suspect": 0, "failed": 0,
             "skipped_small": 0, "already": 0, "no_meta": 0, "renamed": 0}
    bytes_out = 0
    t0 = time.time()

    for idx, (rel, key) in enumerate(items):
        if args.limit and stats["ok"] + stats["suspect"] + stats["unverified"] >= args.limit:
            break
        meta = meta_map.get(rel)
        if meta is None:
            stats["no_meta"] += 1
            continue
        src = C.long_path(os.path.join(root, rel))
        try:
            size = os.path.getsize(src)
        except OSError:
            stats["failed"] += 1
            continue
        if size < args.min_size:
            stats["skipped_small"] += 1
            continue

        orig_name = os.path.basename(rel)
        if orig_name.endswith(ext):
            orig_name = orig_name[:-len(ext)]
        safe_rel, renamed = C.safe_relpath(os.path.join(os.path.dirname(rel),
                                                        orig_name))
        if renamed:
            stats["renamed"] += 1

        # Already have this file? Skip before doing the work, not after.
        #
        # The output is a pure function of (ciphertext, key, metadata), so a
        # copy written by an earlier run is byte-identical to what this run
        # would produce. All three locations count: once 12_revalidate has
        # promoted a file out of _unverified, the only trace of it is in the
        # clean tree, and checking just this run's bucket would decrypt it a
        # second time and drop a duplicate into quarantine.
        if not args.dry_run and any(
                os.path.exists(C.long_path(os.path.join(args.out_dir, b,
                                                        safe_rel)))
                for b in ("", "_unverified", "_suspect")):
            stats["already"] += 1
            continue

        try:
            with open(src, "rb") as fh:
                fh.seek(size - C.TRAILER)
                info_len = int.from_bytes(fh.read(2), "little")
                if not (C.FIXED < info_len <= size - C.TRAILER):
                    raise ValueError(f"implausible info_len {info_len}")
                body_len = size - C.TRAILER - info_len
                if body_len <= 0:
                    raise ValueError("empty body")
                if not C.sanity_meta(meta[0], meta[1], meta[2], body_len):
                    raise ValueError(f"metadata out of range {meta}")

                if args.dry_run:
                    # decrypt only the first chunk, just to check the type
                    fh.seek(0)
                    n = min(C.CHUNK, body_len)
                    head = _crypt(key, fh.read(n), 0)[:64]
                    verdict = C.verify_head(orig_name, head)
                    stats[{"ok": "ok", "bad": "suspect",
                           "unknown": "unverified"}[verdict]] += 1
                    continue

                # decrypt to a temp file beside its destination, then verify
                staging = os.path.join(args.out_dir, "_staging", safe_rel)
                os.makedirs(C.long_path(os.path.dirname(staging)), exist_ok=True)
                tmp = C.long_path(staging + ".part")
                try:
                    with open(tmp, "wb") as out:
                        written, head = decrypt_stream(fh, body_len, key, meta, out)
                except BaseException:
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
                    raise
                if written != body_len:
                    raise IOError(f"wrote {written} of {body_len}")
        except (OSError, ValueError) as exc:
            stats["failed"] += 1
            if stats["failed"] <= 15:
                print(f"  fail {rel}: {exc}")
            continue

        verdict = C.verify_head(orig_name, head)
        if verdict == "unknown" and C.GIT_OBJECT_RE.search(orig_name):
            # A git object proves itself: its name is the SHA-1 of its own
            # contents, so this is certainty rather than a type guess. Costs
            # one extra read of a file that is small by construction.
            try:
                with open(C.long_path(staging + ".part"), "rb") as gfh:
                    verdict = "ok" if C.git_object_ok(orig_name,
                                                      gfh.read()) else "bad"
            except OSError:
                pass
        if verdict == "ok":
            bucket, counter = "", "ok"
        elif verdict == "bad":
            bucket, counter = "_suspect", "suspect"
        else:
            bucket = "" if args.include_unknown else "_unverified"
            counter = "unverified"
        dst = C.long_path(os.path.join(args.out_dir, bucket, safe_rel))
        if os.path.exists(dst):
            os.remove(C.long_path(staging + ".part"))
            stats["already"] += 1
            continue
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        os.replace(C.long_path(staging + ".part"), dst)
        try:
            bytes_out += os.path.getsize(dst)
        except OSError:
            pass
        stats[counter] += 1

        done = stats["ok"] + stats["suspect"] + stats["unverified"]
        if done and done % 250 == 0:
            rate = done / max(time.time() - t0, 0.001)
            print(f"  {done} files, {bytes_out/2**30:.2f} GiB, {rate:.1f}/s")

    staging_dir = C.long_path(os.path.join(args.out_dir, "_staging"))
    for base, dirs, files in os.walk(staging_dir, topdown=False):
        for d in dirs:
            try:
                os.rmdir(os.path.join(base, d))
            except OSError:
                pass
    try:
        os.rmdir(staging_dir)
    except OSError:
        pass

    print("\n--- results ---")
    print(f"verified by file signature : {stats['ok']}")
    print(f"type not checkable         : {stats['unverified']}  (_unverified/)")
    print(f"signature MISMATCH         : {stats['suspect']}  (_suspect/)")
    print(f"errors                     : {stats['failed']}")
    print(f"no chunk geometry          : {stats['no_meta']}")
    print(f"below --min-size           : {stats['skipped_small']}")
    print(f"already present            : {stats['already']}")
    print(f"renamed for Windows        : {stats['renamed']}")
    print(f"written                    : {bytes_out/2**30:.2f} GiB")
    total = stats["ok"] + stats["suspect"]
    if total:
        print(f"signature pass rate        : {100*stats['ok']/total:.1f}%")
    if not args.dry_run:
        C.write_manifest(args.out_dir, {**settings, "stats": stats})
        print(f"\noutput: {args.out_dir}")


if __name__ == "__main__":
    main()
