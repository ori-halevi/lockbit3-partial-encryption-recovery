"""Phase 13 - remove quarantine copies that duplicate a clean-tree file.

Until the fix in `04_decrypt`, its "already present" test looked at the path
inside the bucket it was about to write rather than at the clean output tree.
Once `12_revalidate` had promoted a file out of `_unverified`, the next
decrypt run saw nothing in the bucket, decrypted the file again and dropped a
second copy into quarantine. The result is thousands of files sitting in
`_unverified/` that are byte-for-byte the files already in the clean tree -
wasted space, and misleading to anyone browsing their own data, since the
bucket is supposed to mean "correct but nothing could check it".

The decrypted output is a pure function of (ciphertext, key, metadata), so
the two copies should be identical. This does not assume that: it hashes both
and deletes the quarantine copy only when the digests match. One differing
byte and the file is left exactly where it is and reported, because that
would mean the assumption is wrong and the duplicate is evidence.

Nothing here touches the encrypted source. Dry run unless --apply is given.

Usage:
  python 13_dedupe.py <recovered_dir> [--apply]
"""
import argparse
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()

BUCKETS = ("_unverified", "_suspect")
CHUNK = 1 << 20


def digest(path):
    h = hashlib.sha256()
    with open(C.long_path(path), "rb") as fh:
        while True:
            b = fh.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("recovered_dir")
    ap.add_argument("--apply", action="store_true",
                    help="actually delete the duplicates (default: report)")
    args = ap.parse_args()

    root = os.path.abspath(args.recovered_dir)
    # --apply DELETES files inside this tree. Pointed at the evidence copy on
    # H: it would delete from the only copy of the encrypted source, and
    # nothing else in the pipeline could notice afterwards.
    C.assert_outside_source(root)
    pairs = []
    for bucket in BUCKETS:
        base = os.path.join(root, bucket)
        if not os.path.isdir(base):
            continue
        # Long-path form, and loud on error: this tool DELETES files,
        # and it reports "N duplicates deleted" from a tree it may not
        # have seen all of.
        for b, dirs, files in os.walk(
                C.long_path(base),
                onerror=lambda e: print("   !! cannot read %s: %s"
                                        % (getattr(e, "filename", "?"), e))):
            dirs[:] = [d for d in dirs if d != "_staging"]
            for f in files:
                if C.is_partial(f):
                    continue  # interrupted write, not a recovered file
                p = os.path.join(b, f)
                # Against the SAME root the walk used: mixing a
                # long-path `p` with a plain `base` makes relpath
                # climb out with `..` and the lookup miss everything.
                clean = os.path.join(
                    root, os.path.relpath(p, C.long_path(base)))
                if os.path.exists(C.long_path(clean)):
                    pairs.append((bucket, p, clean))
    print(f"{len(pairs)} quarantine files share a path with the clean tree\n")

    same = []
    differ = []
    errors = []
    freed = 0
    for bucket, p, clean in pairs:
        try:
            if digest(p) == digest(clean):
                same.append((bucket, p))
                freed += os.path.getsize(C.long_path(p))
            else:
                differ.append(p)
        except OSError as exc:
            errors.append((p, f"{type(exc).__name__}: {exc}"))

    print(f"identical, safe to remove : {len(same)}  ({freed/2**30:.2f} GiB)")
    print(f"DIFFERENT, left in place  : {len(differ)}")
    print(f"unreadable, left in place : {len(errors)}")

    for p in differ[:20]:
        print(f"  differs: {p[-90:]}")
    for p, why in errors[:20]:
        print(f"  error:   {p[-70:]}  {why}")

    if not args.apply:
        print(f"\nDRY RUN: {len(same)} files would be deleted, "
              f"{freed/2**30:.2f} GiB freed. Re-run with --apply to do it.")
        return

    deleted = failed = 0
    for bucket, p in same:
        try:
            os.remove(C.long_path(p))
            deleted += 1
        except OSError as exc:
            failed += 1
            if failed <= 10:
                print(f"  could not delete {p[-70:]}: {exc}")

    removed_dirs = 0
    for bucket in BUCKETS:
        base = os.path.join(root, bucket)
        if not os.path.isdir(base):
            continue
        for b, dirs, files in os.walk(base, topdown=False):
            if not os.listdir(b):
                try:
                    os.rmdir(b)
                    removed_dirs += 1
                except OSError:
                    pass

    print(f"\nAPPLIED: {deleted} duplicates deleted, {freed/2**30:.2f} GiB "
          f"freed, {removed_dirs} empty directories removed"
          + (f", {failed} could not be deleted" if failed else ""))


if __name__ == "__main__":
    main()
