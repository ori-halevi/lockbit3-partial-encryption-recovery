"""Phase 12 - re-sort the quarantine buckets using the deeper checks.

`04_decrypt` buckets each file the moment it is written, from the first 64
bytes alone. That is the right call there - it is cheap and it runs before
anything is trusted - but it is weaker than what `07_verify_output` can do
afterwards with the whole file, and weaker than the checks that were added
later. The result is a `_unverified/` folder holding thousands of files that
are in fact provably correct (every git object in it is confirmed by its own
SHA-1) and a `_suspect/` folder holding some that pass every structural test
there is.

Leaving them there is misleading to anyone browsing their own data, so this
promotes what the deep checks accept into the clean output tree. A file is
only moved on a positive verdict: anything that fails, or that nothing can
check, stays exactly where it is.

Nothing here touches the encrypted source. Dry run unless --apply is given.

Usage:
  python 12_revalidate.py <recovered_dir> [--apply] [--limit N]
"""
import argparse
import collections
import importlib.util
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()

BUCKETS = ("_unverified", "_suspect")


def load_verifier():
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(
        "verifier", os.path.join(here, "07_verify_output.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def classify(V, path):
    """Which deep check applies to this file, by extension or by path."""
    ext = os.path.splitext(path)[1].lower()
    if ext in V.CHECKS:
        return ext
    if V.GIT_OBJECT.search(path):
        return "git-object"
    if not ext and V.ZONEINFO.search(path):
        return "tzif"
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("recovered_dir")
    ap.add_argument("--apply", action="store_true",
                    help="actually move the files (default: report only)")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    V = load_verifier()
    root = os.path.abspath(args.recovered_dir)
    # --apply MOVES files inside this tree, so a mistyped path pointed at the
    # evidence copy on H: would rearrange the only copy of the encrypted
    # source. The guard belongs here, not in the caller's memory.
    C.assert_outside_source(root)

    todo = []
    for bucket in BUCKETS:
        base_dir = os.path.join(root, bucket)
        if not os.path.isdir(base_dir):
            continue
        # Long-path form, and loud on error: this tool MOVES files on
        # the strength of what the walk returned, and a path over the
        # 260-character limit used to vanish from it silently.
        for base, dirs, files in os.walk(
                C.long_path(base_dir),
                onerror=lambda e: print("   !! cannot read %s: %s"
                                        % (getattr(e, "filename", "?"), e))):
            dirs[:] = [d for d in dirs if d != "_staging"]
            for f in files:
                if C.is_partial(f):
                    continue  # interrupted write, not a recovered file
                path = os.path.join(base, f)
                kind = classify(V, path)
                if kind:
                    todo.append((bucket, kind, path))
    todo.sort()
    if args.limit:
        todo = todo[:args.limit]
    print(f"{len(todo)} files in {'/'.join(BUCKETS)} have a deep check\n")

    stats = collections.Counter()
    per_kind = collections.defaultdict(lambda: [0, 0])
    moved, blocked = [], []
    for bucket, kind, path in todo:
        try:
            ok, detail = V.CHECKS[kind](path)
        except Exception as exc:
            ok, detail = False, f"{type(exc).__name__}: {exc}"[:60]
        if ok is None:
            stats[f"{bucket}: nothing to verify"] += 1
            continue
        per_kind[kind][0 if ok else 1] += 1
        if not ok:
            stats[f"{bucket}: still fails, left in place"] += 1
            continue

        # `path` came out of a walk over the long-path form of the
        # bucket, so the start must be the long-path form too -
        # relpath raises ValueError across the two spellings ("path is
        # on mount '\\?\J:', start on mount 'J:'"), which would
        # kill the run right before it moves a verified file.
        rel = os.path.relpath(
            path, C.long_path(os.path.join(root, bucket)))
        dst = os.path.join(root, rel)
        if os.path.exists(C.long_path(dst)):
            stats[f"{bucket}: already present in clean output"] += 1
            blocked.append(rel)
            continue
        stats[f"{bucket}: VERIFIED -> clean output"] += 1
        moved.append((bucket, rel, detail))
        if args.apply:
            os.makedirs(C.long_path(os.path.dirname(dst)), exist_ok=True)
            os.replace(C.long_path(path), C.long_path(dst))

    print("per type (promoted / still failing):")
    for kind in sorted(per_kind, key=lambda k: -sum(per_kind[k])):
        good, bad = per_kind[kind]
        print(f"  {kind:12} {good:6d} / {bad}")

    print("\nsummary:")
    for k in sorted(stats):
        print(f"  {k:46} {stats[k]}")

    if moved:
        print(f"\nexamples of what moves ({min(8, len(moved))} of {len(moved)}):")
        for bucket, rel, detail in moved[:8]:
            print(f"  [{bucket}] {rel[-64:]}")
            print(f"      {detail[:70]}")

    if args.apply:
        # Clean up the directory skeletons the moves left behind.
        removed = 0
        for bucket in BUCKETS:
            for base, dirs, files in os.walk(os.path.join(root, bucket),
                                             topdown=False):
                if not os.listdir(base):
                    try:
                        os.rmdir(base)
                        removed += 1
                    except OSError:
                        pass
        print(f"\nAPPLIED: {len(moved)} files promoted, "
              f"{removed} empty directories removed")
    else:
        print(f"\nDRY RUN: {len(moved)} files would be promoted. "
              f"Re-run with --apply to do it.")


if __name__ == "__main__":
    main()
