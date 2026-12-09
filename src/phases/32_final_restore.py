# -*- coding: utf-8 -*-
"""Phase 32 - assemble ONE tree holding the best recovered version of
every file, under its original path.

Everything before this phase produced evidence scattered across fourteen
output trees on three volumes, with the winner for any given source decided
by `20_manifest.py` and recorded nowhere a human could use. This phase makes
the result usable: `<out>\\Users\\<user>\\Desktop\\...` with the actual bytes.

SINGLE SOURCE OF TRUTH. The selection logic is NOT reimplemented here. This
script imports `20_manifest.py` and uses its `index()`, `lookup()` and tree
tables, and it takes status and winning LABEL from the manifest CSV that the
same module wrote. If the two could drift, the restored tree and the
published headline would disagree, and this project has already paid three
times for a second copy of a rule.

Why the label, not a fresh selection: the manifest's choice among candidates
runs a decode test per candidate and takes minutes per media file. The label
it recorded identifies exactly one tree, so label + source path resolves to
one output file with no re-testing and no possibility of choosing differently
from the headline.

Nothing is written outside `--out`, and `--out` goes through the same guard
as every other writer. Files already on the target volume are HARD LINKED
when `--link` is given: 0.56 GiB of ZIP members is 16,176 separate files and
copying what is already on the volume buys nothing.
"""
import argparse
import csv
import importlib.util
import io
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()
HERE = os.path.dirname(os.path.abspath(__file__))


def load_manifest_module():
    spec = importlib.util.spec_from_file_location(
        "m20", os.path.join(HERE, "20_manifest.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--apply", action="store_true",
                    help="without this, nothing is written")
    ap.add_argument("--link", action="store_true",
                    help="hard link instead of copy when the source is "
                         "already on the target volume")
    ap.add_argument("--csv", default=os.path.join(HERE,
                                                  "RECOVERY-MANIFEST.csv"))
    a = ap.parse_args()

    out = os.path.abspath(a.out_dir)
    root = C.source_root()
    C.assert_outside(out, root)
    C.assert_outside_source(out)
    print("output : %s" % out)
    print("source : %s  (never written to)" % root)

    m = load_manifest_module()
    label_root = {}
    for label, p in m.EXACT_TREES + m.PARTIAL_TREES:
        # Two trees must never share a label, or a row's label would not
        # identify its tree and the restore could silently take bytes from
        # the wrong one.
        if label in label_root:
            sys.exit("duplicate tree label %r - the CSV's `where it is` "
                     "column would be ambiguous" % label)
        label_root[label] = p

    print("\nindexing output trees ...")
    idx_of = {}
    for label, p in m.EXACT_TREES + m.PARTIAL_TREES:
        idx_of[label] = m.index(p)
        print("   %-32s %s files"
              % (label, format(len({v[1] for v in idx_of[label].values()}),
                               ",")))

    with io.open(a.csv, encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    print("\nmanifest rows: %s" % format(len(rows), ","))

    plan = []
    unresolved = []
    for r in rows:
        if r["status"] == "LOST":
            continue
        label = r["where it is"]
        idx = idx_of.get(label)
        if idx is None:
            unresolved.append((r, "unknown label %r" % label))
            continue
        name = r["original path"]
        safe, _ = C.safe_relpath(name)
        hit = m.lookup(idx, name.lower()) or m.lookup(idx, safe.lower())
        if not hit:
            unresolved.append((r, "no output in %s" % label))
            continue
        plan.append((safe, hit[1], hit[0], r["status"]))

    tot = sum(p[2] for p in plan)
    print("resolved : %s files, %.2f GiB"
          % (format(len(plan), ","), tot / 2.0 ** 30))
    print("unresolved: %s" % format(len(unresolved), ","))
    for r, why in unresolved[:15]:
        print("   !! %-28s %s" % (why[:28], r["original path"][-52:]))
    if len(unresolved) > 15:
        print("   ... and %d more" % (len(unresolved) - 15))

    # A directory output (ZIP members) is restored as a directory, which
    # means the restored tree holds `archive.zip\member` where the original
    # held a single file. That is the honest shape: the archive itself was
    # never recovered, its members were.
    dirs = sum(1 for p in plan if os.path.isdir(C.long_path(p[1])))
    print("of those, %d are member DIRECTORIES, not single files" % dirs)

    if not a.apply:
        print("\ndry run - nothing written. Re-run with --apply.")
        return

    out_drive = os.path.splitdrive(out)[0].lower()
    done = linked = copied = failed = 0
    bytes_out = 0
    for safe, src, sz, status in plan:
        dst = os.path.join(out, safe)
        try:
            os.makedirs(os.path.dirname(C.long_path(dst)), exist_ok=True)
            if os.path.isdir(C.long_path(src)):
                shutil.copytree(C.long_path(src), C.long_path(dst),
                                dirs_exist_ok=True)
                copied += 1
            # `_unprefix` FIRST. `index()` walks `C.long_path(root)`, so every
            # src is `\\?\J:\...` and `os.path.splitdrive` returns `\\?\J:`,
            # which never equals `j:` - so `--link` silently hard linked
            # NOTHING and copied 25,705 files, measured on the first real run.
            # This is the third occurrence in this project of splitdrive being
            # defeated by the `\\?\` prefix; `assert_outside` had it twice.
            elif (a.link
                  and os.path.splitdrive(
                      C._unprefix(src))[0].lower() == out_drive):
                if os.path.exists(C.long_path(dst)):
                    os.remove(C.long_path(dst))
                os.link(C.long_path(src), C.long_path(dst))
                linked += 1
            else:
                # Not `atomic_out`: that helper takes a writer callback and
                # these are whole-file copies. `.part` + replace by hand, so
                # an interrupted run never leaves a short file at the final
                # name for a later tool to count as recovered - the worst
                # failure mode this project has.
                tmp = C.long_path(dst + ".part")
                shutil.copyfile(C.long_path(src), tmp)
                os.replace(tmp, C.long_path(dst))
                copied += 1
            bytes_out += sz
            done += 1
        except (OSError, shutil.Error) as exc:
            failed += 1
            print("   !! %s: %s" % (safe[-60:], exc))
        if done % 2000 == 0 and done:
            print("   ... %s files, %.2f GiB"
                  % (format(done, ","), bytes_out / 2.0 ** 30))
            sys.stdout.flush()

    print("\n--- restored ---")
    print("files written : %s  (%s hard linked, %s copied)"
          % (format(done, ","), format(linked, ","), format(copied, ",")))
    print("bytes         : %.2f GiB" % (bytes_out / 2.0 ** 30))
    print("failed        : %s" % format(failed, ","))
    print("tree          : %s" % out)


if __name__ == "__main__":
    main()
