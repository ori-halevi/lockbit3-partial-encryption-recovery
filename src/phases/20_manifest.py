"""Phase 20 - the final accounting: what came back, and what did not.

Answers one question honestly: of the 84,379 files LockBit encrypted, how
much do we actually have? Three different numbers answer it and they are not
interchangeable, so all three are reported:

  * by FILE COUNT - how many files exist again in some usable form;
  * by BYTES - how much of the 167 GiB of content came back, which is the
    number that matters for photos and video;
  * byte-EXACT vs PARTIAL - a file decrypted with its key is the original,
    bit for bit. A salvaged video is most of the picture with gaps where the
    encrypted bands were. Adding those together without saying so would
    overstate the result, so they are counted separately and never merged.

Nothing here is taken on trust, and that is deliberate. The first version
of this script decided a file was EXACT because its key appeared in the key
set, never checking that the file exists - so it would have reported 42 GiB
recovered from an empty folder. It also counted every salvage output as
recovered content, including the 105 mp4 files that decode no frames at all.
A report that cannot be wrong about its own inputs is the point of a report.

So: an EXACT file must be present in the recovered tree, and a salvaged
media file must actually decode before its bytes count. The decode test
reads the first 20 frames, which is enough to tell "plays" from "does not"
and cheap enough to run across every output; --fast skips it and says so.

The per-file status is written to a CSV, which is the list to work from when
asking other people for copies: there is no point asking for something that
already came back at 100%.

Usage:
  python -I -X utf8 20_manifest.py [--fast]
"""
import argparse
import collections
import csv
import os
import pickle
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()
HERE = os.path.dirname(os.path.abspath(__file__))

EXACT_TREES = [
    ("decrypted with its key", r".\RECOVERED-LockBit"),
]
PARTIAL_TREES = [
    # Phase 22 first: where it produced a result, that result has the audio
    # and the cleaner decode, so it is the one that should be counted.
    # Leaving it out entirely made everything untrunc recovered report as
    # LOST.
    ("mp4 rebuilt through untrunc", r"J:\SALVAGED-LockBit-mp4-av"),
    ("video rebuilt (v2)", r"M:\SALVAGED-LockBit-v2"),
    ("video rebuilt (first pass)", r"M:\SALVAGED-LockBit"),
    ("mp4/mov rebuilt", r"J:\SALVAGED-LockBit-mp4"),
    ("mpg/mp3/wav rebuilt", r"J:\SALVAGED-LockBit-av"),
    # Built 2026-11-27. The giants first: phase 22 through the extended
    # geometry gave 523,669 verified 1080p frames across the three 7.5 GiB
    # recordings, which were LOST before.
    ("giants rebuilt through untrunc", r"J:\SALVAGED-LockBit-untrunc-v3"),
    ("mjpeg avi rebuilt", r"J:\SALVAGED-LockBit-avi"),
    ("photos rebuilt from a restart marker", r"J:\PHOTOS-LockBit-v2"),
    # Built 2026-11-30, after row 2 of the geometry table was extended
    # over the measured gap 1,865-2,048 chunks. Two files were LOST at
    # 0.0% - not failed, never attempted, because geometry_for returned
    # None and every tool skips that.
    ("geometry-gap files through untrunc", r"J:\SALVAGED-LockBit-gap22"),
    ("geometry-gap files (phase 17)", r"J:\SALVAGED-LockBit-gap17"),
    # Phase 27 (2026-12-01): the NAL weave. Strictly more NALs than
    # phase 17 on the same spans, so it is listed AFTER the phase 17
    # tree and the "largest wins" rule picks it where it helped.
    # Ten outputs that decode no frame are quarantined in its
    # _rejected\ and index() must not reach them.
    ("mp4 rebuilt by the NAL weave", r"J:\SALVAGED-LockBit-weave"),
    # Phase 31 (2026-12-09): MPEG Program Stream. 53 files that were LOST -
    # never attempted, because no tool read MPEG-PS - rebuilt from their
    # clear bands. Registering the tree here is the step this project has
    # now forgotten twice; an unlisted tree reports as LOST no matter how
    # good its output is.
    ("mpg rebuilt from program stream", r"J:\SALVAGED-LockBit-mpg-v9"),
    # Phase 15 (2026-12-09): ZIP members proven one by one by CRC-32 -
    # the only self-proving format in this project. 16,494 of 18,533
    # members, 0.56 GiB, ZERO CRC mismatches, from archives the manifest
    # reports LOST at 0.0%. Needs the member-directory rule in `index()`:
    # the source is a file and the output is a directory.
    ("zip members proven by CRC-32", r"J:\SALVAGED-LockBit-zip"),
]
MEDIA = {".mkv", ".mp4", ".mov", ".mpg", ".mpeg", ".mp3", ".wav", ".avi",
         ".wmv", ".wma", ".m4a", ".jpg", ".jpeg"}
# A source in one of these must come back as a PICTURE. An output with no
# video stream at all does not satisfy it, however many bytes it carries -
# phase 18 wrote 11 audio-only `.mpg` files that passed the decode test on
# their sound track, were larger than phase 31's real picture, and so took
# its place under the largest-wins rule. Audio-only formats are deliberately
# absent: an .mp3 output with no video stream is exactly right.
VIDEO_EXT = {".mkv", ".mp4", ".mov", ".mpg", ".mpeg", ".avi", ".wmv"}
# Quarantine folders whose contents ARE recovered files and must be counted,
# listed one by one. This used to be the shape rule `parts[0].startswith("_")`,
# which is the same rule by which `_rejected\` - outputs that decode nothing,
# moved aside precisely so they would not count - was credited on 2026-12-01.
# Fixing that by blacklisting the one name left the shape rule in place, and
# it has since silently adopted `_partial\` as well. A whitelist cannot adopt
# the next folder somebody invents.
STRIP_DIRS = {
    "_unverified",   # decrypted correctly, no structural checker exists
    "_suspect",      # decrypted, failed a structural check - see note below
    "_partial",      # phase 25: photos that decoded part of the picture
}
# Not in STRIP_DIRS and pruned from the walk entirely.
DROP_DIRS = {"_rejected", "_scratch"}
# A stem match (output name differs from source name) is only legitimate
# where a tool deliberately changes the container. Accepting it for any
# extension credited `VIDEO-A.wmv` - a format CLAUDE.md records as unsolved,
# with no output anywhere in the tree - with the bytes of `VIDEO-A.mpg`, at
# 100.0%. The source extension is the key; the value is what may answer it.
RECODE = {
    ".avi": {".mp4", ".avi"},
    ".mov": {".mp4", ".mov"},
    ".mpg": {".mpg", ".mpeg", ".mp4"},
    ".mpeg": {".mpg", ".mpeg", ".mp4"},
    ".mkv": {".mkv", ".mp4"},
    ".jpg": {".jpg", ".jpeg"},
    ".jpeg": {".jpg", ".jpeg"},
}
OUT_CSV = os.path.join(HERE, "RECOVERY-MANIFEST.csv")


def index(root):
    """relative path (lowercased) -> (size, full path) for one output tree."""
    out = {}
    unknown = set()
    if not os.path.isdir(C.long_path(root)):
        print("   !! %s does not exist - nothing from it will be counted"
              % root)
        return out
    lroot = C.long_path(root)
    # Walk the long-path form, and SAY so when a subtree cannot be read.
    # `os.walk` swallows errors by default, so a path over the 260-char limit
    # used to vanish without a line of output. The longest path in these trees
    # measures exactly 260, which is the worst possible place to be relying on
    # silence.
    for dp, dn, fn in os.walk(lroot, onerror=lambda e: print(
            "   !! cannot read %s: %s" % (getattr(e, "filename", "?"), e))):
        # `_rejected\` is NOT the same kind of folder as `_unverified\`.
        # The latter holds files that decrypted correctly but have no
        # structural checker, and they must be counted. The former holds
        # outputs a salvage tool produced that decode no frame at all, moved
        # aside precisely so they are not counted - and the prefix-stripping
        # below would have registered them under their real path and handed
        # them straight back to the "largest output wins" rule. Two of the
        # ten quarantined here are larger than the working phase 17 output
        # for the same source, so they would have taken its place and added
        # dead bytes to the headline.
        dn[:] = [d for d in dn if d.lower() not in DROP_DIRS]
        rp = os.path.relpath(dp, lroot)
        if any(part.lower() in DROP_DIRS for part in rp.split(os.sep)):
            continue
        for f in fn:
            if C.is_partial(f):
                continue      # interrupted write, not a recovered file
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, lroot)
            try:
                entry = (os.path.getsize(C.long_path(p)), p)
            except OSError:
                continue
            out[rel.lower()] = entry
            stem = os.path.splitext(rel)[0].lower()
            out.setdefault("\x00stem\x00" + stem, entry)
            # The decrypt stage sorts its output into quarantine folders -
            # `_unverified\` for files that decrypted but have no structural
            # checker, `_suspect\` for the few that failed one - so the same
            # file lives at `_unverified\<source tree>\...`, not `Users\<user>\...`.
            # Matching on the literal relative path alone missed all 1,969
            # of them and reported their keys as "solved but file absent",
            # which cost 11.92 GiB off the headline figure. Register the
            # stripped path too.
            parts = rel.split(os.sep)
            if len(parts) > 1 and parts[0].startswith("_"):
                if parts[0].lower() not in STRIP_DIRS:
                    # Loud, not silent: an unknown `_` folder is either a new
                    # quarantine that must be counted or a new reject pile
                    # that must not, and only a human knows which.
                    unknown.add(parts[0])
                    continue      # no stripped alias; the literal path stays
                stripped = os.sep.join(parts[1:])
                out.setdefault(stripped.lower(), entry)
                out.setdefault(
                    "\x00stem\x00" + os.path.splitext(stripped)[0].lower(),
                    entry)
    # A container tool EXPLODES one source into a directory of members:
    # `15_zip_salvage.py` writes `<archive>\<member>` for every member whose
    # CRC-32 it proved. The source is a FILE and the output is a DIRECTORY,
    # so every lookup above misses and the tree credits exactly zero -
    # measured on 2026-12-09 against 16,156 extracted files: 0 hits. That is
    # the silent zero this project has hit three times, and registering the
    # tree without this would have looked like registering it.
    #
    # The member directory is registered under the archive's own relative
    # path, carrying the RECURSIVE byte sum of what was proven. Those bytes
    # are uncompressed while the source body is compressed, so they are not
    # the same quantity; `got = min(hit[0], body)` in the caller keeps the
    # credit from ever exceeding the original, which is the direction that
    # matters. Members are the only thing in this project that prove
    # themselves - a CRC-32 per member - so what is credited here is
    # byte-exact content, not a plausible reconstruction.
    dirsum = {}
    for dp, dn, fn in os.walk(lroot, onerror=lambda e: None):
        tot = 0
        for f in fn:
            if C.is_partial(f):
                continue
            try:
                tot += os.path.getsize(C.long_path(os.path.join(dp, f)))
            except OSError:
                pass
        node = dp
        while True:
            dirsum[node] = dirsum.get(node, 0) + tot
            if node == lroot:
                break
            parent = os.path.dirname(node)
            if parent == node:
                break
            node = parent
    for node, tot in dirsum.items():
        if node == lroot or not tot:
            continue
        rel = os.path.relpath(node, lroot)
        if any(part.lower() in DROP_DIRS for part in rel.split(os.sep)):
            continue
        if os.path.splitext(rel)[1]:          # only a dir named like a FILE
            out.setdefault(rel.lower(), (tot, node))
    for d in sorted(unknown):
        print("   !! %s holds an unrecognised `_` folder %s - its files are "
              "registered only under their literal path, never under a "
              "stripped one, so a source will match them only if it really "
              "lives there. Add it to STRIP_DIRS or DROP_DIRS." % (root, d))
    return out


def lookup(idx, rel, claimed=None):
    """An output for this source, by exact path or by stem.

    `claimed` is the set of output paths already credited to some other
    source. It guards the stem path only: an exact path match is the source's
    own file by definition, while a stem match is a guess, and two different
    sources guessing their way to the SAME output file both got credit for it.
    """
    hit = idx.get(rel.lower())
    if hit is not None:
        return hit
    hit = idx.get("\x00stem\x00" + os.path.splitext(rel)[0].lower())
    if hit is None:
        return None
    # The container may change - phase 24 writes .mp4 for an .AVI source -
    # but only where a tool actually does that. Without this, a `.wmv`
    # source was handed the bytes of the `.mpg` beside it and reported 100%.
    se = os.path.splitext(rel)[1].lower()
    oe = os.path.splitext(hit[1])[1].lower()
    if oe != se and oe not in RECODE.get(se, set()):
        return None
    if claimed is not None and hit[1] in claimed:
        return None
    return hit


def _has_video(path):
    """True / False / None - and None means "could not tell", not "no".

    The three states matter. `False` is used as evidence against an output
    (a video source whose output holds no picture), so a probe that merely
    failed to run must not look like `False`; and the probe must not raise,
    because it is now the FIRST ffprobe call in the chain and a missing
    binary used to escape the try/except in `_frames` and kill the run after
    all the indexing was done.
    """
    try:
        r = subprocess.run(
            ["ffprobe", "-v", "error", "-select_streams", "v:0",
             "-show_entries", "stream=codec_type", "-of", "default=nw=1:nk=1",
             C.long_path(path)],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace")
    except OSError:
        return None
    out = (r.stdout or "").strip()
    if "video" in out:
        return True
    if r.returncode != 0 and not out:
        return None          # could not open the file at all
    return False


_UNSET = object()


def _frames(path, head_only, vid=_UNSET):
    # Count the VIDEO stream's frames when there is one. Counting every
    # stream let AUDIO satisfy the test: phase 18's .mpg outputs carry a
    # sound track and a 0x0 video stream that decodes nothing, so they
    # passed "does it play" and were credited with all their bytes - while
    # being LARGER than phase 31's real picture, which the largest-wins rule
    # then discarded. A file with no video stream at all (mp3, wav) is
    # judged on whatever streams it does have.
    cmd = ["ffprobe", "-v", "error", "-count_frames"]
    # A distinct sentinel, not `None`: `None` already means "the probe could
    # not tell", and conflating the two made this re-probe the same file the
    # caller had just failed to probe - five ffprobe runs where two would do.
    if (_has_video(path) if vid is _UNSET else vid) is True:
        cmd += ["-select_streams", "v:0"]
    if head_only:
        cmd += ["-read_intervals", "%+#20"]
    cmd += ["-show_entries", "stream=nb_read_frames", "-of",
            "default=nw=1:nk=1", C.long_path(path)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
    except OSError:
        return None          # the checker failed, not the file
    for line in (r.stdout or "").strip().splitlines():
        if line.strip().isdigit() and int(line.strip()) > 0:
            return True
    if r.returncode != 0 and not (r.stdout or "").strip():
        return None
    return False


def plays(path, src_ext=""):
    """Does a decoder get ANY frames out of this file, anywhere in it?

    Two stages, and the second one is the point. Reading the first 20 frames
    is quick and settles most files, but it only judges the OPENING - and
    these are salvaged videos whose first encrypted band sits at byte zero,
    so a file can be missing its first keyframe and still play perfectly
    from a minute in. Judging on the head alone marked 28 such files dead
    and hid a real gain behind an unchanged total.

    So a file that fails the quick test gets counted in full before it is
    written off. The slow path only runs on the apparent failures, which is
    the only reason it is affordable.
    """
    vid = _has_video(path)
    if src_ext in VIDEO_EXT and vid is False:
        # Measured on 2026-12-09: 11 phase-18 `.mpg` outputs carry two AUDIO
        # streams and no video at all. Every one of them decoded frames - of
        # sound - and so was credited with all its bytes, and because it was
        # the larger file it displaced phase 31's output, which holds 855 real
        # pictures. A video source answered with no picture is not recovered.
        return False
    if _frames(path, head_only=True, vid=vid):
        return True
    return _frames(path, head_only=False, vid=vid)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fast", action="store_true",
                    help="skip the decode test; the totals then count bytes "
                         "that may not play, and the report says so")
    args = ap.parse_args()

    with open(os.path.join(HERE, "keys_v19.pickle"), "rb") as fh:
        blob = pickle.load(fh)
    have, root, ext = set(blob["keys"]), blob["root"], blob["ext"]
    with open(os.path.join(HERE, "footers.pickle"), "rb") as fh:
        recs = pickle.load(fh)["records"]

    print("indexing output trees ...")
    exact_idx = [(label, index(p)) for label, p in EXACT_TREES]
    part_idx = [(label, index(p)) for label, p in PARTIAL_TREES]
    for label, idx in exact_idx + part_idx:
        # Count FILES, not dictionary keys. `index()` registers two to four
        # keys per file (the literal path, the stem, and both again for a
        # quarantine folder), so this line reported 53,805 files in a tree
        # holding 27,129 - an impossible number, printed by the tool whose
        # output gets quoted.
        n = len({v[1] for v in idx.values()})
        print("   %-28s %s files" % (label, format(n, ",")))
    if not args.fast:
        print("\nchecking that salvaged media actually decodes "
              "(first 20 frames each) ...")

    rows = []
    tot_files = tot_bytes = 0
    ex_files = ex_bytes = 0
    pa_files = pa_src = pa_got = 0
    lost_files = lost_bytes = 0
    missing_exact = dead_partial = dead_bytes = suspect_exact = 0
    unchecked = 0
    untested = untested_bytes = 0
    checked = 0
    claimed = set()      # output paths already credited to some source
    by_ext = collections.defaultdict(lambda: [0, 0, 0, 0, 0, 0])

    for r in recs:
        rel = r["relpath"]
        name = rel[:-len(ext)] if rel.endswith(ext) else rel
        body = r["size"] - C.TRAILER - r["info_len"]
        e = os.path.splitext(name)[1].lower() or "(none)"
        tot_files += 1
        tot_bytes += body
        key = name.lower()
        safe, _ = C.safe_relpath(name)
        safe_key = safe.lower()

        status = where = note = ""
        got = 0
        if rel in have:
            hit = None
            for label, idx in exact_idx:
                hit = lookup(idx, key) or lookup(idx, safe_key)
                if hit:
                    where = label
                    break
            if hit:
                status = "EXACT"
                # The on-disk size, not the original length. A decrypt that
                # was interrupted leaves a short file, and claiming the full
                # original for it is the same mistake as claiming a key
                # without checking the file exists.
                got = min(hit[0], body)
                if hit[0] < body:
                    note = ("on disk %s bytes of %s - truncated"
                            % (format(hit[0], ","), format(body, ",")))
                if (os.sep + "_suspect" + os.sep) in hit[1].lower():
                    # Still EXACT - it was decrypted with its own key - but
                    # `04_decrypt` could not confirm it structurally, and the
                    # strongest claim in this report should not hide that.
                    # All 11 of them were opened on 2026-12-09 and every one
                    # decodes (the .mp3 gives 465,120 audio frames), so the
                    # checker was the strict one, not the files.
                    suspect_exact += 1
                    note = ("decrypted with its key; failed a structural "
                            "check at decrypt time")
                ex_files += 1
                ex_bytes += got
            else:
                # The key was solved but the file is not on disk. Counting
                # it as recovered would be reporting an intention.
                status = "LOST"
                note = "key known but the file is not in the output tree"
                missing_exact += 1
                lost_files += 1
                lost_bytes += body
        else:
            # Collect EVERY candidate, biggest first, instead of keeping only
            # the biggest. Size alone picked an output that holds no picture
            # over one that does, because bytes and pictures are not the same
            # quantity - the lesson this project has now paid for three
            # times. For media, the winner is the biggest candidate that
            # actually decodes; for anything else, size is all there is.
            cands = []
            for label, idx in part_idx:
                cand = (lookup(idx, safe_key, claimed)
                        or lookup(idx, key, claimed))
                if cand:
                    cands.append((cand[0], cand[1], label))
            cands.sort(key=lambda c: -c[0])
            hit = None
            if cands:
                sz, path, where = cands[0]
                hit = (sz, path)
                ok = True
                if not args.fast and e in MEDIA:
                    for i, (csz, cpath, clabel) in enumerate(cands):
                        checked += 1
                        ok = plays(cpath, e)
                        if ok or ok is None:
                            sz, path, where = csz, cpath, clabel
                            hit = (sz, path)
                            if i:
                                note = ("%d larger output(s) decode nothing "
                                        "and were passed over" % i)
                            break
                        # Count EVERY rejection, not only the all-failed
                        # case. The line that proves the decode test works
                        # was reporting one file while rejecting 22.
                        dead_partial += 1
                        dead_bytes += csz
                    if checked % 100 < len(cands):
                        print("   ... %d checked" % checked)
                        sys.stdout.flush()
                    if ok is None:
                        # The checker could not run - ffprobe missing, the
                        # file locked by another job, a path it could not
                        # open. That is not evidence about the file, and
                        # counting it as failure subtracts real GiB from the
                        # headline for the tool's own reasons.
                        ok = True
                        note = ((note + "; ") if note else "") + (
                            "decode test could not run; counted on size "
                            "alone")
                        unchecked += 1
                elif not args.fast:
                    # No validity test exists for this extension, so the
                    # bytes are taken on faith. That is defensible; being
                    # silent about it is not. `15_zip_salvage.py` exists and
                    # its tree is not registered yet: the moment it is, up to
                    # 20 GiB of .zip would enter the headline through here
                    # untested - and ZIP is the one format in this project
                    # that can prove itself, with a CRC-32 per member.
                    untested += 1
                    untested_bytes += sz
                if ok:
                    status = "PARTIAL"
                    got = min(sz, body)
                    pa_files += 1
                    pa_src += body
                    pa_got += got
                    claimed.add(path)
                else:
                    # dead_partial/dead_bytes were already charged inside the
                    # loop, for this candidate and every other one.
                    status = "LOST"
                    where = ""      # it is not "in" a tree it was rejected by
                    note = ("an output file exists (%s bytes) but decodes "
                            "nothing" % format(sz, ","))
                    lost_files += 1
                    lost_bytes += body
            else:
                status = "LOST"
                lost_files += 1
                lost_bytes += body

        b = by_ext[e]
        b[0] += 1
        b[1] += body
        if status == "EXACT":
            b[2] += 1
            b[3] += got
        elif status == "PARTIAL":
            b[4] += 1
            b[5] += got
        rows.append((status, name, body, got,
                     ("%.1f" % (100.0 * got / body)) if body else "",
                     where, note))

    rows.sort(key=lambda x: (x[0], -x[2]))
    with open(OUT_CSV, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["status", "original path", "original bytes",
                    "recovered bytes", "recovered %", "where it is", "note"])
        w.writerows(rows)

    G = 2 ** 30
    print("\n" + "=" * 72)
    print("THE ANSWER, three ways")
    print("=" * 72)
    print("locked by the attack        : %s files, %.2f GiB"
          % (format(tot_files, ","), tot_bytes / G))
    print()
    print("byte-exact (key recovered)  : %s files (%.1f%%), %.2f GiB (%.1f%%)"
          % (format(ex_files, ","), 100.0 * ex_files / tot_files,
             ex_bytes / G, 100.0 * ex_bytes / tot_bytes))
    print("partially rebuilt, no key   : %s files (%.1f%%), %.2f GiB of "
          "%.2f GiB of source (%.1f%% of those files)"
          % (format(pa_files, ","), 100.0 * pa_files / tot_files, pa_got / G,
             pa_src / G, 100.0 * pa_got / max(1, pa_src)))
    print("nothing usable              : %s files (%.1f%%), %.2f GiB (%.1f%%)"
          % (format(lost_files, ","), 100.0 * lost_files / tot_files,
             lost_bytes / G, 100.0 * lost_bytes / tot_bytes))
    print()
    print("CONTENT RECOVERED IN TOTAL  : %.2f GiB of %.2f GiB = %.1f%%"
          % ((ex_bytes + pa_got) / G, tot_bytes / G,
             100.0 * (ex_bytes + pa_got) / tot_bytes))
    print("FILES THAT EXIST AGAIN      : %s of %s = %.1f%%"
          % (format(ex_files + pa_files, ","), format(tot_files, ","),
             100.0 * (ex_files + pa_files) / tot_files))

    print()
    if args.fast:
        print("!! --fast: no decode test was run, so the figures above "
              "count output bytes that may not play.")
    else:
        print("decode test: %s media outputs checked" % format(checked, ","))
        print("   rejected as unplayable : %s outputs, %.2f GiB of output "
              "bytes NOT counted" % (format(dead_partial, ","),
                                     dead_bytes / G))
        if unchecked:
            print("   !! counted on size alone, decode test could not run: "
                  "%s files" % format(unchecked, ","))
        if untested:
            print("   !! counted with NO validity test (no checker for the "
                  "extension): %s files, %.2f GiB"
                  % (format(untested, ","), untested_bytes / G))
    if suspect_exact:
        print("   byte-exact but failed a structural check at decrypt time: "
              "%s files" % format(suspect_exact, ","))
    if missing_exact:
        print("   keys solved but file absent from the tree: %s"
              % format(missing_exact, ","))

    print("\nby extension, biggest losses first:")
    print("%-10s %8s %10s %10s %10s" % ("ext", "files", "locked GiB",
                                        "back GiB", "back %"))
    order = sorted(by_ext.items(),
                   key=lambda kv: -(kv[1][1] - kv[1][3] - kv[1][5]))
    for e, v in order[:18]:
        back = v[3] + v[5]
        print("%-10s %8s %10.2f %10.2f %9.1f%%"
              % (e, format(v[0], ","), v[1] / G, back / G,
                 100.0 * back / v[1] if v[1] else 0))

    print("\nwrote %s" % OUT_CSV)
    return 0


if __name__ == "__main__":
    sys.exit(main())
