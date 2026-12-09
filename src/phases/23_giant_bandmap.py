"""Phase 23 - map the three 7.5 GiB recordings, which have no geometry.

The 22.80 GiB of the user's own footage is the only irreplaceable thing left
in the lost set, and it was blocked on one question: these files are outside
the measured geometry table, so nothing knows where their encrypted bands
are. Three answers were measured and two died:

  * byte statistics (chi-square, zero counts, 00 00 pairs) - plaintext and
    ciphertext medians 258.8 vs 257.2, ranges overlapping. Dead.
  * fitting LockBit's period by autocorrelation - graded on files whose true
    period is KNOWN (280 and 920 chunks) it answered 17, 248, 7, 4. It reads
    the video's own GOP structure, not the encryption layout. Dead.
  * run lengths in a per-chunk signal - this file.

The signal: a 128 KiB chunk scores 1 when it holds >= 5 NAL candidates whose
slice headers validate. Measured over 275 files, 7902 plaintext and 4006
ciphertext chunks:

    >=3  ciphertext accepted 0.50%     (the small 140-chunk sample said 0%)
    >=5  ciphertext accepted 0.000%    plaintext scores 0 on 41% of chunks

So ciphertext never scores, and plaintext scores 0 often but SCATTERED. An
encrypted band is therefore a long RUN of zeros, and no period is assumed.
Graded against the geometry table on five in-table files, a run of >= 8 zero
chunks found 100% of encrypted chunks - nothing leaks - at the cost of
discarding 0.3% to 39% of plaintext.

This uses >= 6, not 8. The cost is asymmetric: a ciphertext chunk that leaks
into the output breaks untrunc outright, while a plaintext chunk discarded by
mistake costs seconds of video. The giants' bands are expected at ~1 MiB,
which is exactly 8 chunks, and a chunk straddling a band edge holds some
plaintext and so scores 1 - shortening the visible run to 6 or 7 and making a
threshold of 8 miss the whole band. At 6 recall was also 100%.

Output is a pickle of plaintext spans per file, in the same shape phase 21
consumes, plus a printed summary. It writes no media itself.

Usage:
  python -I -X utf8 23_giant_bandmap.py <out_dir> [--only SUBSTR]
         [--min-run 6] [--thresh 5] [--limit 3] [--grade]
"""
import argparse
import importlib.util
import os
import pickle
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lb3_common as C      # noqa: E402

C.utf8_console()
HERE = os.path.dirname(os.path.abspath(__file__))


def load_module(name, fname):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(HERE, fname))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BM = load_module("bandmap", "14_bandmap.py")
MP = load_module("mp4salv", "17_mp4_salvage.py")
CH = C.CHUNK


def chunk_score(b, thresh):
    """How many validated NAL candidates this chunk holds, capped at thresh.

    Capped because the only question asked of it is >= thresh, and a noisy
    chunk can hold hundreds of candidates - validating all of them costs real
    time over 60,000 chunks per file.
    """
    idx, L = MP.candidates(b)
    k = 0
    for p, l in zip(idx, L):
        p = int(p)
        if MP.slice_ok(b, p, int(l), int(b[p + 4]) & 0x1f):
            k += 1
            if k >= thresh:
                break
    return k


def signal(path, n_chunks, thresh, progress=None):
    sig = np.zeros(n_chunks, np.int8)
    with open(path, "rb") as fh:
        for i in range(n_chunks):
            buf = fh.read(CH)
            if len(buf) < CH:
                sig = sig[:i]
                break
            sig[i] = 1 if chunk_score(
                np.frombuffer(buf, np.uint8), thresh) >= thresh else 0
            if progress and i and i % progress == 0:
                print("        %d/%d chunks (%.0f%%)"
                      % (i, n_chunks, 100.0 * i / n_chunks), flush=True)
    return sig


def zero_runs(sig, minlen):
    out = []
    i = 0
    n = len(sig)
    while i < n:
        if sig[i] == 0:
            j = i
            while j < n and sig[j] == 0:
                j += 1
            if j - i >= minlen:
                out.append((i, j))
            i = j
        else:
            i += 1
    return out


def clear_spans(sig, minlen, body):
    """Byte spans the classifier calls plaintext, as (lo, hi) pairs.

    Everything not inside a long zero run. Chunk indices become byte offsets
    and the last span is clamped to the body, so no span can reach into the
    trailer that holds the key blob.
    """
    enc = np.zeros(len(sig), np.int8)
    for a, b in zero_runs(sig, minlen):
        enc[a:b] = 1
    spans = []
    i = 0
    while i < len(enc):
        if enc[i] == 0:
            j = i
            while j < len(enc) and enc[j] == 0:
                j += 1
            lo, hi = i * CH, min(j * CH, body)
            if hi > lo:
                spans.append((lo, hi))
            i = j
        else:
            i += 1
    return spans


def grade(recs, have, root, ext, thresh, minlen, n_files=5):
    """Score the classifier against the geometry table before trusting it.

    The giants are out of table, so their answer cannot be checked directly.
    What can be checked is the method, on files whose bands are known - and
    the number that matters is not recall but whether any ciphertext chunk is
    called plaintext, because that is the failure that corrupts output.
    """
    print("grading the classifier on in-table files (thresh %d, min-run %d)"
          % (thresh, minlen))
    tot_enc = tot_found = tot_fp = tot_clear = 0
    seen = 0
    for r in recs:
        rel = r["relpath"]
        if rel in have:
            continue
        name = rel[:-len(ext)] if rel.endswith(ext) else rel
        if not name.lower().endswith((".mp4", ".mov")):
            continue
        body = r["size"] - C.TRAILER - r["info_len"]
        meta = BM.geometry_for(body)
        if meta is None or BM.clear_bytes(body, meta) == 0:
            continue
        if r["size"] < (300 << 20):
            continue
        sig = signal(C.long_path(os.path.join(root, rel)),
                     int(min(3000, body // CH)), thresh)
        truth = np.zeros(len(sig), np.int8)
        for s, n, e in BM.spans(body, meta):
            if not e:
                continue
            a = s // CH
            b2 = min(len(sig), -(-(s + n) // CH))
            if a < len(sig):
                truth[a:b2] = 1
        pred = np.zeros(len(sig), np.int8)
        for a, b2 in zero_runs(sig, minlen):
            pred[a:b2] = 1
        enc = int(truth.sum())
        found = int(((pred == 1) & (truth == 1)).sum())
        fp = int(((pred == 1) & (truth == 0)).sum())
        tot_enc += enc
        tot_found += found
        tot_fp += fp
        tot_clear += int((truth == 0).sum())
        print("   %-28s %4d/%4d encrypted chunks caught, %5d clear "
              "discarded (%.1f%%)"
              % (os.path.basename(name)[:28], found, enc, fp,
                 100.0 * fp / max(1, int((truth == 0).sum()))))
        seen += 1
        if seen >= n_files:
            break
    if not tot_enc:
        print("   no gradable file found")
        return 0.0
    leak = tot_enc - tot_found
    print("   TOTAL  %d of %d encrypted chunks caught; %d LEAKED into output"
          % (tot_found, tot_enc, leak))
    print("          %d of %d clear chunks discarded (%.1f%% of good video)"
          % (tot_fp, tot_clear, 100.0 * tot_fp / max(1, tot_clear)))
    return 100.0 * tot_found / tot_enc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--only", default="")
    ap.add_argument("--thresh", type=int, default=5)
    ap.add_argument("--min-run", type=int, default=6)
    ap.add_argument("--limit", type=int, default=3)
    ap.add_argument("--min-gib", type=float, default=2.0)
    ap.add_argument("--grade", action="store_true",
                    help="score the classifier against the geometry table "
                         "and stop. Run this before trusting a map")
    args = ap.parse_args()

    with open(os.path.join(HERE, "keys_v19.pickle"), "rb") as fh:
        blob = pickle.load(fh)
    have, root, ext = set(blob["keys"]), blob["root"], blob["ext"]
    with open(os.path.join(HERE, "footers.pickle"), "rb") as fh:
        recs = pickle.load(fh)["records"]

    if args.grade:
        r = grade(recs, have, root, ext, args.thresh, args.min_run)
        return 0 if r >= 100.0 else 2

    targets = []
    for r in recs:
        rel = r["relpath"]
        if rel in have:
            continue
        name = rel[:-len(ext)] if rel.endswith(ext) else rel
        if not name.lower().endswith((".mp4", ".mov")):
            continue
        if args.only and args.only.lower() not in name.lower():
            continue
        body = r["size"] - C.TRAILER - r["info_len"]
        # Only files the table cannot already answer. An in-table file has a
        # MEASURED layout and must keep using it - this classifier is
        # strictly worse than knowing, and would discard a third of its
        # plaintext.
        if BM.geometry_for(body) is not None:
            continue
        if body < args.min_gib * 2 ** 30:
            continue
        targets.append((body, name, rel))
    targets.sort(reverse=True)
    targets = targets[:args.limit]
    if not targets:
        print("no out-of-table target matched")
        return 1

    C.assert_outside(args.out_dir, root)
    os.makedirs(args.out_dir, exist_ok=True)
    out = {}
    for body, name, rel in targets:
        print("\n%s" % name[-70:])
        print("   %.2f GiB, %s chunks" % (body / 2 ** 30,
                                          format(body // CH, ",")))
        src = C.long_path(os.path.join(root, rel))
        sig = signal(src, int(body // CH), args.thresh,
                     progress=max(1, int(body // CH) // 10))
        runs = zero_runs(sig, args.min_run)
        spans = clear_spans(sig, args.min_run, body)
        clear = sum(h - l for l, h in spans)
        print("   %d encrypted runs, %d plaintext spans, %.2f GiB clear "
              "(%.1f%% of the file)"
              % (len(runs), len(spans), clear / 2 ** 30,
                 100.0 * clear / body))
        if runs:
            lens = sorted(b - a for a, b in runs)
            print("   run lengths: min %d  median %d  max %d chunks "
                  "(%.2f - %.2f MiB)"
                  % (lens[0], lens[len(lens) // 2], lens[-1],
                     lens[0] * CH / 2 ** 20, lens[-1] * CH / 2 ** 20))
        # A sanity bound: the classifier discards plaintext but never invents
        # it, so a map calling nearly everything clear means the bands were
        # not found rather than that there are none.
        if clear > 0.97 * body:
            print("   REFUSING this file: %.1f%% called clear. The signal is "
                  "saturated, which means the bands were not found rather "
                  "than that there are none." % (100.0 * clear / body))
            continue
        out[rel] = {"name": name, "body": body, "spans": spans,
                    "thresh": args.thresh, "min_run": args.min_run,
                    "signal_duty": float(sig.mean())}

    if not out:
        print("\nnothing mapped")
        return 2
    dst = os.path.join(args.out_dir, "giant_spans.pickle")
    with open(dst, "wb") as fh:
        pickle.dump({"root": root, "ext": ext, "files": out}, fh)
    print("\nwrote %s  (%d files)" % (dst, len(out)))
    print("feed it to phase 21 with --giant-spans to build untrunc inputs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
