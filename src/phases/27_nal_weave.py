"""Phase 27 - recover the NALs phase 17 can see but cannot believe.

Phase 17 writes 31-38% of a stream and says so in `walk_nals`: a NAL is
accepted only inside a CONTIGUOUS run of two, because no test on a single
NAL is strong enough to stand alone, and the muxer interleaves per frame so
most real NALs have no neighbour to confirm them. The note ends "that test
has not been found". This is that test - except it is not a test on a NAL
at all.

WHAT THE MEASUREMENT SAYS

Taking a file we decrypted, reading its sample table and so knowing exactly
where its NALs are, then comparing that against what the salvage path sees:

    true video NALs                                 1,413
    of them inside a contiguous run of two            30.0%   <- phase 17's ceiling
    candidates (length + header + slice header)    11,844
    of them real                                      11.9%   <- the precision problem
    RECALL of the candidate set                      100.0%   <- nothing is missing

Every real NAL is already in the candidate set. Detection was never the
problem; selection is. And a single candidate genuinely carries too little
evidence - three Exp-Golomb fields in range is roughly a 1-in-100 filter
against bytes that are compressed video or, worse, quiet PCM audio.

WHAT MAKES SELECTION POSSIBLE

A path carries evidence a point does not. Three facts, each measured:

  1. The real NALs TILE the file. Video is 55.3 MiB of 56.8; the stream
     reads NAL, small gap, NAL, small gap. So the right thread through the
     candidates is the one that leaves the least unexplained.

  2. Phase 17's anchors are 98-100% precise on every file graded. They are
     therefore not seeds to grow from - they are WAYPOINTS the true path is
     known to pass through. Searching only BETWEEN consecutive anchors, and
     requiring the chain to arrive at the next one, replaces a global
     optimisation (which a coincidence can win) with a set of small ones
     with fixed endpoints (which a coincidence almost never can).

  3. A candidate's length is three essentially random bytes. Bounding it by
     the 99th percentile of the anchors' own lengths leaves only ~1.8% of
     coincidences, which drops their density from one per ~5 KB to one per
     ~280 KB - too sparse to tile anything - while every real NAL passes by
     construction. This bound is the load-bearing part. Without it the
     search covers the file with 38 coincidences and scores 0.8% recall.

Because the anchors are waypoints and not candidates, the output is a strict
superset of phase 17's: this tool cannot regress below it, structurally,
whatever the file.

GRADED, NOT ARGUED

`--grade` re-runs the whole measurement: it reads the true NAL offsets out of
an intact file's sample table, applies the row-1 band mask to simulate the
damage, and reports precision and recall against the truth. Measured over 14
decrypted files of mixed origin (phone, screen capture, Telegram, Canon .MOV,
downloaded H.264 and x265), as a share of each file's video bytes:

    file                      phase 17   phase 27
    she ghosted you              27.2%      74.0%
    clip-B                       34.0%      81.9%
    clip-C                       27.9%      76.1%
    clip-D                       27.1%      70.0%
    clip-E                       29.8%      60.2%
    clip-F                       28.5%      60.8%
    file_2@28-01-2024            83.1%      86.5%
    nuts - superstore            27.3%      75.6%
    MVI_0752 / MVI_0273 / 132317  tie       tie
    x265 / #Meme / clip-G         both ~0    both ~0

Eight clear wins, six ties, ZERO regressions, and precision stayed at
99.3-100% on every file where either tool produced anything.

WHAT IT DOES NOT DO

It recovers video only. The audio is still unreachable without the sample
table, so these outputs are silent, exactly like phase 17's. untrunc remains
the better tool wherever a span reaches its 10 MiB floor - re-measured
2026-11-30 and the floor still holds - so phase 27 is for the 267 files
whose spans are 5 MiB and which untrunc cannot touch.

Usage:
  python -I 27_nal_weave.py --apply OUT_DIR [same flags as phase 17]
  python -I 27_nal_weave.py --grade FILE [FILE ...]
"""
import importlib.util
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lb3_common as C      # noqa: E402

C.utf8_console()


def load_module(name, fname):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(HERE, fname))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MP = load_module("mp4salvage", "17_mp4_salvage.py")
BM = load_module("bandmap", "14_bandmap.py")

#: phase 17's own selection, kept because the weave is built ON it
CHAIN_NALS = MP.walk_nals

#: how far apart two consecutive video NALs may sit. One interleave step is
#: one audio sample: measured at 482-1,954 bytes on the reference file, so
#: 8 KiB is loose enough for any sample rate here and still far below the
#: ~280 KB spacing of length-bounded coincidences.
GAP_MAX = 8192

#: a bridge longer than this is not searched. Candidate counts inside a gap
#: are small (tens), but a pathological span could present thousands and the
#: search is O(n * successors); refusing is better than stalling.
MAX_BRIDGE_NODES = 4000


# ----------------------------------------------------------------- the weave

def candidate_map(b):
    """{offset: length} for every candidate whose slice header parses."""
    idx, L = MP.candidates(b)
    out = {}
    for p, l in zip(idx, L):
        p, l = int(p), int(l)
        if MP.slice_ok(b, p, l, int(b[p + 4]) & 0x1f):
            out[p] = l
    return out


def anchor_runs(anc):
    """Group anchors into their contiguous runs."""
    out, cur = [], []
    for off, ln, typ in anc:
        if cur and off != cur[-1][0] + 4 + cur[-1][1]:
            out.append(cur)
            cur = []
        cur.append((off, ln, typ))
    if cur:
        out.append(cur)
    return out


def length_bound(anc, lo_pct=1, hi_pct=99, slack=1.25):
    """Plausible NAL length, from this file's own confirmed NALs.

    Percentiles and not min/max. The anchor set is NOT clean - one file in
    the graded sample carries 9.68 MiB of false anchors - and a single bad
    anchor sets a ceiling high enough for a coincidence to swallow the span
    in one node. Measured consequence of using max*2: recall 0.8%.
    """
    if len(anc) < 8:
        return None
    L = np.array([a[1] for a in anc], np.int64)
    lo = max(1, int(np.percentile(L, lo_pct) * 0.5))
    hi = int(np.percentile(L, hi_pct) * slack)
    if hi <= lo:
        return None
    return lo, hi


def bridge(cmap, starts, frm, to, lmin, lmax, gmax=GAP_MAX):
    """Best chain of candidates from byte `frm` arriving at anchor `to`.

    Returns [(offset, length)] or None. "Best" is the chain explaining the
    most bytes, which among arriving chains is what the real one does: a
    true bridge covers 94-97% of its interval.

    Two conditions decide correctness and both were wrong in the first
    version, each in a way that looked plausible:

      * ARRIVAL is `to - end <= gmax`, not `end == to`. The next anchor
        STARTS at `to`; the NAL before it ends one interleave step earlier.
        Requiring equality rejected every true bridge and the tool silently
        added nothing at all.
      * A successor must start AT OR AFTER its predecessor ends. Without
        that, `c - end` goes negative for an overlapping candidate and
        trivially passes `<= gmax`, so the chain doubles back over bytes it
        already claimed. The symptom was arithmetic and unmistakable once
        looked for: junk bridges "covered" 108-170% of their interval while
        every true bridge sat at 94-97%.
    """
    lo = int(np.searchsorted(starts, frm))
    hi = int(np.searchsorted(starts, to))
    if hi - lo <= 0 or hi - lo > MAX_BRIDGE_NODES:
        return None
    seg = [int(x) for x in starts[lo:hi]]
    best = {}
    for i in range(len(seg) - 1, -1, -1):
        p = seg[i]
        ln = cmap[p]
        if not (lmin <= ln <= lmax):
            continue
        end = p + 4 + ln
        if end > to:
            continue
        if to - end <= gmax:
            best[i] = (ln + 4, -1)
            continue
        j = i + 1
        while j < len(seg) and seg[j] < end:
            j += 1
        b = None
        while j < len(seg):
            if seg[j] - end > gmax:
                break
            if j in best and (b is None or best[j][0] > b[0]):
                b = (best[j][0], j)
            j += 1
        if b is not None:
            best[i] = (ln + 4 + b[0], b[1])
    first = None
    for i, p in enumerate(seg):
        if p - frm > gmax:
            break
        if i in best and (first is None or best[i][0] > best[first][0]):
            first = i
    if first is None:
        return None
    out, i = [], first
    while i != -1:
        out.append((seg[i], cmap[seg[i]]))
        i = best[i][1]
    return out


def weave_nals(b, min_chain=2):
    """Drop-in replacement for walk_nals: anchors plus what bridges prove.

    Same signature and same contract - a sorted, non-overlapping list of
    (offset, length, type) - so phase 17's `check_nals`, `emit` and remux
    path take it unchanged, and `check_nals` keeps guarding the invariant
    that a wrong answer here would break.
    """
    anc = CHAIN_NALS(b, min_chain)
    if not anc:
        return anc
    bb = length_bound(anc)
    if bb is None:
        return anc          # too few anchors to bound a length: phase 17's answer
    lmin, lmax = bb
    cmap = candidate_map(b)
    starts = np.array(sorted(cmap), dtype=np.int64)
    sel = {off: (ln, typ) for off, ln, typ in anc}
    runs = anchor_runs(anc)
    for a, nxt in zip(runs, runs[1:]):
        frm = a[-1][0] + 4 + a[-1][1]
        to = nxt[0][0]
        if to <= frm:
            continue
        chain = bridge(cmap, starts, frm, to, lmin, lmax)
        if not chain:
            continue
        for p, ln in chain:
            if p not in sel:
                sel[p] = (ln, int(b[p + 4]) & 0x1f)
    return [(p, sel[p][0], sel[p][1]) for p in sorted(sel)]


# ----------------------------------------------------------------- grading

def _boxes(fh, start, end):
    import struct
    pos = start
    while pos + 8 <= end:
        fh.seek(pos)
        hdr = fh.read(8)
        if len(hdr) < 8:
            return
        size = struct.unpack(">I", hdr[:4])[0]
        typ = hdr[4:8].decode("latin-1")
        body = pos + 8
        if size == 1:
            size = struct.unpack(">Q", fh.read(8))[0]
            body = pos + 16
        elif size == 0:
            size = end - pos
        if size < 8:
            return
        yield typ, body, pos + size
        pos += size


def _find(fh, path, start, end):
    for typ, b, e in _boxes(fh, start, end):
        if typ != path[0]:
            continue
        if len(path) == 1:
            yield b, e
        else:
            for hit in _find(fh, path[1:], b, e):
                yield hit


def true_nals(path):
    """The real video NAL offsets, read out of an intact file's sample table.

    This is the only thing in the project that knows the answer rather than
    inferring it, which is exactly why the tool is graded with it.
    """
    import struct
    size = os.path.getsize(path)
    samples = []
    with open(C.long_path(path), "rb") as fh:
        for mb, me in _find(fh, ["moov"], 0, size):
            for tb, te in _find(fh, ["trak"], mb, me):
                kind = None
                for hb, he in _find(fh, ["mdia", "hdlr"], tb, te):
                    fh.seek(hb)
                    d = fh.read(min(he - hb, 32))
                    if b"vide" in d:
                        kind = "video"
                if kind != "video":
                    continue
                st = list(_find(fh, ["mdia", "minf", "stbl"], tb, te))
                if not st:
                    continue
                sb, se = st[0]
                stsz = stco = co64 = stsc = None
                for t, b2, e2 in _boxes(fh, sb, se):
                    fh.seek(b2)
                    raw = fh.read(e2 - b2)
                    if t == "stsz":
                        stsz = raw
                    elif t == "stco":
                        stco = raw
                    elif t == "co64":
                        co64 = raw
                    elif t == "stsc":
                        stsc = raw
                if stsz is None or stsc is None or (stco is None and co64 is None):
                    continue
                ssz, cnt = struct.unpack(">II", stsz[4:12])
                sizes = (np.full(cnt, ssz, np.int64) if ssz else
                         np.frombuffer(stsz[12:12 + 4 * cnt], ">u4").astype(np.int64))
                if stco is not None:
                    n = struct.unpack(">I", stco[4:8])[0]
                    chunks = np.frombuffer(stco[8:8 + 4 * n], ">u4").astype(np.int64)
                else:
                    n = struct.unpack(">I", co64[4:8])[0]
                    chunks = np.frombuffer(co64[8:8 + 8 * n], ">u8").astype(np.int64)
                nsc = struct.unpack(">I", stsc[4:8])[0]
                sc = np.frombuffer(stsc[8:8 + 12 * nsc], ">u4").reshape(nsc, 3)
                per = np.zeros(len(chunks), np.int64)
                for i in range(nsc):
                    f = int(sc[i][0]) - 1
                    l = int(sc[i + 1][0]) - 1 if i + 1 < nsc else len(chunks)
                    per[f:l] = int(sc[i][1])
                si = 0
                for ci, base in enumerate(chunks):
                    p = int(base)
                    for _ in range(int(per[ci])):
                        if si >= len(sizes):
                            break
                        samples.append((p, int(sizes[si])))
                        p += int(sizes[si])
                        si += 1
        out = {}
        for off, sz in sorted(samples):
            fh.seek(off)
            buf = fh.read(sz)
            p = 0
            while p + 4 <= len(buf):
                L = int.from_bytes(buf[p:p + 4], "big")
                if L <= 0 or p + 4 + L > len(buf):
                    break
                out[off + p] = L
                p += 4 + L
    return out


def grade(path, meta=(5373952, 3, 3)):
    """Simulate the damage on an intact file and measure both tools on it.

    The denominator is the NALs lying WHOLLY inside a plaintext span, not
    every NAL in the file: one that straddles a band is gone and no path can
    bring it back, so scoring against all of them would understate both
    tools equally and hide the real ceiling. Both numbers are printed.
    """
    size = os.path.getsize(path)
    with open(C.long_path(path), "rb") as fh:
        whole = np.frombuffer(fh.read(), np.uint8)
    true = true_nals(path)
    if not true:
        print("%s: no video sample table - cannot grade" % os.path.basename(path))
        return
    spans = [(s, n) for s, n, enc in BM.spans(size, list(meta)) if not enc]
    inside = {o: l for s, n in spans for o, l in true.items()
              if o >= s and o + 4 + l <= s + n}
    tb_all, tb_in = sum(true.values()), sum(inside.values())

    sel = {17: {}, 27: {}}
    for s, n in spans:
        b = whole[s:s + n]
        for tag, fn in ((17, CHAIN_NALS), (27, weave_nals)):
            for o, ln, t in fn(b, 2):
                sel[tag][s + o] = ln

    print("%s  %.1f MiB, %d spans, %d true NALs (%d reachable)"
          % (os.path.basename(path)[:52], size / 2 ** 20, len(spans),
             len(true), len(inside)))
    for tag, label in ((17, "phase 17"), (27, "phase 27")):
        d = sel[tag]
        hit = sum(1 for p in d if p in true)
        byt = sum(d[p] for p in d if p in true)
        junk = sum(d[p] for p in d if p not in true)
        print("  %-9s n=%-6d precision %5.1f%%   recall %5.1f%% of reachable,"
              " %5.1f%% of file   junk %.2f MiB"
              % (label, len(d), 100.0 * hit / max(len(d), 1),
                 100.0 * byt / max(tb_in, 1), 100.0 * byt / max(tb_all, 1),
                 junk / 2 ** 20))


def main():
    argv = sys.argv[1:]
    if argv and argv[0] == "--grade":
        for p in argv[1:]:
            grade(p)
        return 0
    # Everything else is phase 17's pipeline - donor ranking, emit, remux,
    # verification, --skip-done - with the NAL selection swapped underneath
    # it. main() resolves `walk_nals` through the module globals at call
    # time, so this substitution reaches run_spans and scan_params both.
    MP.walk_nals = weave_nals
    sys.argv = [sys.argv[0]] + argv
    return MP.main()


if __name__ == "__main__":
    sys.exit(main())
