# Salvage playbook — recovering data from intermittent-encryption ransomware

Written for an agent who has just been handed a drive encrypted by LockBit 3.0
or any other ransomware that encrypts **part** of each file. It is a record of
what worked, what failed, and what the failures cost, from one real recovery:
84,379 files / 167.37 GiB, attacked 2024-06-26, worked 2026-11.

It is not a tutorial on cryptography. The encrypted bytes are AES and they are
gone. Everything here is about the bytes that were **never encrypted**, which
on this attack were 90-99% of every large file — and which naive tooling
throws away wholesale.

---

## 0. The one thing to understand first

Modern ransomware does not encrypt whole files. It encrypts **bands**: a fixed
pattern of 128 KiB chunks, chosen from the file's size. A 7.5 GiB video had
**1.15%** of its bytes encrypted. The other 98.85% sat on the disk, readable,
untouched.

So the real problem is almost never decryption. It is:

1. **Where are the bands?** (geometry)
2. **How do you rebuild a container whose header was inside a band?**
3. **How do you stop your own tools from discarding good plaintext?**

Problem 3 cost more data in this recovery than problems 1 and 2 combined.
Budget your suspicion accordingly.

---

## 1. Establish the geometry before anything else

### The shape of it

The encryption pattern is a function of **chunk count** (file size / 128 KiB),
not of file size directly, and not of file type. Build a table:

```python
GEOMETRY = [
    # (lo_chunks, hi_chunks, (skipped_bytes, chunks_before, chunks_after))
    (47039, 47039, (524419072, 119, 39)),
    (61341, 62787, (524419072, 119, 39)),
]
```

Derive each row by **measuring** files whose keys you already recovered: you
know the plaintext, so you know exactly which chunks differ.

### Rules that were learned the hard way

- **A row's range is the files that were measured, nothing more.** Extending
  `(47039, 47039)` to `(47040, 1<<40)` because the numbers "looked like they
  continue" swept in a 20 GiB ZIP and a 10 GiB MKV and took the MKVs off their
  CRC-verified path. Extend a row only on evidence from that range.
- **`geometry_for() == None` is a real answer, not a bug.** But audit how much
  it covers: here it was only 1.42 GiB, but two of those files were at 0%
  recovery purely because no tool knew where their bands were. An unknown
  geometry is a *coverage gap*, not a wall.
- **Before building a classifier to discover geometry, check whether the
  existing table simply continues.** A full statistical band-classifier was
  built (~300 lines, chunk entropy, zero-run analysis, saturation refusal)
  and it gave 62-68% readable. The existing table row, extended on evidence,
  gave **98.85%**. The cheap check was skipped and ~30% of good video was
  discarded for a day.

- **Distinguish a gap in the table from the end of the table — they are not
  the same `None`.** Rows come from where key-solved files happened to land,
  so the ranges can have holes between them. A file *between* two measured
  rows is in a sampling gap and deserves to be graded against the bytes; a
  file *above* every row is at a real, unmeasured boundary, and that is where
  extending a row caused the regression above. Here the hole between rows 2
  and 3 was 184 chunks wide and held two locked files reporting **`LOST` at
  0.0%** — not failed, never attempted.
- **Grade every candidate row; never take the adjacent one.** Score each
  candidate by *the share of the chunks it predicts as ciphertext that in
  fact hold plaintext*. A misplaced band betrays itself immediately, because
  it finds real content where it declared cipher. Measured on those two
  files: the adjacent rows scored 20-85%; the correct row scored **0.0% on
  both**. One number, four candidates, no assumptions — and the two files
  went from 0% to 92%.
- **A file at `LOST 0.0%` is a different bug from a file at `PARTIAL 40%`.**
  The first means no tool tried. Sort your report by recovered *percentage*
  and look at the exact zeros first: they are usually coverage, not
  difficulty, and coverage is cheap to fix.

### Verifying a geometry row

Run it against every file whose key you have. Zero disagreements across
25,160 measured files is the bar. Anything less and the row is wrong.

---

## 2. Prefer an oracle the data carries itself

Ranked, best first:

| Oracle | Format | Why it is good |
|---|---|---|
| Cluster CRC-32 | MKV / WebM | Per-cluster, self-contained, cannot be faked |
| Member CRC32 | ZIP | Per-member, in the local header |
| Complete JPEG per chunk | MJPEG AVI | Every `00dc` chunk has its own DQT/DHT/SOF |
| Restart markers | JPEG | Legal entry points, cycle +1 mod 8 |
| Decoder frame count | H.264 | Weak, but it is a count of real output |
| Your own model of the data | anything | Last resort. It will be wrong. |

If the format carries a checksum, **use it as the accept/reject test** and your
recovery becomes provable rather than plausible. Where no oracle exists
(H.264 in MP4), you are reduced to counting decoded frames — and a frame
count is exactly the kind of number that lies (see §5).

---

## 3. Per-format methods

### MKV / WebM — easiest

Clusters are independent and CRC-checked. Walk clusters, keep the ones whose
CRC verifies, write a new container. Routinely 95-99% recovered. Needs no
geometry at all, which is why MKVs in this recovery survived even where
`geometry_for()` returned `None`.

### MP4 / MOV — hardest, and the richest

The `moov` atom (sample table) is usually at the head or tail and encrypted,
so the file has media and no index. The tool for this is **untrunc** (2016,
runs fine in Docker), which rebuilds an index by walking the `mdat` using a
**reference file**: any intact video from the same camera/encoder.

What was learned:

1. **Never concatenate all plaintext spans into one `mdat`.** untrunc stopped
   at 6% — exactly the first seam. Hand it **one span per clip** and concat
   the recovered clips afterwards with a stream copy.
2. **Write a 32-bit `mdat`, not a 64-bit one.** Given `size=1` plus an 8-byte
   length, all four of untrunc's mdat-location strategies answer
   "Mdat not found!".
3. **Every clip must open on a parseable sample boundary.** This is the single
   most valuable lesson in this document. See §4.
4. **MP4 is AVCC, not Annex-B.** NALs carry a 4-byte big-endian length prefix.
   There are **no `00 00 01` start codes** in an mdat. Searching for them
   finds byte coincidences inside compressed video and produces confident
   nonsense — it reported "no IDR in any span" when every span had several.
   Walk the length chain instead.
5. **Validate the NAL chain contiguously, and jump past what you accept.**
   Walking a chain from every candidate independently lets a position inside
   an accepted NAL start a second chain over the same bytes; the first version
   reported **163%** of the available plaintext as recovered. Letting the chain
   hop forward across interleaved audio removed the oracle entirely: coverage
   rose to 99.6% but from 107 NALs averaging 610 KB, where a real 1080p frame
   at that bitrate is 38 KB.
6. **The reference must match geometry first, then audio codec, then rate.**
   Re-sorting by frame rate alone picked a *portrait* 1080x1920 reference for
   a landscape recording: right rate, wrong picture. And score references by
   **frames decoded, never by duration** — a wrong-rate reference stretches
   the timeline and scores higher on duration while decoding no better.
7. **Probe for the reference on a span that actually works.** The probe clip
   decides which reference is used for the whole file; if it fails, the file
   is dropped before any real work happens. On all three large files here,
   span 0's first keyframe sat ~10 MiB in — most of a 32 MiB probe wasted.
   Pick the span with the earliest entry point, not span 0.

#### When a per-unit test is too weak, ask about the PATH instead

The hardest wall in this project was an honest one: inside a plaintext span
there is no test strong enough to accept a single compressed unit on its own.
A length prefix plus a header plus three in-range header fields is roughly a
1-in-100 filter, and the data is compressed video, so coincidences are
everywhere. The tool therefore accepted a unit only when it was contiguous
with another, and documented a 31-38% ceiling.

Measure before you accept such a ceiling. Reading the true unit offsets out
of an INTACT file of the same family - its own sample table knows them - gave:

    units inside a contiguous run of two      30.0%     <- the ceiling
    recall of the candidate set              100.0%     <- nothing was missing
    precision of the candidate set            11.9%

Every real unit was already a candidate. The problem was never detection, and
no better per-unit test would have helped. What breaks it open:

  * **Tiling.** The real units cover almost the whole file (video 55.3 MiB of
    56.8). So the right thread through the candidates is the one that leaves
    the least unexplained - a longest-path problem, not a classifier.
  * **The units you already trust are waypoints, not seeds.** The contiguous
    runs are 98-100% precise. Search only BETWEEN consecutive ones and
    require the chain to ARRIVE at the next: fixed endpoints are what a
    coincidence cannot satisfy. This also makes regression impossible - the
    output is a strict superset of the old one.
  * **Bound the unit length by a percentile of what you trust.** A length
    field is a few random bytes, so a tight ceiling thins coincidences by
    ~50x - from one per 5 KB to one per 280 KB, too sparse to tile - while
    every real unit passes. Use a percentile, never min/max: one bad unit in
    the trusted set sets a ceiling high enough to swallow the file. Measured
    both ways on the same file: 0.8% recall with max*2, 85% with p99*1.25.

Result: 30% to 85% recall at 100% precision, graded against the truth on 14
files, 8 clear wins and zero regressions. Two bugs in it were found only by
arithmetic, and both looked right in the code: requiring the chain to land
EXACTLY on the next waypoint (the unit before it ends one step earlier, so
every true chain was rejected and the tool silently added nothing), and
forgetting to require a successor to start after its predecessor ends (an
overlapping candidate gives a negative gap, which passes any "gap <= max"
test - junk chains "covered" 108-170% of their interval while true ones sat
at 94-97%).

**And check what the ceiling was measured on.** The 31-38% turned out to be a
property of one recording family, not of the attack: on real targets one file
improved 4.7x and two came out byte-identical, because where the muxer writes
long contiguous runs the old rule already sees 96-99%. Over 30 real targets
the gain was 49.7% to 76.6% - real, but half of what the documented number
promised.

### JPEG — header transplant

The SOI..SOS header (DQT, DHT, SOF, DRI) is at the file start and usually
encrypted. Take a header from an intact photo by the same camera and patch in
the right width, height, restart interval and **chroma subsampling**.

- Entry point is a **restart marker** (`FF D0`-`FF D7`). Start scanning
  **after** it (`at + 2`); starting *on* it gives "overread 8" and a blank
  frame.
- **Chroma subsampling is in the SOF luma H/V byte**: `0x22` = 4:2:0,
  `0x21` = 4:2:2, `0x11` = 4:4:4. Getting this wrong desynchronises the
  entropy decode at the very first MCU and looks identical for every Huffman
  table. In this recovery an entire group of photos was declared unrecoverable
  after testing all 18 donor table sets plus Annex K — the donors were all
  4:2:0 and the photos were 4:2:2. **Search the sampling mode.**
- The DRI estimate is derived through the MCU shape, so a wrong sampling guess
  makes the DRI wrong by the same factor. Search a small ladder around the
  estimate (`est, est*2, est//2, 1,2,3,4,6,8`).
- Record every geometry confirmed by eye in a `KNOWN_GEOMETRIES` table and try
  those before any blind search.
- Bound everything you pack: `struct.error: 'H' format requires 0 <= number
  <= 65535` killed a run 45 photos in.

### MJPEG AVI — easy and self-validating

Each `00dc` chunk holds a complete JPEG with its own tables. No donor needed.
Search for EOI with `rfind` rather than requiring the payload to **end** with
it — requiring it cost 85% of frames (701 kept instead of 5,350).

### ZIP

Members are independent and CRC32-checked. Members that fall entirely inside
a clear span recover byte-exact. A member spanning a band is lost from the
break onward (deflate loses sync). Untried idea worth trying: locate the next
deflate block header after the gap and resume with an unknown 32 KiB window —
back-references into the gap corrupt, the rest may survive.

### Formats that were proven dead

- **ASF / WMV**: 0 of 8 files showed a fixed packet lattice (0-1% of expected
  `0x82` positions). Nothing to anchor on.
- **One `.mpg`, 0.73 GiB**: its "clear" spans are **100.0% zero bytes** over
  192 MiB sampled, 0 MPEG pack headers. The file was empty on disk *before* the
  attack. Check for this before spending effort: geometry can call a region
  clear while it holds nothing.

---

## 4. The highest-value lesson: how your tool cuts the data

The clear spans are bounded by where the encrypted bands happen to end. That
boundary is an **arbitrary byte**, almost always inside a frame. Tools that
parse from byte 0 of their input then fail on the **whole** clip.

Measured, on three 7.5 GiB recordings:

| clip starts at | spans recovered |
|---|---|
| the raw span boundary (mid-NAL) | 34 of 48 |
| the first chain-validated **IDR** | **48 of 48** |

Each failure cost ~470 MiB — 6% of a film — and the tool reported it as
"recovered 10 of 16 spans", which reads like 70% efficiency rather than like
2.8 GiB of readable video on the floor.

**Then the over-correction.** Requiring an IDR worked, so the question stopped
being asked. untrunc never needed a keyframe; it needed a parseable boundary:

| alignment | spans | minutes | MiB |
|---|---|---|---|
| first IDR | 21/21 | 34.5 | 1907.7 |
| first **NAL** | 21/21 | **36.6** | **2063.3** |

The IDR requirement was discarding 125 MiB per file for nothing. And the
pre-keyframe frames — whose reference pictures were destroyed by the encrypted
band, so drift was the theoretically expected result — **decoded clean**,
because the streams carry enough intra refresh to converge in a frame or two.

Three transferable rules:

1. Align every clip you hand to an external tool to a **structural boundary**
   of that format.
2. Apply the fix at **every** call site of the same shape. Patching the span
   loop while leaving the reference probe unaligned dropped six whole files —
   including two of the user's own recordings — before the fixed loop ever ran.
3. When a fix works, ask whether it is the **minimal** fix that works. A fix
   that adds a constraint discards data, and "it worked" is not "it is right".

---

## 5. Measurement discipline

This section is the difference between a recovery and a story about one.

- **Every tool will report success while producing garbage.** Five outputs here
  reported "N of N spans recovered" and contained no picture at all; one
  decodes as flat green. A span count counts clips the tool returned, not
  pictures. **Verify in pixels.**
- **Suspect the checker before the data.** An emptiness test of `pixel < 3`
  measured almost nothing, because ffmpeg fills undecoded macroblocks with
  **mid-grey**, not black. A frame that was 70% filler was reported "3% empty"
  and its wrong geometry was chosen over the right one. Measure emptiness as
  the fraction of flat rows (`row.std() <= 6`).
- **A quality threshold that is absolute will fail on dark scenes.** Five clips
  were flagged as drift because their detail score was low; their *healthy*
  sections scored just as low — they were night footage. Compare a region
  against the same file's other regions, not against a constant.
- **To prove a new generation did not regress, compare it against the old one
  at matched positions, not against a threshold.** The same absolute cutoff
  later failed again and called two good files "NO PICTURE" at 4 live frames
  of 9 — they were Minecraft, which is flat by nature. Sampling both copies at
  the same *fraction* of each file (so added minutes do not shift the content)
  and asking only "is v3 flatter than v2 here?" needs no constant at all, and
  it settled the question in one run: every file same or better, every file
  longer.
- **Rank by the thing you want, not by something correlated with it.** Smoothness
  alone picked a geometry that was 99.5% empty. Duration alone picked a
  wrong-rate reference.
- **A test that cannot be satisfied by a wrong answer beats a comment
  explaining why the code is right.** `check_nals()` raising on overlapping
  NALs caught the 163% bug; the comment above it would not have.
- **Account for every byte.** For any file you claim to have solved, the
  buckets must sum to the body size:

  ```
  body 2129.9 MiB
    encrypted bands        65.0   3.1%   AES - gone
    pre-entry-point         3.0   0.1%   partial frame
    tool shortfall          0.0   0.0%
    output                2063    96.9%
  ```

  "90%" is a ratio. The table above is an explanation, and it tells you whether
  any work is left.
- **Measure in bytes, not in units.** "34 of 48 spans" hides that each unit is
  470 MiB. Compare *clear bytes per the geometry* against *bytes in the output*
  for every file; that difference is your worklist and nothing else is.
- **A small sample cannot see a small rate.** A threshold that was 0% wrong on
  140 chunks was 0.50% wrong on 4,006.
- **Parallelism on a slow source is negative.** Spinning rust, one reader.

---

## 6. Report the number that answers the question

Of 48.72 GiB still missing at one point, **27.16 GiB was re-downloadable** — a
pirated game repack (20.1 GiB) and official vendor firmware (5.65 GiB). Two
files dragged the headline down as though they were a family album.

Classify the denominator before quoting a percentage:

| | |
|---|---|
| overall | 126.76 of 167.37 GiB = 75.7% |
| **irreplaceable content only** | **120.59 of 134.03 GiB = 90.0%** |

Both are true. Only the second answers "what did I lose". A single file taking
more than ~10% of "what was lost" is the tell — go look at what it is.

Also: when a later pass rebuilds a file an earlier pass already produced, make
sure the accounting picks the **best** output, not the first tree in a list.
That bug silently counted 0.59 GiB where 1.86 GiB existed, and it hid because
the files it damaged were not the files being watched.

---

## 7. Ideas that failed, and why — so they are not retried

| Idea | Why it failed |
|---|---|
| Autocorrelation to fit the band period | Returned 17/248/7/4 where truth was 280/920. It reads the video's GOP structure, not the encryption period. Use zero-run lengths. |
| `00 00 01` start-code search in an mp4 | MP4 is AVCC. Every hit is a coincidence. |
| Brute-forcing JPEG Huffman tables | All 18 sets failed *identically* — which was itself the clue. Identical failure across every variant of a parameter **exonerates that parameter**. The fault was chroma subsampling. |
| Concatenating spans for untrunc | Stops at the first seam. |
| Chain-hopping NAL walk across audio | Removes the oracle; swallows windows in bogus multi-megabyte "NALs". |
| A statistical band classifier | Built before checking whether the geometry table continued. 62-68% vs 98.85%. |
| ASF packet-lattice detection | No lattice present. |
| Feeding an external rebuilder clips below its measured size floor | Re-tested after the alignment fix, in case the floor had been measuring the bug. It reported every span recovered, wrote the bytes and carried audio — and the frames were mid-grey undecoded macroblocks. See below. |

---

- **Re-test a threshold that was calibrated while a bug was live — but
  verify the re-test in pixels.** An "external tool needs spans of at least
  N MiB" floor was measured before clips were aligned to a structural
  boundary, so it may have been measuring the bug. Re-tested here on 5 MiB
  spans after the alignment fix: the tool reported *8 of 8* and *11 of 11*
  spans recovered, wrote tens of MiB, carried audio, and `ffprobe` counted
  hundreds of frames — and every frame was a thin strip of real content over
  mid-grey undecoded macroblocks. The floor was right for a reason unrelated
  to the bug: given a short clip, the tool mis-splits it into samples. The
  hypothesis was worth testing and the answer was no.

## 8. Operational notes

- Run every script with `python -I`, and `-X utf8` wherever non-ASCII paths or
  output are involved.
- **Never write into the source tree.** Assert it, and remember that
  `\\?\`-prefixed paths defeat both `os.path.realpath` prefix comparison and
  `os.path.splitdrive`. Strip the prefix before comparing. A guard that was
  tested only through a shell may be testing nothing: the shell collapsed
  `\\\\?\\` to `\?\` and the "refused" result was meaningless. **Write
  security tests to a file and run the file.**
- Apply code patches by writing a patch script that asserts **exactly one
  match** per edit, then `ast.parse` before writing. A compound shell command
  whose first part is refused drops the rest silently — a blocked `rm` once
  took an un-applied edit with it, and the next run was reported as containing
  a fix it did not contain.
- Write outputs to a **new** directory per generation (`-v2`, `-v3`) so a
  regression is always recoverable, and quarantine rejected output to
  `_rejected/` rather than deleting it.
- Keep a work directory per file and do not delete it until the results are
  verified — when it was cleaned automatically here, finding out *which* spans
  had failed required re-running hours of work.

---

## 9. Order of operations for a new incident

1. Inventory: sizes, extensions, chunk counts. Identify the attack's trailer
   and per-file metadata layout.
2. Recover keys where possible (out of scope here — it yielded 25.3% of bytes).
3. Build and verify the geometry table against known-key files.
4. Compute, per file, **clear bytes per the geometry**. This is the ceiling.
5. Triage: replaceable vs irreplaceable. Work the second list.
6. Per format, pick the method from §3, preferring a self-carried oracle.
7. For every file you process, produce the byte-accounting table of §5 and
   verify the output **in pixels / against the oracle**, never by the tool's
   own success count.
8. Re-measure the ceiling gap after each change. The gap *is* the worklist.

---

*Companion documents: `CLAUDE.md` (what happened in this project) and
`lessons-learned.md` (27 working lessons, in Hebrew, about how to not fool
yourself). Update this file whenever a new method proves or disproves itself.*
