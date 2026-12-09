# Findings

What was measured during the recovery of a LockBit 3.0 attack of 26 June
2024: 84,379 files, 167.37 GiB, one volume, no backup of that tree.

This is the technical record. It is deliberately separate from
[SALVAGE-PLAYBOOK.md](SALVAGE-PLAYBOOK.md), which is the portable method for
a *different* incident. Everything here is a measurement with the measurement
attached; where something was believed and then disproved, both are kept,
because the wrong belief is usually the more useful artefact.

No file names, paths or account names from the incident appear here.

---

## 1. The shape of the attack

### 1.1 Encryption is intermittent, and the pattern is a function of file size

The ransomware encrypts a band, skips a stretch, encrypts the next band. The
unit is a **chunk of 0x20000 bytes (128 KiB)**, plus an **0x86-byte trailer**
appended to every file.

The layout is *not* a constant. It is a function of the file's **chunk
count**, and the table in `src/phases/14_bandmap.py` maps a chunk-count range
to a triple `(skipped, before, after)`. It was derived from **25,160
decrypted signatures**, not from any published description of the family.

Two properties of that table matter more than its contents:

* **`skipped` already includes one chunk**, so the gap between bands is
  `max(skipped - CHUNK, 0)`. Getting this wrong by one chunk shifts every
  band in a multi-gigabyte file. One analysis claimed the giant-file period
  was 4,041 chunks (505.125 MiB); measured from the span generator itself it
  is **4,040 = 505.000 MiB exactly**. The error was assuming
  `period = skipped + band`.
* **A row's range is the range of files that were measured, not "and
  onwards."** Widening a row from its measured endpoints to `1<<40` captured
  three files it had no evidence for — including a 20 GiB archive and a
  10 GiB Matroska file — and pulled the Matroska file out of the CRC-verified
  path that would have checked itself. A measured map was replaced by a
  generated one. Narrowed back to the measured endpoints.

Returning `None` for a file outside every row **is a real answer** and must
not be silently replaced by the nearest row. Using the most common row for
every file mis-marked 6–8% of a multi-GiB file as encrypted; fixing it
yielded **+3.78 GiB across 22 files**.

### 1.2 How much plaintext this leaves

| Population | Clear fraction |
|---|---|
| Smallest banded files (row 1) | 90.9% |
| Mid-range files | 94.3% – 96.9% |
| Multi-GiB files (largest row) | **98.85%** |
| Files smaller than the first band | 0% — encrypted end to end |

56,986 files (1.39 GiB total) fall into the last line. They are small enough
that the first band covers them entirely, so for these the attack *is*
complete encryption.

### 1.3 A second, independent confirmation of the geometry

One recording existed twice on disk at **identical size**, in two different
folders, under **two different keys** (different key blob, different
checksum). That permits a test which assumes no model of the attack at all:

* where both copies are **clear**, the bytes must be **identical** (same
  plaintext);
* where either is **encrypted**, they must **differ**.

This is only valid because the 25,160 recovered keys hold **25,160 distinct
values** — zero keystream reuse — so "identical" cannot be produced by a
shared keystream.

Result: **192,150,855 identical bytes = 94.3%, in 13 runs, at exactly the
offsets the table predicts.**

> **A bug caught before it became a finding.** The first attempt merged short
> ranges into their neighbours. Two different keystreams agree on about one
> byte in 256, so an encrypted region produces thousands of length-1
> "identical" ranges, and merging swallowed the 0.5 MiB bands into the clear
> region: "97.4% identical, one run." Classifying by **4 KiB windows**
> (a window counts as identical only if every byte in it matches) gave the
> correct answer.

---

## 2. Key recovery

### 2.1 Group structure

The 84,379 files fall into **89 key-blob groups**, and **79 of those contain
exactly 1,000 files**. Solving one file inside a group opens the rest. Eight
merge rounds:

```
3,554 → 6,412 → 9,099 → 9,191 → 15,668 → 22,313 → 23,193 → 25,160
```

**25,160 keys, 25,160 distinct values, zero reuse.**

### 2.2 Why 61 groups will never open

A found source file does **not** open its group. The per-file key is drawn
independently, and `file_encryption_key` is the initial state of the Salsa20
variant; recovering it from the key string is inverting a one-way function.

61 unsolved groups = **58,119 files**. The manifest ends with 58,674 files
for which nothing usable was produced.

### 2.3 The key generator was attacked and found sound

25,160 known 64-byte outputs is 1.61 MB of generator output **with the
answers attached** — the best possible position from which to shortcut
2^336. Seven tests passed:

| Test | Result |
|---|---|
| chi-square over byte values | 232.5 on 255 df |
| Shannon entropy | 7.99990 bits/byte |
| duplicate keys | 0 |
| duplicate 8-byte words | 0 |
| internal 32-bit word repeats | 0 |
| LCG recovery | none |
| most-biased bit | 48.88% |

**MT19937 was ruled out** across 242 windows of 624 words in both byte
orders, with a self-check that first ran the detector against Python's own
generator so the detector itself was validated. MT19937 was the dangerous
candidate precisely because it passes all seven tests above and still breaks
completely from 624 outputs.

*Caveat kept on the record:* ruling out MT19937 assumes the key order in the
serialised store is the draw order. If it is not, a 624-word window is not a
true sequence. The seven tests do not depend on order.

### 2.4 No public key helps here

The builder that leaked in September 2022 generates a fresh RSA pair per
build and carries no shared default. The Operation Cronos decryptors were
built from keys seized inside LockBit's own infrastructure and cover attacks
before February 2024. This attack is from June 2024, from a leaked builder.
Both routes were checked and closed.

---

## 3. Oracles: what can prove itself

With no original to diff against, a rebuild is only trustworthy if the format
carries its own proof. In order of strength:

| Oracle | Bits | Where used |
|---|---|---|
| git loose-object SHA-1 | 160 | 1,877 objects verified |
| ZIP member CRC-32 | 32 | 16,494 of 18,533 members, **zero mismatches** |
| Matroska cluster CRC-32 | 32 | the backbone of the MKV salvage |
| Structural checks (signatures, box trees, frame headers) | weak | 29,921 of 29,932 = **99.96%** |

### 3.1 Byte statistics do not separate plaintext from ciphertext — ruled out

The idea was to classify each 128 KiB chunk independently and so escape the
window-size problem in band measurement. Measured on 956 plaintext chunks and
68 ciphertext chunks from the same file:

| Metric | Plaintext median | Ciphertext median |
|---|---|---|
| chi-square | 258.8 | 257.2 |

The ranges overlap almost entirely. A threshold with no leakage loses 93% of
the plaintext. The same holds for zero-byte counts and for `00 00` pair
counts. **Compressed H.264 is not distinguishable from Salsa20 output at this
granularity.** Do not try it again.

### 3.2 Band measurement by density needs a window smaller than the band

Graded against files whose geometry was known: on a file with 384 KiB bands,
a **1 MiB window passed every window**, and 3.9 MiB of ciphertext entered the
regions marked "clear". Nothing in the density number hints at this. The tool
now trims a full window from each end of an accepted region and **refuses**
any file whose smallest measured band is under two windows. Re-graded: three
files, zero leakage.

### 3.3 A NAL length-prefix chain is not an oracle inside MP4 — ruled out

In MP4 the tracks are interleaved in `mdat`: a run of video NALs, then an AAC
segment, then back. The detector was graded against a **known-good**,
fully-recovered `.mp4` from the same machine, and the longest chain found
anywhere in it was **2**. Two links is ~2^-24 and is not proof.

The chain is therefore used only to find NAL **boundaries** inside an
interval the band map has already proven clear, resynchronising after each
break. Chain-of-2 **density** does separate clear from ciphertext (~15 per
MiB versus ~0.2 expected from noise), so it is a signal for *where to
measure*, never a reason to accept bytes.

### 3.4 Autocorrelation reads the GOP, not the encryption

On a classifier signal over a giant file, autocorrelation returned periods of
17/248/7/4 when the true periods were 280/920. It was reading the video's GOP
structure. Do not fit periodicity to a signal derived from compressed video.

---

## 4. Per-format results

### 4.1 Matroska — the best case

Cluster-level CRC-32 makes MKV self-proving. Recovery sits at **97.2%** for
this population, and audited outputs score 0.993–1.000 on decode yield
(§6.1), e.g. 380,334 decoded frames from 380,345 container packets.

Blind spot: MKV files written **without** cluster CRCs — downloads rather
than capture-software recordings — have no oracle and are not reachable by
this path.

**Partial clusters are not deterministic, and this was measured.** Two files
that are the same recording under two keys produced *identical* statistics
(1,857 clusters, 1,821 CRC-proven, 72 mismatches, 36 partial, identical band
counters) but **different output**, differing by 5,529,567 bytes. The block
chain in a partial build breaks on cipher bytes, which differ per file, so
each partial cluster's tail depends on the cipher's accidents (4,453 vs 4,502
blocks in partial clusters). CRC-proven clusters are necessarily identical.
That difference is the measure of the remaining uncertainty.

### 4.2 MP4 / MOV

Recovery **90.9%** (`.mp4`) and **97.5%** (`.mov`).

**A header can come from the file itself.** One giant was decoded by none of
29 donor parameter sets because it is **profile 100 (High), level 4.0** and
every donor was another profile. It carries its own SPS in-band — the same
SPS **955 times** — because H.264 in Matroska is packed AVCC exactly as in
MP4. Building a donor from one keyframe block (SPS+PPS+SEI+IDR, exactly 4
NALs; an AVCC chain does **not** cross a SimpleBlock) and letting the muxer
write the header is enough: the mux fails on timestamps but the 577-byte
header with correct `CodecPrivate` is already written, and that is all that
is needed.

**Donor ranking must be by decoded frames, not provenance.** With a single
donor, 62 of 284 outputs decoded even one frame. With ranking — sample NALs
from the first clear interval, try each *distinct* parameter set (26 of
them), keep the one that decodes most — **179 of 284**. A wrong SPS does not
fail noisily; the muxer writes `dimensions not set` and produces a file with
no frames.

### 4.3 untrunc: what it adds, and exactly where it stops

Running untrunc per clear interval adds what NAL-walking cannot: **audio**.
It decodes candidates against a reference's codec parameters instead of
following a length chain, so an AAC packet is either recognised or not —
no sample table needed. Head to head on one recording: 21.0 silent minutes
with 106 complaints, versus **44.6 minutes with sound and zero complaints**.

Limits, all measured:

* `mdat` must be **32-bit**. The 64-bit extended form is legal and returns
  `Mdat not found` from all four of its search strategies.
* Intervals must be fed **one at a time**. On a concatenated file it stops at
  the first seam — 6% in, in one test.
* **An interval under ~10 MiB is unusable** — but not for the reason first
  assumed. The real condition is a **keyframe**, not size. In a working
  interval: 44 NALs in 4 MiB including **2 IDR**. In a failing one: 14 NALs,
  **zero IDR**. Without a keyframe there is nothing to base a picture on, and
  it reports `Mdat not found` — the *same* message it gives for a 64-bit
  `mdat`, which makes it actively misleading. Of 17 files above the 10 MiB
  threshold, 2 succeeded and 15 failed for lack of an IDR, even when the
  reference was this project's own output for the very same recording.

**The threshold was re-tested after the alignment fix below and it survived.**
Files under it now "pass" and every indirect indicator says success — all
spans written, hundreds of frames, audio present — but in pixels the output
is **a thin strip of content at the top of the frame and mid-grey
everywhere else**: undecoded macroblocks. untrunc splits a short clip into
samples at wrong boundaries. The threshold is right for a different reason
than the one originally documented.

**Frame rate is derived from the audio, never assumed.** The true rate dies
with the `moov`, and untrunc adopts the reference's. AAC-LC is 1024 samples
per frame, so `audio_frames * 1024 / sample_rate` is an independent clock.
That estimate is always an **upper bound** — missing audio shortens the clock
and inflates the rate — so take the **minimum** over several probe runs. One
measurement gave 57 fps for a 29.8 fps recording because half the audio had
not been recovered.

### 4.4 NAL alignment beats IDR alignment

untrunc was being handed each clear span starting at whatever byte the
encrypted band happened to end on — mid-frame. It parses an `mdat` from its
first byte, so it failed on whole spans: 13/16, 11/16, 10/16 on three giants.
That was **6.73 GiB of plaintext discarded as if it were ciphertext.**

Starting every clip at the first chain-validated IDR fixed it — and the same
fix was needed in **two** places. Patching only the span loop left the
reference probe broken, and a file whose probe fails is dropped whole before
the fixed loop ever runs.

Then requiring an IDR turned out to be an over-correction: untrunc needs a
parseable **sample boundary**, not a keyframe. Entry points now return
(first NAL, first IDR); clips start at the NAL, and any clip that returns
nothing is retried from the IDR, so the change can only add spans. Across a
full run **no clip needed the retry**.

| | IDR-aligned | NAL-aligned |
|---|---|---|
| spans recovered | 34 of 48 | **48 of 48** |
| cost at the head of one span | 80.1 MiB of 253 | **1.2 MiB** |
| cost on another | 18.7 MiB | **1.9 MiB** |

Final giants output: 15 files, **28.23 GiB, 10.6 hours of video**, every file
the same or better than the previous pass and every file longer.

### 4.5 NAL weaving — breaking the 31–38% ceiling

The honest framing of the problem came from measuring a file we had fully
decrypted, reading its real sample table (`stco`/`stsc`/`stsz`), and so
knowing exactly where every NAL is:

| | |
|---|---|
| real NALs | 1,413 |
| of those, in a contiguous chain of 2 | **30.0%** ← the ceiling of chain-walking |
| candidates (length + header + slice header) | 11,844 |
| of those, real | 11.9% ← the precision problem |
| **recall of the candidate set** | **100.0%** |

Every real NAL is already in the candidate set. **Detection was never the
problem; selection is.**

Three measured facts make a path-search succeed where a point test fails:

1. Real NALs **tile** the file (55.3 MiB of video out of 56.8).
2. Chain-walk anchors are 98–100% precise in every file checked, so they are
   **landmarks, not seeds**. Search only *between* consecutive anchors, and
   require the chain to land on the next anchor. This replaces one global
   optimisation (which coincidence can win) with many small ones with fixed
   ends (which it almost cannot).
3. **A length bound from the 99th percentile of anchor lengths.** A candidate
   length is three near-random bytes, so only ~1.8% of combinations survive —
   a density of one per 280 KB instead of one per 5 KB, too sparse to tile.
   **This is the load-bearing part.** Without it the search covers the file
   with 38 coincidences and gets 0.8% recall.

The output is a strict **superset** of the chain-walk output — the anchors
are always included — so regression is structurally impossible.

Graded on 14 decrypted files with simulated damage: **8 large improvements,
6 ties, zero regressions**, precision 99.3–100% throughout (e.g. 27.2%→74.0%,
34.0%→81.9%, 27.9%→76.1%).

**The surprise: the 31–38% ceiling is not a property of the attack.** On real
locked targets only one of three improved (by 4.7×) and two came out
byte-identical to the existing output. Where the muxer writes long runs,
chain-of-2 already sees 96–99% and there is nothing to add. The gain depends
on the recording family. Across the 30 largest targets: **49.7% → 76.6%**.

Two bugs found only by measuring:

* **Requiring an exact landing on the anchor.** The next anchor *starts* at
  the boundary, so the NAL before it ends one step earlier. The requirement
  rejected every real bridge and the tool added **zero**, silently.
* **Not requiring the next candidate to start after the previous one ends.**
  A negative gap passes a `<= max_gap` test trivially. The symptom was
  arithmetic and unmistakable: false bridges "covered" 108–170% of their
  interval, while every real bridge sat at 94–97%.

### 4.6 MPEG Program Stream — 62 files from total loss

MPEG-1/2 is the opposite of JPEG for this purpose: it is built on
**byte-aligned** start codes (`00 00 01 xx`), and the sequence header is
**self-describing** and repeats at every GOP.

Four stages, each measuring something the previous is blind to:

1. **Demux.** These are Program Streams, not elementary streams: pack headers
   (`BA`) every ~2 KB, video in PES `E0`, audio `C0`. Extract `E0` only and
   resync to the next pack header after any mismatch — that is what lets a
   stream starting mid-file be read at all.
2. **Height from slice codes.** `slice_vertical_position` is the row number;
   the highest code is the macroblock row count, 16 pixels each.
3. **Width from the decoder's error-line count.** Every width from 128 to 800
   returns exactly the same frames-per-packet, so selecting by frames returns
   the first candidate and a distorted picture. The decoder does know: one
   file gave **2 error lines at the correct width versus 724–845 at all
   others**.
4. **A tearing metric to break ties.** When a single slice covers a whole
   picture the decoder only validates the **macroblock total**, so every
   factorisation of that product scores zero errors: 320×240, 240×320,
   480×160 and 160×480 are all 300 macroblocks. Mean absolute difference
   between adjacent pixel rows decides — a picture at the wrong width shears
   from row to row.

Result: **62 files, 94,036 decoded frames.**

Two late corrections worth keeping:

* **The tearing metric overrode the error-rate metric across a ~50× area
  difference.** Its own documentation states it is valid *only* between
  candidates of equal macroblock count — decoder concealment fill is smoother
  than any real picture, so a wrong-area candidate wins. Nothing enforced it.
  After filtering by area, one file moved from 160×256 to 320×240: same
  bytes, same 890 frames, error rate 0.002 → **0.000**, and three independent
  signals agree (slice rows → 240, error rate → 320, the canonical
  resolution).
* **The tie set was built against a moving baseline.** A new strict minimum
  reset the list and discarded earlier near-ties, so the fix worked in only
  one scan direction. Collect all candidates, then filter once.

> `sequence header damaged` from the decoder does **not** mean the header is
> damaged. The decoder validates a sequence header by requiring the next 23
> bits to be zero — i.e. a start code. Pasting a valid header onto bytes in
> the middle of a slice produces exactly this message. It cost three wrong
> diagnoses.

### 4.7 ZIP — the only format that proves every byte

**16,494 of 18,533 members across 48 archives, 0.56 GiB, zero CRC
mismatches.**

The six members over 512 MiB (12.93 GiB together) all fail, for a structural
reason: they live in an archive larger than every row in the geometry table,
`geometry_for` returns `None`, and **we do not know where its bands are**.

> **Registering the output tree alone would have credited zero.** The tool
> explodes one source *file* into a directory of members, so every lookup
> from source path to output path misses. Measured: 0 matches against 16,156
> extracted files. A member-directory rule was needed. Members are stored
> uncompressed while the archive body is compressed, so crediting is capped
> at `min(member_bytes, body_bytes)` to prevent over-counting.

### 4.8 JPEG — closed by measurement

1,228 locked `.jpg` files hold clear text (1.56 GiB); roughly 6,400 more are
smaller than the first band and are encrypted end to end.

The clear run **never begins before offset 524,288** — the geometry encrypts
the first four chunks, and SOI, DQT, DHT and SOF all live there. So the usual
repair for a damaged JPEG, "truncate at the first bad byte and append EOI",
applies to **none** of these files.

The only remaining route is a transplanted header plus entropy
resynchronisation, and a JPEG entropy stream is not byte-aligned: without
restart markers there is no way in. Measured on 400 recovered images over
512 KiB: **1.8% have markers, and most of those are false positives** —
a chance `FF D0`–`FF D7` inside entropy data; a real marker is periodic and
regular. Roughly one genuine case in 400. **Route closed.**

### 4.9 The photo group that did work — and why it looked unsolvable

The blocker was never the Huffman tables. Every available donor header was
4:2:0 while that camera's photos are **4:2:2**, and the patcher kept the
donor's sampling factors — so the MCU had the wrong shape and the entropy
decode desynchronised on the first MCU. That fails **identically for every
table set**, which is exactly why the tables looked guilty. The DRI estimate
is derived through the MCU shape, so it carried the same error (it said 1;
the truth is 3).

Searching sampling mode × width × orientation × a DRI ladder, and measuring
emptiness as the fraction of flat rows (std ≤ 6) rather than "pixel < 3" —
because undecoded macroblocks are filled **mid-grey**, not black:

| | |
|---|---|
| reachable (has a restart marker) | 136 |
| **clean** | **29** |
| partial | 19 |
| no geometry produced a picture | 88 |

29 clean against 11 before the fix, with the clear-fraction distribution
putting the ceiling near 39. Close to exhausted.

### 4.10 ASF and sparse files — dead ends, recorded as such

* **ASF (`.wmv`/`.wma`), 0.56 GiB:** **0 of 8** files show a constant packet
  lattice (0–1% of positions on the dominant delta). Without the packet size
  from the encrypted header there is no entry point. Dead.
* Two large `.mpg` files turned out to be **100% zero bytes**, one distinct
  byte value — sparse files, not video. Nothing to recover. A "clear" run is
  not the same as a run of content.

---

## 5. Where the data was not

The original physical disk was eventually identified, and then eliminated,
and both steps are instructive.

### 5.1 The `$MFT` test, and why it was presented too strongly

Reading `$MFT` directly from a volume (including the data runs of record 0,
since the MFT is fragmented) gives every record's name, size, timestamps and
cluster runs. A record marked not-in-use is a deleted file.

Graded before use: 300 reconstructed paths from live records, 291 confirmed
against the filesystem (97.0%), and all nine misses are NTFS metafiles not
visible through Win32 — effectively 100%.

The candidate volume showed **zero** files with the attack extension, live or
deleted, and zero of the ransom note across 404,437 files. The conclusion
drawn was "this is not the attacked volume."

**That conclusion was over-stated.** It holds for file *deletion* and fails
for a *quick format*, which builds a fresh `$MFT` and erases every old
record. The MFT test cannot distinguish "not the disk" from "the disk,
re-formatted" — and it was presented as decisive. The owner insisted it was
the disk, and was right.

The test that does not depend on `$MFT` is a free-space scan: read only the
clusters `$Bitmap` marks free and search them for strings. Formatting
releases clusters; it does not erase them. That scan found traces of the
victim's own folder names in registry ShellBag and shortcut structures,
proving the volume had been used by this person.

> **Always dump the bytes around a string hit.** A name inside a ShellBag and
> a name inside an `INDX` record look identical to a string search and mean
> entirely different things.

### 5.2 But it was overwritten, and that is final

The full free-space scan covered **89.95 GiB** of free clusters.

* The attack identifier appears in **zero** bytes, in ASCII or UTF-16LE.
* 298 hits for "LockBit" and "decryption" are **all** false positives:
  `LockBits` / `UnlockBits` / `GdipBitmapLockBits` from GDI+, and .NET crypto
  error strings. A string search without inspecting surrounding bytes would
  have reported "103 LockBit occurrences in free space" — entirely wrong.
* Carving yielded **11 files from 90 GiB**, all UI icons. Zero 16:9 images,
  zero photographs, zero video signatures.

### 5.3 The encryption was in place, so unallocated space holds no clean copy

This follows from our own results: the reason 77% was recoverable is that the
stretches between bands survived **inside the same file, in the same
clusters**. The ransomware wrote over the bytes; it did not create a new file
and delete the original. Therefore, even on the right disk, carving
unallocated space cannot return clean versions of those files.

### 5.4 Deleted records on the evidence copy: 4.86 GiB that was not there

17,045 deleted `$MFT` records on the working copy, and `FULL` coverage on
most of them. But **`FULL` is a claim about the record, not about the
bytes** — the data runs summing to the file size says nothing about whether
NTFS has since handed those clusters to another writer, and over a terabyte
had been written to that volume since.

Checking each run against `$Bitmap`:

| | files | GiB |
|---|---|---|
| intact (≥99.9% of clusters still free) | **1,108** | **0.024** |
| partial | 2 | 0.000 |
| **overwritten (<50%)** | **13,900** | **4.834** |

**Without the `$Bitmap` check this would have extracted 4.86 GiB and reported
it as a find.** The check itself was graded with a control first: 400 **live**
files checked, **0** showed free clusters. A wrong bitmap reader — wrong
record, reversed bit order, wrong offset — would have shown live files as
free and every deleted file as recoverable.

The 1,108 intact files yielded **nothing**: package manager caches, two PDFs,
and 8 readable files out of 1,108. The rest is ciphertext with no key,
because keys are mapped by path within the source inventory and a file
outside that inventory has none.

### 5.5 Device-level traps worth knowing

* **Probe the sector size; never assume 512.** Two volumes are **4Kn**, and a
  512-byte read from them fails with `Errno 22`. One tool reported "is not
  NTFS" — a *wrong answer*, not an error — and hid two volumes entirely.
* **The `$MFT` fixup stride is `record_size // (usa_count - 1)`, not 512.**
  Those same 4Kn volumes report `bps=4096` but hold 1024-byte records with
  `usa_cnt=3`, i.e. stride 512. Using the volume's bytes-per-sector poisoned
  every record and produced "cannot read $MFT record 0" — again a wrong
  answer rather than an error.
* **A VSS snapshot GUID is a version-1 UUID**, so it carries a timestamp: the
  first 60 bits are 100 ns ticks from 1582-10-15. Decoding two snapshots took
  two seconds and showed both post-dated the attack, saving the work of
  mounting them.
* **Shadow copies and unallocated partitions**: eleven physical disks were
  checked for gaps in their GPT/MBR; **zero** unallocated gaps above 0.01 GiB.
  "I deleted it" did not mean a deleted partition.

### 5.6 Caches survive what the inventory never covered

The evidence copy holds the **encrypted tree only**, so application caches —
which the ransomware skips and which were never in the inventory — are absent
from it but present on the original volume:

* **Explorer thumbnail cache**: 60 cache files yielded **822 carved images**,
  of which 457 are 16:9 video frames. Carving rather than parsing, because
  the entry layout varies between Windows versions and a wrong offset returns
  zero silently, while JPEG and PNG have unambiguous start and end markers.
  **The cost is the file name** — it lives under a separate hash key.
* **Messaging-client media**: 124 files, 20 of them intact MP4s from the month
  before the attack. Not recovered — complete.

**Naming those frames is impossible here, and that was verified against the
bytes rather than against a blog post.** In some Windows versions the
thumbnail entry's identifier field holds a path; parsing the container
directly (314 entries) showed the identifier is **exactly the hash in hex**
in every record — zero paths, zero separators. The search index that maps
hash to path is a SQLite database on this machine and it is **0 bytes**.

None of this changes the headline: the denominator is the attacked tree, and
this content sits outside it. It is an addition, not a percentage
improvement.

---

## 6. Verification methodology

### 6.1 The metric that survived: decoded frames per container packet

Two earlier metrics failed first:

* **Packets per MiB** failed on its own headline example — a file with 523
  frames from 330 MiB did not even reach the worst thirty. Its packet count
  is *high*: the output is full of packets that never become a picture, so
  the metric read the damage as health.
* **Frames per MiB** marks the camera, not the damage. Bitrate legitimately
  varies more than tenfold: a healthy ~45 Mbit/s camera file sits at 4.5
  frames/MiB while a low-bitrate phone clip exceeds 80. Median over 329
  outputs: 80.18.

**Decoded frames ÷ container packets** is immune to bitrate, resolution and
codec, and needs no model of the source. A healthy file sits near 1.0. A file
assembled from false NALs carries packets the decoder discards, and the ratio
collapses.

Validated from the data itself, without an external reference: the same
sources appear in two output trees and are ranked consistently — 0.998 versus
0.423, 0.737 versus 0.215 — with the tree known to be better scoring higher
in both cases, and a healthy camera file that frames/MiB had wrongly flagged
sitting at 0.982.

Full audit of 388 outputs: 93% of the partially-recovered bytes measure
healthy (≥0.95), and the deviation is bounded at **2.23 GiB = 1.7%** of the
headline, concentrated in 169 small files.

### 6.2 The failure mode that cost the most: tools that report success

Three separate bugs in one salvage phase all produced output that looked
perfect in the numbers:

1. **False SPS/PPS written into the stream.** Spurious type-7/8 detections
   were emitted after the chosen parameter sets and poisoned the decoder:
   `sps_id 32 out of range`, `no frame!` — 1.91 GiB and zero frames, counted
   as success. The diagnosis: 18 type-7 against 1,940 IDR. A real SPS is sent
   before every keyframe, so it appears at the IDR frequency; a low count is
   the proof they are coincidence.
2. **A parameter scan budgeted in `spans[:3]`.** Correct on the geometry path,
   where span zero alone is tens of MiB; ruinous on a map of thousands of
   ~1 MiB spans — 3 MiB scanned out of 5.4 GiB.
3. **The probe sampled `spans[0]`.** A map starting mid-GOP has no IDR, and a
   decoder with no keyframe returns 0 frames **regardless of donor
   correctness** — so all 26 donors scored 0 and the ranking was decided by
   nothing. The same donor went from 0 to 48 frames once the sample came from
   a span containing a type-5 NAL.

Later, the same shape recurred in a new tool an hour after the lesson was
written down: `frames_per_packet = 1.000` on a picture of geometry 128×16,
and `1.000` again on a picture sheared into strips.

**Count frames. A span count counts clips a tool returned, not pictures.**

### 6.3 Self-tests must be mutation-tested

Two unit tests here survive **10 of 10** destructive mutations to the
cryptographic core, including `ROUNDS 20→12`, a byte-swap flip, and breaking
the Salsa20 row round. Both fixtures build the keystream as random bytes and
never invoke the cipher: they test the **solver**, not the **cipher**. Both
also printed `FAIL` and exited 0.

"All self-tests pass" was therefore not evidence about the cryptography. The
real evidence is 29,921 of 29,932 structural checks on actually-decrypted
files, including the 1,877 SHA-1-verified git objects.

### 6.4 A verifier that compares code against a copy of itself

One band-map `verify()` was a tautology: the decrypt path copies the gap bytes
with the **same** state machine and the **same** metadata, so equality outside
the mask holds **by construction**. Simulated: a file whose bands are wrong in
one chunk prints `clear_bad=0 → PASS` while 9.4% of bytes are wrong. Sampling
both ends of the gap merely doubled the sampling of a tautology.

An oracle must be independent of the code under test — a CRC-32 from a
known-good file, or a git object.

### 6.5 Negative controls

Before concluding that duplicate content existed on disk and could be
unioned toward 100%, the same perceptual-hash test was run on a **control**
pair known to differ:

| threshold | suspect pair | control | file vs itself |
|---|---|---|---|
| 8 | 1.7% | 1.1% | 100% |
| 24 | 11.4% | 8.1% | 100% |
| 64 | 24.9% | 18.8% | 100% |
| 96 | 92.8% | 88.3% | 100% |

The suspect tracks the control at every threshold and both saturate together.
These are different recordings and edits, not copies. **No union gain
exists.**

The first implementation of that hash folded 256 bits into one 64-bit word
with `bit << (i % 64)`, so bits 0/64/128/192 were OR-ed into the same place.
Every pair scored 85–89% — including the control. **Without a negative
control this would have been reported as "duplicate content found, 100% is
reachable."**

---

## 7. Accounting

The number a project reports is produced by code, and that code can be wrong
in its own favour.

* A manifest that marked a file "recovered exactly" from the **existence of a
  key**, without checking that the output file exists.
* A hard-coded list of output trees, while every tool takes its output
  directory on the command line — so four new trees (16.11 GiB) were counted
  as lost. **This happened twice**, with a comment in the code documenting the
  first occurrence.
* A playability check whose subprocess exit code was discarded, so a locked
  file, a long path, or a missing binary silently subtracted gigabytes.
* A `_rejected/` directory — outputs moved aside *precisely so they would not
  be counted* — folded back in by a rule that strips a leading-underscore
  path component. The same allow-list fix was needed at two call sites and
  was applied to only one. **Third occurrence of that pattern in this
  project.**
* An output written straight to its final path in 1 MiB batches. Any
  interruption leaves a **partial, non-empty** file at exactly the name a
  finished file would have, and a `--skip-done` test of `size > 0` then marks
  it done forever. Writing through a `.part` file and renaming on success
  fixes it — catching `BaseException`, not `Exception`, because
  `KeyboardInterrupt` is exactly the interruption that produced them.
* A manifest written at 10:22 and the tool that produces it fixed at 14:52:
  the published absolute figures predated their own corrections. A format
  documented as unsolved had been credited **100%** from a neighbouring file
  of a different extension.

### Final figures, after those corrections

| | |
|---|---|
| Locked | 84,379 files · 167.37 GiB |
| Byte-exact (key recovered) | 25,159 files · **42.41 GiB** |
| Partially rebuilt | 546 files · **86.45 GiB** of 111.88 |
| **Total content recovered** | **128.86 GiB = 77.0%** |
| Files that exist again | **25,705 = 30.5%** |
| Not recovered | 38.51 GiB |

Note that "nothing usable" falling to 13.08 GiB does **not** mean only 13 GiB
was lost: five files holding 20.21 GiB moved from lost to partial because
members inside them were proven. The quantity that was not recovered is
`167.37 − 128.86 = 38.51 GiB`.

---

## 8. The short version

1. Intermittent encryption leaves 90–99% of every large file intact. The
   content is there; the index is gone.
2. Find the geometry before building a classifier. Check whether the existing
   table simply continues — it is the cheapest test and it was skipped once,
   at the cost of a whole tool that threw away 30% of good video.
3. Prefer oracles the data carries: SHA-1, then CRC-32, then structure.
   Entropy and byte statistics do not work.
4. Count frames, not bytes. A tool that reports success is the worst failure
   mode this project has.
5. Keep a negative control for every similarity measurement.
6. Mutation-test the tests. A verifier that cannot fail is not a verifier.
7. Never delete encrypted files.
