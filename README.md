# Recovering 77% of a LockBit 3.0 attack without paying

On **26 June 2024** a LockBit 3.0 build encrypted **84,379 files — 167.37 GiB**
on a personal machine. No backup of that tree, no shadow copies, and the
original disk was later overwritten by a fresh Windows install.

**128.86 GiB came back. 25,705 files. No ransom was paid and no key was
bought from the attacker.**

This repository holds the **method and the tooling**. It holds no recovered
data, no key material, and no file paths from the incident.

**[docs/findings.md](docs/findings.md) is the full technical record** — every
measurement, every dead end, and every wrong belief that cost something. The
summary below is the short version of it.

| | |
|---|---|
| Locked by the attack | 84,379 files · 167.37 GiB |
| Byte-exact (key recovered) | 25,159 files · **42.41 GiB** |
| Rebuilt from the bytes the ransomware skipped | 546 files · **86.45 GiB** of 111.88 |
| **Total content back** | **128.86 GiB = 77.0%** |
| Files that exist again | 25,705 of 84,379 = 30.5% |
| Never recoverable | 58,119 files in 61 unsolved key groups |

![Six locked files](images/before-locked.png)
![The same six, restored](images/after-restored.png)
![Results](images/results.png)

---

## Why any of it was possible

Two properties of the attack, both **measured on the actual bytes** rather
than assumed from a write-up.

### 1. Intermittent encryption

LockBit 3.0 optimises for speed, not for completeness. It encrypts a band,
skips a stretch, encrypts the next band. The pattern is a function of the
file's **chunk count**, and the table in `src/phases/14_bandmap.py` was
derived from 25,160 decrypted signatures rather than from documentation.

The consequence: in the smallest affected files **90.9%** of the bytes were
never touched, and in multi-gigabyte files **96.8–99.0%**. The content was
present the whole time. What was missing was the header that tells a decoder
where a frame begins.

Only 56,986 files — 1.39 GiB, all of them smaller than the first band — were
encrypted end to end.

### 2. Key reuse across groups

The 84,379 files fall into **89 key-blob groups**, and **79 of them contain
exactly 1,000 files**. One file solved inside a group opens the rest. Eight
merge rounds took the solved set from 3,554 to **25,160 keys**:

```
3,554 → 6,412 → 9,099 → 9,191 → 15,668 → 22,313 → 23,193 → 25,160
```

All 25,160 recovered keys are **distinct values** — there is no keystream
reuse, which is what makes a byte-identical match between two files
meaningful evidence rather than an artefact.

### What did not work, and was ruled out by measurement

* **The leaked builder.** The attacker almost certainly used the LockBit 3.0
  builder that leaked in September 2022. It generates a fresh RSA pair per
  build, so there is no shared default key, and the Operation Cronos
  decryptors were built from keys seized in LockBit's own infrastructure and
  cover attacks before February 2024. Both routes were checked and closed.
* **The key generator.** 25,160 known 64-byte outputs is the best possible
  attack position against a PRNG. Seven statistical tests pass, and MT19937
  was eliminated across 242 windows in both byte orders with a self-check
  against Python's own generator. There is no structure to exploit.
* **Duplicate content on disk.** Two recordings of the same event lose
  *different* moments, so a union could in principle approach 100%. Measured
  with a perceptual hash and a **negative control** (two episodes known to
  differ): the suspect pair tracked the control at every threshold. Not
  copies. No union gain exists.

---

## The part worth stealing: oracles that prove themselves

When the original is gone there is nothing to diff against, so a rebuild can
only be trusted if the format carries its own proof. In order of strength:

| Oracle | Strength | Used for |
|---|---|---|
| **SHA-1** of a git object | 160-bit | 1,877 objects verified |
| **CRC-32** per ZIP member | 32-bit | 16,494 of 18,533 members, zero mismatches |
| **CRC-32** per Matroska cluster | 32-bit | the backbone of `16_mkv_salvage.py` |
| Structural checks (signatures, box trees, frame headers) | weak | 29,921 of 29,932 passed |

Everything else — entropy, compressibility, byte statistics — was tested and
**rejected**: compressed H.264 is not distinguishable from Salsa20 output at
128 KiB granularity (median chi-square 258.8 vs 257.2, ranges overlapping).

---

## Layout

```
src/lib/        shared code - band geometry, the Salsa20 variant, aPLib, deep checks
src/phases/     01..32, each a standalone CLI step
tests/          selftests and the write-guard tests
tools/          check_no_personal_data.py - run it before every push
docs/           findings.md         - the full technical record of this incident
                SALVAGE-PLAYBOOK.md - the portable method, written to be reusable
                lessons-learned.md  - what went wrong and what it cost (Hebrew)
images/         the three figures above
```

Nothing from the incident itself is tracked here: no keys, no manifest, no
logs, no recovered files. `.gitignore` blocks them by class, and
`tools/check_no_personal_data.py` is the belt to that braces — it fails the
run if an absolute user path, an email address, or a Hebrew file name has
crept into the code, and it refuses outright if a `.pickle`, `.csv` or
`.log` is present in the tree at all. `.gitignore` does not protect a file
that someone already `git add -f`-ed; the checker does.

The phases run in order but are independent. Roughly:

| Phase | Does |
|---|---|
| 01–03 | build the chunk cache, solve keystreams, validate against known keys |
| 04–13 | decrypt, extend, merge key sets, verify, de-duplicate |
| 14 | **band geometry** — where the ciphertext actually sits |
| 15–19 | per-format salvage: ZIP, Matroska, MP4, audio/video, band maps |
| 20 | the manifest — the only place the headline number is produced |
| 21–27 | untrunc pipeline, giants, AVI/MJPEG, JPEG, NAL weaving |
| 28–30 | `$MFT` undelete, free-space scan, decode audit |
| 31–32 | MPEG program stream salvage, final restore |

Run everything with `python -I` and, for Hebrew output, `python -I -X utf8`.

---

## Read this before you try it on your own incident

* **This is not a LockBit decryptor.** The keys here came from a weakness in
  one specific build's key management. Pointing these scripts at a different
  attack will not produce keys.
* **The salvage half does generalise.** Any intermittent-encryption
  ransomware leaves most of each large file intact.
  `docs/SALVAGE-PLAYBOOK.md` is written for that case and deliberately
  mentions nothing about this incident's files.
* **Mount the infected volume read-only and work on a copy.** Several
  scripts enforce this (`assert_outside`, `assert_outside_source`); do not
  route around those checks.
* **Do not delete encrypted files.** They are evidence, and most of their
  bytes are usually not encrypted at all.

## The failure mode that cost the most

A tool that reports success is more dangerous than one that crashes. Three
separate bugs in this project produced output that scored **1.000 on
frames-per-packet** and contained no picture at all. Two unit tests here
survived **10 of 10** destructive mutations to the cryptographic core,
because both fixtures build the keystream as random bytes and never invoke
Salsa20 — they test the solver, not the cipher.

Count frames. Keep a negative control. A verifier that cannot fail is not a
verifier.

## Status

The incident work is complete. The code is published as a record of method,
not as a maintained product. Issues and questions are welcome; feature
requests are not.

## License

[Apache License 2.0](LICENSE). Use it, adapt it, publish what you learn from
it. The one thing it does not give you is a warranty: this code was written
against one incident, and the section above lists the ways it has already
been wrong.
