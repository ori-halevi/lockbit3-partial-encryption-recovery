"""Phase 2 - recover the shared Salsa20 keystream of each KEK group, then the
per-file encryption keys, WITHOUT any attacker key and without aPLib.

Why this works
--------------
The build reuses one key_encryption_key for 1000 consecutive files, so every
file_encryption_info in a group is XORed with the SAME keystream K.

    fei_i = K XOR ( aPLib(name_i) || filename_size_i | skipped | before | after
                    || file_key_i )

The aPLib blob is unknown, but the 2-byte filename_size field is known exactly
for every file: it equals info_len - 82. That gives two guaranteed keystream
bytes per file at offset fnsize_i. Because the group holds ~1000 files with
many different name lengths, those anchors tile a contiguous stretch of K.

From there we bootstrap: once K is known across a file's whole 18-byte metadata
block we can read that file's (skipped_bytes, before, after). Those three fields
are a deterministic function of the file's size, so a value learned from one
file predicts the block of every other file of the same size class, which
extends K further up. Iterate until nothing new is learned.

A target's 64-byte file key sits at [fnsize+18, fnsize+82). Any target whose key
range falls inside the solved region is recoverable.

Every byte of K is cross-checked: two files that imply different values for the
same keystream byte raise a conflict, which is reported and never silently used.

Usage: python 02_solve_keystream.py <footers.pickle> <out_keys.pickle>
"""
import collections
import pickle
import sys

FIXED = 82
META = 18        # filename_size(2) + skipped(8) + before(4) + after(4)
KEYLEN = 64
UNKNOWN = -1


TRAILER = 0x86


def body_len(r):
    """Length of the original file, i.e. what the malware saw.

    r["size"] is the size ON DISK, which includes the footer, and the footer
    length varies with the filename. Bucketing on it would merge files whose
    originals sit on opposite sides of a chunk boundary and split files that
    belong together, so always bucket on the original length.
    """
    return r["size"] - TRAILER - r["info_len"]


def coarse_class(r):
    """Files in the same class share (skipped_bytes, before, after).

    Chunk count is what drives those fields, so that is the bucket.
    """
    return (body_len(r) - 1) // 0x20000


class Keystream:
    """Byte array of the group's keystream with per-byte known/unknown state."""

    def __init__(self, length):
        self.buf = bytearray(length)
        self.known = bytearray(length)      # 0 = unknown, 1 = known
        self.poisoned = bytearray(length)   # sources disagreed; never trust
        self.conflicts = 0

    def put(self, offset, data):
        """Write known keystream bytes, poisoning any position that disagrees.

        Two sources deriving different values for the same byte means one of
        them is wrong, and we cannot tell which. Marking the position poisoned
        keeps every key that spans it out of the results, so a disagreement
        can never turn into a silently corrupt file.
        """
        new = 0
        for i, b in enumerate(data):
            p = offset + i
            if p >= len(self.buf):
                break
            if self.poisoned[p]:
                continue
            if self.known[p]:
                if self.buf[p] != b:
                    self.conflicts += 1
                    self.poisoned[p] = 1
                    self.known[p] = 0
            else:
                self.buf[p] = b
                self.known[p] = 1
                new += 1
        return new

    def covered(self, offset, length):
        if offset < 0 or offset + length > len(self.buf):
            return False
        if any(self.poisoned[offset:offset + length]):
            return False
        return all(self.known[offset:offset + length])

    def xor(self, offset, data):
        return bytes(c ^ self.buf[offset + i] for i, c in enumerate(data))

    def longest_run(self):
        best = cur = start = best_start = 0
        for i, k in enumerate(self.known):
            if k:
                if cur == 0:
                    start = i
                cur += 1
                if cur > best:
                    best, best_start = cur, start
            else:
                cur = 0
        return best_start, best


def certain_plain(r):
    """Metadata bytes we know with certainty, as {relative offset: byte}.

    Layout of the 18-byte block: filename_size u16 | skipped u64 | before u32 |
    after u32.

      offsets 0-1   filename_size, known exactly (it equals fnsize)
      offsets 6-9   top 4 bytes of skipped_bytes. skipped_bytes never exceeds
                    the file size, and every file here is under 4 GiB, so these
                    are zero.
      offsets 12-13 top 2 bytes of before_chunk_count. The count is a number of
                    128 KiB chunks, so under 4 GiB it cannot reach 65536.
      offsets 16-17 top 2 bytes of after_chunk_count, same reasoning.

    Anything that depends on the actual values (the low bytes) is left to the
    bootstrap pass.
    """
    out = {}
    fs = r["fnsize"].to_bytes(2, "little")
    out[0], out[1] = fs[0], fs[1]
    if r["size"] < 2**32:
        for o in (6, 7, 8, 9):
            out[o] = 0
        for o in (12, 13, 16, 17):
            out[o] = 0
    return out


def anchors(ks, records):
    """Step 1 - guaranteed anchors, scattered through each metadata block."""
    gained = 0
    for r in records:
        fn = r["fnsize"]
        for rel, p in certain_plain(r).items():
            c = r["fei"][fn + rel:fn + rel + 1]
            if c:
                gained += ks.put(fn + rel, bytes([c[0] ^ p]))
    return gained


def bootstrap(ks, records):
    """Step 2 - bootstrap upward, one byte at a time.

    The low bytes of skipped/before/after are a function of the file size, so
    files in the same size class share them. Wherever the keystream is already
    known we can read such a byte off one file and reuse it on another whose
    keystream at that spot is still unknown. Observations must be unanimous:
    a class/offset where two files disagree is dropped rather than guessed.
    """
    unreliable = set()
    votes = {}        # (class, rel_offset) -> {byte: count}
    total = 0
    for _round in range(60):
        gained = 0
        # 2a. read metadata bytes that the current keystream exposes
        votes.clear()
        for r in records:
            fn, cls = r["fnsize"], coarse_class(r)
            for rel in range(2, META):
                p = fn + rel
                if p >= len(ks.buf) or not ks.known[p]:
                    continue
                c = r["fei"][p:p + 1]
                if not c:
                    continue
                kk = (cls, rel)
                if kk in unreliable:
                    continue
                votes.setdefault(kk, {})
                val = c[0] ^ ks.buf[p]
                votes[kk][val] = votes[kk].get(val, 0) + 1
        # A class/offset is usable only when every file that can see it agrees
        # AND at least two files vouch for it. One unverifiable observation is
        # not enough to start writing keystream bytes from.
        learned = {}
        for kk, tally in votes.items():
            if len(tally) > 1:
                unreliable.add(kk)
                continue
            (val, count), = tally.items()
            if count >= 2:
                learned[kk] = val
        # 2b. push learned bytes into still-unknown keystream positions
        for r in records:
            fn, cls = r["fnsize"], coarse_class(r)
            for rel in range(2, META):
                p = fn + rel
                if p >= len(ks.buf) or ks.known[p]:
                    continue
                val = learned.get((cls, rel))
                if val is None:
                    continue
                c = r["fei"][p:p + 1]
                if c:
                    gained += ks.put(p, bytes([c[0] ^ val]))
        total += gained
        if gained == 0:
            break
    return total


def harvest(ks, records):
    """Step 3 - read off every file key that now lies in the solved region."""
    keys = {}
    for r in records:
        off = r["fnsize"] + META
        if ks.covered(off, KEYLEN):
            keys[r["relpath"]] = ks.xor(off, r["fei"][off:off + KEYLEN])
    return keys


def solve_group(records):
    """Anchors + bootstrap for one KEK group."""
    maxlen = max(r["info_len"] for r in records)
    ks = Keystream(maxlen)
    anchors(ks, records)
    bootstrap(ks, records)
    return ks, harvest(ks, records)


def main(cache_path, out_path):
    with open(cache_path, "rb") as fh:
        cache = pickle.load(fh)
    records = cache["records"]
    groups = collections.defaultdict(list)
    for r in records:
        groups[r["key_blob"]].append(r)

    print(f"{len(records)} files in {len(groups)} KEK groups\n")
    all_keys = {}
    total_conflict = 0
    rows = []
    for blob, recs in groups.items():
        ks, keys = solve_group(recs)
        total_conflict += ks.conflicts
        start, run = ks.longest_run()
        rows.append((len(keys), len(recs), sum(ks.known), len(ks.buf), start, run,
                     ks.conflicts, blob[:6].hex()))
        for k, v in keys.items():
            all_keys[k] = v

    rows.sort(reverse=True)
    print(f"{'group':8} {'files':>6} {'keys':>6} {'K known':>8} {'K len':>6} "
          f"{'run@':>6} {'runlen':>6} {'confl':>6}")
    for got, nrec, known, klen, start, run, confl, tag in rows:
        print(f"{tag:8} {nrec:6d} {got:6d} {known:8d} {klen:6d} "
              f"{start:6d} {run:6d} {confl:6d}")

    sizes = {r["relpath"]: r["size"] for r in records}
    rec_bytes = sum(sizes[k] for k in all_keys)
    print(f"\nfile keys recovered: {len(all_keys)} / {len(records)} "
          f"({100*len(all_keys)/len(records):.1f}%), {rec_bytes/2**30:.2f} GiB of data")
    print(f"keystream byte conflicts: {total_conflict} (must be 0)")

    with open(out_path, "wb") as fh:
        pickle.dump({"keys": all_keys, "root": cache["root"], "ext": cache["ext"]}, fh, protocol=4)
    print(f"keys written: {out_path}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
