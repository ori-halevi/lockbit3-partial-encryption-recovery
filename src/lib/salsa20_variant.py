"""Clean-room Salsa20 core and the LockBit 3.0 keystream variant.

The Salsa20 core below is written from Bernstein's public specification.
Nothing here is derived from the malware binary.

The variant differs from stock Salsa20 in its key schedule: instead of
expanding a 32-byte key into a state built around the "expand 32-byte k"
constants, the 64-byte file_encryption_key IS the 16-word initial state.
That detail is from published analysis of the leaked-builder sample; the
block-counter convention was not documented, so several candidates are
provided and the caller picks whichever one validates against real data.
"""

MASK = 0xFFFFFFFF
BLOCK = 64


def _rotl(v, n):
    return ((v << n) | (v >> (32 - n))) & MASK


def salsa20_core(state_words, rounds=20):
    """One 64-byte keystream block from a 16-word state."""
    x = list(state_words)

    def qr(a, b, c, d):
        x[b] ^= _rotl((x[a] + x[d]) & MASK, 7)
        x[c] ^= _rotl((x[b] + x[a]) & MASK, 9)
        x[d] ^= _rotl((x[c] + x[b]) & MASK, 13)
        x[a] ^= _rotl((x[d] + x[c]) & MASK, 18)

    for _ in range(rounds // 2):
        # column round
        qr(0, 4, 8, 12)
        qr(5, 9, 13, 1)
        qr(10, 14, 2, 6)
        qr(15, 3, 7, 11)
        # row round
        qr(0, 1, 2, 3)
        qr(5, 6, 7, 4)
        qr(10, 11, 8, 9)
        qr(15, 12, 13, 14)

    out = bytearray(BLOCK)
    for i in range(16):
        w = (x[i] + state_words[i]) & MASK
        out[4 * i:4 * i + 4] = w.to_bytes(4, "little")
    return bytes(out)


def words_from_key(key64):
    if len(key64) != 64:
        raise ValueError("state key must be 64 bytes")
    return [int.from_bytes(key64[4 * i:4 * i + 4], "little") for i in range(16)]


# --- block counter conventions to try -------------------------------------
# Each takes the base state words and a block index, and returns the state for
# that block. Stock Salsa20 uses words 8 and 9 as a 64-bit little-endian
# counter; the others cover the plausible alternatives in this variant.

def _ctr_words_8_9(base, n):
    s = list(base)
    c = ((base[9] << 32) | base[8]) + n
    s[8] = c & MASK
    s[9] = (c >> 32) & MASK
    return s


def _ctr_word_8(base, n):
    s = list(base)
    s[8] = (base[8] + n) & MASK
    return s


def _ctr_word_0(base, n):
    s = list(base)
    s[0] = (base[0] + n) & MASK
    return s


def _ctr_none(base, n):
    return list(base)


COUNTERS = {
    "words8_9": _ctr_words_8_9,
    "word8": _ctr_word_8,
    "word0": _ctr_word_0,
    "none": _ctr_none,
}


def keystream(key64, nbytes, counter="words8_9", start_block=0, rounds=20):
    base = words_from_key(key64)
    step = COUNTERS[counter]
    out = bytearray()
    blk = start_block
    while len(out) < nbytes:
        out += salsa20_core(step(base, blk), rounds)
        blk += 1
    return bytes(out[:nbytes])


def crypt(key64, data, counter="words8_9", start_block=0, rounds=20):
    ks = keystream(key64, len(data), counter, start_block, rounds)
    return bytes(a ^ b for a, b in zip(data, ks))


def first_block(key64, rounds=20):
    """Keystream block 0 - independent of the counter convention."""
    return salsa20_core(words_from_key(key64), rounds)
