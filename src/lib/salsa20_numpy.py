"""Vectorised Salsa20 block 0 for brute-force search.

Same algorithm as salsa20_variant.py, but evaluating many candidate keys at
once with numpy. Only block 0 is produced, which is all a signature check
needs, and only the first 16 output bytes are returned.

Pure Python costs about 105 us per block, so a width-3 search (16.7M
candidates) would take half an hour per file. Vectorised it takes seconds,
which is what makes the deeper search practical.
"""
import numpy as np

MASK = np.uint32(0xFFFFFFFF)


def _rotl(v, n):
    return ((v << np.uint32(n)) | (v >> np.uint32(32 - n)))


def _qr(x, a, b, c, d):
    x[:, b] ^= _rotl(x[:, a] + x[:, d], 7)
    x[:, c] ^= _rotl(x[:, b] + x[:, a], 9)
    x[:, d] ^= _rotl(x[:, c] + x[:, b], 13)
    x[:, a] ^= _rotl(x[:, d] + x[:, c], 18)


def first_block_many(states, rounds=20, out_words=4):
    """states: (N, 16) uint32 initial states. Returns (N, out_words*4) uint8."""
    x = states.copy()
    with np.errstate(over="ignore"):
        for _ in range(rounds // 2):
            _qr(x, 0, 4, 8, 12)
            _qr(x, 5, 9, 13, 1)
            _qr(x, 10, 14, 2, 6)
            _qr(x, 15, 3, 7, 11)
            _qr(x, 0, 1, 2, 3)
            _qr(x, 5, 6, 7, 4)
            _qr(x, 10, 11, 8, 9)
            _qr(x, 15, 12, 13, 14)
        out = (x[:, :out_words] + states[:, :out_words])
    return out.astype("<u4").view(np.uint8).reshape(len(states), out_words * 4)


def keys_to_states(keys_u8):
    """keys_u8: (N, 64) uint8 -> (N, 16) uint32, little-endian."""
    return keys_u8.view("<u4").reshape(len(keys_u8), 16).astype(np.uint32)


def keystream(key64, nbytes, start_block=0, rounds=20):
    """Contiguous keystream, counter in words 8/9 - the bulk-decrypt path.

    Pure Python manages about 0.6 MB/s, which would put the crypto alone at
    over an hour for this data set. Generating the blocks as one numpy batch
    turns that into seconds.
    """
    if nbytes <= 0:
        return b""
    nblocks = (nbytes + 63) // 64
    base = np.frombuffer(key64, dtype=np.uint8).view("<u4").astype(np.uint32)
    states = np.tile(base, (nblocks, 1))
    ctr = (np.uint64(base[9]) << np.uint64(32)) | np.uint64(base[8])
    idx = ctr + np.arange(start_block, start_block + nblocks, dtype=np.uint64)
    states[:, 8] = (idx & np.uint64(0xFFFFFFFF)).astype(np.uint32)
    states[:, 9] = (idx >> np.uint64(32)).astype(np.uint32)
    out = first_block_many(states, rounds=rounds, out_words=16)
    return out.reshape(-1)[:nbytes].tobytes()


def crypt(key64, data, start_block=0, rounds=20):
    ks = np.frombuffer(keystream(key64, len(data), start_block, rounds),
                       dtype=np.uint8)
    return (np.frombuffer(data, dtype=np.uint8) ^ ks).tobytes()


def search_byteclass(base_key, missing, fei_at_missing, head, allowed,
                     nbytes=16, rounds=20, batch=1 << 18, max_hits=4096):
    """Candidates whose first `nbytes` decrypted bytes all lie in `allowed`.

    The prefilter for file types that have no fixed signature - text above
    all, which is the largest and most useful pool of oracle files here.
    Sixteen bytes restricted to printable ASCII and whitespace is 98 of 256
    values, so roughly 0.383^16 of candidates survive: about four out of
    16.7 million. The caller then runs the real structural check on those.
    """
    w = len(missing)
    total = 1 << (8 * w)
    base = np.frombuffer(base_key, dtype=np.uint8)
    head_arr = np.frombuffer(head[:nbytes].ljust(nbytes, b"\0"), dtype=np.uint8)
    ok_table = np.zeros(256, dtype=bool)
    for b in allowed:
        ok_table[b] = True
    hits = []
    out_words = (nbytes + 3) // 4

    for start in range(0, total, batch):
        n = min(batch, total - start)
        idx = np.arange(start, start + n, dtype=np.uint64)
        keys = np.tile(base, (n, 1))
        for j, pos in enumerate(missing):
            vals = ((idx >> np.uint64(8 * j)) & np.uint64(0xFF)).astype(np.uint8)
            keys[:, pos] = np.uint8(fei_at_missing[j]) ^ vals
        out = first_block_many(keys_to_states(keys.copy()), rounds=rounds,
                               out_words=out_words)
        plain = out[:, :nbytes] ^ head_arr
        match = ok_table[plain].all(axis=1)
        for i in np.flatnonzero(match):
            hits.append(bytes(keys[i]))
            if len(hits) >= max_hits:
                return hits
    return hits


def search_candidates(base_key, missing, fei_at_missing, head, signatures,
                      rounds=20, batch=1 << 18, max_hits=2):
    """Enumerate every keystream value for the missing positions.

    base_key        : bytes(64), correct except at `missing` positions
    missing         : list of byte offsets inside the key that are unknown
    fei_at_missing  : the ciphertext bytes at those offsets
    head            : first bytes of the encrypted file body
    signatures      : list of bytes the decrypted head must start with

    Returns the matching keys, stopping once `max_hits` is reached. A short
    signature is expected to throw up a few chance matches, so the caller
    raises max_hits and separates them with a structural check; with only the
    signature to go on, two hits already means "cannot tell" and the caller
    must refuse to guess.
    """
    w = len(missing)
    total = 1 << (8 * w)
    base = np.frombuffer(base_key, dtype=np.uint8)
    head_arr = np.frombuffer(head[:16].ljust(16, b"\0"), dtype=np.uint8)
    sigs = [(np.frombuffer(s[:16], dtype=np.uint8), len(s[:16]))
            for s in signatures]
    hits = []

    for start in range(0, total, batch):
        n = min(batch, total - start)
        idx = np.arange(start, start + n, dtype=np.uint64)
        keys = np.tile(base, (n, 1))
        for j, pos in enumerate(missing):
            vals = ((idx >> np.uint64(8 * j)) & np.uint64(0xFF)).astype(np.uint8)
            keys[:, pos] = np.uint8(fei_at_missing[j]) ^ vals
        out = first_block_many(keys_to_states(keys.copy()), rounds=rounds)
        plain = out ^ head_arr
        match = np.zeros(n, dtype=bool)
        for sig, ln in sigs:
            match |= (plain[:, :ln] == sig[:ln]).all(axis=1)
        for i in np.flatnonzero(match):
            hits.append(bytes(keys[i]))
            if len(hits) >= max_hits:
                return hits
    return hits
