"""aPLib decompressor, written from the public format description.

Only the depacker is needed. It is used as an independent correctness check:
where the solved keystream covers a file's whole compressed-name region, the
blob must decompress to exactly that file's original name in UTF-16LE. If it
does, the keystream, the footer layout and the field offsets are all right.
"""


class _Bits:
    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.tag = 0
        self.left = 0

    def byte(self):
        if self.pos >= len(self.data):
            raise EOFError("out of input")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def bit(self):
        if self.left == 0:
            self.tag = self.byte()
            self.left = 8
        self.left -= 1
        return (self.tag >> self.left) & 1

    def gamma(self):
        # interlaced Elias gamma
        result = 1
        while True:
            result = (result << 1) + self.bit()
            if not self.bit():
                return result
            if result > 1 << 24:
                raise ValueError("gamma runaway")


def depack(data, max_out=1 << 20):
    src = _Bits(data)
    out = bytearray()
    out.append(src.byte())
    last_offset = 0
    lwm = 0

    while len(out) < max_out:
        if src.bit() == 0:
            out.append(src.byte())
            lwm = 0
            continue
        if src.bit() == 0:
            # gamma-coded offset, gamma-coded length
            offs = src.gamma()
            if lwm == 0 and offs == 2:
                offs = last_offset
                length = src.gamma()
            else:
                offs = offs - 3 if lwm == 0 else offs - 2
                offs = (offs << 8) + src.byte()
                length = src.gamma()
                if offs >= 32000:
                    length += 1
                if offs >= 1280:
                    length += 1
                if offs < 128:
                    length += 2
            last_offset = offs
            if offs == 0 or offs > len(out):
                raise ValueError("bad offset")
            # Bound the token, not just the loop around it. `gamma()` permits
            # a length up to ~33.5e6, so one token could emit 33 MiB past a
            # max_out of 128 - measured at 1,161 bytes out of a max_out of 8.
            if length > max_out - len(out):
                raise ValueError("copy past the output limit")
            for _ in range(length):
                out.append(out[-offs])
            lwm = 1
            continue
        if src.bit() == 0:
            # 7-bit offset, length 2 or 3
            b = src.byte()
            length = 2 + (b & 1)
            offs = b >> 1
            if offs == 0:
                return bytes(out)          # end of stream
            if offs > len(out):
                raise ValueError("bad short offset")
            for _ in range(length):
                out.append(out[-offs])
            last_offset = offs
            lwm = 1
            continue
        # 4-bit offset, single byte
        offs = 0
        for _ in range(4):
            offs = (offs << 1) + src.bit()
        if offs == 0:
            out.append(0)
        else:
            if offs > len(out):
                raise ValueError("bad nibble offset")
            out.append(out[-offs])
        lwm = 0
    return bytes(out)


OK, NEED_MORE, MISMATCH, ERROR = "ok", "need_more", "mismatch", "error"


def check_prefix(data, expected):
    """Depack `data` only as far as it goes, comparing against `expected`.

    Used to search for the keystream one byte at a time: a candidate byte is
    kept only if the blob it produces still depacks to a prefix of the known
    filename. `data` is deliberately allowed to run out part-way, which is the
    NEED_MORE answer - that candidate is still viable, just unconstrained.

    Returns (status, bytes_produced).
    """
    src = _Bits(data)
    out = bytearray()

    def emit(b):
        i = len(out)
        if i < len(expected) and expected[i] != b:
            return False
        out.append(b)
        return True

    def copy(offs, length):
        if offs == 0 or offs > len(out):
            raise ValueError("bad offset")
        # Past `expected` every byte is accepted, so without this a single
        # token's length - up to ~33.5e6 from `gamma()` - becomes a
        # 33-million-iteration loop. One more byte than `expected` is all
        # this function can ever need: it only has to decide prefix or not.
        if length > len(expected) + 1 - len(out):
            raise ValueError("copy past the expected length")
        for _ in range(length):
            if not emit(out[-offs]):
                return False
        return True

    try:
        if not emit(src.byte()):
            return MISMATCH, len(out)
        last_offset = 0
        lwm = 0
        while len(out) < len(expected):
            if src.bit() == 0:
                if not emit(src.byte()):
                    return MISMATCH, len(out)
                lwm = 0
                continue
            if src.bit() == 0:
                offs = src.gamma()
                if lwm == 0 and offs == 2:
                    offs = last_offset
                    length = src.gamma()
                else:
                    offs = offs - 3 if lwm == 0 else offs - 2
                    offs = (offs << 8) + src.byte()
                    length = src.gamma()
                    if offs >= 32000:
                        length += 1
                    if offs >= 1280:
                        length += 1
                    if offs < 128:
                        length += 2
                last_offset = offs
                if not copy(offs, length):
                    return MISMATCH, len(out)
                lwm = 1
                continue
            if src.bit() == 0:
                b = src.byte()
                length = 2 + (b & 1)
                offs = b >> 1
                if offs == 0:
                    return (OK if len(out) == len(expected) else MISMATCH), len(out)
                if not copy(offs, length):
                    return MISMATCH, len(out)
                last_offset = offs
                lwm = 1
                continue
            offs = 0
            for _ in range(4):
                offs = (offs << 1) + src.bit()
            if offs == 0:
                if not emit(0):
                    return MISMATCH, len(out)
            elif not copy(offs, 1):
                return MISMATCH, len(out)
            lwm = 0
    except EOFError:
        return NEED_MORE, len(out)
    except (ValueError, IndexError):
        return ERROR, len(out)
    return OK, len(out)


def name_from_blob(blob):
    """Decompress and decode a stored filename (UTF-16LE, NUL terminated)."""
    raw = depack(blob)
    if raw.endswith(b"\x00\x00"):
        raw = raw[:-2]
    return raw.decode("utf-16-le", errors="replace")
