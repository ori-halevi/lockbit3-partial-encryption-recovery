"""Phase 1 - build an offline cache of every encrypted file's footer.

Read-only with respect to the source tree: files are opened 'rb' and only the
last (0x86 + file_encryption_info_length) bytes are read.

Footer layout (LockBit 3.0 "Black", confirmed empirically on this data set):

    [ ... file body, intermittently encrypted ... ]
    [ file_encryption_info          : info_len bytes, Salsa20-encrypted ]
          aPLib(filename UTF-16LE + NUL NUL) : fnsize bytes
          filename_size      uint16          : 2
          skipped_bytes      uint64          : 8
          before_chunk_count uint32          : 4
          after_chunk_count  uint32          : 4
          file_encryption_key                : 64
    [ key_encryption_info : 0x86 bytes, NOT Salsa20-encrypted ]
          file_encryption_info_length uint16 : 2
          checksum                    uint32 : 4
          key_blob (RSA-1024 wrapped KEK)    : 128

    info_len = fnsize + 82

Usage: python 01_build_cache.py <source_root> <.ext> <out.pickle>
"""
import os
import pickle
import sys

TRAILER = 0x86
FIXED = 82  # filename_size(2) + skipped(8) + before(4) + after(4) + key(64)


def build(root, ext, out_path):
    recs = []
    bad = 0
    n = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            if not name.endswith(ext):
                continue
            path = os.path.join(dirpath, name)
            n += 1
            if n % 5000 == 0:
                print(f"...{n}", flush=True)
            try:
                size = os.path.getsize(path)
                if size < TRAILER + FIXED:
                    bad += 1
                    continue
                with open(path, "rb") as fh:
                    fh.seek(size - TRAILER)
                    trailer = fh.read(TRAILER)
                    info_len = int.from_bytes(trailer[0:2], "little")
                    if info_len < FIXED + 1 or info_len > 4000 or info_len + TRAILER > size:
                        bad += 1
                        continue
                    fh.seek(size - TRAILER - info_len)
                    fei = fh.read(info_len)
                recs.append(
                    {
                        "relpath": os.path.relpath(path, root),
                        "size": size,
                        "info_len": info_len,
                        "fnsize": info_len - FIXED,
                        "key_blob": trailer[6:],          # 128 bytes, groups files by KEK
                        "checksum": trailer[2:6],
                        "fei": fei,                        # ciphertext of file_encryption_info
                    }
                )
            except OSError as exc:
                bad += 1
                if bad < 10:
                    print(f"  skip {path}: {exc}", flush=True)

    with open(out_path, "wb") as fh:
        pickle.dump({"root": root, "ext": ext, "records": recs}, fh, protocol=4)
    print(f"\nscanned={n} cached={len(recs)} unreadable={bad}")
    print(f"cache written: {out_path} ({os.path.getsize(out_path)/2**20:.1f} MiB)")


if __name__ == "__main__":
    build(sys.argv[1], sys.argv[2], sys.argv[3])
