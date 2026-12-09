"""Self-test: fabricate a KEK group with a known keystream and check that the
solver recovers the file keys. Catches logic bugs without touching real data."""
import os
import pickle
import random
import subprocess
import sys
import tempfile

FIXED = 82
random.seed(7)


def fake_group(n_files, keystream, blob):
    recs = []
    for i in range(n_files):
        fnsize = random.choice(list(range(13, 70)) + [72, 74, 80, 90, 110, 150])
        size = random.choice([5_000, 40_000, 300_000, 2_000_000, 50_000_000])
        # metadata is a deterministic function of the size class
        chunks = (size - 1) // 0x20000
        skipped = (0 if chunks < 4 else 40 * 0x20000)
        before = min(chunks, 3)
        after = 3
        meta = (fnsize.to_bytes(2, "little") + skipped.to_bytes(8, "little")
                + before.to_bytes(4, "little") + after.to_bytes(4, "little"))
        assert len(meta) == 18
        filekey = bytes(random.getrandbits(8) for _ in range(64))
        aplib = bytes(random.getrandbits(8) for _ in range(fnsize))  # unknown to solver
        plain = aplib + meta + filekey
        info_len = fnsize + FIXED
        assert len(plain) == info_len
        fei = bytes(p ^ keystream[j] for j, p in enumerate(plain))
        recs.append({
            "relpath": f"g/{i}.bin.ext", "size": size, "info_len": info_len,
            "fnsize": fnsize, "key_blob": blob, "checksum": b"\0\0\0\0",
            "fei": fei, "_truekey": filekey,
        })
    return recs


def main():
    ks_len = 400
    keystream = bytes(random.getrandbits(8) for _ in range(ks_len))
    recs = fake_group(1000, keystream, b"\x01" * 128)

    here = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, here)
    import importlib
    mod = importlib.import_module("02_solve_keystream") if False else None
    # module name starts with a digit, so load it by path
    import importlib.util
    spec = importlib.util.spec_from_file_location("solver", os.path.join(here, "02_solve_keystream.py"))
    solver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(solver)

    ks_obj, keys = solver.solve_group(recs)
    truth = {r["relpath"]: r["_truekey"] for r in recs}
    good = sum(1 for k, v in keys.items() if truth[k] == v)
    bad = len(keys) - good

    maxlen = max(r["info_len"] for r in recs)
    print(f"group of {len(recs)} files, keystream span {maxlen}")
    print(f"keystream bytes solved: {sum(ks_obj.known)}/{len(ks_obj.buf)}")
    print(f"conflicts: {ks_obj.conflicts}")
    print(f"keys recovered: {len(keys)}  correct: {good}  WRONG: {bad}")

    reachable = sum(1 for r in recs if r["info_len"] <= maxlen - 64)
    print(f"theoretical reachable (info_len <= max-64): {reachable}")
    assert ks_obj.conflicts == 0, "keystream conflict in a clean synthetic run"
    assert bad == 0, "solver produced an incorrect key"
    print("\nPASS" if good > 0 else "\nFAIL: recovered nothing")


if __name__ == "__main__":
    main()
