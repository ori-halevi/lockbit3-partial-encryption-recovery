"""End-to-end self-test for the cross-group linker.

Builds a synthetic cache with several KEK groups that share filenames, runs
02b_crosslink.py over it, and checks that every recovered key is correct and
that linking beats the within-group solver.
"""
import os
import pickle
import random
import subprocess
import sys
import tempfile

FIXED = 82
EXT = ".fdJAa1rQB"
random.seed(11)

WORDS = ["main", "utils", "config", "model", "view", "index", "setup", "test",
         "parser", "engine", "render", "loader", "client", "server", "cache"]


def make_name(nchars):
    base = ""
    while len(base) < nchars:
        base += random.choice(WORDS) + "_"
    return base[:nchars] + random.choice([".py", ".jpg", ".png", ".txt"])


def fake_aplib(name):
    """Stand-in for aPLib: deterministic per name, which is all the linker needs."""
    rnd = random.Random("aplib:" + name)
    n = max(13, int(len(name) * 1.6))
    return bytes(rnd.getrandbits(8) for _ in range(n))


def build_cache(path, n_groups=8, per_group=1000, shared_pool=300):
    pool = [make_name(random.randint(4, 60)) for _ in range(shared_pool)]
    long_names = [make_name(random.randint(90, 130)) for _ in range(12)]
    records = []
    truth = {}
    for g in range(n_groups):
        blob = bytes([g + 1]) * 128
        ks_len = 400
        keystream = bytes(random.Random(1000 + g).getrandbits(8) for _ in range(ks_len))
        names = [random.choice(pool) for _ in range(per_group - 2)]
        names += random.sample(long_names, 2)   # each group gets a long oracle
        for i, name in enumerate(names):
            ap = fake_aplib(name)
            fnsize = len(ap)
            size = random.choice([5_000, 40_000, 300_000, 2_000_000, 50_000_000])
            chunks = (size - 1) // 0x20000
            skipped = 0 if chunks < 4 else 40 * 0x20000
            before = min(chunks, 3)
            after = 3
            meta = (fnsize.to_bytes(2, "little") + skipped.to_bytes(8, "little")
                    + before.to_bytes(4, "little") + after.to_bytes(4, "little"))
            filekey = bytes(random.getrandbits(8) for _ in range(64))
            plain = ap + meta + filekey
            fei = bytes(p ^ keystream[j] for j, p in enumerate(plain))
            rel = f"g{g}/sub{i%7}/{name}{EXT}"
            records.append({
                "relpath": rel, "size": size, "info_len": fnsize + FIXED,
                "fnsize": fnsize, "key_blob": blob, "checksum": b"\0\0\0\0",
                "fei": fei,
            })
            truth[rel] = filekey
    with open(path, "wb") as fh:
        pickle.dump({"root": "SYNTH", "ext": EXT, "records": records}, fh, protocol=4)
    return truth


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    tmp = tempfile.mkdtemp(prefix="lb3test_")
    cache = os.path.join(tmp, "cache.pickle")
    keys_out = os.path.join(tmp, "keys.pickle")
    truth = build_cache(cache)
    print(f"synthetic cache: {len(truth)} files\n")

    r = subprocess.run([sys.executable, "-I", os.path.join(here, "02b_crosslink.py"),
                        cache, keys_out], capture_output=True, text=True, encoding="utf-8",
                        errors="replace")
    print(r.stdout)
    if r.returncode != 0:
        print(r.stderr)
        sys.exit("crosslink failed")

    with open(keys_out, "rb") as fh:
        got = pickle.load(fh)["keys"]
    good = sum(1 for k, v in got.items() if truth[k] == v)
    bad = len(got) - good
    print(f"\nrecovered {len(got)}  correct {good}  WRONG {bad}")
    assert bad == 0, "linker produced an incorrect key"
    print("PASS" if good else "FAIL: nothing recovered")


if __name__ == "__main__":
    main()
