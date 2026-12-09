"""Prove the two new safety mechanisms work, rather than reading them.

`python -I` drops the working directory from sys.path, which is the point of
using it here, so the module is loaded by path.
"""
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "lb3_common", os.path.join(HERE, "lb3_common.py"))
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)

print("source_root() = %r" % C.source_root())

print("\n--- assert_outside_source: must refuse the evidence tree AND H:")
for p in (r"H:\<evidence tree>\x", r"H:\somewhere-else",
          r"H:\\", r"J:\ok", r"C:\anywhere-else"):
    try:
        C.assert_outside_source(p)
        print("  %-38s ALLOWED" % p)
    except SystemExit as e:
        print("  %-38s REFUSED (%s)" % (p, str(e)[:48]))

print("\n--- atomic_out: a crash must leave NO file at the final path")
d = tempfile.mkdtemp(prefix="lb3guard")
dst = os.path.join(d, "sub", "movie.mkv")

try:
    with C.atomic_out(dst) as fh:
        fh.write(b"A" * 4096)
        raise IOError("short read in cluster at 12345")
except IOError as e:
    print("  raised as expected: %s" % e)
print("  final path exists?  %s   (must be False)" % os.path.exists(dst))
print("  .part left behind?  %s   (must be False)"
      % os.path.exists(dst + ".part"))

print("\n--- atomic_out: a clean run must produce the complete file")
with C.atomic_out(dst) as fh:
    fh.write(b"B" * 8192)
print("  final path exists?  %s   (must be True)" % os.path.exists(dst))
print("  size                %d   (must be 8192)" % os.path.getsize(dst))
print("  .part left behind?  %s   (must be False)"
      % os.path.exists(dst + ".part"))

print("\n--- the actual bug: --skip-done must NOT see an interrupted write")
# skip-done's test, copied from 16_mkv_salvage.py and 18_av_salvage.py.
os.remove(dst)
try:
    with C.atomic_out(dst) as fh:
        fh.write(b"C" * 1024)
        raise KeyboardInterrupt
except KeyboardInterrupt:
    pass
skip = os.path.exists(C.long_path(dst)) and os.path.getsize(
    C.long_path(dst)) > 0
print("  skip_done would skip this file? %s   (must be False)" % skip)

for root, dirs, files in os.walk(d, topdown=False):
    for f in files:
        os.remove(os.path.join(root, f))
    for x in dirs:
        os.rmdir(os.path.join(root, x))
os.rmdir(d)
