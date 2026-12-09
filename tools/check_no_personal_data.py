# -*- coding: utf-8 -*-
"""Refuse to let personal data reach a public commit.

Run before every push:

    python -I -X utf8 tools/check_no_personal_data.py

Exit 0 means clean, non-zero means something personal is still in the tree.
It only reads; it never edits. The patterns are generic on purpose - a
checker that hard-codes the exact strings it is looking for would publish
them itself, which is the bug this file exists to prevent.

Why these rules
---------------
* An absolute Windows user path carries the account name.
* A path on the evidence volume carries the victim's folder layout.
* The published code is written in English. In this project every Hebrew
  word that ever appeared in a source comment turned out to be a personal
  file name, so any Hebrew under src/ or tests/ is treated as a leak.
  docs/ is exempt: it is written in Hebrew deliberately.
* Key material and manifests must never be tracked at all, whatever
  .gitignore says - .gitignore does not protect a file that was already
  added with `git add -f`.
"""
import io, os, re, sys

SEP = chr(92)
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TEXT_EXT = (".py", ".md", ".txt", ".ps1", ".json", ".yml", ".yaml", ".cfg",
            ".ini", ".toml", ".gitignore")

# (name, regex, where it applies: None = everywhere, or a path prefix tuple)
RULES = [
    ("absolute user path", r"[A-Za-z]:[\\/]+Users[\\/]+[A-Za-z0-9._-]+", None),
    ("home path",          r"/home/[A-Za-z0-9._-]+", None),
    # A drive letter is NOT required. The first version of this rule
    # demanded one, and a relative "\\\\Users\\\\<name>\\\\..." inside a
    # docstring carried the real account name straight past it.
    # "<" is excluded so the placeholder <user> does not trip the rule.
    ("user path, no drive", r"[\\/]+Users[\\/]+(?!<)[A-Za-z0-9._-]+", None),
    # Assembled from parts so that this file does not itself contain the
    # phrase it bans - on the first run the checker flagged its own rule.
    ("evidence tree",      r"\s".join(("The", "Windows", "with", "the", "virus")), None),
    ("email address",      r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", None),
    ("hebrew in code",     r"[֐-׿]+", ("src/", "tests/", "tools/")),
]

# Hebrew RANGE BOUNDS appear in code that detects Hebrew text. Not a leak.
ALLOWED_HEBREW = ("֐", "׿")

# Files that must never be tracked, whatever .gitignore currently says.
NEVER_TRACK = re.compile(
    r"(\.pickle|\.pkl|\.log|\.csv|^keys|^footers|RECOVERY-MANIFEST|"
    r"DECODE-AUDIT|^CLAUDE\.md$)", re.I)

bad = []
tracked_data = []

for dirpath, dirnames, filenames in os.walk(REPO):
    dirnames[:] = [d for d in dirnames
                   if d not in (".git", "__pycache__", ".venv", "venv")]
    for fn in filenames:
        p = os.path.join(dirpath, fn)
        rel = os.path.relpath(p, REPO).replace(SEP, "/")

        if NEVER_TRACK.search(fn):
            tracked_data.append(rel)

        if not fn.lower().endswith(TEXT_EXT):
            continue
        try:
            s = io.open(p, encoding="utf-8").read()
        except (UnicodeDecodeError, OSError):
            continue

        for name, pat, scope in RULES:
            if scope and not rel.startswith(scope):
                continue
            for m in re.finditer(pat, s):
                hit = m.group(0)
                if hit in ALLOWED_HEBREW:
                    continue
                line = s.count("\n", 0, m.start()) + 1
                bad.append("%s:%d  [%s]  %s" % (rel, line, name, hit))

print("scanned: %s" % REPO)
print("leaks: %d" % len(bad))
for b in bad[:60]:
    print("   " + b)
if len(bad) > 60:
    print("   ... and %d more" % (len(bad) - 60))

print("data files present: %d" % len(tracked_data))
for t in tracked_data[:20]:
    print("   " + t)

if bad or tracked_data:
    sys.exit("FAIL - do not push")
print("clean - safe to push")
