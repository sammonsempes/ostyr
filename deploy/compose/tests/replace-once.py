"""Usage: replace-once.py <source> <destination> <old> <new>: writes the source with the first exact occurrence of <old> replaced by <new>; exit 3 when <old> is absent."""

import sys

source, destination, old, new = sys.argv[1:5]
text = open(source).read()
if old not in text:
    sys.exit(3)
open(destination, "w").write(text.replace(old, new, 1))
