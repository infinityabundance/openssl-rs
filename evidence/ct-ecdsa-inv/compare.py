import re
import sys

COPY = ("try_clone_slice", "pad_to", "copy_from_slice")


def parse(path):
    frames, blocks = [], []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            m = re.match(r"==\d+==\s*(.*)", ln)
            body = m.group(1) if m else ""
            if body.startswith("at ") or body.startswith("by "):
                frames.append(body)
            else:
                if frames:
                    blocks.append(tuple(frames))
                    frames = []
    if frames:
        blocks.append(tuple(frames))
    seen, unique = set(), []
    for b in blocks:
        if b not in seen:
            seen.add(b)
            unique.append(b)
    return unique


def sig(b):
    return tuple(re.sub(r"0x[0-9A-Fa-f]+", "0xADDR", f) for f in b)


before_path, after_path = sys.argv[1], sys.argv[2]
b = {sig(x): x for x in parse(before_path)}
a = {sig(x): x for x in parse(after_path)}
only_a = [x for k, x in a.items() if k not in b]
only_b = [x for k, x in b.items() if k not in a]
print(f"before unique={len(b)} after unique={len(a)}")
print(f"after-only (new) contexts={len(only_a)}")
for x in only_a:
    top = x[0] if x else "(empty)"
    print("  NEW:", top)
print(f"before-only (removed) contexts={len(only_b)}")
for x in only_b:
    top = x[0] if x else "(empty)"
    c = ",".join(c for c in COPY if any(c in f for f in x))
    print(f"  GONE copy={c or '-'}: {top}")
