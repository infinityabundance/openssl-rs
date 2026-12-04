import re
import sys
from collections import Counter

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


def top_symbol(b):
    t = b[0]
    t = re.sub(r"^at 0x[0-9A-F]+: ", "", t)
    t = t.split(" (in ", 1)[0]
    return t


def classify(b):
    text = "\n".join(b)
    top = top_symbol(b)
    if any(c in text for c in COPY):
        return "copy"
    if "limbs::bit_len" in top or "BN_num_bits" in top:
        return "input-bit-length"
    if "limbs::bit(" in top or top.endswith("limbs::bit") or "BN_is_bit_set" in top:
        return "bit-read"
    if "limbs::cmp" in top or "normalise" in top or "BN_add" in top:
        return "add-normalise"
    if "bit_len" in top or "BN_num_bits" in top:
        return "input-bit-length"
    if "store_consttime_fixed" in text or "add_fixed_width" in text:
        return "fixed-width"
    return "other"


for path in sys.argv[1:]:
    u = parse(path)
    classes = Counter(classify(b) for b in u)
    print(f"== {path}")
    print(f"   unique contexts: {len(u)}")
    print(f"   classes: {dict(classes)}")
    for c in sorted(set(classes)):
        for b in u:
            if classify(b) == c:
                print(f"     [{c}] {top_symbol(b)}")
                break
