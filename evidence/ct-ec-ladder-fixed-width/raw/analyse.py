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


def has(b, sym):
    return any(sym in f for f in b)


ORDER = (
    ("ladder-step", "ossl_ec_GFp_simple_ladder_step"),
    ("ladder-post", "ossl_ec_GFp_simple_ladder_post"),
    ("ladder-pre", "ossl_ec_GFp_simple_ladder_pre"),
    ("ecdsa", "ecdsa_ossl::"),
    ("ecdh", "ecdh_ossl::"),
    ("ec-mult", "ec::mult::"),
    ("other", None),
)


def bucket(b):
    for name, sym in ORDER:
        if sym is None or has(b, sym):
            return name
    return "other"


for path in sys.argv[1:]:
    u = parse(path)
    copy = [b for b in u if any(has(b, c) for c in COPY)]
    print(f"== {path}")
    print(f"   unique contexts: {len(u)}")
    print(f"   copy-class contexts: {len(copy)}  {dict(Counter(bucket(b) for b in copy))}")
    for c in COPY:
        print(f"     {c}: {sum(1 for b in copy if has(b, c))}")
    extra = Counter()
    for b in copy:
        for f in b:
            for sym in (
                "store_consttime_fixed",
                "mod_lshift_quick_fixed",
                "mod_lshift1_quick_fixed",
                "mod_add_reduced_ct_fixed",
                "mod_sub_reduced_ct_fixed",
                "mod_mul_montgomery_fixed_width",
                "stage_coordinate_fixed",
                "mont_mul_p384_fallible",
                "mont_mul_p521_fallible",
            ):
                if sym in f:
                    extra[sym] += 1
    print(f"   fixed-width frames in copy-class contexts: {dict(extra)}")
    top = Counter()
    for b in copy:
        for c in COPY:
            if c in b[0]:
                top[c] += 1
                break
        else:
            top["(not-top)"] += 1
    print(f"   copy-class by top frame: {dict(top)}")
