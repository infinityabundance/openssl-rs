#!/usr/bin/env python3
"""Attribute each valgrind memcheck taint context to a crate site and classes.

Reads one ctgrind log (the SM2 ctgrind test binary is itself the subject, so the
frames are already symbolised in the log).  A context is one
"Conditional jump or move depends on uninitialised value(s)" / "Use of
uninitialised value" block; its class is the set of crate frames it reaches and
its *site* is the first `openssl_rs::...` frame in that block.

Usage: classify_ct.py LOG

Prints:
  contexts            total context blocks
  class <name> N      contexts whose stack contains <name> (frame substring)
  site <func> N       contexts whose first crate frame is <func>

The class names are the T8/length and division helpers this campaign tracks.
"""
import collections
import re
import sys

KIND = re.compile(
    r"^==\d+== (Conditional jump or move depends on uninitialised value\(s\)"
    r"|Use of uninitialised value of size \d+"
    r"|Syscall param .* uninitialised)"
)
FRAME = re.compile(r"^==\d+==\s+(?:at|by) 0x[0-9a-fA-F]+: (.+?)(?: \(.*\))?$")

CLASSES = [
    "openssl_rs::bn::limbs::divide_fallible",
    "openssl_rs::bn::limbs::rem_fallible",
    "openssl_rs::bn::limbs::normalise",
    "openssl_rs::bn::limbs::mul_fallible",
    "openssl_rs::bn::limbs::add_fallible",
    "openssl_rs::bn::limbs::cmp",
    "openssl_rs::bn::limbs::bit_len",
    "openssl_rs::bn::mont::fixed_mont_mul",
    "openssl_rs::bn::mont::mont_mul_fallible",
    "openssl_rs::bn::arith::mod_add_reduced_ct",
    "openssl_rs::bn::bignum::store_consttime",
    "openssl_rs::sm2::sign::sm2_sig_gen",
    "set_len",
    "checked_mul",
    "checked_add",
]


def main(path):
    blocks = []
    cur = None
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if KIND.match(line):
                cur = []
                blocks.append(cur)
                continue
            m = FRAME.match(line)
            if m and cur is not None:
                cur.append(m.group(1).strip())

    print(f"contexts {len(blocks)}")
    for name in CLASSES:
        n = sum(1 for frames in blocks if any(name in f for f in frames))
        print(f"class {name} {n}")

    sites = collections.Counter()
    for frames in blocks:
        crate = [f for f in frames if f.startswith("openssl_rs::")]
        sites[crate[0] if crate else "<none>"] += 1
    for func, n in sites.most_common():
        print(f"site {func} {n}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: classify_ct.py LOG", file=sys.stderr)
        sys.exit(2)
    main(sys.argv[1])
