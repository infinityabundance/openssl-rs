#!/usr/bin/env python3
"""Decide polynomial identities over the integers, soundly.

Why this exists
---------------
FRC-1's composition argument connects the residual map ``r -> r*(2-r)`` to the
source's nested form ``inv -> inv*(2 - m*inv)`` by associativity.  CBMC could not
settle it: ``u8`` proves in 0.52 s, ``u16`` times out at 300 s, ``u64`` at 600 s,
because bit-blasting multiplies truth tables instead of expanding a polynomial.

But the identity is a polynomial identity.  Both sides expand to the same
polynomial in ``Z[m, x]``, and a polynomial identity over ``Z`` holds in **every
commutative ring** -- including ``Z/2^64``, where Rust's wrapping operations are
exactly the ring operations.  So normalising both sides is not a test: for this
class of statement it is a complete decision procedure.

This tool parses the two expressions, expands them to coefficient maps (integer
coefficients keyed by exponent pairs), and compares.  It supports only what a
polynomial identity can contain: ``+``, ``-``, unary ``-``, ``*``, integer
constants, and the variables ``m`` and ``x``.  A division, a modulus, a shift, a
comparison or a carry is outside the class and is refused rather than
misinterpreted -- that is the caveat the receipt states.

Usage
-----
    python3 forensics/tools/ring_identity.py --self-test
    python3 forensics/tools/ring_identity.py "m*(x*(2-m*x))" "(m*x)*(2-m*x)"

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import ast
import sys

VARIABLES = ("m", "x")
Poly = dict[tuple[int, int], int]

RI_OUTSIDE_CLASS = "RING_OUTSIDE_POLYNOMIAL_CLASS"
RI_UNEQUAL = "RING_IDENTITIES_DIFFER"


class Refusal(RuntimeError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def _add(left: Poly, right: Poly, sign: int = 1) -> Poly:
    out = dict(left)
    for key, value in right.items():
        total = out.get(key, 0) + sign * value
        if total:
            out[key] = total
        elif key in out:
            del out[key]
    return out


def _mul(left: Poly, right: Poly) -> Poly:
    out: Poly = {}
    for (i, j), a in left.items():
        for (k, l), b in right.items():
            key = (i + k, j + l)
            out[key] = out.get(key, 0) + a * b
            if out[key] == 0:
                del out[key]
    return out


def expand(node: ast.AST) -> Poly:
    if isinstance(node, ast.Expression):
        return expand(node.body)
    if isinstance(node, ast.Constant):
        if not isinstance(node.value, int):
            raise Refusal(RI_OUTSIDE_CLASS, f"constant {node.value!r} is not an integer")
        return {} if node.value == 0 else {(0, 0): node.value}
    if isinstance(node, ast.Name):
        if node.id not in VARIABLES:
            raise Refusal(RI_OUTSIDE_CLASS, f"unknown variable {node.id!r}")
        return {(1, 0): 1} if node.id == "m" else {(0, 1): 1}
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        return {key: -value for key, value in expand(node.operand).items()}
    if isinstance(node, ast.BinOp):
        left, right = expand(node.left), expand(node.right)
        if isinstance(node.op, ast.Add):
            return _add(left, right)
        if isinstance(node.op, ast.Sub):
            return _add(left, right, -1)
        if isinstance(node.op, ast.Mult):
            return _mul(left, right)
        raise Refusal(
            RI_OUTSIDE_CLASS,
            f"operator {type(node.op).__name__} is not a ring operation; a "
            "division, modulus, shift or comparison is outside the polynomial class",
        )
    raise Refusal(RI_OUTSIDE_CLASS, f"{type(node).__name__} is outside the polynomial class")


def normalise(expression: str) -> Poly:
    try:
        tree = ast.parse(expression, mode="eval")
    except SyntaxError as error:
        raise Refusal(RI_OUTSIDE_CLASS, f"cannot parse {expression!r}: {error}") from error
    return expand(tree)


def _render(poly: Poly) -> str:
    if not poly:
        return "0"
    terms = []
    for (i, j) in sorted(poly, key=lambda key: (-(key[0] + key[1]), key)):
        coefficient = poly[(i, j)]
        factors = []
        if i:
            factors.append("m" if i == 1 else f"m^{i}")
        if j:
            factors.append("x" if j == 1 else f"x^{j}")
        body = "*".join(factors)
        if not factors:
            terms.append(str(coefficient))
        elif coefficient == 1:
            terms.append(body)
        elif coefficient == -1:
            terms.append("-" + body)
        else:
            terms.append(f"{coefficient}*{body}")
    return " + ".join(terms).replace("+ -", "- ")


def check(left: str, right: str) -> tuple[Poly, Poly]:
    return normalise(left), normalise(right)


SELF_TEST = (
    ("m*(x*(2-m*x))", "(m*x)*(2-m*x)", True),
    ("m*(x*(3-m*x))", "(m*x)*(2-m*x)", False),
    ("(m+x)*(m+x)", "m*m + 2*m*x + x*x", True),
    ("m*x", "x*m", True),
)


def self_test() -> int:
    failures = 0
    for left, right, expected in SELF_TEST:
        a, b = check(left, right)
        equal = a == b
        status = "ok" if equal == expected else "FAIL"
        if equal != expected:
            failures += 1
        print(f"  {status:4}  {left}  ==  {right}   -> {equal}")
    print(f"ring-identity: {len(SELF_TEST) - failures}/{len(SELF_TEST)} controls behaved")
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("left", nargs="?")
    parser.add_argument("right", nargs="?")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()
    if not args.left or not args.right:
        parser.error("two expressions are required unless --self-test is given")

    try:
        a, b = check(args.left, args.right)
    except Refusal as refusal:
        print(f"[{refusal.code}] {refusal.detail}")
        return 1

    print(f"left  normal form: {_render(a)}")
    print(f"right normal form: {_render(b)}")
    if a == b:
        print(
            "ring-identity: equal as polynomials over Z[m,x], so the identity holds "
            "in every commutative ring, including Z/2^64 where wrapping arithmetic "
            "is the ring operation"
        )
        return 0
    print(f"[{RI_UNEQUAL}] the two expressions are not the same polynomial")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
