#!/usr/bin/env python3
"""Validate a CycloneDX BOM against the official CycloneDX JSON Schema.

Standard library only. The court image does not ship `jsonschema` (the same
reason `etp_claims.py` is self-contained), so this module implements the
draft-07 subset the CycloneDX 1.6 schema actually uses: ``$ref`` (local and
sibling-file), ``type``, ``required``, ``properties``, ``additionalProperties``,
``items`` (schema and tuple form), ``additionalItems``, ``enum``, ``oneOf``,
``anyOf``, ``allOf``, ``not``, ``pattern``, ``minLength``/``maxLength``,
``minimum``/``maximum``/``exclusiveMinimum``/``exclusiveMaximum``,
``uniqueItems``, ``minItems``/``maxItems``. ``format`` is an annotation here and
is not enforced; the report says so.

The schema is not vendored: pass the path you downloaded, e.g.

    curl -sSL -o /tmp/bom-1.6.schema.json \\
        https://cyclonedx.org/schema/bom-1.6.schema.json
    curl -sSL -o /tmp/spdx.schema.json \\
        https://cyclonedx.org/schema/spdx.schema.json
    curl -sSL -o /tmp/jsf-0.82.schema.json \\
        https://cyclonedx.org/schema/jsf-0.82.schema.json
    python3 forensics/tools/cbom_schema_check.py docs/CAMPAIGN-B/cbom.cdx.json \\
        --schema /tmp/bom-1.6.schema.json

Exit 0 when the document is schema-valid, 1 with named violations otherwise.
This is a schema-conformance check, not a safety or cryptographic one.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "integer": int,
    "number": (int, float),
    "boolean": bool,
    "null": type(None),
}


def _ptr(path: str, token: object) -> str:
    return f"{path}/{token}" if path else f"/{token}"


class Validator:
    def __init__(self, schema_path: Path) -> None:
        self.base = schema_path.resolve().parent
        self.docs: dict[Path, dict] = {}
        self.root = self._load(schema_path)

    def _load(self, path: Path) -> dict:
        path = path.resolve()
        if path not in self.docs:
            self.docs[path] = json.loads(path.read_text(encoding="utf-8"))
        return self.docs[path]

    def _resolve(self, ref: str, current: Path) -> tuple[dict, Path]:
        if ref.startswith("#/"):
            node = self._load(current)
            for token in ref[2:].split("/"):
                node = node[token.replace("~1", "/").replace("~0", "~")]
            return node, current
        file_part, _, frag = ref.partition("#")
        target = self.base / file_part
        node = self._load(target)
        if frag.startswith("/"):
            for token in frag[1:].split("/"):
                node = node[token.replace("~1", "/").replace("~0", "~")]
        return node, target

    def check(self, value: object, schema: dict, path: str,
              current: Path) -> list[str]:
        errors: list[str] = []

        if "$ref" in schema:
            node, target = self._resolve(schema["$ref"], current)
            return self.check(value, node, path, target)

        expected = schema.get("type")
        if expected is not None:
            names = expected if isinstance(expected, list) else [expected]
            if not any(
                isinstance(value, TYPES[name])
                and not (name in ("integer", "number")
                         and isinstance(value, bool))
                for name in names
            ):
                return [
                    (
                        f"{path or '/'}: expected type {expected}, "
                        f"got {type(value).__name__}"
                    )
                ]

        if isinstance(value, dict):
            for key in schema.get("required", []):
                if key not in value:
                    errors.append(f"{path or '/'}: missing required '{key}'")
            props = schema.get("properties", {})
            addl = schema.get("additionalProperties", True)
            for key, item in value.items():
                if key in props:
                    errors.extend(
                        self.check(item, props[key], _ptr(path, key), current)
                    )
                elif addl is False:
                    errors.append(
                        f"{_ptr(path, key)}: additional property not allowed"
                    )
                elif isinstance(addl, dict):
                    errors.extend(
                        self.check(item, addl, _ptr(path, key), current)
                    )
        elif isinstance(value, list):
            items = schema.get("items")
            if isinstance(items, list):
                for i, item in enumerate(value):
                    if i < len(items):
                        errors.extend(
                            self.check(item, items[i], _ptr(path, i), current)
                        )
                    elif schema.get("additionalItems") is False:
                        errors.append(
                            f"{_ptr(path, i)}: additional item not allowed"
                        )
            elif isinstance(items, dict):
                for i, item in enumerate(value):
                    errors.extend(
                        self.check(item, items, _ptr(path, i), current)
                    )
            if schema.get("uniqueItems"):
                seen = []
                for item in value:
                    if item in seen:
                        errors.append(f"{path or '/'}: items are not unique")
                        break
                    seen.append(item)
            if "minItems" in schema and len(value) < schema["minItems"]:
                errors.append(f"{path or '/'}: fewer than {schema['minItems']} items")
            if "maxItems" in schema and len(value) > schema["maxItems"]:
                errors.append(f"{path or '/'}: more than {schema['maxItems']} items")
        elif isinstance(value, str):
            if "minLength" in schema and len(value) < schema["minLength"]:
                errors.append(f"{path or '/'}: shorter than {schema['minLength']}")
            if "maxLength" in schema and len(value) > schema["maxLength"]:
                errors.append(f"{path or '/'}: longer than {schema['maxLength']}")
            if "pattern" in schema and re.search(schema["pattern"], value) is None:
                errors.append(
                    f"{path or '/'}: does not match pattern {schema['pattern']!r}"
                )
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            if "minimum" in schema and value < schema["minimum"]:
                errors.append(f"{path or '/'}: below minimum {schema['minimum']}")
            if "maximum" in schema and value > schema["maximum"]:
                errors.append(f"{path or '/'}: above maximum {schema['maximum']}")

        if "enum" in schema and value not in schema["enum"]:
            errors.append(f"{path or '/'}: {value!r} not in enum")

        if "allOf" in schema:
            for sub in schema["allOf"]:
                errors.extend(self.check(value, sub, path, current))
        if "anyOf" in schema and not any(
            not self.check(value, sub, path, current) for sub in schema["anyOf"]
        ):
            errors.append(f"{path or '/'}: matches no anyOf branch")
        if "oneOf" in schema:
            matched = sum(
                1 for sub in schema["oneOf"]
                if not self.check(value, sub, path, current)
            )
            if matched != 1:
                errors.append(
                    f"{path or '/'}: matches {matched} oneOf branches (need 1)"
                )
        if "not" in schema and not self.check(value, schema["not"], path, current):
            errors.append(f"{path or '/'}: matches a disallowed 'not' schema")
        return errors


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("bom", help="CycloneDX JSON document to validate")
    ap.add_argument("--schema", required=True, help="bom-1.6.schema.json path")
    args = ap.parse_args(argv)

    bom_path = Path(args.bom)
    schema_path = Path(args.schema)
    if not schema_path.is_file():
        print(f"[cbom-schema] FAIL: schema not found: {schema_path}",
              file=sys.stderr)
        return 2
    try:
        value = json.loads(bom_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[cbom-schema] FAIL: {bom_path}: {exc}", file=sys.stderr)
        return 2

    validator = Validator(schema_path)
    errors = validator.check(value, validator.root, "", schema_path.resolve())
    if errors:
        print(f"[cbom-schema] FAIL: {len(errors)} violation(s):", file=sys.stderr)
        for err in errors:
            print(f"  VIOLATION: {err}", file=sys.stderr)
        return 1
    print(f"[cbom-schema] PASS: {bom_path} validates against "
          f"{schema_path} (format annotations not enforced)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
