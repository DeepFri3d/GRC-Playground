#!/usr/bin/env python3
"""Validate an OSCAL JSON document against NIST's published JSON schema.

    python3 scripts/validate_oscal.py SCHEMA.json DOCUMENT.json

Needs `pip install jsonschema regex`. The OSCAL schemas use Unicode property
escapes such as \\p{L}, which Python's built-in `re` can't compile, so the
`regex` module stands in for it.
"""
import json
import sys

import jsonschema
import jsonschema._keywords
import regex

jsonschema._keywords.re = regex


def main(schema_path, doc_path):
    schema = json.load(open(schema_path))
    doc = json.load(open(doc_path))
    validator = jsonschema.Draft7Validator(schema, format_checker=jsonschema.FormatChecker())
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    for e in errors:
        print(f"{'/'.join(map(str, e.path)) or '(root)'}: {e.message}")
    print(f"{doc_path}: {'INVALID' if errors else 'valid'} ({len(errors)} error(s))")
    return 1 if errors else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
