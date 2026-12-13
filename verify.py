#!/usr/bin/env python3
"""Verify a Heleket-style webhook signature over the raw request body.

    sign = md5(base64(body_without_sign) + api_key)

The body is hashed exactly as it arrived: escaped slashes stay escaped, key
order stays as sent, duplicate sign keys are removed structurally rather than
by regex. A framework that parses the JSON and re-serialises it before the
check loses both properties, which is the failure mode in `fixtures/`.

Standard library only. Reads bodies from files or stdin, never touches the
network.

Usage:
    python verify.py fixtures/*.json
    python verify.py --stdin < body.json
    python verify.py --dump-message fixtures/02-paid-escaped-slashes.json
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sys

# Key of the recorded fixtures only; it travelled with the exported dataset
# and is not a production secret.
FIXTURE_KEY = "b41d8f6c2a97e3501d4f8c6b3e09a752"

ROOT_FIELDS = ("event_id", "invoice_id", "order_id", "payment_status", "is_final", "sign")


class ParseError(ValueError):
    """The bytes are not a JSON object we can walk."""


def _skip_ws(raw: bytes, i: int) -> int:
    while i < len(raw) and raw[i : i + 1] in b" \t\r\n":
        i += 1
    return i


def _string_end(raw: bytes, i: int) -> int:
    """Return the index one past the closing quote of the string at *i*."""
    i += 1
    while i < len(raw):
        c = raw[i : i + 1]
        if c == b"\\":
            i += 2
            continue
        if c == b'"':
            return i + 1
        i += 1
    raise ParseError("unterminated string")


def _value_end(raw: bytes, i: int) -> int:
    """Return the index one past the complete JSON value at *i*."""
    c = raw[i : i + 1]
    if c == b'"':
        return _string_end(raw, i)
    if c in (b"{", b"["):
        depth = 0
        while i < len(raw):
            ch = raw[i : i + 1]
            if ch == b'"':
                i = _string_end(raw, i)
                continue
            if ch in (b"{", b"["):
                depth += 1
            elif ch in (b"}", b"]"):
                depth -= 1
                if depth == 0:
                    return i + 1
            i += 1
        raise ParseError("unbalanced object or array")
    start = i
    while i < len(raw) and raw[i : i + 1] not in b",}] \t\r\n":
        i += 1
    if i == start:
        raise ParseError("empty value at %d" % start)
    return i


def top_level_pairs(raw: bytes) -> tuple[list[tuple[str, int, int, int]], int]:
    """Split the root object into (key, pair_start, value_start, value_end).

    The spans cover the raw bytes untouched, so joining the kept pair spans
    with b"," reproduces the signed bytes exactly.
    """
    i = _skip_ws(raw, 0)
    if raw[i : i + 1] != b"{":
        raise ParseError("body is not a JSON object")
    i = _skip_ws(raw, i + 1)
    pairs: list[tuple[str, int, int, int]] = []
    if raw[i : i + 1] == b"}":
        return pairs, i
    while True:
        if raw[i : i + 1] != b'"':
            raise ParseError("object key expected at %d" % i)
        ks = i
        ke = _string_end(raw, i)
        key = json.loads(raw[ks:ke].decode("utf-8"))
        i = _skip_ws(raw, ke)
        if raw[i : i + 1] != b":":
            raise ParseError("':' expected at %d" % i)
        i = _skip_ws(raw, i + 1)
        vs = i
        ve = _value_end(raw, i)
        pairs.append((key, ks, vs, ve))
        i = _skip_ws(raw, ve)
        if raw[i : i + 1] == b",":
            i = _skip_ws(raw, i + 1)
            continue
        if raw[i : i + 1] == b"}":
            return pairs, i
        raise ParseError("',' or '}' expected at %d" % i)


def signed_message(raw: bytes) -> tuple[bytes, list[str]]:
    """Return the exact signed bytes plus every top-level sign value found."""
    pairs, close = top_level_pairs(raw)
    if raw[close + 1 :].strip():
        raise ParseError("trailing bytes after the root object")

    signs: list[str] = []
    kept: list[bytes] = []
    for key, start, value_start, end in pairs:
        if key == "sign":
            value = json.loads(raw[value_start:end].decode("utf-8"))
            if not isinstance(value, str):
                raise ParseError("sign is not a string")
            signs.append(value)
        else:
            kept.append(raw[start:end])

    if not signs:
        raise ParseError("no top-level sign field")
    return b"{" + b",".join(kept) + b"}", signs


def expected_sign(message: bytes, api_key: str) -> str:
    digest = hashlib.md5(base64.b64encode(message) + api_key.encode("utf-8"))
    return digest.hexdigest()


def verify(raw: bytes, api_key: str = FIXTURE_KEY) -> dict:
    """Verify one body. Returns a report dict; `ok` is the verdict."""
    report: dict = {"ok": False, "signs": 0, "matched": None, "notes": []}
    try:
        message, signs = signed_message(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, ParseError) as exc:
        report["notes"].append("unparseable: %s" % exc)
        return report

    report["signs"] = len(signs)
    if len(signs) > 1:
        report["notes"].append(
            "%d top-level sign keys; the message excludes all of them" % len(signs)
        )
    if b"\\/" in raw:
        report["notes"].append("body carries escaped slashes")
    if any(byte > 0x7F for byte in raw):
        report["notes"].append("non-ASCII bytes in body")

    want = expected_sign(message, api_key)
    for index, candidate in enumerate(signs):
        if hmac.compare_digest(want, candidate.lower()):
            report["ok"] = True
            report["matched"] = index
            break
    if len(signs) > 1 and not report["ok"]:
        report["notes"].append("no sign candidate matched")

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        payload = {}
    missing = [field for field in ROOT_FIELDS if field not in payload]
    if missing:
        report["notes"].append("missing contract fields: " + ", ".join(missing))
    return report


def load_expected(directory: str) -> dict[str, str]:
    path = os.path.join(directory, "expected.tsv")
    table: dict[str, str] = {}
    if not os.path.exists(path):
        return table
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            name, verdict = line.split("\t")[:2]
            table[name] = verdict
    return table


def main(argv: list[str]) -> int:
    args = [a for a in argv if not a.startswith("--")]
    api_key = FIXTURE_KEY
    dump = "--dump-message" in argv
    if "--key" in argv:
        index = argv.index("--key")
        api_key = argv[index + 1]
        args = [a for a in argv if not a.startswith("--") and a != api_key]

    if "--stdin" in argv:
        bodies = [("<stdin>", sys.stdin.buffer.read())]
        base_dir = os.getcwd()
    else:
        if not args:
            print(__doc__.strip())
            return 2
        bodies = []
        for path in args:
            if os.path.isdir(path):
                for name in sorted(os.listdir(path)):
                    if name.endswith(".json"):
                        with open(os.path.join(path, name), "rb") as fh:
                            bodies.append((name, fh.read()))
            else:
                with open(path, "rb") as fh:
                    bodies.append((os.path.basename(path), fh.read()))
        base_dir = os.path.abspath(args[0]) if args else os.getcwd()
        if args and not os.path.isdir(args[0]):
            base_dir = os.path.dirname(base_dir)

    expected = {} if "--no-expect" in argv else load_expected(base_dir)
    failures = 0
    matched = 0
    for name, raw in bodies:
        report = verify(raw, api_key)
        verdict = "PASS" if report["ok"] else "FAIL"
        want = expected.get(name)
        mark = ""
        if want:
            good = (want == "ok") == report["ok"]
            matched += 1 if good else 0
            failures += 0 if good else 1
            mark = "  expected %s%s" % (want, "" if good else "  <-- MISMATCH")
        elif expected:
            failures += 1
            mark = "  <-- no expectation"
        elif not report["ok"]:
            failures += 1
        print("%s  %s%s" % (verdict, name, mark))
        if dump and report["ok"]:
            message, _ = signed_message(raw)
            print("  signed bytes: %d, base64: %s" % (len(message), base64.b64encode(message).decode()))
        for note in report["notes"]:
            print("  - " + note)

    if expected and bodies:
        print("\n%d/%d fixtures match expectations" % (matched, len(bodies)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
