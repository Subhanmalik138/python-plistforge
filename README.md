# PlistForge — Binary & XML Property List Codec, Auditor and CLI

Apple property lists turn up everywhere outside Apple too: app bundles, MDM
profiles, `Info.plist` files in CI artifacts, NSKeyedArchiver blobs in app
data. Python's `plistlib` reads them, but when a file is corrupt it tells you
almost nothing, and it happily accepts files no strict reader should. PlistForge
is a from-scratch, zero-dependency codec for both plist encodings — binary
`bplist00` and XML — with a structural auditor designed to gate CI.

## What it does

- **Strict binary reader** — trailer validation, offset-table bounds, object
  reference range checks, reference-cycle detection, depth/object caps, and
  byte-offset errors. Rejects non-ASCII bytes in ASCII strings, non-string
  dictionary keys, unknown object types, and unsupported bplist versions.
- **Full type coverage** — null, bool, int (1–16 byte, signed), real (4/8
  byte), date (seconds since 2001-01-01, returned timezone-aware), data,
  ASCII/UTF-16BE/UTF-8 strings, UID, array, set, dict, including the `0xF`
  extended-count form for long strings and containers.
- **Binary writer** — deduplicates identical scalars and shared containers the
  way Apple's writer does, picks minimal int/offset/reference sizes, and
  follows Apple's 8-byte convention for negative integers.
- **XML reader/writer** — all element types, `nan`/`+infinity` reals,
  base64 data, ISO dates, and the `CF$UID` dictionary form NSKeyedArchiver
  uses for UIDs in XML.
- **Auditor (`check`)** — flags unreachable objects, duplicate dictionary
  keys and non-minimal integer encodings as warnings; structural corruption
  is a hard failure. `--strict` makes warnings fail too.
- **CLI** — `info`, `dump` (JSON), `get` (dotted path), `check`, `convert`
  (binary ⇄ XML ⇄ JSON), `demo`. Reads `-` for stdin; exit codes 0/1/2 for
  ok / check-failed / usage-or-parse error.

Interop is verified against the standard library in the test suite: PlistForge
reads `plistlib` binary and XML output, and `plistlib` reads PlistForge output,
including UIDs. One deliberate difference: dates come back timezone-aware (UTC)
instead of `plistlib`'s naive datetimes.

## Design decisions

1. **Strictness over leniency.** A plist that only parses because the reader
   guessed is a bug waiting for a stricter consumer. Every length and
   reference is checked against the object area before use.
2. **Cycles are errors, sharing is not.** The reader memoises decoded objects
   (so shared subtrees stay shared) but tracks the active path, so a
   self-referential array is rejected instead of recursing forever.
3. **Warnings vs errors in the auditor.** Unreachable objects and duplicate
   keys don't stop decoding, but they mean the writer was sloppy — exactly
   what a CI gate should surface without breaking existing files.

## Run it

```bash
PYTHONPATH=src python3 -m plistforge demo
PYTHONPATH=src python3 -m plistforge info examples/app-info.plist
PYTHONPATH=src python3 -m plistforge get examples/app-info.plist Settings.Theme
PYTHONPATH=src python3 -m plistforge check --strict examples/app-info.plist
PYTHONPATH=src python3 -m plistforge convert examples/app-info.plist --to binary -o app-info.bplist
```

As a library:

```python
from plistforge import loads, dumps_binary, audit

value = loads(open("Info.plist", "rb").read())   # binary or XML, auto-detected
blob = dumps_binary(value)
assert audit(blob) == []
```

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

37 tests: round trips for every type, extended counts, dedupe, `plistlib`
interop in both directions and both formats, hand-built corrupt files
(bad references, cycles, non-string keys, corrupt offset table), auditor
warnings, XML escaping and special reals, and CLI exit codes.

## Tech stack

Python 3.10+ standard library only (`struct`, `xml.etree`, `base64`).
No third-party dependencies.
