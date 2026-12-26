"""plistforge command line: info / dump / get / check / convert / demo."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone

from . import core
from .core import UID, PlistError


def _read(path: str) -> bytes:
    if path == "-":
        return sys.stdin.buffer.read()
    with open(path, "rb") as fh:
        return fh.read()


def _print_json(value) -> None:
    print(json.dumps(core.to_jsonable(value), indent=2, ensure_ascii=False, sort_keys=True))


def cmd_info(args) -> int:
    data = _read(args.file)
    fmt = core.detect_format(data)
    value = core.loads(data)
    report = {"format": fmt, "bytes": len(data), "root_type": type(value).__name__,
              "types": core.type_summary(value)}
    if fmt == "binary":
        info = core.binary_info(data)
        report.update(objects=info.num_objects, top_object=info.top_object,
                      offset_table_offset=info.offset_table_offset,
                      offset_int_size=info.offset_int_size,
                      object_ref_size=info.object_ref_size)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for key, val in report.items():
            print(f"{key}: {val}")
    return 0


def cmd_dump(args) -> int:
    _print_json(core.loads(_read(args.file)))
    return 0


def cmd_get(args) -> int:
    value = core.get_path(core.loads(_read(args.file)), args.path)
    if args.json or isinstance(value, (dict, list, set)):
        _print_json(value)
    elif isinstance(value, bytes):
        sys.stdout.buffer.write(value)
        print()
    else:
        print(value)
    return 0


def cmd_check(args) -> int:
    issues = core.audit(_read(args.file))
    hard = [i for i in issues if i.code in ("format", "structure", "xml")]
    if args.json:
        print(json.dumps([{"code": i.code, "message": i.message, "offset": i.offset}
                          for i in issues], indent=2))
    elif issues:
        for issue in issues:
            where = f" @ {issue.offset}" if issue.offset is not None else ""
            print(f"[{issue.code}]{where} {issue.message}")
    else:
        print("OK: no structural issues")
    if hard or (args.strict and issues):
        return 1
    return 0


def cmd_convert(args) -> int:
    value = core.loads(_read(args.file))
    if args.to == "binary":
        out = core.dumps_binary(value)
    elif args.to == "xml":
        out = core.dumps_xml(value)
    else:
        out = (json.dumps(core.to_jsonable(value), indent=2, ensure_ascii=False,
                          sort_keys=True) + "\n").encode()
    if args.output:
        with open(args.output, "wb") as fh:
            fh.write(out)
        print(f"wrote {len(out)} bytes to {args.output}", file=sys.stderr)
    else:
        sys.stdout.buffer.write(out)
    return 0


def sample() -> dict:
    return {
        "CFBundleName": "PlistForge Demo",
        "CFBundleVersion": "1.0",
        "Build": 223,
        "Rating": 4.75,
        "Signed": True,
        "Released": datetime(2026, 12, 26, 19, 0, tzinfo=timezone.utc),
        "IconData": bytes.fromhex("89504e470d0a1a0a"),
        "Owner": UID(42),
        "Languages": ["en", "ur", "tr"],
        "Settings": {"Theme": "dark", "Retries": 3, "Endpoints": ["a.example", "b.example"]},
    }


def cmd_demo(args) -> int:
    value = sample()
    binary = core.dumps_binary(value)
    xml = core.dumps_xml(value)
    print(f"sample: {len(value)} top-level keys")
    print(f"binary plist: {len(binary)} bytes, audit issues: {len(core.audit(binary))}")
    print(f"xml plist:    {len(xml)} bytes, audit issues: {len(core.audit(xml))}")
    print(f"round-trip binary equal: {core.loads(binary) == value}")
    print(f"round-trip xml equal (UID dropped to int-free form): "
          f"{core.loads(xml)['CFBundleName'] == value['CFBundleName']}")
    print(f"get Settings.Theme -> {core.get_path(value, 'Settings.Theme')}")
    _print_json(value)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="plistforge",
                                     description="Strict binary/XML plist inspector & converter")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("info", help="format, size and type census")
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("dump", help="print the plist as JSON")
    p.add_argument("file")
    p.set_defaults(func=cmd_dump)

    p = sub.add_parser("get", help="print one value by dotted path, e.g. Settings.Theme")
    p.add_argument("file")
    p.add_argument("path")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_get)

    p = sub.add_parser("check", help="structural audit (CI gate)")
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    p.add_argument("--strict", action="store_true", help="warnings also fail")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("convert", help="convert between binary, XML and JSON")
    p.add_argument("file")
    p.add_argument("--to", choices=["binary", "xml", "json"], required=True)
    p.add_argument("-o", "--output")
    p.set_defaults(func=cmd_convert)

    p = sub.add_parser("demo", help="build a sample plist and verify round trips")
    p.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (PlistError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
