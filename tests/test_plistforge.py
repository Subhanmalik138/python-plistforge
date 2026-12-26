import io
import math
import plistlib
import struct
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from plistforge import (UID, PlistError, audit, detect_format, dumps_binary,
                        dumps_xml, get_path, loads, loads_binary, loads_xml,
                        to_jsonable)
from plistforge.cli import main, sample


def hand_built(objects, top=0, ref_size=1):
    body = bytearray(b"bplist00")
    offsets = []
    for obj in objects:
        offsets.append(len(body))
        body += obj
    table = len(body)
    for off in offsets:
        body += bytes([off])
    body += b"\x00" * 6 + bytes([1, ref_size])
    body += struct.pack(">QQQ", len(objects), top, table)
    return bytes(body)


class BinaryRoundTrip(unittest.TestCase):
    def roundtrip(self, value):
        self.assertEqual(loads_binary(dumps_binary(value)), value)

    def test_scalars(self):
        for value in [None, True, False, 0, 1, 127, 128, 32767, 2**40, -1, -2**62,
                      3.5, -0.0, "", "hello", "héllo 🌍", b"", b"\x00\xff" * 40]:
            self.roundtrip(value)

    def test_containers(self):
        self.roundtrip({})
        self.roundtrip([])
        self.roundtrip({"a": [1, {"b": [True, None]}], "c": {"d": {}}})
        self.roundtrip({"s": {1, 2, 3}})

    def test_date_and_uid(self):
        self.roundtrip({"when": datetime(2026, 12, 26, 19, 0, tzinfo=timezone.utc),
                        "uid": UID(0), "big": UID(2**40)})

    def test_long_string_and_array_use_extended_count(self):
        self.roundtrip("x" * 5000)
        self.roundtrip(list(range(300)))

    def test_shared_and_repeated_values_dedupe(self):
        shared = {"k": "v"}
        data = dumps_binary({"a": shared, "b": shared, "c": "same", "d": "same"})
        self.assertEqual(loads_binary(data),
                         {"a": {"k": "v"}, "b": {"k": "v"}, "c": "same", "d": "same"})
        self.assertEqual(audit(data), [])

    def test_bool_is_not_int(self):
        value = loads_binary(dumps_binary({"t": True, "one": 1}))
        self.assertIs(value["t"], True)
        self.assertEqual(type(value["one"]), int)


class Interop(unittest.TestCase):
    VALUE = {"name": "demo", "count": 7, "ratio": 2.5, "ok": True,
             "items": ["a", "ü"], "blob": b"\x01\x02",
             "when": datetime(2025, 1, 2, 3, 4, 5),  # plistlib writes naive UTC
             "nested": {"x": [1, 2, 3]}}

    def test_read_plistlib_binary(self):
        data = plistlib.dumps(self.VALUE, fmt=plistlib.FMT_BINARY)
        got = loads_binary(data)
        self.assertEqual(got.pop("when").replace(tzinfo=None), self.VALUE["when"])
        self.assertEqual(got, {k: v for k, v in self.VALUE.items() if k != "when"})

    def test_plistlib_datetime_is_naive_ours_aware(self):
        # plistlib drops tzinfo; we always return aware UTC. Same instant.
        ours = loads_binary(dumps_binary(self.VALUE))["when"]
        theirs = plistlib.loads(dumps_binary(self.VALUE))["when"]
        self.assertEqual(ours.replace(tzinfo=None), theirs)

    def test_plistlib_reads_our_binary(self):
        self.assertEqual(plistlib.loads(dumps_binary(self.VALUE))["nested"], {"x": [1, 2, 3]})

    def test_read_plistlib_xml(self):
        data = plistlib.dumps(self.VALUE, fmt=plistlib.FMT_XML)
        got = loads_xml(data)
        self.assertEqual(got.pop("when").replace(tzinfo=None), self.VALUE["when"])
        self.assertEqual(got, {k: v for k, v in self.VALUE.items() if k != "when"})

    def test_plistlib_reads_our_xml(self):
        self.assertEqual(plistlib.loads(dumps_xml(self.VALUE))["name"], "demo")

    def test_uid_interop(self):
        data = plistlib.dumps({"u": plistlib.UID(9)}, fmt=plistlib.FMT_BINARY)
        self.assertEqual(loads_binary(data), {"u": UID(9)})


class StrictRejection(unittest.TestCase):
    def test_bad_magic_and_version(self):
        with self.assertRaises(PlistError):
            loads_binary(b"not a plist at all, nope, definitely not........")
        data = bytearray(dumps_binary({"a": 1}))
        data[6:8] = b"01"
        with self.assertRaises(PlistError):
            loads_binary(bytes(data))

    def test_truncated(self):
        data = dumps_binary({"a": [1, 2, 3]})
        with self.assertRaises(PlistError):
            loads_binary(data[:20])

    def test_reference_out_of_range(self):
        data = hand_built([b"\xa1\x05", b"\x10\x01"])  # array -> object 5
        with self.assertRaises(PlistError):
            loads_binary(data)

    def test_reference_cycle(self):
        data = hand_built([b"\xa1\x00"])  # array containing itself
        with self.assertRaises(PlistError) as ctx:
            loads_binary(data)
        self.assertIn("cycle", str(ctx.exception))

    def test_non_string_dict_key(self):
        data = hand_built([b"\xd1\x01\x02", b"\x10\x05", b"\x10\x06"])
        with self.assertRaises(PlistError):
            loads_binary(data)

    def test_non_ascii_in_ascii_string(self):
        data = hand_built([b"\x52\xff\xfe"])
        with self.assertRaises(PlistError):
            loads_binary(data)

    def test_unknown_type(self):
        with self.assertRaises(PlistError):
            loads_binary(hand_built([b"\xe0"]))

    def test_offset_outside_object_area(self):
        data = bytearray(dumps_binary([1]))
        data[-33] = 0xFF  # corrupt last offset-table byte
        with self.assertRaises(PlistError):
            loads_binary(bytes(data))

    def test_xml_errors(self):
        for bad in [b"<plist><dict><key>a</key></dict></plist>",
                    b"<plist><bogus/></plist>",
                    b"<notplist/>",
                    b"<plist><integer>12x</integer></plist>",
                    b"not xml"]:
            with self.assertRaises(PlistError, msg=bad):
                loads_xml(bad)


class Audit(unittest.TestCase):
    def test_clean_file_has_no_issues(self):
        self.assertEqual(audit(dumps_binary(sample())), [])
        self.assertEqual(audit(dumps_xml({"a": 1})), [])

    def test_unused_object_flagged(self):
        data = hand_built([b"\x10\x2a", b"\x10\x07"])  # top=0, object 1 orphaned
        codes = [i.code for i in audit(data)]
        self.assertIn("unused-objects", codes)

    def test_duplicate_keys_flagged(self):
        # dict with keys obj1,obj1 values obj2,obj2 ; obj1="a", obj2=1
        data = hand_built([b"\xd2\x01\x01\x02\x02", b"\x51a", b"\x10\x01"])
        self.assertIn("duplicate-keys", [i.code for i in audit(data)])

    def test_non_minimal_int_flagged(self):
        data = hand_built([b"\x12\x00\x00\x00\x05"])  # 5 in 4 bytes
        self.assertIn("non-minimal-int", [i.code for i in audit(data)])

    def test_broken_file_is_structure_issue(self):
        issues = audit(b"bplist00" + b"\x00" * 40)
        self.assertEqual(issues[0].code, "structure")


class XmlAndHelpers(unittest.TestCase):
    def test_xml_special_reals(self):
        value = loads_xml(dumps_xml({"n": math.nan, "i": math.inf, "j": -math.inf}))
        self.assertTrue(math.isnan(value["n"]))
        self.assertEqual(value["i"], math.inf)
        self.assertEqual(value["j"], -math.inf)

    def test_xml_escaping(self):
        value = {"a<b": "x & y > z \"q\""}
        self.assertEqual(loads_xml(dumps_xml(value)), value)

    def test_detect_format(self):
        self.assertEqual(detect_format(dumps_binary(1)), "binary")
        self.assertEqual(detect_format(b"  <plist/>"), "xml")
        with self.assertRaises(PlistError):
            detect_format(b"{}")

    def test_get_path(self):
        value = {"a": {"b": [10, 20]}}
        self.assertEqual(get_path(value, "a.b.1"), 20)
        with self.assertRaises(PlistError):
            get_path(value, "a.zzz")
        with self.assertRaises(PlistError):
            get_path(value, "a.b.9")

    def test_to_jsonable(self):
        out = to_jsonable({"d": b"\x01", "u": UID(3),
                           "t": datetime(2026, 1, 1, tzinfo=timezone.utc)})
        self.assertEqual(out, {"d": {"$data": "AQ=="}, "u": {"$uid": 3},
                               "t": "2026-01-01T00:00:00Z"})

    def test_loads_dispatches(self):
        self.assertEqual(loads(dumps_binary({"a": 1})), {"a": 1})
        self.assertEqual(loads(dumps_xml({"a": 1})), {"a": 1})


class Cli(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp()
        self.path = str(Path(self.dir) / "sample.plist")
        Path(self.path).write_bytes(dumps_binary(sample()))

    def test_demo(self):
        code, out, _ = self.run_cli(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("round-trip binary equal: True", out)

    def test_info_dump_get_check(self):
        code, out, _ = self.run_cli(["info", self.path, "--json"])
        self.assertEqual(code, 0)
        self.assertIn('"format": "binary"', out)
        code, out, _ = self.run_cli(["get", self.path, "Settings.Theme"])
        self.assertEqual((code, out.strip()), (0, "dark"))
        code, out, _ = self.run_cli(["check", self.path])
        self.assertEqual(code, 0)
        self.assertIn("OK", out)
        code, out, _ = self.run_cli(["dump", self.path])
        self.assertIn("PlistForge Demo", out)

    def test_check_fails_on_broken_and_strict(self):
        broken = str(Path(self.dir) / "broken.plist")
        Path(broken).write_bytes(b"bplist00" + b"\x00" * 40)
        self.assertEqual(self.run_cli(["check", broken])[0], 1)
        sloppy = str(Path(self.dir) / "sloppy.plist")
        Path(sloppy).write_bytes(hand_built([b"\x10\x2a", b"\x10\x07"]))
        self.assertEqual(self.run_cli(["check", sloppy])[0], 0)
        self.assertEqual(self.run_cli(["check", sloppy, "--strict"])[0], 1)

    def test_convert_round_trip(self):
        xml_path = str(Path(self.dir) / "out.plist")
        code, _, _ = self.run_cli(["convert", self.path, "--to", "xml", "-o", xml_path])
        self.assertEqual(code, 0)
        value = loads(Path(xml_path).read_bytes())
        self.assertEqual(value["CFBundleName"], "PlistForge Demo")
        self.assertEqual(value["Build"], 223)

    def test_missing_file_exit_2(self):
        self.assertEqual(self.run_cli(["info", "/nonexistent/x.plist"])[0], 2)


if __name__ == "__main__":
    unittest.main()
