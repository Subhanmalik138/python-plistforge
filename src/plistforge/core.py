"""PlistForge core: strict binary (bplist00) and XML property-list codec.

Implemented from the format description, zero dependencies. The reader is
deliberately stricter than most: every offset, reference and length is bounds
checked, reference cycles are rejected, and errors carry the byte offset (or
XML element path) where decoding failed.
"""
from __future__ import annotations

import base64
import math
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape

EPOCH = datetime(2001, 1, 1, tzinfo=timezone.utc)
MAX_DEPTH = 512
MAX_OBJECTS = 10_000_000


class PlistError(ValueError):
    def __init__(self, message: str, offset: int | None = None):
        self.offset = offset
        super().__init__(f"{message} (at offset {offset})" if offset is not None else message)


@dataclass(frozen=True)
class UID:
    """An NSKeyedArchiver-style UID reference (binary type 0x8)."""
    value: int

    def __post_init__(self):
        if not isinstance(self.value, int) or self.value < 0:
            raise ValueError("UID value must be a non-negative int")


# --------------------------------------------------------------------------
# Binary reader
# --------------------------------------------------------------------------

@dataclass
class BinaryInfo:
    num_objects: int
    top_object: int
    offset_table_offset: int
    offset_int_size: int
    object_ref_size: int
    offsets: list[int] = field(default_factory=list)


def _read_trailer(data: bytes) -> BinaryInfo:
    if len(data) < 8 + 32:
        raise PlistError("file too short for bplist header + trailer", 0)
    if data[:6] != b"bplist":
        raise PlistError("missing 'bplist' magic", 0)
    if data[6:8] != b"00":
        raise PlistError(f"unsupported bplist version {data[6:8]!r} (only bplist00)", 6)
    trailer = data[-32:]
    offset_int_size = trailer[6]
    object_ref_size = trailer[7]
    num_objects, top_object, offset_table_offset = struct.unpack(">QQQ", trailer[8:32])
    if not 1 <= offset_int_size <= 8:
        raise PlistError(f"invalid offsetIntSize {offset_int_size}", len(data) - 32 + 6)
    if not 1 <= object_ref_size <= 8:
        raise PlistError(f"invalid objectRefSize {object_ref_size}", len(data) - 32 + 7)
    if num_objects == 0 or num_objects > MAX_OBJECTS:
        raise PlistError(f"implausible object count {num_objects}", len(data) - 32 + 8)
    if top_object >= num_objects:
        raise PlistError(f"top object {top_object} out of range ({num_objects} objects)",
                         len(data) - 32 + 16)
    table_end = offset_table_offset + num_objects * offset_int_size
    if offset_table_offset < 8 or table_end > len(data) - 32:
        raise PlistError("offset table runs past end of file", offset_table_offset)
    offsets = []
    for i in range(num_objects):
        start = offset_table_offset + i * offset_int_size
        off = int.from_bytes(data[start:start + offset_int_size], "big")
        if off < 8 or off >= offset_table_offset:
            raise PlistError(f"object {i} offset {off} outside object area", start)
        offsets.append(off)
    return BinaryInfo(num_objects, top_object, offset_table_offset,
                      offset_int_size, object_ref_size, offsets)


class _BinaryReader:
    def __init__(self, data: bytes):
        self.data = data
        self.info = _read_trailer(data)
        self.limit = self.info.offset_table_offset
        self.cache: dict[int, object] = {}
        self.visited: set[int] = set()

    def _byte(self, pos: int) -> int:
        if pos >= self.limit:
            raise PlistError("unexpected end of object area", pos)
        return self.data[pos]

    def _take(self, pos: int, count: int) -> bytes:
        if count < 0 or pos + count > self.limit:
            raise PlistError(f"object payload of {count} bytes overruns object area", pos)
        return self.data[pos:pos + count]

    def _count(self, pos: int, info: int) -> tuple[int, int]:
        """Resolve the low-nibble count, following the 0xF extended form."""
        if info != 0xF:
            return info, pos
        marker = self._byte(pos)
        if marker >> 4 != 0x1:
            raise PlistError("extended count is not an integer object", pos)
        size = 1 << (marker & 0xF)
        if size > 8:
            raise PlistError("extended count integer too large", pos)
        raw = self._take(pos + 1, size)
        count = int.from_bytes(raw, "big", signed=True)
        if count < 0:
            raise PlistError("negative extended count", pos)
        return count, pos + 1 + size

    def _refs(self, pos: int, count: int) -> list[int]:
        size = self.info.object_ref_size
        raw = self._take(pos, count * size)
        refs = [int.from_bytes(raw[i * size:(i + 1) * size], "big") for i in range(count)]
        for ref in refs:
            if ref >= self.info.num_objects:
                raise PlistError(
                    f"object reference {ref} out of range ({self.info.num_objects} objects)", pos)
        return refs

    def read(self, index: int, depth: int, stack: frozenset[int]):
        if index in self.cache:
            return self.cache[index]
        if index in stack:
            raise PlistError(f"reference cycle through object {index}",
                             self.info.offsets[index])
        if depth > MAX_DEPTH:
            raise PlistError("nesting too deep", self.info.offsets[index])
        self.visited.add(index)
        pos = self.info.offsets[index]
        marker = self._byte(pos)
        kind, info = marker >> 4, marker & 0xF
        pos += 1
        stack = stack | {index}

        if kind == 0x0:
            value = {0x0: None, 0x8: False, 0x9: True}.get(info, _MISSING)
            if value is _MISSING:
                raise PlistError(f"unknown simple object 0x0{info:x}", pos - 1)
        elif kind == 0x1:
            size = 1 << info
            if size > 16:
                raise PlistError(f"integer size {size} bytes unsupported", pos - 1)
            value = int.from_bytes(self._take(pos, size), "big", signed=True)
        elif kind == 0x2:
            size = 1 << info
            if size not in (4, 8):
                raise PlistError(f"real size {size} bytes unsupported", pos - 1)
            value = struct.unpack(">f" if size == 4 else ">d", self._take(pos, size))[0]
        elif kind == 0x3:
            if info != 3:
                raise PlistError("date object must carry an 8-byte double", pos - 1)
            seconds = struct.unpack(">d", self._take(pos, 8))[0]
            try:
                value = EPOCH + timedelta(seconds=seconds)
            except OverflowError:
                raise PlistError(f"date {seconds}s outside representable range", pos) from None
        elif kind == 0x4:
            count, pos = self._count(pos, info)
            value = bytes(self._take(pos, count))
        elif kind == 0x5:
            count, pos = self._count(pos, info)
            raw = self._take(pos, count)
            try:
                value = raw.decode("ascii")
            except UnicodeDecodeError:
                raise PlistError("non-ASCII byte in ASCII string", pos) from None
        elif kind == 0x6:
            count, pos = self._count(pos, info)
            raw = self._take(pos, count * 2)
            try:
                value = raw.decode("utf-16-be")
            except UnicodeDecodeError as exc:
                raise PlistError(f"invalid UTF-16BE string: {exc.reason}", pos) from None
        elif kind == 0x7:
            count, pos = self._count(pos, info)
            raw = self._take(pos, count)
            try:
                value = raw.decode("utf-8")
            except UnicodeDecodeError:
                raise PlistError("invalid UTF-8 string", pos) from None
        elif kind == 0x8:
            size = info + 1
            value = UID(int.from_bytes(self._take(pos, size), "big"))
        elif kind in (0xA, 0xC):
            count, pos = self._count(pos, info)
            items = [self.read(r, depth + 1, stack) for r in self._refs(pos, count)]
            value = items if kind == 0xA else _to_set(items, pos)
        elif kind == 0xD:
            count, pos = self._count(pos, info)
            size = self.info.object_ref_size
            key_refs = self._refs(pos, count)
            value_refs = self._refs(pos + count * size, count)
            value = {}
            for kr, vr in zip(key_refs, value_refs):
                key = self.read(kr, depth + 1, stack)
                if not isinstance(key, str):
                    raise PlistError(f"dictionary key is {type(key).__name__}, not string",
                                     self.info.offsets[kr])
                value[key] = self.read(vr, depth + 1, stack)
        else:
            raise PlistError(f"unknown object type 0x{kind:x}", pos - 1)

        self.cache[index] = value
        return value


class _Missing:
    pass


_MISSING = _Missing()


def _to_set(items, pos):
    try:
        return set(items)
    except TypeError:
        raise PlistError("set contains an unhashable element", pos) from None


def loads_binary(data: bytes):
    reader = _BinaryReader(data)
    return reader.read(reader.info.top_object, 0, frozenset())


def binary_info(data: bytes) -> BinaryInfo:
    return _read_trailer(data)


# --------------------------------------------------------------------------
# Binary writer
# --------------------------------------------------------------------------

def _int_bytes(value: int) -> bytes:
    if value >= 0:
        for size in (1, 2, 4, 8):
            if value < 1 << (8 * size - 1):
                return value.to_bytes(size, "big")
        if value < 1 << 127:
            return value.to_bytes(16, "big")
        raise PlistError(f"integer {value} too large for bplist")
    if value < -(1 << 63):
        raise PlistError(f"integer {value} too small for bplist")
    return value.to_bytes(8, "big", signed=True)  # Apple's convention


def _marker(kind: int, count: int) -> bytes:
    if count < 0xF:
        return bytes([(kind << 4) | count])
    raw = _int_bytes(count)
    size_info = {1: 0, 2: 1, 4: 2, 8: 3}[len(raw)]
    return bytes([(kind << 4) | 0xF, 0x10 | size_info]) + raw


class _BinaryWriter:
    def __init__(self, sort_keys: bool):
        self.sort_keys = sort_keys
        self.objects: list[object] = []
        self.index_of: dict[object, int] = {}

    def intern(self, value) -> int:
        # Dedupe identical scalars and shared containers, like Apple's writer.
        key = (type(value).__name__, value) if _is_scalar(value) else ("id", id(value))
        if key in self.index_of:
            return self.index_of[key]
        index = len(self.objects)
        self.index_of[key] = index
        self.objects.append(None)  # reserve before recursing (shared children)
        if isinstance(value, dict):
            items = sorted(value.items()) if self.sort_keys else list(value.items())
            for k, _ in items:
                if not isinstance(k, str):
                    raise PlistError(f"dictionary key {k!r} is not a string")
            self.objects[index] = ("dict",
                                   [self.intern(k) for k, _ in items],
                                   [self.intern(v) for _, v in items])
        elif isinstance(value, (list, tuple)):
            self.objects[index] = ("array", [self.intern(v) for v in value])
        elif isinstance(value, (set, frozenset)):
            members = sorted(value, key=lambda v: (type(v).__name__, repr(v)))
            self.objects[index] = ("set", [self.intern(v) for v in members])
        else:
            self.objects[index] = ("scalar", value)
        return index

    def encode(self, entry, ref_size: int) -> bytes:
        tag = entry[0]
        if tag == "dict":
            _, keys, values = entry
            refs = b"".join(r.to_bytes(ref_size, "big") for r in keys + values)
            return _marker(0xD, len(keys)) + refs
        if tag in ("array", "set"):
            refs = b"".join(r.to_bytes(ref_size, "big") for r in entry[1])
            return _marker(0xA if tag == "array" else 0xC, len(entry[1])) + refs
        value = entry[1]
        if value is None:
            return b"\x00"
        if value is False:
            return b"\x08"
        if value is True:
            return b"\x09"
        if isinstance(value, UID):
            raw = value.value.to_bytes(max(1, (value.value.bit_length() + 7) // 8), "big")
            return bytes([0x80 | (len(raw) - 1)]) + raw
        if isinstance(value, int):
            raw = _int_bytes(value)
            return bytes([0x10 | {1: 0, 2: 1, 4: 2, 8: 3, 16: 4}[len(raw)]]) + raw
        if isinstance(value, float):
            return b"\x23" + struct.pack(">d", value)
        if isinstance(value, datetime):
            if value.tzinfo is None:
                value = value.replace(tzinfo=timezone.utc)
            return b"\x33" + struct.pack(">d", (value - EPOCH).total_seconds())
        if isinstance(value, (bytes, bytearray)):
            raw = bytes(value)
            return _marker(0x4, len(raw)) + raw
        if isinstance(value, str):
            try:
                raw = value.encode("ascii")
                return _marker(0x5, len(raw)) + raw
            except UnicodeEncodeError:
                raw = value.encode("utf-16-be")
                return _marker(0x6, len(raw) // 2) + raw
        raise PlistError(f"cannot encode {type(value).__name__} in a plist")


def _is_scalar(value) -> bool:
    return value is None or isinstance(
        value, (bool, int, float, str, bytes, bytearray, datetime, UID))


def dumps_binary(value, *, sort_keys: bool = True) -> bytes:
    writer = _BinaryWriter(sort_keys)
    top = writer.intern(value)
    ref_size = max(1, (len(writer.objects).bit_length() + 7) // 8)
    body = bytearray(b"bplist00")
    offsets = []
    for entry in writer.objects:
        offsets.append(len(body))
        body += writer.encode(entry, ref_size)
    offset_table_offset = len(body)
    offset_size = max(1, (offset_table_offset.bit_length() + 7) // 8)
    for off in offsets:
        body += off.to_bytes(offset_size, "big")
    body += b"\x00" * 6
    body += bytes([offset_size, ref_size])
    body += struct.pack(">QQQ", len(writer.objects), top, offset_table_offset)
    return bytes(body)


# --------------------------------------------------------------------------
# XML reader / writer
# --------------------------------------------------------------------------

def _xml_value(elem, path: str):
    tag = elem.tag
    text = elem.text or ""
    if tag == "dict":
        children = list(elem)
        if len(children) % 2:
            raise PlistError(f"dict at {path} has a key without a value")
        result = {}
        for i in range(0, len(children), 2):
            key_elem, val_elem = children[i], children[i + 1]
            if key_elem.tag != "key":
                raise PlistError(f"expected <key> in dict at {path}, found <{key_elem.tag}>")
            result[key_elem.text or ""] = _xml_value(val_elem, f"{path}.{(key_elem.text or '')}")
        if list(result) == ["CF$UID"] and isinstance(result["CF$UID"], int):
            return UID(result["CF$UID"])  # NSKeyedArchiver UID in XML form
        return result
    if tag == "array":
        return [_xml_value(c, f"{path}[{i}]") for i, c in enumerate(elem)]
    if tag == "string":
        return text
    if tag == "integer":
        try:
            return int(text.strip(), 10)
        except ValueError:
            raise PlistError(f"bad <integer> at {path}: {text!r}") from None
    if tag == "real":
        stripped = text.strip()
        specials = {"nan": math.nan, "inf": math.inf, "+infinity": math.inf,
                    "infinity": math.inf, "-infinity": -math.inf, "-inf": -math.inf}
        if stripped.lower() in specials:
            return specials[stripped.lower()]
        try:
            return float(stripped)
        except ValueError:
            raise PlistError(f"bad <real> at {path}: {text!r}") from None
    if tag == "true":
        return True
    if tag == "false":
        return False
    if tag == "date":
        try:
            return datetime.strptime(text.strip(), "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc)
        except ValueError:
            raise PlistError(f"bad <date> at {path}: {text!r}") from None
    if tag == "data":
        try:
            return base64.b64decode("".join(text.split()), validate=True)
        except Exception:
            raise PlistError(f"bad base64 <data> at {path}") from None
    raise PlistError(f"unknown plist element <{tag}> at {path}")


def loads_xml(data: bytes):
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise PlistError(f"XML parse error: {exc}") from None
    if root.tag != "plist":
        raise PlistError(f"root element is <{root.tag}>, not <plist>")
    children = list(root)
    if len(children) != 1:
        raise PlistError(f"<plist> must hold exactly one value, found {len(children)}")
    return _xml_value(children[0], "$")


def _xml_lines(value, indent: int, sort_keys: bool) -> list[str]:
    pad = "\t" * indent
    if isinstance(value, dict):
        if not value:
            return [f"{pad}<dict/>"]
        lines = [f"{pad}<dict>"]
        items = sorted(value.items()) if sort_keys else list(value.items())
        for key, val in items:
            if not isinstance(key, str):
                raise PlistError(f"dictionary key {key!r} is not a string")
            lines.append(f"{pad}\t<key>{escape(key)}</key>")
            lines += _xml_lines(val, indent + 1, sort_keys)
        lines.append(f"{pad}</dict>")
        return lines
    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)
        if isinstance(value, (set, frozenset)):
            items.sort(key=lambda v: (type(v).__name__, repr(v)))
        if not items:
            return [f"{pad}<array/>"]
        lines = [f"{pad}<array>"]
        for item in items:
            lines += _xml_lines(item, indent + 1, sort_keys)
        lines.append(f"{pad}</array>")
        return lines
    if isinstance(value, UID):
        return _xml_lines({"CF$UID": value.value}, indent, sort_keys)
    if value is True:
        return [f"{pad}<true/>"]
    if value is False:
        return [f"{pad}<false/>"]
    if isinstance(value, int):
        return [f"{pad}<integer>{value}</integer>"]
    if isinstance(value, float):
        if math.isnan(value):
            text = "nan"
        elif math.isinf(value):
            text = "+infinity" if value > 0 else "-infinity"
        else:
            text = repr(value)
        return [f"{pad}<real>{text}</real>"]
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        stamp = value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return [f"{pad}<date>{stamp}</date>"]
    if isinstance(value, (bytes, bytearray)):
        encoded = base64.b64encode(bytes(value)).decode()
        wrapped = [encoded[i:i + 52] for i in range(0, len(encoded), 52)] or [""]
        lines = [f"{pad}<data>"]
        lines += [f"{pad}\t{chunk}" for chunk in wrapped]
        lines.append(f"{pad}</data>")
        return lines
    if isinstance(value, str):
        return [f"{pad}<string>{escape(value)}</string>"]
    raise PlistError(f"cannot encode {type(value).__name__} in an XML plist")


def dumps_xml(value, *, sort_keys: bool = True) -> bytes:
    lines = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
             '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
             '<plist version="1.0">']
    lines += _xml_lines(value, 0, sort_keys)
    lines.append("</plist>")
    return ("\n".join(lines) + "\n").encode("utf-8")


# --------------------------------------------------------------------------
# Unified entry points, audit, JSON projection
# --------------------------------------------------------------------------

def detect_format(data: bytes) -> str:
    if data[:6] == b"bplist":
        return "binary"
    if data.lstrip()[:1] == b"<":
        return "xml"
    raise PlistError("unrecognised plist: neither bplist magic nor XML", 0)


def loads(data: bytes):
    return loads_binary(data) if detect_format(data) == "binary" else loads_xml(data)


@dataclass
class Issue:
    code: str
    message: str
    offset: int | None = None


def audit(data: bytes) -> list[Issue]:
    """Structural audit. Errors make the file unreadable; warnings (unused
    objects, duplicate keys, non-minimal integers) flag sloppy writers."""
    issues: list[Issue] = []
    try:
        fmt = detect_format(data)
    except PlistError as exc:
        return [Issue("format", str(exc), exc.offset)]
    if fmt == "xml":
        try:
            loads_xml(data)
        except PlistError as exc:
            issues.append(Issue("xml", str(exc), exc.offset))
        return issues

    try:
        reader = _BinaryReader(data)
        value = reader.read(reader.info.top_object, 0, frozenset())
    except PlistError as exc:
        return [Issue("structure", str(exc), exc.offset)]

    unused = sorted(set(range(reader.info.num_objects)) - reader.visited)
    if unused:
        issues.append(Issue("unused-objects",
                            f"{len(unused)} object(s) unreachable from the top object: "
                            f"{unused[:10]}{'...' if len(unused) > 10 else ''}"))
    issues += _audit_objects(reader)
    _ = value
    return issues


def _audit_objects(reader: _BinaryReader) -> list[Issue]:
    issues = []
    for index, pos in enumerate(reader.info.offsets):
        marker = reader.data[pos]
        kind, info = marker >> 4, marker & 0xF
        if kind == 0x1 and info > 0:
            size = 1 << info
            raw = reader.data[pos + 1:pos + 1 + size]
            if len(raw) == size:
                val = int.from_bytes(raw, "big", signed=True)
                if len(_int_bytes(val)) < size and not (val < 0 and size == 8):
                    issues.append(Issue(
                        "non-minimal-int",
                        f"object {index}: integer {val} stored in {size} bytes", pos))
        if kind == 0xD:
            try:
                count, refs_pos = reader._count(pos + 1, info)
                key_refs = reader._refs(refs_pos, count)
            except PlistError:
                continue
            keys = []
            for kr in key_refs:
                try:
                    keys.append(reader.read(kr, 0, frozenset()))
                except PlistError:
                    pass
            dupes = sorted({k for k in keys if keys.count(k) > 1})
            if dupes:
                issues.append(Issue("duplicate-keys",
                                    f"object {index}: duplicate dictionary keys {dupes}", pos))
    return issues


def to_jsonable(value):
    if isinstance(value, dict):
        return {k: to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_jsonable(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return [to_jsonable(v) for v in sorted(value, key=repr)]
    if isinstance(value, (bytes, bytearray)):
        return {"$data": base64.b64encode(bytes(value)).decode()}
    if isinstance(value, UID):
        return {"$uid": value.value}
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    return value


def get_path(value, path: str):
    """Resolve 'a.b.0.c' against nested dicts/lists."""
    current = value
    for part in path.split(".") if path else []:
        if isinstance(current, dict):
            if part not in current:
                raise PlistError(f"key {part!r} not found (have: {sorted(current)})")
            current = current[part]
        elif isinstance(current, (list, tuple)):
            try:
                current = current[int(part)]
            except (ValueError, IndexError):
                raise PlistError(f"index {part!r} invalid for array of {len(current)}") from None
        else:
            raise PlistError(f"cannot descend into {type(current).__name__} at {part!r}")
    return current


def type_summary(value, counts: dict | None = None) -> dict:
    counts = {} if counts is None else counts
    name = {dict: "dict", list: "array", set: "set", str: "string", bool: "bool",
            int: "integer", float: "real", bytes: "data", datetime: "date",
            UID: "uid", type(None): "null"}.get(type(value), type(value).__name__)
    counts[name] = counts.get(name, 0) + 1
    if isinstance(value, dict):
        for v in value.values():
            type_summary(v, counts)
    elif isinstance(value, (list, set, frozenset)):
        for v in value:
            type_summary(v, counts)
    return counts
