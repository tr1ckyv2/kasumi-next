"""Parse only allowlisted notes from a bounded AArch64 ELF64 module."""
import struct

MAX_SECTIONS = 4096
MAX_NAME_TABLE = 128 * 1024
MAX_MODINFO = 64 * 1024
FIELDS = {b"name", b"version", b"vermagic", b"license"}


def read_modinfo(blob):
    """Return (state, fields); this does not interpret or execute module code."""
    if len(blob) < 64 or blob[:7] != b"\x7fELF\x02\x01\x01":
        return "malformed", {}
    kind, machine = struct.unpack_from("<HH", blob, 16)
    if (kind, machine) != (1, 183):
        return "unsupported", {}
    table, = struct.unpack_from("<Q", blob, 40)
    stride, count, names_index = struct.unpack_from("<HHH", blob, 58)
    if not count and not table:
        return "missing", {}
    if not count or names_index == 0xffff:
        return "unsupported", {}  # extended indexing is not interpreted
    if (stride != 64 or count > MAX_SECTIONS or not 0 < names_index < count
            or table < 64 or table + stride * count > len(blob)):
        return "malformed", {}

    def section(index):
        offset = table + index * stride
        name, section_type = struct.unpack_from("<II", blob, offset)
        start, length = struct.unpack_from("<QQ", blob, offset + 24)
        return name, section_type, start, length

    _, names_type, names_start, names_len = section(names_index)
    if (names_type != 3 or names_len > MAX_NAME_TABLE
            or names_start + names_len > len(blob)):
        return "malformed", {}
    names = blob[names_start:names_start + names_len]
    value = None
    for i in range(1, count):
        name, stype, start, length = section(i)
        if name >= len(names):
            return "malformed", {}
        if not names.startswith(b".modinfo\0", name):
            continue
        if value is not None or stype != 1 or length > MAX_MODINFO or start + length > len(blob):
            return "malformed", {}
        value = bytes(blob[start:start + length])
    if value is None or not value:
        return "missing", {}
    if not value.endswith(b"\0"):
        return "malformed", {}
    fields = {}
    for entry in value.split(b"\0"):
        key, _, data = entry.partition(b"=")
        if key not in FIELDS:
            continue
        label = key.decode("ascii")
        if label in fields or not 0 < len(data) <= 240 or any(not 32 <= v <= 126 for v in data):
            return "malformed", {}
        fields[label] = data.decode("ascii").strip()
    return ("observed" if fields else "missing"), fields
