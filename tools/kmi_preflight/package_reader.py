"""Bounded, read-only ZIP access shared by the offline package tools."""
from contextlib import contextmanager
import io
import os
import stat
import struct
from zipfile import BadZipFile, ZipFile

MAX_PACKAGE_BYTES = 256 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 2048
MAX_TOTAL_MEMBER_BYTES = 96 * 1024 * 1024
MAX_CENTRAL_DIRECTORY_BYTES = 1024 * 1024


class PackageBudgetError(ValueError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


@contextmanager
def package_stream(source):
    if isinstance(source, (str, bytes, os.PathLike)):
        fd = os.open(source, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            yield from regular_stream(stream)
    else:
        yield from regular_stream(source)


def regular_stream(stream):
    # Byte fixtures use BytesIO; the CLI always uses a regular file.
    if isinstance(stream, io.BytesIO):
        length = stream.getbuffer().nbytes
    else:
        identity = os.fstat(stream.fileno())
        if not stat.S_ISREG(identity.st_mode):
            raise PackageBudgetError("not_regular")
        length = identity.st_size
    if length > MAX_PACKAGE_BYTES:
        raise PackageBudgetError("archive_bytes")
    yield stream


def check_directory_budget(stream):
    """Reject an oversized ZIP index before ZipFile allocates its entry table."""
    size = stream.seek(0, os.SEEK_END)
    offset = max(size - (65535 + 22), 0)
    stream.seek(offset)
    tail = stream.read(size - offset)
    if len(tail) != size - offset:
        raise BadZipFile("ZIP size changed during index check")
    marker = b"PK\x05\x06"
    index = len(tail) - 22
    if index < 0 or tail[index:index + 4] != marker or tail[-2:] != b"\0\0":
        index = tail.rfind(marker)
    if index < 0 or len(tail) < index + 22:
        raise BadZipFile("missing ZIP end record")
    disk, first_disk, disk_entries, entries, size, start, comment = struct.unpack_from(
        "<4H2IH", tail, index + 4)
    if index + 22 + comment != len(tail):
        raise BadZipFile("invalid ZIP end record")
    if disk or first_disk or disk_entries != entries:
        raise BadZipFile("multi-part ZIP is unsupported")
    # ZIP64 changes which index ZipFile will read. Release-sized packages
    # should use conventional ZIP; refuse the extended index rather than
    # trusting the 32-bit placeholders.
    absolute_index = offset + index
    if absolute_index >= 20:
        stream.seek(absolute_index - 20)
        if stream.read(4) == b"PK\x06\x07":
            raise PackageBudgetError("zip64_index")
    if entries > MAX_ARCHIVE_MEMBERS:
        raise PackageBudgetError("archive_members")
    if size > MAX_CENTRAL_DIRECTORY_BYTES:
        raise PackageBudgetError("archive_index_bytes")
    if size > absolute_index or start > absolute_index - size:
        raise BadZipFile("invalid ZIP index offset")


@contextmanager
def open_package(source, member_names, max_member_bytes):
    with package_stream(source) as stream:
        check_directory_budget(stream)
        with ZipFile(stream) as archive:
            members = archive.infolist()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise PackageBudgetError("archive_members")
            names = set(member_names)
            entries = {name: [] for name in names}
            for info in members:
                if info.filename in names:
                    entries[info.filename].append(info)
            # Only uniquely resolved, individually eligible members are streamed.
            work = sum(rows[0].file_size for rows in entries.values()
                       if len(rows) == 1 and rows[0].file_size <= max_member_bytes)
            if work > MAX_TOTAL_MEMBER_BYTES:
                raise PackageBudgetError("selected_member_bytes")
            yield archive, entries
