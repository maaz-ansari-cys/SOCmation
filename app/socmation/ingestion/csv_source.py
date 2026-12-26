"""CSV reading with exact raw-row capture (Requirements 4.1, 4.3).

* Accepts ``.csv`` and gzip-compressed CSV (detected by the gzip magic bytes).
* Text must be UTF-8; a leading byte-order mark is removed from the header.
* ``inspect_csv_file`` reads the whole (decompressed) file once to compute its
  SHA-256 and to validate UTF-8 before any row is ingested.
* ``CsvReader`` yields each record together with the exact text it was parsed
  from (all physical lines of a quoted multi-line record, without the final line
  terminator). The file is hashed again while reading so a change during
  ingestion can be detected.
* Records are numbered 1, 2, ... after the header. That number is the record's
  ``source_doc_id`` (decision D3).
"""

from __future__ import annotations

import codecs
import csv
import gzip
import hashlib
import io
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

_GZIP_MAGIC = b"\x1f\x8b"
_CHUNK = 1 << 20


class CsvFileError(Exception):
    """The file cannot be used as a CSV source (unreadable, not UTF-8, empty, bad header)."""


@dataclass(frozen=True)
class CsvFileInfo:
    path: Path
    name: str
    sha256: str
    content_bytes: int
    compressed: bool

    @property
    def source_index(self) -> str:
        return f"csv:{self.sha256}"


@dataclass(frozen=True)
class CsvRecord:
    """One record after the header.

    ``values`` is None when the record could not be parsed; ``error`` then says why.
    """

    number: int
    raw_text: str
    values: list[str] | None
    error: str | None = None


def _is_gzip(path: Path) -> bool:
    with open(path, "rb") as handle:
        return handle.read(2) == _GZIP_MAGIC


def _open_content(path: Path) -> BinaryIO:
    return gzip.open(path, "rb") if _is_gzip(path) else open(path, "rb")


def inspect_csv_file(path: str | Path) -> CsvFileInfo:
    """Hash the decompressed content and validate that it is UTF-8."""
    path = Path(path)
    digest = hashlib.sha256()
    decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
    size = 0
    try:
        compressed = _is_gzip(path)
        with _open_content(path) as handle:
            while chunk := handle.read(_CHUNK):
                digest.update(chunk)
                try:
                    decoder.decode(chunk)
                except UnicodeDecodeError as exc:
                    raise CsvFileError(f"file is not valid UTF-8 near byte {size + exc.start}") from None
                size += len(chunk)
            try:
                decoder.decode(b"", final=True)
            except UnicodeDecodeError:
                raise CsvFileError("file ends with an incomplete UTF-8 sequence") from None
    except OSError as exc:  # includes gzip.BadGzipFile
        raise CsvFileError(f"cannot read file: {exc}") from None
    except EOFError:
        raise CsvFileError("compressed file is truncated") from None
    except zlib.error as exc:
        raise CsvFileError(f"compressed file is corrupt: {exc}") from None
    return CsvFileInfo(path=path, name=path.name, sha256=digest.hexdigest(), content_bytes=size, compressed=compressed)


class _HashingReader(io.RawIOBase):
    def __init__(self, inner: BinaryIO) -> None:
        self._inner = inner
        self.digest = hashlib.sha256()

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        data = self._inner.read(len(buffer))
        self.digest.update(data)
        buffer[: len(data)] = data
        return len(data)

    def close(self) -> None:
        try:
            self._inner.close()
        finally:
            super().close()


class _LineRecorder:
    """Line iterator for csv.reader that remembers the lines consumed since the last take()."""

    def __init__(self, lines: Iterator[str]) -> None:
        self._lines = lines
        self._consumed: list[str] = []

    def __iter__(self) -> "_LineRecorder":
        return self

    def __next__(self) -> str:
        line = next(self._lines)
        self._consumed.append(line)
        return line

    def take(self) -> str:
        text = "".join(self._consumed)
        self._consumed.clear()
        return strip_terminator(text)


def strip_terminator(text: str) -> str:
    """Remove exactly one trailing line terminator (CRLF, LF or CR)."""
    if text.endswith("\r\n"):
        return text[:-2]
    if text.endswith(("\n", "\r")):
        return text[:-1]
    return text


class CsvReader:
    """Context manager that yields the header, then every record with its raw text."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.header: list[str] = []
        self.header_text: str = ""
        self._binary: _HashingReader | None = None
        self._text: io.TextIOWrapper | None = None
        self._recorder: _LineRecorder | None = None
        self._reader = None

    def __enter__(self) -> "CsvReader":
        self._binary = _HashingReader(_open_content(self.path))
        self._text = io.TextIOWrapper(io.BufferedReader(self._binary), encoding="utf-8-sig", newline="")
        self._recorder = _LineRecorder(iter(self._text))
        self._reader = csv.reader(self._recorder, strict=True)
        try:
            self._read_header()
        except BaseException:
            self._text.close()
            raise
        return self

    def _read_header(self) -> None:
        assert self._reader is not None and self._recorder is not None
        try:
            header = next(self._reader)
        except StopIteration:
            raise CsvFileError("file is empty; a header row is required") from None
        except csv.Error as exc:
            raise CsvFileError(f"header row cannot be parsed: {exc}") from None
        self.header_text = self._recorder.take()
        if not header or all(name == "" for name in header):
            raise CsvFileError("header row is empty")
        duplicates = sorted({name for name in header if header.count(name) > 1})
        if duplicates:
            raise CsvFileError(f"header has duplicate column names: {duplicates}")
        self.header = header

    def __exit__(self, *exc_info) -> None:
        if self._text is not None:
            self._text.close()

    def records(self) -> Iterator[CsvRecord]:
        assert self._reader is not None and self._recorder is not None
        number = 0
        while True:
            try:
                values = next(self._reader)
            except StopIteration:
                return
            except csv.Error as exc:
                number += 1
                yield CsvRecord(number, self._recorder.take(), None, f"CSV parse error: {exc}")
                continue
            number += 1
            yield CsvRecord(number, self._recorder.take(), values)

    def content_sha256(self) -> str:
        """SHA-256 of the content read so far; equals the file hash once all records are read."""
        assert self._binary is not None
        return self._binary.digest.hexdigest()
