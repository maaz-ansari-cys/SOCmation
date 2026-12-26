"""CSV reader: exact raw text capture, encodings, compression and parse errors."""

from __future__ import annotations

import pytest

from socmation.ingestion.csv_source import CsvFileError, CsvReader, inspect_csv_file, strip_terminator
from tests.dbsupport import content_sha256, write_text


def _records(path):
    with CsvReader(path) as reader:
        return reader.header, reader.header_text, list(reader.records()), reader.content_sha256()


@pytest.mark.parametrize("terminator", ["\r\n", "\n", "\r"])
def test_raw_text_is_exact_for_each_line_ending(tmp_path, terminator):
    lines = ['a,b,c', '1,"two, quoted",3', 'x,"say ""hi""",z']
    text = terminator.join(lines) + terminator
    header, header_text, records, digest = _records(write_text(tmp_path / "f.csv", text))
    assert header == ["a", "b", "c"] and header_text == "a,b,c"
    assert [r.raw_text for r in records] == lines[1:]
    assert records[0].values == ["1", "two, quoted", "3"]
    assert records[1].values == ["x", 'say "hi"', "z"]
    assert digest == content_sha256(text)


def test_multiline_quoted_record_keeps_all_physical_lines(tmp_path):
    text = 'a,b\r\n1,"line one\r\nline two"\r\n2,end\r\n'
    _, _, records, _ = _records(write_text(tmp_path / "f.csv", text))
    assert [r.raw_text for r in records] == ['1,"line one\r\nline two"', "2,end"]
    assert records[0].values == ["1", "line one\r\nline two"]
    assert [r.number for r in records] == [1, 2]


def test_last_row_without_terminator(tmp_path):
    _, _, records, _ = _records(write_text(tmp_path / "f.csv", "a,b\n1,2\n3,4"))
    assert [r.raw_text for r in records] == ["1,2", "3,4"]


def test_bom_is_removed_from_header_but_hashed(tmp_path):
    path = write_text(tmp_path / "f.csv", "a,b\n1,2\n", bom=True)
    header, header_text, _, digest = _records(path)
    assert header == ["a", "b"] and header_text == "a,b"
    assert inspect_csv_file(path).sha256 == digest == content_sha256("a,b\n1,2\n", bom=True)


def test_gzip_file_is_read_and_hashed_by_content(tmp_path):
    text = "a,b\n1,2\n"
    plain = inspect_csv_file(write_text(tmp_path / "f.csv", text))
    packed = inspect_csv_file(write_text(tmp_path / "f.csv.gz", text, gz=True))
    assert packed.compressed and not plain.compressed
    assert packed.sha256 == plain.sha256 == content_sha256(text)
    assert packed.source_index == f"csv:{plain.sha256}"
    _, _, records, _ = _records(tmp_path / "f.csv.gz")
    assert [r.raw_text for r in records] == ["1,2"]


def test_unicode_content_is_preserved(tmp_path):
    text = "a,b\nKöln,\u65e5\u672c\U0001F600\n"
    _, _, records, _ = _records(write_text(tmp_path / "f.csv", text))
    assert records[0].raw_text == "Köln,\u65e5\u672c\U0001F600"


def test_invalid_utf8_is_refused(tmp_path):
    path = tmp_path / "latin1.csv"
    path.write_bytes("a,b\nK\u00f6ln,1\n".encode("latin-1"))
    with pytest.raises(CsvFileError, match="UTF-8"):
        inspect_csv_file(path)


def test_missing_file_and_corrupt_gzip_are_refused(tmp_path):
    with pytest.raises(CsvFileError, match="cannot read"):
        inspect_csv_file(tmp_path / "absent.csv")
    corrupt = tmp_path / "bad.csv.gz"
    corrupt.write_bytes(b"\x1f\x8b" + b"\x00" * 30)
    with pytest.raises(CsvFileError):
        inspect_csv_file(corrupt)


@pytest.mark.parametrize(
    "text, message",
    [("", "empty"), ("\n1,2\n", "header row is empty"), ("a,b,a\n1,2,3\n", "duplicate")],
)
def test_bad_headers_are_refused(tmp_path, text, message):
    with pytest.raises(CsvFileError, match=message):
        with CsvReader(write_text(tmp_path / "f.csv", text)):
            pass


def test_parse_error_is_reported_and_reading_continues(tmp_path):
    text = 'a,b\n1,"bad"x\n2,3\n'
    _, _, records, _ = _records(write_text(tmp_path / "f.csv", text))
    assert records[0].values is None and "CSV parse error" in records[0].error
    assert records[0].raw_text == '1,"bad"x'
    assert records[1].values == ["2", "3"] and records[1].number == 2


def test_blank_and_short_rows_are_returned_not_dropped(tmp_path):
    _, _, records, _ = _records(write_text(tmp_path / "f.csv", "a,b\n\n1\n1,2,3\n"))
    assert [(r.number, r.raw_text, r.values) for r in records] == [(1, "", []), (2, "1", ["1"]), (3, "1,2,3", ["1", "2", "3"])]


@pytest.mark.parametrize("text, expected", [("a\r\n", "a"), ("a\n", "a"), ("a\r", "a"), ("a", "a"), ("a\n\n", "a\n"), ("", "")])
def test_strip_terminator_removes_exactly_one(text, expected):
    assert strip_terminator(text) == expected
