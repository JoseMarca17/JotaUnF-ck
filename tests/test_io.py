from pathlib import Path
import zlib

import pytest

from juf.core import compression
from juf.utils.io import read_input, write_output


def test_read_input_from_file(tmp_path: Path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"TH{io_ok}")
    assert read_input(filepath=sample) == b"TH{io_ok}"


def test_read_input_missing_file_raises(tmp_path: Path):
    missing = tmp_path / "no_existe.txt"
    with pytest.raises(FileNotFoundError):
        read_input(filepath=missing)


def test_read_input_from_data():
    assert read_input(data="hola") == b"hola"


def test_write_output_to_file(tmp_path: Path):
    target = tmp_path / "out.bin"
    write_output(b"\x00\x01\x02", target)
    assert target.read_bytes() == b"\x00\x01\x02"


def test_write_output_to_stdout_flushes(capsys):
    write_output(b"salida_ok")
    captured = capsys.readouterr()
    assert captured.out == "salida_ok"


def test_decode_zlib_rejects_invalid_header():
    with pytest.raises(ValueError, match="zlib"):
        compression.decode_zlib(b"not-zlib-data")


def test_decode_zlib_roundtrip():
    original = b"TH{zlib_valid_payload}"
    packed = zlib.compress(original)
    assert compression.is_zlib(packed)
    assert compression.decode_zlib(packed) == original

