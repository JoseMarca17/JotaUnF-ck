import base64
import gzip
from juf.core import compression, encodings


def test_b64_auto_padding_and_whitespace():
    # "hello world" sin '=' y con salto de línea
    raw = b"aGVsbG8g\nd29ybGQ"
    assert encodings.decode_b64(raw) == b"hello world"


def test_b32_auto_padding():
    raw = b"NBSWY3DP"  # "hello"
    assert encodings.decode_b32(raw) == b"hello"


def test_hex_with_spaces():
    assert encodings.decode_hex(b"48 65 6c 6c 6f") == b"Hello"


def test_binary_decode():
    assert encodings.decode_binary(b"01001000 01101001") == b"Hi"


def test_b64_to_gzip_chain():
    original = b"TH{ejemplo_de_cadena_b64_gzip}"
    packed = base64.b64encode(gzip.compress(original))
    step1 = encodings.decode_b64(packed)
    assert compression.is_gzip(step1)
    assert compression.decode_gzip(step1) == original
