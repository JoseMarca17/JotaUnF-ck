import base64
import bz2
import gzip
import json
import lzma

from juf.core import compression, encodings


def test_b64_auto_padding_and_whitespace():
    raw = b"aGVsbG8g\nd29ybGQ"
    assert encodings.decode_b64(raw) == b"hello world"


def test_b64url_roundtrip():
    msg = b"flag{url_safe_token+?/=}"
    enc = encodings.encode_b64url(msg)
    assert b"+" not in enc and b"/" not in enc and b"=" not in enc
    assert encodings.decode_b64url(enc) == msg


def test_b32_auto_padding():
    assert encodings.decode_b32(b"NBSWY3DP") == b"hello"


def test_b58_roundtrip_with_leading_zeros():
    msg = b"\x00\x00TH{base58_ok}"
    enc = encodings.encode_b58(msg)
    assert encodings.decode_b58(enc) == msg


def test_hex_with_spaces_and_prefix():
    assert encodings.decode_hex(b"48 65 6c 6c 6f") == b"Hello"
    assert encodings.decode_hex(b"0x48656c6c6f") == b"Hello"
    assert encodings.encode_hex(b"Hi", separator=" ") == b"48 69"


def test_binary_roundtrip():
    assert encodings.decode_binary(b"01001000 01101001") == b"Hi"
    assert encodings.encode_binary(b"Hi") == b"01001000 01101001"


def test_decimal_ascii_roundtrip():
    msg = b"Hola CTF"
    enc = encodings.encode_decimal(msg)
    assert enc == b"72 111 108 97 32 67 84 70"
    assert encodings.decode_decimal(enc) == msg


def test_octal_roundtrip():
    msg = b"Hola"
    enc = encodings.encode_octal(msg)
    assert encodings.decode_octal(enc) == msg


def test_url_and_html_roundtrip():
    raw_url = b"TH{a b&c=1}"
    assert encodings.decode_url(encodings.encode_url(raw_url)) == raw_url

    raw_html = b'<script>"alert(1)"</script>'
    assert encodings.decode_html(encodings.encode_html(raw_html)) == raw_html


def test_morse_roundtrip():
    enc = encodings.encode_morse(b"HELLO CTF")
    assert encodings.decode_morse(enc) == b"HELLO CTF"


def test_reverse_roundtrip():
    assert encodings.encode_reverse(b"abc123") == b"321cba"
    assert encodings.decode_reverse(b"321cba") == b"abc123"


def test_jwt_inspect():
    header = encodings.encode_b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = encodings.encode_b64url(json.dumps({"user": "jota", "role": "admin"}).encode())
    token = header + b"." + payload + b".fakesig"

    assert encodings.looks_like_jwt(token)
    parsed = json.loads(encodings.decode_jwt(token).decode())
    assert parsed["header"]["alg"] == "HS256"
    assert parsed["payload"]["role"] == "admin"


def test_compression_roundtrips():
    original = b"TH{todos_los_compresores_funcionan}"
    assert compression.decode_gzip(compression.encode_gzip(original)) == original
    assert compression.decode_zlib(compression.encode_zlib(original)) == original
    assert compression.decode_bz2(compression.encode_bz2(original)) == original
    assert compression.decode_lzma(compression.encode_lzma(original)) == original


def test_b64_to_gzip_chain():
    original = b"TH{ejemplo_de_cadena_b64_gzip}"
    packed = base64.b64encode(gzip.compress(original))
    step1 = encodings.decode_b64(packed)
    assert compression.is_gzip(step1)
    assert compression.decode_gzip(step1) == original
