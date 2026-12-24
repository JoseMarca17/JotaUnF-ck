from juf.core import xor


def test_xor_repeat_roundtrip():
    msg = b"TH{nota_reservada_en_el_taller}"
    key = b"cabana-buenavista"
    enc = xor.xor_repeat(msg, key)
    assert enc != msg
    assert xor.xor_repeat(enc, key) == msg


def test_xor_brute_1byte_finds_key():
    msg = b"the secret flag is TH{xor_single_byte_ez}"
    enc = xor.xor_repeat(msg, bytes([0x42]))
    best = xor.xor_brute_1byte(enc, top=3)[0]
    assert best.key == 0x42
    assert best.data == msg


def test_xor_known_plaintext_png_header():
    png_header = b"\x89PNG\r\n\x1a\n"
    enc = xor.xor_repeat(png_header + b"contenido_fake", b"CARBONIT")
    recovered = xor.xor_magic_key(enc, "png")
    assert recovered == b"CARBONIT"
