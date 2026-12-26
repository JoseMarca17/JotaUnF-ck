import base64
import gzip

from juf.core import classic, encodings, magic, xor


def test_magic_b64_gzip_chain():
    original = b"TH{esta_cadena_estaba_en_b64_y_gzip}"
    packed = base64.b64encode(gzip.compress(original))

    best = magic.solve(packed, max_depth=4)[0]
    assert best.data == original
    assert best.path == ("b64", "gzip")


def test_magic_hex_xor_chain():
    original = b"the secret flag is TH{hex_mas_xor_resuelto}"
    packed = xor.xor_repeat(original, bytes([0x37])).hex().encode()

    best = magic.solve(packed, max_depth=4, crib=b"TH{")[0]
    assert best.data == original
    assert best.path == ("hex", "xor(0x37)")


def test_magic_reversed_b64():
    original = b"TH{reversed_base64_ok}"
    packed = encodings.encode_reverse(base64.b64encode(original))

    best = magic.solve(packed, max_depth=4, crib=b"TH{")[0]
    assert best.data == original
    assert "reverse" in best.path
    assert "b64" in best.path


def test_magic_rot13():
    original = b"the secret flag is TH{rot13_resuelto}"
    packed = classic.rot13(original)

    best = magic.solve(packed, max_depth=3, crib=b"TH{")[0]
    assert best.data == original
    assert "rot13" in best.path
