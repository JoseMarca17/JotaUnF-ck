import base64
import gzip

from juf.core import magic, xor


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
