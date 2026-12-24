from juf.core.scoring import score_plaintext


def test_flag_beats_everything():
    flag = b"TH{http_viaja_en_texto_plano_80}"
    b64 = b"VEh7aHR0cF92aWFqYV9lbl90ZXh0b19wbGFub184MH0="
    assert score_plaintext(flag) > score_plaintext(b64)


def test_plaintext_beats_hex_and_b64():
    plain = b"esta es una nota reservada para el taller de hoy"
    as_hex = plain.hex().encode()
    assert score_plaintext(plain) > score_plaintext(as_hex)


def test_plaintext_beats_binary_garbage():
    plain = b"secret message inside the config file"
    garbage = bytes([0xFF, 0x00, 0x89, 0x1B, 0xFE, 0x02] * 6)
    assert score_plaintext(plain) > score_plaintext(garbage)
