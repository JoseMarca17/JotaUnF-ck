from juf.core import classic


def test_rot13_and_rot47_roundtrip():
    msg = b"TH{Rot_13_and_47!}"
    assert classic.rot13(classic.rot13(msg)) == msg
    assert classic.rot47(classic.rot47(msg)) == msg


def test_atbash_roundtrip():
    msg = b"Hello World"
    assert classic.atbash(classic.atbash(msg)) == msg


def test_caesar_roundtrip_and_brute():
    msg = b"the secret flag is TH{caesar_easy}"
    enc = classic.caesar_encode(msg, 7)
    assert classic.caesar_decode(enc, 7) == msg

    best = classic.caesar_brute(enc, top=3, crib=b"TH{")[0]
    assert best.label == "shift=7"
    assert best.data == msg


def test_vigenere_roundtrip_and_crack():
    msg = (
        b"the quick brown fox jumps over the lazy dog and hides the secret flag "
        b"inside this longer message so that index of coincidence works cleanly every time"
    )
    enc = classic.vigenere_encode(msg, "key")
    assert classic.vigenere_decode(enc, "key") == msg

    found_key, plaintext = classic.vigenere_crack(enc, max_key_len=6)
    assert found_key == "key"
    assert plaintext == msg


def test_railfence_roundtrip_and_brute():
    msg = b"the secret message hidden inside railfence"
    enc = classic.railfence_encode(msg, 4)
    assert classic.railfence_decode(enc, 4) == msg

    best = classic.railfence_brute(enc, max_rails=6, top=3)[0]
    assert best.data == msg


def test_affine_roundtrip():
    msg = b"Affine Cipher Test 123"
    enc = classic.affine_encode(msg, 5, 8)
    assert classic.affine_decode(enc, 5, 8) == msg


def test_bacon_roundtrip():
    enc = classic.bacon_encode(b"HELLO")
    assert classic.bacon_decode(enc) == b"HELLO"

