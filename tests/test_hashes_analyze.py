from juf.core import analyze, hashes


def test_hashes_known_vectors():
    assert hashes.md5(b"hello") == b"5d41402abc4b2a76b9719d911017c592"
    assert hashes.sha1(b"hello") == b"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"
    assert hashes.sha256(b"hello") == b"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    assert hashes.crc32(b"hello") == b"3610a686"
    assert len(hashes.blake2b(b"hello")) == 128


def test_hmac_digest():
    mac = hashes.hmac_digest(b"hello", b"secret", algorithm="sha256")
    assert len(mac) == 64


def test_identify_hash():
    assert "MD5" in hashes.identify_hash("5d41402abc4b2a76b9719d911017c592")
    assert "SHA-1" in hashes.identify_hash("aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")
    assert "SHA-256" in hashes.identify_hash("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    assert "bcrypt" in hashes.identify_hash("$2b$12$" + "a" * 53)


def test_analyze_helpers():
    assert analyze.shannon_entropy(b"AAAAAA") == 0.0
    assert analyze.shannon_entropy(bytes(range(256))) == 8.0
    assert analyze.detect_file_magic(b"\x89PNG\r\n\x1a\nrest") == ("PNG image", ".png")
    assert "TH{found}" in analyze.extract_strings(b"\x00\x01TH{found}\x00\x02")
    dump = analyze.hexdump(b"Hello")
    assert "48 65 6c 6c 6f" in dump
    assert "|Hello|" in dump
    info = analyze.identify(b"72 111 108 97")
    assert "decimal (ASCII)" in info["encodings"]

