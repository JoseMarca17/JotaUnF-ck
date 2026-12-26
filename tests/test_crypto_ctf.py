from typer.testing import CliRunner

from juf.cli import app
from juf.core import crypto_utils, ecdsa_ctf, recipes, rsa_ctf

runner = CliRunner()


# ---------------------------------------------------------------------------
# RSA tests
# ---------------------------------------------------------------------------

def test_rsa_small_e_attack():
    msg = b"TH{small_e}"
    m = rsa_ctf.bytes_to_long(msg)
    e = 3
    p = 10000000000000000000000000000000000000000000000000151
    q = 10000000000000000000000000000000000000000000000000183
    n = p * q
    c = pow(m, e, n)
    assert m ** e < n

    res = rsa_ctf.solve_rsa(n, e, c)
    assert res is not None
    assert res.method == "small_e"
    assert res.plaintext == msg


def test_rsa_fermat_attack():
    p = 1000003
    q = 1000033
    n = p * q
    e = 65537
    msg = b"hi"
    c = pow(rsa_ctf.bytes_to_long(msg), e, n)

    factors = rsa_ctf.attack_fermat(n)
    assert factors == (p, q)
    d, m = rsa_ctf.decrypt_with_pq(c, e, p, q)
    assert d > 0
    assert rsa_ctf.long_to_bytes(m) == msg


def test_rsa_pollard_p1():
    # Usar un numero compuesto donde un factor tiene p-1 muy suave (317 - 1 = 4 * 79)
    p = 2 * 3 * 5 * 7 * 11 * 13 * 17 * 19 * 23 + 1
    q = 1000000007
    n = p * q

    factors = rsa_ctf.attack_pollard_p1(n, bound=100)
    assert factors is not None
    f1, f2 = factors
    assert 1 < f1 < n and 1 < f2 < n
    assert f1 * f2 == n


def test_rsa_wiener_attack():
    # Ejemplo clasico donde d es muy pequeno
    p = 37975227936943673922808872755445627854565536638199
    q = 40094690950920881030683735292761468389214899724061
    n = p * q
    phi = (p - 1) * (q - 1)
    d = 5
    # Buscar un d pequeno coprimo con phi
    while True:
        try:
            e = pow(d, -1, phi)
            break
        except ValueError:
            d += 2

    found = rsa_ctf.attack_wiener(e, n)
    assert found is not None
    fp, fq, fd = found
    assert {fp, fq} == {p, q}
    assert fd == d


def test_rsa_common_modulus_and_hastad():
    msg = b"ctf"
    m = rsa_ctf.bytes_to_long(msg)
    p, q = 1000003, 1000033
    n = p * q
    e1, e2 = 17, 65537
    c1, c2 = pow(m, e1, n), pow(m, e2, n)

    recovered = rsa_ctf.attack_common_modulus(n, e1, c1, e2, c2)
    assert rsa_ctf.long_to_bytes(recovered) == msg

    # Hastad broadcast attack con e=3
    moduli = [1000003 * 1000033, 1000037 * 1000039, 1000081 * 1000099]
    pairs = [(ni, pow(m, 3, ni)) for ni in moduli]
    hastad_m = rsa_ctf.attack_hastad(pairs, e=3)
    assert rsa_ctf.long_to_bytes(hastad_m) == msg


# ---------------------------------------------------------------------------
# ECDSA tests
# ---------------------------------------------------------------------------

def test_ecdsa_sign_verify_and_nonce_reuse():
    curve_name = "secp256k1"
    curve = ecdsa_ctf.get_curve(curve_name)
    privkey = 0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
    pubkey = ecdsa_ctf.pubkey_from_privkey(curve_name, privkey)

    k = 0xCAFEBABE12345678
    z1 = 0x1111222233334444
    z2 = 0x5555666677778888

    r1, s1 = ecdsa_ctf.sign(curve_name, privkey, z1, k)
    r2, s2 = ecdsa_ctf.sign(curve_name, privkey, z2, k)
    assert r1 == r2
    assert ecdsa_ctf.verify_signature(curve_name, pubkey, z1, r1, s1)
    assert ecdsa_ctf.verify_signature(curve_name, pubkey, z2, r2, s2)

    rec_k, rec_d = ecdsa_ctf.recover_nonce_and_privkey(curve.n, z1, r1, s1, z2, s2)
    assert rec_k == k
    assert rec_d == privkey

    rec_d2 = ecdsa_ctf.recover_privkey_from_nonce(curve.n, z1, r1, s1, k)
    assert rec_d2 == privkey


# ---------------------------------------------------------------------------
# RC4 & bytes <-> long tests
# ---------------------------------------------------------------------------

def test_rc4_known_vector_and_roundtrip():
    # Vector oficial RC4: Key="Key", Plaintext="Plaintext" -> BBF316E8D940AF0AD3
    assert crypto_utils.rc4(b"Plaintext", b"Key").hex().upper() == "BBF316E8D940AF0AD3"

    msg = b"TH{rc4_symmetric_ok}"
    enc = crypto_utils.rc4(msg, b"supersecret")
    assert crypto_utils.rc4(enc, b"supersecret") == msg


def test_long_bytes_recipe_roundtrip():
    enc, _ = recipes.execute_recipe(b"TH{rc4_pipe}", "rc4:enc:k=juf | hex:enc")
    dec, _ = recipes.execute_recipe(enc, "hex:dec | rc4:dec:k=juf")
    assert dec == b"TH{rc4_pipe}"

    as_int = crypto_utils.bytes_to_long_str(b"Hola")
    assert crypto_utils.long_str_to_bytes(as_int) == b"Hola"
    assert crypto_utils.long_str_to_bytes(b"0x486f6c61") == b"Hola"


# ---------------------------------------------------------------------------
# CLI tests for rsa & ecdsa
# ---------------------------------------------------------------------------

def test_cli_rsa_and_ecdsa():
    m = rsa_ctf.bytes_to_long(b"ok")
    p, q = 1000003, 1000033
    n = p * q
    e = 65537
    c = pow(m, e, n)

    res_rsa = runner.invoke(app, ["rsa", "solve", "--n", str(n), "--e", str(e), "--c", str(c)])
    assert res_rsa.exit_code == 0
    assert "ok" in res_rsa.stdout

    res_cm = runner.invoke(
        app,
        [
            "rsa", "common-mod",
            "--n", str(n),
            "--e1", "17", "--c1", str(pow(m, 17, n)),
            "--e2", "65537", "--c2", str(pow(m, 65537, n)),
        ],
    )
    assert res_cm.exit_code == 0
    assert "ok" in res_cm.stdout

    curve = ecdsa_ctf.get_curve("secp256k1")
    priv = 0xDEADBEEF1234
    k = 0x99999
    z1, z2 = 12345, 67890
    r1, s1 = ecdsa_ctf.sign("secp256k1", priv, z1, k)
    r2, s2 = ecdsa_ctf.sign("secp256k1", priv, z2, k)

    res_ec = runner.invoke(
        app,
        [
            "ecdsa", "nonce-reuse",
            "--n", hex(curve.n),
            "--r", hex(r1),
            "--z1", str(z1), "--s1", hex(s1),
            "--z2", str(z2), "--s2", hex(s2),
        ],
    )
    assert res_ec.exit_code == 0
    assert hex(priv) in res_ec.stdout
