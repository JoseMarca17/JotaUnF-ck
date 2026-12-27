"""Utilidades y ataques clasicos de ECDSA para CTFs (nonce reutilizado y nonce conocido)."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Curve:
    name: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int

    @property
    def generator(self) -> tuple[int, int]:
        return (self.gx, self.gy)


Point = tuple[int, int] | None  # None representa el punto al infinito

CURVES: dict[str, Curve] = {
    "secp256k1": Curve(
        name="secp256k1",
        p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        a=0,
        b=7,
        gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    ),
    "p256": Curve(
        name="p256",
        p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    ),
}


def get_curve(name: str) -> Curve:
    key = name.strip().lower().replace("-", "")
    if key == "secp256r1":
        key = "p256"
    if key not in CURVES:
        valid = ", ".join(sorted(CURVES))
        raise ValueError(f"Curva no soportada: {name}. Opciones: {valid}")
    return CURVES[key]


# ---------------------------------------------------------------------------
# Aritmetica basica de curvas elipticas (coordenadas afines)
# ---------------------------------------------------------------------------

def point_add(curve: Curve, P: Point, Q: Point) -> Point:
    if P is None:
        return Q
    if Q is None:
        return P

    x1, y1 = P
    x2, y2 = Q
    p = curve.p

    if x1 == x2 and (y1 + y2) % p == 0:
        return None

    if P == Q:
        if y1 == 0:
            return None
        slope = ((3 * x1 * x1 + curve.a) * pow(2 * y1, -1, p)) % p
    else:
        slope = ((y2 - y1) * pow(x2 - x1, -1, p)) % p

    x3 = (slope * slope - x1 - x2) % p
    y3 = (slope * (x1 - x3) - y1) % p
    return (x3, y3)


def point_mul(curve: Curve, k: int, P: Point | None = None) -> Point:
    """Multiplicacion escalar k * P usando double-and-add."""
    base = curve.generator if P is None else P
    k = k % curve.n
    result: Point = None
    addend: Point = base

    while k > 0:
        if k & 1:
            result = point_add(curve, result, addend)
        addend = point_add(curve, addend, addend)
        k >>= 1
    return result


def pubkey_from_privkey(curve_name: str, privkey: int) -> tuple[int, int]:
    curve = get_curve(curve_name)
    point = point_mul(curve, privkey)
    if point is None:
        raise ValueError("Clave privada invalida (punto al infinito)")
    return point


def sign(curve_name: str, privkey: int, z: int, k: int) -> tuple[int, int]:
    """Genera una firma ECDSA (r, s) dado el hash entero z y el nonce k."""
    curve = get_curve(curve_name)
    n = curve.n
    k_point = point_mul(curve, k)
    if k_point is None:
        raise ValueError("Nonce k invalido")
    r = k_point[0] % n
    if r == 0:
        raise ValueError("r resulto 0, elige otro k")
    s = (pow(k, -1, n) * (z + r * privkey)) % n
    if s == 0:
        raise ValueError("s resulto 0, elige otro k")
    return r, s


def verify_signature(curve_name: str, pubkey: tuple[int, int], z: int, r: int, s: int) -> bool:
    """Verifica una firma ECDSA (r, s) contra la llave publica."""
    curve = get_curve(curve_name)
    n = curve.n
    if not (1 <= r < n and 1 <= s < n):
        return False

    w = pow(s, -1, n)
    u1 = (z * w) % n
    u2 = (r * w) % n
    point = point_add(curve, point_mul(curve, u1), point_mul(curve, u2, pubkey))
    if point is None:
        return False
    return (point[0] % n) == r


# ---------------------------------------------------------------------------
# Ataques clasicos de ECDSA
# ---------------------------------------------------------------------------

def recover_privkey_from_nonce(n: int, z: int, r: int, s: int, k: int) -> int:
    """Recupera la clave privada d conociendo el nonce k de una firma."""
    if r % n == 0:
        raise ValueError("r no puede ser multiplo de n")
    return ((s * k - z) * pow(r, -1, n)) % n


def recover_nonce_and_privkey(n: int, z1: int, r: int, s1: int, z2: int, s2: int) -> tuple[int, int]:
    """
    Ataque de nonce reutilizado en ECDSA:
    Dos firmas distintas (z1, r, s1) y (z2, r, s2) con el mismo r filtran k y d.
    Devuelve (k, d).
    """
    diff_s = (s1 - s2) % n
    if diff_s == 0:
        raise ValueError("s1 - s2 es 0 (mod n); se necesitan dos firmas distintas")

    diff_z = (z1 - z2) % n
    k = (diff_z * pow(diff_s, -1, n)) % n
    d = recover_privkey_from_nonce(n, z1, r, s1, k)
    return k, d

