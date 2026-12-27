"""Utilidades y ataques clasicos de RSA para CTFs (100% Python stdlib)."""

from dataclasses import dataclass
import math


@dataclass(frozen=True)
class RsaResult:
    method: str
    m: int
    plaintext: bytes
    p: int | None = None
    q: int | None = None
    d: int | None = None


# ---------------------------------------------------------------------------
# Utilidades de conversion y aritmetica modular
# ---------------------------------------------------------------------------

def parse_int(value: str) -> int:
    """Parsea un entero en formato decimal o hexadecimal (con prefijo 0x)."""
    text = value.strip()
    return int(text, 16) if text.lower().startswith("0x") else int(text, 10)


def bytes_to_long(data: bytes) -> int:
    return int.from_bytes(data, byteorder="big")


def long_to_bytes(value: int) -> bytes:
    if value < 0:
        raise ValueError("No se puede convertir un entero negativo a bytes")
    if value == 0:
        return b"\x00"
    length = (value.bit_length() + 7) // 8
    return value.to_bytes(length, byteorder="big")


def integer_nth_root(value: int, n: int) -> tuple[int, bool]:
    """Devuelve (raiz_entera, es_exacta) tal que raiz^n <= value < (raiz+1)^n."""
    if value < 0:
        raise ValueError("El valor no puede ser negativo")
    if value < 2 or n == 1:
        return value, True

    low = 0
    high = 1 << ((value.bit_length() + n - 1) // n)
    while low < high:
        mid = (low + high + 1) // 2
        if pow(mid, n) <= value:
            low = mid
        else:
            high = mid - 1
    return low, (pow(low, n) == value)


def crt(remainders: list[int], moduli: list[int]) -> int:
    """Teorema Chino del Resto: resuelve x == r_i (mod n_i) para modulos coprimos."""
    if len(remainders) != len(moduli) or not moduli:
        raise ValueError("remainders y moduli deben tener la misma longitud y no estar vacios")

    total_mod = math.prod(moduli)
    result = 0
    for r_i, n_i in zip(remainders, moduli):
        partial = total_mod // n_i
        inv = pow(partial, -1, n_i)
        result += r_i * partial * inv
    return result % total_mod


def decrypt_with_pq(c: int, e: int, p: int, q: int) -> tuple[int, int]:
    """Calcula (d, m) conocidos p y q."""
    if p * q == 0:
        raise ValueError("p y q no pueden ser cero")
    n = p * q
    phi = (p - 1) * (q - 1)
    if math.gcd(e, phi) != 1:
        raise ValueError("e no es coprimo con phi(n)")
    d = pow(e, -1, phi)
    m = pow(c, d, n)
    return d, m


# ---------------------------------------------------------------------------
# Factorizacion rapida
# ---------------------------------------------------------------------------

def attack_trial_division(n: int, limit: int = 100_000) -> tuple[int, int] | None:
    """Busca un factor pequeno de n hasta limit."""
    if n < 2:
        return None
    if n % 2 == 0:
        return 2, n // 2
    factor = 3
    while factor <= limit and factor * factor <= n:
        if n % factor == 0:
            return factor, n // factor
        factor += 2
    return None


def attack_fermat(n: int, max_steps: int = 100_000) -> tuple[int, int] | None:
    """Factoriza n cuando p y q estan relativamente cerca."""
    if n % 2 == 0:
        return 2, n // 2
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p = a - b
            q = a + b
            if p > 1 and q > 1 and p * q == n:
                return min(p, q), max(p, q)
        a += 1
    return None


def attack_pollard_p1(n: int, bound: int = 50_000) -> tuple[int, int] | None:
    """Factoriza n con Pollard p-1 cuando p-1 tiene solo factores primos pequenos."""
    if n % 2 == 0:
        return 2, n // 2
    a = 2
    for k in range(2, bound + 1):
        a = pow(a, k, n)
        if k % 100 == 0 or k < 1000:
            g = math.gcd(a - 1, n)
            if 1 < g < n:
                return min(g, n // g), max(g, n // g)
    g = math.gcd(a - 1, n)
    if 1 < g < n:
        return min(g, n // g), max(g, n // g)
    return None


def factor_n(n: int) -> tuple[str, int, int] | None:
    """Intenta factorizar n probando trial division, Fermat y Pollard p-1."""
    res = attack_trial_division(n)
    if res:
        return "trial_division", res[0], res[1]

    res = attack_fermat(n)
    if res:
        return "fermat", res[0], res[1]

    res = attack_pollard_p1(n)
    if res:
        return "pollard_p1", res[0], res[1]

    return None


# ---------------------------------------------------------------------------
# Ataques directos de descifrado
# ---------------------------------------------------------------------------

def attack_small_e(c: int, e: int) -> int | None:
    """Funciona cuando m^e < n (no hubo reduccion modular)."""
    if e < 2:
        return None
    root, exact = integer_nth_root(c, e)
    return root if exact else None


def _continued_fraction(num: int, den: int) -> list[int]:
    terms: list[int] = []
    while den:
        q, r = divmod(num, den)
        terms.append(q)
        num, den = den, r
    return terms


def _convergents(cf: list[int]) -> list[tuple[int, int]]:
    convs: list[tuple[int, int]] = []
    for i in range(len(cf)):
        if i == 0:
            n_val, d_val = cf[0], 1
        elif i == 1:
            n_val, d_val = cf[1] * cf[0] + 1, cf[1]
        else:
            n_val = cf[i] * convs[i - 1][0] + convs[i - 2][0]
            d_val = cf[i] * convs[i - 1][1] + convs[i - 2][1]
        convs.append((n_val, d_val))
    return convs


def attack_wiener(e: int, n: int) -> tuple[int, int, int] | None:
    """
    Ataque de Wiener (fracciones continuas).
    Recupera (p, q, d) cuando el exponente privado d es demasiado pequeno (d < n^(1/4) / 3).
    """
    cf = _continued_fraction(e, n)
    for k, d in _convergents(cf):
        if k == 0 or (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        # p y q son raices de: x^2 - (n - phi + 1)x + n = 0
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue
        sqrt_disc = math.isqrt(disc)
        if sqrt_disc * sqrt_disc != disc:
            continue
        if (s + sqrt_disc) % 2 != 0:
            continue
        p = (s - sqrt_disc) // 2
        q = (s + sqrt_disc) // 2
        if p > 1 and q > 1 and p * q == n:
            return p, q, d
    return None


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    """Algoritmo extendido de Euclides: devuelve (g, x, y) tal que a*x + b*y = g."""
    if a == 0:
        return b, 0, 1
    g, x1, y1 = _egcd(b % a, a)
    return g, y1 - (b // a) * x1, x1


def attack_common_modulus(n: int, e1: int, c1: int, e2: int, c2: int) -> int:
    """Recupera m cuando se cifro el mismo mensaje con el mismo n y dos exponentes coprimos."""
    g, s1, s2 = _egcd(e1, e2)
    if g != 1:
        raise ValueError(f"e1 y e2 deben ser coprimos (gcd={g})")

    if s1 < 0:
        c1 = pow(c1, -1, n)
        s1 = -s1
    if s2 < 0:
        c2 = pow(c2, -1, n)
        s2 = -s2

    return (pow(c1, s1, n) * pow(c2, s2, n)) % n


def attack_hastad(pairs: list[tuple[int, int]], e: int) -> int:
    """
    Broadcast attack de Hastad usando CRT.
    pairs = [(n1, c1), (n2, c2), ...] con al menos e pares de modulos distintos.
    """
    if len(pairs) < e:
        raise ValueError(f"Se necesitan al menos {e} pares (n, c) para Hastad")
    moduli = [n_i for n_i, _ in pairs[:e]]
    remainders = [c_i for _, c_i in pairs[:e]]
    combined = crt(remainders, moduli)
    root, exact = integer_nth_root(combined, e)
    if not exact:
        raise ValueError("La raiz e-esima no fue exacta (verifica modulos o e)")
    return root


# ---------------------------------------------------------------------------
# Auto-solver
# ---------------------------------------------------------------------------

def solve_rsa(n: int, e: int, c: int) -> RsaResult | None:
    """Prueba automaticamente ataques comunes de CTF: small_e, wiener, trial, fermat y pollard_p1."""
    # 1. e pequeno sin reduccion modular
    m_small = attack_small_e(c, e)
    if m_small is not None:
        return RsaResult(method="small_e", m=m_small, plaintext=long_to_bytes(m_small))

    # 2. Ataque de Wiener (d pequeno)
    wiener = attack_wiener(e, n)
    if wiener is not None:
        p, q, d = wiener
        m = pow(c, d, n)
        return RsaResult(method="wiener", m=m, plaintext=long_to_bytes(m), p=p, q=q, d=d)

    # 3. Factorizacion (trial division, Fermat, Pollard p-1)
    factored = factor_n(n)
    if factored is not None:
        method, p, q = factored
        d, m = decrypt_with_pq(c, e, p, q)
        return RsaResult(method=method, m=m, plaintext=long_to_bytes(m), p=p, q=q, d=d)

    return None

