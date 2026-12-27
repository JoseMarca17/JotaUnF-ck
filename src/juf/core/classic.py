"""Cifrados clasicos de CTF con soporte de fuerza bruta y crack automatico."""

from dataclasses import dataclass
import math
import string

from juf.core.scoring import score_plaintext


@dataclass(frozen=True)
class ClassicCandidate:
    label: str
    score: float
    data: bytes


# ---------------------------------------------------------------------------
# ROT13 / ROT47 / Atbash
# ---------------------------------------------------------------------------

def rot13(data: bytes) -> bytes:
    return caesar_encode(data, 13)


def rot47(data: bytes) -> bytes:
    """Rota los caracteres ASCII imprimibles del 33 ('!') al 126 ('~')."""
    out = bytearray()
    for byte in data:
        if 33 <= byte <= 126:
            rotated = 33 + ((byte - 33 + 47) % 94)
            out.append(rotated)
        else:
            out.append(byte)
    return bytes(out)


def atbash(data: bytes) -> bytes:
    out = bytearray()
    for byte in data:
        if 65 <= byte <= 90:
            out.append(90 - (byte - 65))
        elif 97 <= byte <= 122:
            out.append(122 - (byte - 97))
        else:
            out.append(byte)
    return bytes(out)


# ---------------------------------------------------------------------------
# Cesar (encode, decode, brute)
# ---------------------------------------------------------------------------

def caesar_encode(data: bytes, shift: int) -> bytes:
    shift = shift % 26
    out = bytearray()
    for byte in data:
        if 65 <= byte <= 90:
            out.append(65 + ((byte - 65 + shift) % 26))
        elif 97 <= byte <= 122:
            out.append(97 + ((byte - 97 + shift) % 26))
        else:
            out.append(byte)
    return bytes(out)


def caesar_decode(data: bytes, shift: int) -> bytes:
    return caesar_encode(data, -shift)


def caesar_brute(data: bytes, top: int = 5, crib: bytes | None = None) -> list[ClassicCandidate]:
    """Prueba todos los desplazamientos (1..25) y los ordena por score."""
    candidates: list[ClassicCandidate] = []
    crib_low = crib.lower() if crib else None

    for shift in range(1, 26):
        decoded = caesar_decode(data, shift)
        score = score_plaintext(decoded)
        if crib_low and crib_low in decoded.lower():
            score += 200.0
        candidates.append(ClassicCandidate(label=f"shift={shift}", score=score, data=decoded))

    candidates.sort(key=lambda c: c.score, reverse=True)
    return candidates[:top]


# ---------------------------------------------------------------------------
# Vigenere (encode, decode, crack por Indice de Coincidencia)
# ---------------------------------------------------------------------------

def _normalize_alpha_key(key: str) -> list[int]:
    shifts = [ord(ch) - ord("a") for ch in key.lower() if ch in string.ascii_lowercase]
    if not shifts:
        raise ValueError("La clave de Vigenere debe contener al menos una letra (a-z)")
    return shifts


def vigenere_encode(data: bytes, key: str) -> bytes:
    shifts = _normalize_alpha_key(key)
    out = bytearray()
    key_idx = 0

    for byte in data:
        if 65 <= byte <= 90:
            s = shifts[key_idx % len(shifts)]
            out.append(65 + ((byte - 65 + s) % 26))
            key_idx += 1
        elif 97 <= byte <= 122:
            s = shifts[key_idx % len(shifts)]
            out.append(97 + ((byte - 97 + s) % 26))
            key_idx += 1
        else:
            out.append(byte)
    return bytes(out)


def vigenere_decode(data: bytes, key: str) -> bytes:
    shifts = _normalize_alpha_key(key)
    inverted = "".join(chr(ord("a") + ((26 - s) % 26)) for s in shifts)
    return vigenere_encode(data, inverted)


def _index_of_coincidence(letters: list[int]) -> float:
    n = len(letters)
    if n < 2:
        return 0.0
    counts = [0] * 26
    for idx in letters:
        counts[idx] += 1
    numerator = sum(c * (c - 1) for c in counts)
    return numerator / (n * (n - 1))


def vigenere_crack(data: bytes, max_key_len: int = 12) -> tuple[str, bytes]:
    """Estima la longitud de clave via IC y recupera cada letra via Cesar."""
    letters = [
        (b - 65) if 65 <= b <= 90 else (b - 97)
        for b in data
        if (65 <= b <= 90) or (97 <= b <= 122)
    ]
    if len(letters) < 10:
        raise ValueError("Texto muy corto para crackear Vigenere automaticamente")

    best_len = 1
    best_avg_ic = -1.0
    upper = min(max_key_len, max(1, len(letters) // 3))

    for klen in range(1, upper + 1):
        ics = [_index_of_coincidence(letters[i::klen]) for i in range(klen)]
        avg_ic = sum(ics) / len(ics)
        if avg_ic > best_avg_ic:
            best_avg_ic = avg_ic
            best_len = klen

    key_chars: list[str] = []
    for col in range(best_len):
        column_bytes = bytes(ord("a") + x for x in letters[col::best_len])
        best_shift = 0
        best_score = -1e9
        for shift in range(26):
            trial = caesar_decode(column_bytes, shift)
            sc = score_plaintext(trial)
            if sc > best_score:
                best_score = sc
                best_shift = shift
        key_chars.append(chr(ord("a") + best_shift))

    key = "".join(key_chars)
    return key, vigenere_decode(data, key)


# ---------------------------------------------------------------------------
# Rail Fence (encode, decode, brute)
# ---------------------------------------------------------------------------

def _rail_pattern(length: int, rails: int) -> list[int]:
    if rails < 2:
        raise ValueError("Rail Fence requiere al menos 2 rieles")
    pattern: list[int] = []
    rail = 0
    direction = 1
    for _ in range(length):
        pattern.append(rail)
        if rail == 0:
            direction = 1
        elif rail == rails - 1:
            direction = -1
        rail += direction
    return pattern


def railfence_encode(data: bytes, rails: int) -> bytes:
    if rails < 2:
        return data
    pattern = _rail_pattern(len(data), rails)
    rows: list[bytearray] = [bytearray() for _ in range(rails)]
    for byte, rail in zip(data, pattern):
        rows[rail].append(byte)
    return b"".join(bytes(row) for row in rows)


def railfence_decode(data: bytes, rails: int) -> bytes:
    if rails < 2 or not data:
        return data
    pattern = _rail_pattern(len(data), rails)
    counts = [pattern.count(r) for r in range(rails)]

    rows: list[bytes] = []
    offset = 0
    for count in counts:
        rows.append(data[offset:offset + count])
        offset += count

    cursors = [0] * rails
    out = bytearray()
    for rail in pattern:
        pos = cursors[rail]
        out.append(rows[rail][pos])
        cursors[rail] = pos + 1
    return bytes(out)


def railfence_brute(data: bytes, max_rails: int = 10, top: int = 5, crib: bytes | None = None) -> list[ClassicCandidate]:
    limit = min(max_rails, len(data))
    crib_low = crib.lower() if crib else None
    candidates: list[ClassicCandidate] = []

    for rails in range(2, max(2, limit + 1)):
        decoded = railfence_decode(data, rails)
        score = score_plaintext(decoded)
        if crib_low and crib_low in decoded.lower():
            score += 200.0
        candidates.append(ClassicCandidate(label=f"rails={rails}", score=score, data=decoded))

    candidates.sort(key=lambda c: c.score, reverse=True)
    return candidates[:top]


# ---------------------------------------------------------------------------
# Affine Cipher: E(x) = (a*x + b) mod 26
# ---------------------------------------------------------------------------

def affine_encode(data: bytes, a: int, b: int) -> bytes:
    if math.gcd(a, 26) != 1:
        raise ValueError(f"'a' debe ser coprimo con 26 (recibido a={a})")
    out = bytearray()
    for byte in data:
        if 65 <= byte <= 90:
            x = byte - 65
            out.append(65 + ((a * x + b) % 26))
        elif 97 <= byte <= 122:
            x = byte - 97
            out.append(97 + ((a * x + b) % 26))
        else:
            out.append(byte)
    return bytes(out)


def affine_decode(data: bytes, a: int, b: int) -> bytes:
    if math.gcd(a, 26) != 1:
        raise ValueError(f"'a' debe ser coprimo con 26 (recibido a={a})")
    a_inv = pow(a, -1, 26)
    out = bytearray()
    for byte in data:
        if 65 <= byte <= 90:
            y = byte - 65
            out.append(65 + ((a_inv * (y - b)) % 26))
        elif 97 <= byte <= 122:
            y = byte - 97
            out.append(97 + ((a_inv * (y - b)) % 26))
        else:
            out.append(byte)
    return bytes(out)


# ---------------------------------------------------------------------------
# Bacon Cipher (alfabeto moderno de 26 letras, A=00000 .. Z=11001)
# ---------------------------------------------------------------------------

_BACON_ENC = {
    chr(ord("A") + i): f"{i:05b}".replace("0", "A").replace("1", "B")
    for i in range(26)
}
_BACON_DEC = {v: k for k, v in _BACON_ENC.items()}


def bacon_encode(data: bytes) -> bytes:
    text = data.decode("utf-8", errors="ignore").upper()
    parts = [_BACON_ENC[ch] for ch in text if ch in _BACON_ENC]
    return " ".join(parts).encode("ascii")


def bacon_decode(data: bytes) -> bytes:
    cleaned = data.decode("ascii").upper().replace(" ", "")
    if len(cleaned) % 5 != 0:
        raise ValueError("La cadena Bacon debe tener una longitud multiplo de 5")
    out: list[str] = []
    for i in range(0, len(cleaned), 5):
        chunk = cleaned[i:i + 5]
        if chunk not in _BACON_DEC:
            raise ValueError(f"Grupo Bacon invalido: {chunk!r}")
        out.append(_BACON_DEC[chunk])
    return "".join(out).encode("utf-8")

