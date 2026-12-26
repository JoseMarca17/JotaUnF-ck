"""Operaciones y ataques de XOR (clave repetida, 1-byte brute, multi-byte y known-plaintext)."""

from dataclasses import dataclass
from itertools import cycle

from juf.core.scoring import score_plaintext

KNOWN_MAGIC: dict[str, bytes] = {
    "png": b"\x89PNG\r\n\x1a\n",
    "pdf": b"%PDF-",
    "zip": b"PK\x03\x04",
    "gzip": b"\x1f\x8b\x08",
    "elf": b"\x7fELF",
    "jpg": b"\xff\xd8\xff",
}


@dataclass(frozen=True)
class XorCandidate:
    key: int
    score: float
    data: bytes


@dataclass(frozen=True)
class RepeatingXorResult:
    key: bytes
    score: float
    data: bytes


def xor_repeat(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("La clave XOR no puede ser vacia")
    return bytes(b ^ k for b, k in zip(data, cycle(key)))


def xor_brute_1byte(
    data: bytes,
    top: int = 5,
    crib: bytes | None = None,
) -> list[XorCandidate]:
    if not data:
        return []

    candidates: list[XorCandidate] = []
    crib_low = crib.lower() if crib else None

    for k in range(256):
        out = bytes(b ^ k for b in data)
        score = score_plaintext(out)
        if crib_low and crib_low in out.lower():
            score += 200.0
        candidates.append(XorCandidate(key=k, score=score, data=out))

    candidates.sort(key=lambda c: c.score, reverse=True)
    return candidates[:top]


def xor_known_plaintext(data: bytes, known: bytes) -> bytes:
    if not known:
        raise ValueError("El texto conocido no puede estar vacio")
    limit = min(len(data), len(known))
    return bytes(data[i] ^ known[i] for i in range(limit))


def xor_magic_key(data: bytes, file_type: str) -> bytes:
    key_name = file_type.lower()
    if key_name not in KNOWN_MAGIC:
        valid = ", ".join(sorted(KNOWN_MAGIC))
        raise ValueError(f"Tipo no soportado: {file_type}. Opciones: {valid}")
    return xor_known_plaintext(data, KNOWN_MAGIC[key_name])


# ---------------------------------------------------------------------------
# Ataque XOR multi-byte (Hamming distance -> keysize -> 1-byte por columna)
# ---------------------------------------------------------------------------

def hamming_distance(a: bytes, b: bytes) -> int:
    """Cuenta cuantos bits difieren entre dos secuencias de bytes."""
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def guess_key_sizes(data: bytes, min_size: int = 2, max_size: int = 24, top: int = 3) -> list[int]:
    """Estima longitudes probables de clave repetida usando distancia de Hamming normalizada."""
    upper = min(max_size, len(data) // 4)
    if upper < min_size:
        return []

    scored: list[tuple[float, int]] = []
    for ksize in range(min_size, upper + 1):
        blocks = [data[i:i + ksize] for i in range(0, min(len(data), ksize * 4), ksize)]
        if len(blocks) < 2:
            continue
        distances: list[float] = []
        for i in range(len(blocks) - 1):
            dist = hamming_distance(blocks[i], blocks[i + 1]) / ksize
            distances.append(dist)
        avg_dist = sum(distances) / len(distances)
        scored.append((avg_dist, ksize))

    scored.sort(key=lambda item: item[0])
    return [ksize for _, ksize in scored[:top]]


def break_repeating_xor(
    data: bytes,
    min_key_len: int = 2,
    max_key_len: int = 24,
    top: int = 3,
    crib: bytes | None = None,
) -> list[RepeatingXorResult]:
    """Intenta romper XOR con clave repetida probando los mejores tamanos de clave."""
    if len(data) < 8:
        return []

    sizes = guess_key_sizes(data, min_size=min_key_len, max_size=max_key_len, top=max(top, 4))
    results: list[RepeatingXorResult] = []
    crib_low = crib.lower() if crib else None

    for ksize in sizes:
        key_bytes = bytearray()
        for col in range(ksize):
            column = data[col::ksize]
            best_byte = xor_brute_1byte(column, top=1)[0].key
            key_bytes.append(best_byte)

        key = bytes(key_bytes)
        plaintext = xor_repeat(data, key)
        score = score_plaintext(plaintext)
        if crib_low and crib_low in plaintext.lower():
            score += 200.0
        results.append(RepeatingXorResult(key=key, score=score, data=plaintext))

    results.sort(key=lambda r: r.score, reverse=True)
    return results[:top]
