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

def xor_repeat(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("La clave XOR no puede ser vacia")
    return bytes(b^k for b,k in zip(data, cycle(key)))

def xor_brute_1byte(data: bytes,top: int = 5,crib: bytes | None = None,) -> list[XorCandidate]:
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
    return bytes(data[i]^known[i] for i in range(limit))

def xor_magic_key(data: bytes, file_type: str) -> bytes:
    key_name = file_type.lower()
    if key_name not in KNOWN_MAGIC:
        valid = ", ".join(sorted(KNOWN_MAGIC))
        raise ValueError(f"Tipo no soportado: {file_type}. Opciones:{valid}")
    return xor_known_plaintext(data, KNOWN_MAGIC[key_name])