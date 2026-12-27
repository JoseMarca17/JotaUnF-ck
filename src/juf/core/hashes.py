"""Hashes, HMAC y deteccion rapida de tipo de hash."""

import hashlib
import hmac
import re
import zlib

_HEX_ONLY = re.compile(r"^[0-9a-fA-F]+$")

HASH_ALGORITHMS = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "blake2b", "crc32")


def digest(data: bytes, algorithm: str) -> bytes:
    """Calcula el hash hexadecimal (en bytes ASCII) para el algoritmo pedido."""
    algo = algorithm.lower()
    if algo == "crc32":
        value = zlib.crc32(data) & 0xFFFFFFFF
        return f"{value:08x}".encode("ascii")
    if algo not in HASH_ALGORITHMS:
        valid = ", ".join(HASH_ALGORITHMS)
        raise ValueError(f"Algoritmo no soportado: {algorithm}. Usa: {valid}")
    h = hashlib.new(algo)
    h.update(data)
    return h.hexdigest().encode("ascii")


def md5(data: bytes) -> bytes:
    return digest(data, "md5")


def sha1(data: bytes) -> bytes:
    return digest(data, "sha1")


def sha256(data: bytes) -> bytes:
    return digest(data, "sha256")


def sha512(data: bytes) -> bytes:
    return digest(data, "sha512")


def blake2b(data: bytes) -> bytes:
    return digest(data, "blake2b")


def crc32(data: bytes) -> bytes:
    return digest(data, "crc32")


def hmac_digest(data: bytes, key: bytes, algorithm: str = "sha256") -> bytes:
    algo = algorithm.lower()
    if algo not in hashlib.algorithms_available:
        raise ValueError(f"Algoritmo HMAC no soportado: {algorithm}")
    return hmac.new(key, data, algo).hexdigest().encode("ascii")


def identify_hash(text: str) -> list[str]:
    """Devuelve posibles tipos de hash segun prefijo o longitud hex."""
    candidate = text.strip()
    matches: list[str] = []

    if candidate.startswith(("$2a$", "$2b$", "$2y$")) and len(candidate) == 60:
        return ["bcrypt"]
    if candidate.startswith("$argon2"):
        return ["argon2"]
    if candidate.startswith("$6$"):
        return ["sha512crypt ($6$)"]
    if candidate.startswith("$5$"):
        return ["sha256crypt ($5$)"]
    if candidate.startswith("$1$"):
        return ["md5crypt ($1$)"]
    if candidate.startswith("$P$") or candidate.startswith("$H$"):
        return ["phpass (WordPress)"]

    if _HEX_ONLY.match(candidate):
        length = len(candidate)
        hex_map = {
            8: ["CRC32", "Adler32"],
            32: ["MD5", "NTLM", "MD4"],
            40: ["SHA-1", "RIPEMD-160"],
            56: ["SHA-224", "SHA3-224"],
            64: ["SHA-256", "SHA3-256", "BLAKE2s"],
            96: ["SHA-384", "SHA3-384"],
            128: ["SHA-512", "SHA3-512", "BLAKE2b", "Whirlpool"],
        }
        matches.extend(hex_map.get(length, []))

    return matches

