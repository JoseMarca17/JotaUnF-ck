"""Utilidades de analisis binario y texto: entropia, frecuencia, strings, hexdump e identify."""

from collections import Counter
import math
import re

from juf.core import compression, encodings, hashes

FILE_SIGNATURES: list[tuple[bytes, str, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG image", ".png"),
    (b"\xff\xd8\xff", "JPEG image", ".jpg"),
    (b"GIF87a", "GIF image (87a)", ".gif"),
    (b"GIF89a", "GIF image (89a)", ".gif"),
    (b"%PDF-", "PDF document", ".pdf"),
    (b"PK\x03\x04", "ZIP archive (o DOCX/JAR/APK)", ".zip"),
    (b"Rar!\x1a\x07", "RAR archive", ".rar"),
    (b"\x1f\x8b\x08", "GZIP archive", ".gz"),
    (b"BZh", "BZIP2 archive", ".bz2"),
    (b"\xfd7zXZ\x00", "XZ / LZMA archive", ".xz"),
    (b"\x7fELF", "ELF executable (Linux)", ".elf"),
    (b"MZ", "PE executable (Windows)", ".exe"),
    (b"SQLite format 3\x00", "SQLite 3 database", ".sqlite"),
    (b"RIFF", "RIFF container (WAV/AVI/WEBP)", ".riff"),
    (b"\x1a\x45\xdf\xa3", "MKV / WebM video", ".mkv"),
]


def detect_file_magic(data: bytes) -> tuple[str, str] | None:
    """Si data comienza con una firma binaria conocida, devuelve (descripcion, extension)."""
    for sig, desc, ext in FILE_SIGNATURES:
        if data.startswith(sig):
            return desc, ext
    return None


def shannon_entropy(data: bytes) -> float:
    """Calcula la entropia de Shannon en bits por byte (0.0 a 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def byte_frequency(data: bytes, top: int = 12) -> list[tuple[int, int, float]]:
    """Devuelve [(byte, count, percent), ...] ordenado de mayor a menor."""
    if not data:
        return []
    length = len(data)
    counts = Counter(data).most_common(top)
    return [(b, count, round((count / length) * 100.0, 2)) for b, count in counts]


def extract_strings(data: bytes, min_len: int = 4) -> list[str]:
    """Extrae cadenas ASCII imprimibles consecutivas de al menos min_len caracteres."""
    pattern = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode("ascii") + rb",}")
    return [match.decode("ascii") for match in pattern.findall(data)]


def hexdump(data: bytes, width: int = 16, max_bytes: int = 512) -> str:
    """Genera un hexdump clasico con offset, bytes en hex y columna ASCII."""
    lines: list[str] = []
    view = data[:max_bytes]

    for offset in range(0, len(view), width):
        chunk = view[offset:offset + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:08x}  {hex_part:<{width * 3 - 1}}  |{ascii_part}|")

    if len(data) > max_bytes:
        lines.append(f"... ({len(data) - max_bytes} bytes omitidos)")

    return "\n".join(lines)


def identify(data: bytes) -> dict[str, object]:
    """Analiza una entrada y resume tipo de archivo, hashes, encodings y entropia."""
    file_magic = detect_file_magic(data)
    entropy = shannon_entropy(data)

    hints: list[str] = []
    if compression.is_gzip(data):
        hints.append("gzip")
    if compression.is_zlib(data):
        hints.append("zlib")
    if compression.is_bz2(data):
        hints.append("bz2")
    if compression.is_lzma(data):
        hints.append("lzma/xz")

    if encodings.looks_like_jwt(data):
        hints.append("jwt")
    if encodings.looks_like_binary(data):
        hints.append("binary")
    if encodings.looks_like_hex(data):
        hints.append("hex")
    if encodings.looks_like_octal(data):
        hints.append("octal")
    if encodings.looks_like_decimal(data):
        hints.append("decimal (ASCII)")
    if encodings.looks_like_morse(data):
        hints.append("morse")
    if encodings.looks_like_url(data):
        hints.append("url-encoded")
    if encodings.looks_like_html(data):
        hints.append("html-entities")
    if encodings.looks_like_b32(data):
        hints.append("base32")
    if encodings.looks_like_b64(data):
        hints.append("base64")

    text = data.decode("utf-8", errors="ignore").strip()
    hash_matches = hashes.identify_hash(text) if text and "\n" not in text else []

    return {
        "length": len(data),
        "entropy": entropy,
        "file_magic": file_magic,
        "hashes": hash_matches,
        "encodings": hints,
    }

