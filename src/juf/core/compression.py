"""Compresion y descompresion usando unicamente la stdlib (gzip, zlib, bz2, lzma)."""

import bz2
import gzip
import lzma
import zlib


# ---------------------------------------------------------------------------
# Detectores de cabecera (magic bytes)
# ---------------------------------------------------------------------------

def is_gzip(data: bytes) -> bool:
    return len(data) >= 2 and data[:2] == b"\x1f\x8b"


def is_zlib(data: bytes) -> bool:
    return len(data) >= 2 and data[:2] in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")


def is_bz2(data: bytes) -> bool:
    return len(data) >= 3 and data[:3] == b"BZh"


def is_lzma(data: bytes) -> bool:
    return len(data) >= 6 and data[:6] == b"\xfd7zXZ\x00"


# ---------------------------------------------------------------------------
# Encode / Decode
# ---------------------------------------------------------------------------

def encode_gzip(data: bytes) -> bytes:
    return gzip.compress(data)


def decode_gzip(data: bytes) -> bytes:
    if not is_gzip(data):
        raise ValueError("No tiene la cabecera de gzip")
    return gzip.decompress(data)


def encode_zlib(data: bytes) -> bytes:
    return zlib.compress(data)


def decode_zlib(data: bytes) -> bytes:
    if not is_zlib(data):
        raise ValueError("No tiene cabecera de zlib")
    return zlib.decompress(data)


def encode_bz2(data: bytes) -> bytes:
    return bz2.compress(data)


def decode_bz2(data: bytes) -> bytes:
    if not is_bz2(data):
        raise ValueError("No tiene cabecera de bz2")
    return bz2.decompress(data)


def encode_lzma(data: bytes) -> bytes:
    return lzma.compress(data, format=lzma.FORMAT_XZ)


def decode_lzma(data: bytes) -> bytes:
    if not is_lzma(data):
        raise ValueError("No tiene cabecera de xz/lzma")
    return lzma.decompress(data)
