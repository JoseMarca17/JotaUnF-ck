import gzip 
import zlib

def is_gzip(data: bytes) -> bool:
    return len(data) >= 2 and data[:2] == b"\x1f\x8b"

def is_zlib(data: bytes)-> bool:
    return len(data) >=2 and data[:2] in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")

def decode_gzip(data: bytes)-> bytes:
    if not is_gzip(data):
        raise ValueError("No tiene la cabecera de gzip")
    return gzip.decompress(data)

def decode_zlib(data: bytes)-> bytes:
    if not is_zlib:
        raise ValueError("No tiene cabecera de zlib")
    return zlib.decompress(data)