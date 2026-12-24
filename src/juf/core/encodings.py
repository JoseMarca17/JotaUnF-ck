import base64
import re
from urllib.parse import unquote_to_bytes

_HEX_RE = re.compile(rb"^[0-9a-fA-F]+$")
_B32_RE = re.compile(rb"^[A-Z2-7=]+$")
_B64_RE = re.compile(rb"^[A-Za-z0-9+/=_-]+$")
_BIN_RE = re.compile(rb"^[01]+$")

def _strip_ws(data: bytes)-> bytes:
    return re.sub(rb"\s+", b"", data)

def _pad(data: bytes, block:int)-> bytes:
    rem = len(data)%block
    return data + (b"=" * (block - rem)) if rem else data


def looks_like_hex(data: bytes) -> bool:
    s = _strip_ws(data)
    return len(s) >= 4 and len(s) % 2 == 0 and bool(_HEX_RE.match(s))

def looks_like_b32(data: bytes) -> bool:
    s = _strip_ws(data).upper()
    return len(s) >= 8 and bool(_B32_RE.match(s))

def looks_like_b64(data: bytes) -> bool:
    s = _strip_ws(data)
    return len(s) >= 4 and bool(_B64_RE.match(s))

def looks_like_binary(data: bytes) -> bool:
    s = _strip_ws(data)
    return len(s) >= 8 and len(s) % 8 == 0 and bool(_BIN_RE.match(s))

def decode_hex(data:bytes) -> bytes:
    s=_strip_ws(data)
    return bytes.fromhex(s.decode("ascii"))

def decode_b64(data: bytes) -> bytes:
    s = _strip_ws(data)
    s = s.replace(b"-", b"+").replace(b"_",b"/")
    s = _pad(s, 4)
    return base64.b64decode(s, validate=True)

def decode_b32(data: bytes)->bytes:
    s=_strip_ws(data).upper()
    s = _pad(s,8)
    return base64.b32decode(s, casefold=True)

def decode_b85(data: bytes) -> bytes:
    return base64.b85decode(_strip_ws(data))

def decode_ascii85(data: bytes) -> bytes:
    return base64.a85decode(_strip_ws(data))

def decode_url(data: bytes) -> bytes:
    return unquote_to_bytes(data)

def decode_binary(data: bytes) -> bytes:
    s = _strip_ws(data).decode("ascii")
    if len(s) % 8 != 0:
        raise ValueError("La cadana binaria no es multiplo de 8 bits")
    return int(s,2).to_bytes(len(s) // 8, byteorder="big")