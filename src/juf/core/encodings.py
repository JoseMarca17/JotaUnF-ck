"""Codificaciones y decodificaciones comunes en CTFs (encode + decode)."""

import base64
import html
import json
import re
from urllib.parse import quote_from_bytes, unquote_to_bytes

# Expresiones regulares para autodeteccion
_HEX_RE = re.compile(rb"^[0-9a-fA-F]+$")
_B32_RE = re.compile(rb"^[A-Z2-7=]+$")
_B64_RE = re.compile(rb"^[A-Za-z0-9+/=_-]+$")
_BIN_RE = re.compile(rb"^[01]+$")
_OCT_TOKEN_RE = re.compile(rb"^[0-7]{1,3}$")
_DEC_TOKEN_RE = re.compile(rb"^\d{1,3}$")
_MORSE_RE = re.compile(rb"^[.\-/\s]+$")

_B58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {char: idx for idx, char in enumerate(_B58_ALPHABET)}

_MORSE_ENCODE: dict[str, str] = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".",
    "F": "..-.", "G": "--.", "H": "....", "I": "..", "J": ".---",
    "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---",
    "P": ".--.", "Q": "--.-", "R": ".-.", "S": "...", "T": "-",
    "U": "..-", "V": "...-", "W": ".--", "X": "-..-", "Y": "-.--",
    "Z": "--..",
    "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
    ".": ".-.-.-", ",": "--..--", "?": "..--..", "'": ".----.", "!": "-.-.--",
    "/": "-..-.", "(": "-.--.", ")": "-.--.-", "&": ".-...", ":": "---...",
    ";": "-.-.-.", "=": "-...-", "+": ".-.-.", "-": "-....-", "_": "..--.-",
    '"': ".-..-.", "$": "...-..-", "@": ".--.-.", "{": "----.", "}": "----.",
}
# Evitar colisiones al invertir (9 usa -----.)
_MORSE_DECODE: dict[str, str] = {
    code: char
    for char, code in _MORSE_ENCODE.items()
    if char not in ("{", "}")
}


def _strip_ws(data: bytes) -> bytes:
    """Elimina cualquier espacio en blanco, tabulador o salto de linea."""
    return re.sub(rb"\s+", b"", data)


def _pad(data: bytes, block: int) -> bytes:
    """Agrega '=' hasta que la longitud sea multiplo de block."""
    remainder = len(data) % block
    return data + (b"=" * (block - remainder)) if remainder else data


def _split_numeric_tokens(data: bytes) -> list[bytes]:
    """Separa tokens numericos por espacios, comas o punto y coma."""
    text = data.strip()
    if not text:
        return []
    return [tok for tok in re.split(rb"[\s,;]+", text) if tok]


# ---------------------------------------------------------------------------
# Detectores (usados por magic y analyze)
# ---------------------------------------------------------------------------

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


def looks_like_octal(data: bytes) -> bool:
    tokens = _split_numeric_tokens(data)
    if len(tokens) < 3:
        return False
    for tok in tokens:
        if not _OCT_TOKEN_RE.match(tok):
            return False
        val = int(tok, 8)
        if not (9 <= val <= 126):
            return False
    return True


def looks_like_decimal(data: bytes) -> bool:
    tokens = _split_numeric_tokens(data)
    if len(tokens) < 3:
        return False
    for tok in tokens:
        if not _DEC_TOKEN_RE.match(tok):
            return False
        val = int(tok, 10)
        if not (9 <= val <= 126):
            return False
    return True


def looks_like_url(data: bytes) -> bool:
    return bool(re.search(rb"%[0-9a-fA-F]{2}", data))


def looks_like_html(data: bytes) -> bool:
    return bool(re.search(rb"&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z]{2,8});", data))


def looks_like_morse(data: bytes) -> bool:
    stripped = data.strip()
    if len(stripped) < 3 or not _MORSE_RE.match(stripped):
        return False
    return b"." in stripped or b"-" in stripped


def looks_like_jwt(data: bytes) -> bool:
    parts = data.strip().split(b".")
    if len(parts) != 3:
        return False
    return all(len(part) >= 4 and bool(_B64_RE.match(part)) for part in parts[:2])


# ---------------------------------------------------------------------------
# Base64 / Base64URL / Base32 / Base58 / Base85 / Ascii85
# ---------------------------------------------------------------------------

def encode_b64(data: bytes) -> bytes:
    return base64.b64encode(data)


def decode_b64(data: bytes) -> bytes:
    """Decodifica Base64 estandar o URL-safe con auto-padding."""
    s = _strip_ws(data)
    s = s.replace(b"-", b"+").replace(b"_", b"/")
    s = _pad(s, 4)
    return base64.b64decode(s, validate=True)


def encode_b64url(data: bytes) -> bytes:
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def decode_b64url(data: bytes) -> bytes:
    return decode_b64(data)


def encode_b32(data: bytes) -> bytes:
    return base64.b32encode(data)


def decode_b32(data: bytes) -> bytes:
    s = _strip_ws(data).upper()
    s = _pad(s, 8)
    return base64.b32decode(s, casefold=True)


def encode_b58(data: bytes) -> bytes:
    """Codifica bytes en Base58 (alfabeto Bitcoin)."""
    if not data:
        return b""
    num = int.from_bytes(data, byteorder="big")
    encoded = bytearray()
    while num > 0:
        num, rem = divmod(num, 58)
        encoded.append(_B58_ALPHABET[rem])
    # Conservar ceros iniciales como '1'
    leading_zeros = len(data) - len(data.lstrip(b"\x00"))
    encoded.extend(b"1" * leading_zeros)
    encoded.reverse()
    return bytes(encoded)


def decode_b58(data: bytes) -> bytes:
    """Decodifica Base58 (alfabeto Bitcoin)."""
    s = _strip_ws(data)
    if not s:
        return b""
    num = 0
    for byte in s:
        if byte not in _B58_MAP:
            raise ValueError(f"Caracter invalido para Base58: {chr(byte)!r}")
        num = num * 58 + _B58_MAP[byte]
    leading_zeros = len(s) - len(s.lstrip(b"1"))
    decoded = num.to_bytes((num.bit_length() + 7) // 8, byteorder="big") if num else b""
    return (b"\x00" * leading_zeros) + decoded


def encode_b85(data: bytes) -> bytes:
    return base64.b85encode(data)


def decode_b85(data: bytes) -> bytes:
    return base64.b85decode(_strip_ws(data))


def encode_ascii85(data: bytes) -> bytes:
    return base64.a85encode(data)


def decode_ascii85(data: bytes) -> bytes:
    return base64.a85decode(_strip_ws(data))


# ---------------------------------------------------------------------------
# Hex / URL / HTML / Binario / Octal / Decimal ASCII
# ---------------------------------------------------------------------------

def encode_hex(data: bytes, separator: str = "") -> bytes:
    raw_hex = data.hex()
    if separator:
        pairs = [raw_hex[i:i + 2] for i in range(0, len(raw_hex), 2)]
        raw_hex = separator.join(pairs)
    return raw_hex.encode("ascii")


def decode_hex(data: bytes) -> bytes:
    s = _strip_ws(data)
    if s.lower().startswith(b"0x"):
        s = s[2:]
    return bytes.fromhex(s.decode("ascii"))


def encode_url(data: bytes) -> bytes:
    return quote_from_bytes(data, safe="").encode("ascii")


def decode_url(data: bytes) -> bytes:
    return unquote_to_bytes(data)


def encode_html(data: bytes) -> bytes:
    text = data.decode("utf-8", errors="replace")
    return html.escape(text, quote=True).encode("utf-8")


def decode_html(data: bytes) -> bytes:
    text = data.decode("utf-8", errors="replace")
    return html.unescape(text).encode("utf-8")


def encode_binary(data: bytes, spaced: bool = True) -> bytes:
    bits = [f"{byte:08b}" for byte in data]
    sep = " " if spaced else ""
    return sep.join(bits).encode("ascii")


def decode_binary(data: bytes) -> bytes:
    s = _strip_ws(data).decode("ascii")
    if len(s) % 8 != 0:
        raise ValueError("La cadena binaria no es multiplo de 8 bits")
    return int(s, 2).to_bytes(len(s) // 8, byteorder="big")


def encode_octal(data: bytes) -> bytes:
    return " ".join(f"{byte:03o}" for byte in data).encode("ascii")


def decode_octal(data: bytes) -> bytes:
    tokens = _split_numeric_tokens(data)
    if not tokens:
        raise ValueError("Entrada octal vacia")
    values = [int(tok, 8) for tok in tokens]
    for val in values:
        if not 0 <= val <= 255:
            raise ValueError(f"Valor octal fuera de rango byte (0-255): {val}")
    return bytes(values)


def encode_decimal(data: bytes) -> bytes:
    """Convierte texto/bytes a valores ASCII decimales separados por espacio."""
    return " ".join(str(byte) for byte in data).encode("ascii")


def decode_decimal(data: bytes) -> bytes:
    """Convierte valores ASCII decimales (ej. '72 111 108 97') a la frase original."""
    tokens = _split_numeric_tokens(data)
    if not tokens:
        raise ValueError("Entrada decimal vacia")
    values = [int(tok, 10) for tok in tokens]
    for val in values:
        if not 0 <= val <= 255:
            raise ValueError(f"Valor decimal fuera de rango byte (0-255): {val}")
    return bytes(values)


# ---------------------------------------------------------------------------
# Morse / Reverse / JWT
# ---------------------------------------------------------------------------

def encode_morse(data: bytes) -> bytes:
    text = data.decode("utf-8", errors="ignore").upper()
    out_words: list[str] = []
    for word in text.split(" "):
        letters = [_MORSE_ENCODE[ch] for ch in word if ch in _MORSE_ENCODE]
        if letters:
            out_words.append(" ".join(letters))
    return " / ".join(out_words).encode("ascii")


def decode_morse(data: bytes) -> bytes:
    text = data.decode("ascii").strip()
    words = re.split(r"\s*/\s*|\s{3,}", text)
    decoded_words: list[str] = []
    for word in words:
        chars: list[str] = []
        for token in word.strip().split():
            if token not in _MORSE_DECODE:
                raise ValueError(f"Simbolo Morse desconocido: {token!r}")
            chars.append(_MORSE_DECODE[token])
        decoded_words.append("".join(chars))
    return " ".join(decoded_words).encode("utf-8")


def encode_reverse(data: bytes) -> bytes:
    return data[::-1]


def decode_reverse(data: bytes) -> bytes:
    return data[::-1]


def decode_jwt(data: bytes) -> bytes:
    """Inspecciona header y payload de un JWT sin verificar la firma."""
    parts = data.strip().split(b".")
    if len(parts) != 3:
        raise ValueError("Un JWT debe tener exactamente 3 partes separadas por '.'")

    header = json.loads(decode_b64url(parts[0]).decode("utf-8"))
    payload = json.loads(decode_b64url(parts[1]).decode("utf-8"))
    signature = parts[2].decode("ascii", errors="replace")

    result = {
        "header": header,
        "payload": payload,
        "signature": signature,
    }
    return json.dumps(result, indent=2, ensure_ascii=False).encode("utf-8")
