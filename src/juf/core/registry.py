"""Registro central de operaciones para enc, dec, pipe, magic y el menu interactivo."""

from dataclasses import dataclass
from typing import Callable

from juf.core import classic, compression, crypto_utils, encodings, hashes, xor

# Firma comun: (datos, parametros_opcionales) -> bytes
TransformFn = Callable[[bytes, dict[str, str]], bytes]
DetectFn = Callable[[bytes], bool]


@dataclass(frozen=True)
class Operation:
    name: str
    category: str
    description: str
    encode: TransformFn | None = None
    decode: TransformFn | None = None
    detect: DetectFn | None = None
    auto_magic: bool = False
    aliases: tuple[str, ...] = ()
    params_hint: str = ""


def _simple(fn: Callable[[bytes], bytes]) -> TransformFn:
    """Adapta una funcion (bytes) -> bytes a la firma con dict de parametros."""
    def wrapper(data: bytes, _params: dict[str, str]) -> bytes:
        return fn(data)
    return wrapper


def _xor_transform(data: bytes, params: dict[str, str]) -> bytes:
    if "hex_key" in params:
        key = bytes.fromhex(params["hex_key"].strip())
    elif "k" in params:
        key = params["k"].encode("utf-8")
    elif "key" in params:
        key = params["key"].encode("utf-8")
    else:
        raise ValueError("xor requiere parametro k=<clave> o hex_key=<hex>")
    return xor.xor_repeat(data, key)


def _caesar_encode(data: bytes, params: dict[str, str]) -> bytes:
    shift = int(params.get("shift", params.get("s", "13")))
    return classic.caesar_encode(data, shift)


def _caesar_decode(data: bytes, params: dict[str, str]) -> bytes:
    shift = int(params.get("shift", params.get("s", "13")))
    return classic.caesar_decode(data, shift)


def _vigenere_encode(data: bytes, params: dict[str, str]) -> bytes:
    key = params.get("k") or params.get("key")
    if not key:
        raise ValueError("vigenere requiere parametro k=<clave>")
    return classic.vigenere_encode(data, key)


def _vigenere_decode(data: bytes, params: dict[str, str]) -> bytes:
    key = params.get("k") or params.get("key")
    if not key:
        raise ValueError("vigenere requiere parametro k=<clave>")
    return classic.vigenere_decode(data, key)


def _railfence_encode(data: bytes, params: dict[str, str]) -> bytes:
    rails = int(params.get("rails", params.get("r", "3")))
    return classic.railfence_encode(data, rails)


def _railfence_decode(data: bytes, params: dict[str, str]) -> bytes:
    rails = int(params.get("rails", params.get("r", "3")))
    return classic.railfence_decode(data, rails)


def _affine_encode(data: bytes, params: dict[str, str]) -> bytes:
    a = int(params.get("a", "5"))
    b = int(params.get("b", "8"))
    return classic.affine_encode(data, a, b)


def _affine_decode(data: bytes, params: dict[str, str]) -> bytes:
    a = int(params.get("a", "5"))
    b = int(params.get("b", "8"))
    return classic.affine_decode(data, a, b)


def _rc4_transform(data: bytes, params: dict[str, str]) -> bytes:
    if "hex_key" in params:
        key = bytes.fromhex(params["hex_key"].strip())
    elif "k" in params:
        key = params["k"].encode("utf-8")
    elif "key" in params:
        key = params["key"].encode("utf-8")
    else:
        raise ValueError("rc4 requiere parametro k=<clave> o hex_key=<hex>")
    return crypto_utils.rc4(data, key)


def _hmac_transform(data: bytes, params: dict[str, str]) -> bytes:
    key = params.get("k") or params.get("key")
    if not key:
        raise ValueError("hmac requiere parametro k=<clave>")
    algo = params.get("algo", "sha256")
    return hashes.hmac_digest(data, key.encode("utf-8"), algorithm=algo)


def _looks_like_alpha_text(data: bytes) -> bool:
    if len(data) < 6:
        return False
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    letters = sum(1 for b in data if 65 <= b <= 90 or 97 <= b <= 122)
    return printable == len(data) and (letters / len(data)) >= 0.65


OPERATIONS: list[Operation] = [
    # Encodings
    Operation(
        name="b64", category="encoding", description="Base64 (estandar o URL-safe, auto-padding)",
        encode=_simple(encodings.encode_b64), decode=_simple(encodings.decode_b64),
        detect=encodings.looks_like_b64, auto_magic=True, aliases=("base64",),
    ),
    Operation(
        name="b64url", category="encoding", description="Base64 URL-safe sin padding",
        encode=_simple(encodings.encode_b64url), decode=_simple(encodings.decode_b64url),
    ),
    Operation(
        name="b32", category="encoding", description="Base32 (auto-padding)",
        encode=_simple(encodings.encode_b32), decode=_simple(encodings.decode_b32),
        detect=encodings.looks_like_b32, auto_magic=True, aliases=("base32",),
    ),
    Operation(
        name="b58", category="encoding", description="Base58 (alfabeto Bitcoin)",
        encode=_simple(encodings.encode_b58), decode=_simple(encodings.decode_b58),
        aliases=("base58",),
    ),
    Operation(
        name="b85", category="encoding", description="Base85 (RFC 1924)",
        encode=_simple(encodings.encode_b85), decode=_simple(encodings.decode_b85),
        aliases=("base85",),
    ),
    Operation(
        name="a85", category="encoding", description="Ascii85 (Adobe)",
        encode=_simple(encodings.encode_ascii85), decode=_simple(encodings.decode_ascii85),
        aliases=("ascii85",),
    ),
    Operation(
        name="hex", category="encoding", description="Hexadecimal (acepta espacios y prefijo 0x)",
        encode=_simple(encodings.encode_hex), decode=_simple(encodings.decode_hex),
        detect=encodings.looks_like_hex, auto_magic=True,
    ),
    Operation(
        name="url", category="encoding", description="URL percent-encoding",
        encode=_simple(encodings.encode_url), decode=_simple(encodings.decode_url),
        detect=encodings.looks_like_url, auto_magic=True,
    ),
    Operation(
        name="html", category="encoding", description="Entidades HTML (&lt;, &#65;, etc.)",
        encode=_simple(encodings.encode_html), decode=_simple(encodings.decode_html),
        detect=encodings.looks_like_html, auto_magic=True,
    ),
    Operation(
        name="bin", category="encoding", description="Binario (bloques de 8 bits)",
        encode=_simple(encodings.encode_binary), decode=_simple(encodings.decode_binary),
        detect=encodings.looks_like_binary, auto_magic=True, aliases=("binary",),
    ),
    Operation(
        name="oct", category="encoding", description="ASCII octal (ej. '110 157 154 141')",
        encode=_simple(encodings.encode_octal), decode=_simple(encodings.decode_octal),
        detect=encodings.looks_like_octal, auto_magic=True, aliases=("octal",),
    ),
    Operation(
        name="dec", category="encoding", description="ASCII decimal <-> frase (ej. '72 111 108 97')",
        encode=_simple(encodings.encode_decimal), decode=_simple(encodings.decode_decimal),
        detect=encodings.looks_like_decimal, auto_magic=True, aliases=("ascii", "decimal"),
    ),
    Operation(
        name="morse", category="encoding", description="Codigo Morse (puntos, rayas y '/')",
        encode=_simple(encodings.encode_morse), decode=_simple(encodings.decode_morse),
        detect=encodings.looks_like_morse, auto_magic=True,
    ),
    Operation(
        name="reverse", category="encoding", description="Invierte el orden de bytes/texto",
        encode=_simple(encodings.encode_reverse), decode=_simple(encodings.decode_reverse),
        aliases=("rev",),
    ),
    Operation(
        name="jwt", category="encoding", description="Inspecciona header y payload de un JWT",
        decode=_simple(encodings.decode_jwt),
        detect=encodings.looks_like_jwt,
    ),

    # Compresion
    Operation(
        name="gzip", category="compression", description="Compresion gzip",
        encode=_simple(compression.encode_gzip), decode=_simple(compression.decode_gzip),
        detect=compression.is_gzip, auto_magic=True, aliases=("gz",),
    ),
    Operation(
        name="zlib", category="compression", description="Compresion zlib",
        encode=_simple(compression.encode_zlib), decode=_simple(compression.decode_zlib),
        detect=compression.is_zlib, auto_magic=True,
    ),
    Operation(
        name="bz2", category="compression", description="Compresion bzip2",
        encode=_simple(compression.encode_bz2), decode=_simple(compression.decode_bz2),
        detect=compression.is_bz2, auto_magic=True, aliases=("bzip2",),
    ),
    Operation(
        name="lzma", category="compression", description="Compresion xz / LZMA",
        encode=_simple(compression.encode_lzma), decode=_simple(compression.decode_lzma),
        detect=compression.is_lzma, auto_magic=True, aliases=("xz",),
    ),

    # Clasicos & XOR
    Operation(
        name="rot13", category="classic", description="ROT13 (letras A-Z / a-z)",
        encode=_simple(classic.rot13), decode=_simple(classic.rot13),
        detect=_looks_like_alpha_text, auto_magic=True,
    ),
    Operation(
        name="rot47", category="classic", description="ROT47 (ASCII imprimible 33-126)",
        encode=_simple(classic.rot47), decode=_simple(classic.rot47),
    ),
    Operation(
        name="atbash", category="classic", description="Atbash (A<->Z)",
        encode=_simple(classic.atbash), decode=_simple(classic.atbash),
    ),
    Operation(
        name="caesar", category="classic", description="Cifrado Cesar",
        encode=_caesar_encode, decode=_caesar_decode, params_hint="shift=13",
    ),
    Operation(
        name="vigenere", category="classic", description="Cifrado Vigenere",
        encode=_vigenere_encode, decode=_vigenere_decode, params_hint="k=clave",
        aliases=("vig",),
    ),
    Operation(
        name="railfence", category="classic", description="Transposicion Rail Fence",
        encode=_railfence_encode, decode=_railfence_decode, params_hint="rails=3",
        aliases=("rail",),
    ),
    Operation(
        name="affine", category="classic", description="Cifrado Afin (a*x + b mod 26)",
        encode=_affine_encode, decode=_affine_decode, params_hint="a=5,b=8",
    ),
    Operation(
        name="bacon", category="classic", description="Cifrado Bacon (A/B de 5 bits)",
        encode=_simple(classic.bacon_encode), decode=_simple(classic.bacon_decode),
    ),
    Operation(
        name="xor", category="crypto", description="XOR con clave repetida",
        encode=_xor_transform, decode=_xor_transform, params_hint="k=clave o hex_key=deadbeef",
    ),
    Operation(
        name="rc4", category="crypto", description="Cifrado/descifrado RC4 (simetrico)",
        encode=_rc4_transform, decode=_rc4_transform, params_hint="k=clave o hex_key=deadbeef",
    ),
    Operation(
        name="long", category="crypto", description="bytes <-> entero decimal/hex (RSA)",
        encode=_simple(crypto_utils.bytes_to_long_str), decode=_simple(crypto_utils.long_str_to_bytes),
        aliases=("int", "bytes2int", "long2bytes"),
    ),

    # Hashes (solo forward / encode)
    Operation(
        name="md5", category="hash", description="Hash MD5 (hex)",
        encode=_simple(hashes.md5),
    ),
    Operation(
        name="sha1", category="hash", description="Hash SHA-1 (hex)",
        encode=_simple(hashes.sha1),
    ),
    Operation(
        name="sha256", category="hash", description="Hash SHA-256 (hex)",
        encode=_simple(hashes.sha256),
    ),
    Operation(
        name="sha512", category="hash", description="Hash SHA-512 (hex)",
        encode=_simple(hashes.sha512),
    ),
    Operation(
        name="blake2b", category="hash", description="Hash BLAKE2b (hex)",
        encode=_simple(hashes.blake2b),
    ),
    Operation(
        name="crc32", category="hash", description="Checksum CRC32 (hex)",
        encode=_simple(hashes.crc32),
    ),
    Operation(
        name="hmac", category="hash", description="HMAC (sha256 por defecto)",
        encode=_hmac_transform, params_hint="k=clave,algo=sha256",
    ),
]


def _build_lookup() -> dict[str, Operation]:
    mapping: dict[str, Operation] = {}
    for op in OPERATIONS:
        mapping[op.name.lower()] = op
        for alias in op.aliases:
            mapping[alias.lower()] = op
    return mapping


_LOOKUP = _build_lookup()


def get_operation(name: str) -> Operation:
    key = name.strip().lower()
    if key not in _LOOKUP:
        raise ValueError(f"Operacion desconocida: {name!r}. Usa 'juf list' para ver todas.")
    return _LOOKUP[key]


def list_operations(category: str | None = None) -> list[Operation]:
    if category is None:
        return list(OPERATIONS)
    cat = category.lower()
    return [op for op in OPERATIONS if op.category == cat]


def encodable_names() -> list[str]:
    return [op.name for op in OPERATIONS if op.encode is not None]


def decodable_names() -> list[str]:
    return [op.name for op in OPERATIONS if op.decode is not None]


def magic_operations() -> list[Operation]:
    return [op for op in OPERATIONS if op.auto_magic and op.detect is not None and op.decode is not None]


def run_encode(name: str, data: bytes, params: dict[str, str] | None = None) -> bytes:
    op = get_operation(name)
    if op.encode is None:
        raise ValueError(f"La operacion '{op.name}' no soporta encode.")
    return op.encode(data, params or {})


def run_decode(name: str, data: bytes, params: dict[str, str] | None = None) -> bytes:
    op = get_operation(name)
    if op.decode is None:
        raise ValueError(f"La operacion '{op.name}' no soporta decode.")
    return op.decode(data, params or {})

