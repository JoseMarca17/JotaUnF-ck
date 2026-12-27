"""Utilidades criptograficas adicionales para CTFs (RC4 y conversiones bytes <-> entero)."""


def rc4(data: bytes, key: bytes) -> bytes:
    """Cifrado/descifrado RC4 (simetrico: aplicar dos veces recupera el original)."""
    if not key:
        raise ValueError("La clave RC4 no puede estar vacia")

    # KSA (Key Scheduling Algorithm)
    s = list(range(256))
    j = 0
    key_len = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % key_len]) % 256
        s[i], s[j] = s[j], s[i]

    # PRGA (Pseudo-Random Generation Algorithm)
    i = 0
    j = 0
    out = bytearray()
    for byte in data:
        i = (i + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        keystream_byte = s[(s[i] + s[j]) % 256]
        out.append(byte ^ keystream_byte)

    return bytes(out)


def bytes_to_long_str(data: bytes) -> bytes:
    """Convierte bytes a su representacion entera decimal (muy usada en retos RSA)."""
    return str(int.from_bytes(data, byteorder="big")).encode("ascii")


def long_str_to_bytes(data: bytes) -> bytes:
    """Convierte un entero decimal o hexadecimal (0x...) a bytes big-endian."""
    text = data.decode("ascii").strip()
    if not text:
        raise ValueError("Entrada numerica vacia")
    value = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
    if value < 0:
        raise ValueError("El entero no puede ser negativo")
    if value == 0:
        return b"\x00"
    length = (value.bit_length() + 7) // 8
    return value.to_bytes(length, byteorder="big")

