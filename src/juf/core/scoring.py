"""Heuristica de puntuacion para detectar texto plano y archivos utiles en CTFs."""

from collections import Counter
import math
import re

# Prefijos comunes de flags (puedes agregar los de tu competencia)
FLAG_PREFIXES = (
    b"flag{", b"ctf{", b"htb{", b"th{", b"picoctf{", b"emi{", b"thm{",
    b"seccon{", b"ductf{", b"corctf{", b"uiuctf{",
)

COMMON_WORDS = {
    b"the", b"and", b"for", b"with", b"this", b"that", b"from", b"have",
    b"flag", b"ctf", b"key", b"secret", b"password", b"host", b"admin",
    b"que", b"los", b"las", b"para", b"una", b"con", b"por", b"del",
}

# Frecuencias aproximadas de letras en ingles (para chi-cuadrado)
_EN_FREQ: dict[int, float] = {
    ord("a"): 0.08167, ord("b"): 0.01492, ord("c"): 0.02782, ord("d"): 0.04253,
    ord("e"): 0.12702, ord("f"): 0.02228, ord("g"): 0.02015, ord("h"): 0.06094,
    ord("i"): 0.06966, ord("j"): 0.00153, ord("k"): 0.00772, ord("l"): 0.04025,
    ord("m"): 0.02406, ord("n"): 0.06749, ord("o"): 0.07507, ord("p"): 0.01929,
    ord("q"): 0.00095, ord("r"): 0.05987, ord("s"): 0.06327, ord("t"): 0.09056,
    ord("u"): 0.02758, ord("v"): 0.00978, ord("w"): 0.02360, ord("x"): 0.00150,
    ord("y"): 0.01974, ord("z"): 0.00074,
}

# Frecuencias aproximadas de letras en espanol
_ES_FREQ: dict[int, float] = {
    ord("a"): 0.12525, ord("b"): 0.01420, ord("c"): 0.04680, ord("d"): 0.05860,
    ord("e"): 0.13680, ord("f"): 0.00690, ord("g"): 0.01010, ord("h"): 0.00700,
    ord("i"): 0.06250, ord("j"): 0.00440, ord("k"): 0.00020, ord("l"): 0.04970,
    ord("m"): 0.03150, ord("n"): 0.06710, ord("o"): 0.08680, ord("p"): 0.02510,
    ord("q"): 0.00880, ord("r"): 0.06870, ord("s"): 0.07980, ord("t"): 0.04630,
    ord("u"): 0.03930, ord("v"): 0.00900, ord("w"): 0.00010, ord("x"): 0.00220,
    ord("y"): 0.00900, ord("z"): 0.00520,
}

# Firmas de archivo que dan bonus cuando magic las descubre
_FILE_MAGIC_PREFIXES = (
    b"\x89PNG\r\n\x1a\n",
    b"%PDF-",
    b"PK\x03\x04",
    b"\x7fELF",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"SQLite format 3\x00",
)

_HEX_RE = re.compile(rb"^[0-9a-fA-F\s]+$")
_B64_RE = re.compile(rb"^[A-Za-z0-9+/=\s_-]+$")


def _chi_squared(counts: Counter[int], total: int, freq_table: dict[int, float]) -> float:
    score = 0.0
    for code, expected_ratio in freq_table.items():
        observed = counts.get(code, 0)
        expected = total * expected_ratio
        score += ((observed - expected) ** 2) / expected
    return score


def _entropy(data: bytes) -> float:
    length = len(data)
    if length == 0:
        return 0.0
    counts = Counter(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def score_plaintext(data: bytes) -> float:
    """Devuelve un puntaje alto si data parece texto humano, una flag o un archivo conocido."""
    if not data:
        return -1000.0

    # Bonus fuerte si se revelo una cabecera de archivo binaria valida
    for sig in _FILE_MAGIC_PREFIXES:
        if data.startswith(sig):
            return 90.0

    length = len(data)
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    non_printable = length - printable
    printable_ratio = printable / length

    score = printable_ratio * 40.0
    score -= non_printable * 3.0

    if printable_ratio < 0.7:
        return round(score, 2)

    spaces = data.count(b" ")
    low = data.lower()
    letter_counts = Counter(b for b in low if 97 <= b <= 122)
    letters = sum(letter_counts.values())
    vowels = sum(letter_counts.get(v, 0) for v in b"aeiou")

    if spaces > 0:
        space_ratio = spaces / length
        if 0.08 <= space_ratio <= 0.25:
            score += 20.0
        else:
            score += 8.0

    if letters > 0:
        vowel_ratio = vowels / letters
        if 0.28 <= vowel_ratio <= 0.50:
            score += 15.0

    # Chi-cuadrado: favorece texto con distribucion natural (ingles o espanol)
    if letters >= 10:
        chi_en = _chi_squared(letter_counts, letters, _EN_FREQ)
        chi_es = _chi_squared(letter_counts, letters, _ES_FREQ)
        best_chi = min(chi_en, chi_es)
        # Normalizar respecto a longitud para que no dependa solo del tamano
        norm_chi = best_chi / letters
        if norm_chi < 1.2:
            score += 22.0
        elif norm_chi < 2.5:
            score += 12.0
        elif norm_chi < 4.0:
            score += 4.0
        else:
            score -= 6.0

    # Entropia: texto natural suele estar entre 3.2 y 5.2 bits/byte
    if length >= 16:
        ent = _entropy(data)
        if 3.2 <= ent <= 5.2:
            score += 8.0
        elif ent > 6.5:
            score -= 10.0

    # Bonus enorme si aparece un prefijo de flag
    for prefix in FLAG_PREFIXES:
        if prefix in low:
            score += 120.0

    # Bonus por palabras comunes (ingles y espanol)
    words = re.findall(rb"[a-z]{3,}", low)
    hits = sum(1 for w in words if w in COMMON_WORDS)
    score += min(hits * 15.0, 45.0)

    # Penalizar cadenas que aun parecen hex o base64 sin decodificar
    stripped = data.strip()
    if b" " not in stripped and len(stripped) >= 8:
        if len(stripped) % 2 == 0 and _HEX_RE.match(stripped):
            score -= 35.0
        elif len(stripped) % 4 == 0 and _B64_RE.match(stripped):
            score -= 25.0

    return round(score, 2)
