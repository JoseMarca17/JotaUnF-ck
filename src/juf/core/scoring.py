import re

# Se  puede incluir los inicios de flag que se quiera
FLAG_PREFIXES = (b"flag{", b"ctf{", b"htb{", b"th{", b"picoctf{", b"emi{")
COMMON_WORDS = {
    b"the", b"and", b"for", b"with", b"this", b"that",
    b"flag", b"ctf", b"key", b"secret", b"password", b"host",
    b"que", b"los", b"las", b"para", b"una", b"con", b"por",
}

_HEX_RE = re.compile(rb"^[0-9a-fA-F\s]+$")
_B64_RE = re.compile(rb"^[A-Za-z0-9+/=\s_-]+$")

def score_plaintext(data: bytes) -> float:
    if not data:
        return -1000.0
    
    length = len(data)
    printable = sum(1 for b in data if 32 <=b<127 or b in (9,10,13))
    non_printable = length - printable
    
    score = (printable / length)*40.0
    score-= non_printable *3.0
    
    if printable / length < 0.7:
        return score
    
    spaces = data.count(b" ")
    letters = sum(1 for b in data if 65 <= b <= 90 or 97 <= b <= 122)
    vowels = sum(1 for b in data.lower() if b in b"aeiou")
    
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

    low = data.lower()
    for prefix in FLAG_PREFIXES:
        if prefix in low:
            score += 120.0
    
    words =  re.findall(rb"[a-z]{3,}", low)
    hits = sum(1 for w in words if w in COMMON_WORDS)
    score += min(hits*15.0, 45.0)
    
    stripped = data.strip()
    if b" " not in stripped and len(stripped) >= 8:
        if len(stripped) % 2 == 0 and _HEX_RE.match(stripped):
            score -= 35.0
        elif len(stripped) % 4 == 0 and _B64_RE.match(stripped):
            score -= 25.0

    return round(score, 2)