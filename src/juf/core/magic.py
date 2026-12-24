from collections import deque
from dataclasses import dataclass
from typing import Callable

from juf.core import compression, encodings, xor
from juf.core.scoring import score_plaintext

@dataclass(frozen=True)
class MagicResult:
    data: bytes
    path: tuple[str, ...]
    score : float

Detector = Callable[[bytes], bool]
Decoder = Callable[[bytes], bytes]

TRANSFORMS: list[tuple[str, Detector, Decoder]] = [
    ("gzip", compression.is_gzip, compression.decode_gzip),
    ("zlib", compression.is_zlib, compression.decode_zlib),
    ("binary", encodings.looks_like_binary, encodings.decode_binary),
    ("hex", encodings.looks_like_hex, encodings.decode_hex),
    ("b32", encodings.looks_like_b32, encodings.decode_b32),
    ("b64", encodings.looks_like_b64, encodings.decode_b64),
]

def solve(
    data: bytes,
    max_depth: int = 5,
    top: int = 5,
    try_xor: bool = True,
    crib: bytes | None = None,
) -> list[MagicResult]:
    
    if not data:
        return []

    initial_score = score_plaintext(data)
    if crib and crib.lower() in data.lower():
        initial_score += 200.0

    results: list[MagicResult] = [MagicResult(data=data, path=(), score=initial_score)]
    visited: set[bytes] = {data}
    queue: deque[tuple[bytes, tuple[str, ...]]] = deque([(data, ())])

    while queue:
        current, path = queue.popleft()
        if len(path) >= max_depth:
            continue

        for name, detector, decoder in TRANSFORMS:
            if not detector(current):
                continue
            try:
                nxt = decoder(current)
            except Exception:
                continue

            if not nxt or nxt in visited:
                continue

            visited.add(nxt)
            new_path = path + (name,)
            score = score_plaintext(nxt)
            if crib and crib.lower() in nxt.lower():
                score += 200.0

            results.append(MagicResult(data=nxt, path=new_path, score=score))
            queue.append((nxt, new_path))

        if try_xor:
            candidates = xor.xor_brute_1byte(current, top=1, crib=crib)
            if candidates:
                best = candidates[0]
                if best.data not in visited and best.score > score_plaintext(current) + 15.0:
                    visited.add(best.data)
                    new_path = path + (f"xor(0x{best.key:02x})",)
                    results.append(MagicResult(data=best.data, path=new_path, score=best.score))
                    queue.append((best.data, new_path))

    results.sort(key=lambda r: r.score, reverse=True)
    return results[:top]