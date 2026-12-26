"""Motor Magic con beam search para pelar capas de encoding, compresion, clasicos y XOR."""

from dataclasses import dataclass

from juf.core import encodings, registry, xor
from juf.core.scoring import score_plaintext


@dataclass(frozen=True)
class MagicResult:
    data: bytes
    path: tuple[str, ...]
    score: float


def _score_with_crib(data: bytes, crib_low: bytes | None) -> float:
    score = score_plaintext(data)
    if crib_low and crib_low in data.lower():
        score += 200.0
    return score


def solve(
    data: bytes,
    max_depth: int = 5,
    top: int = 5,
    try_xor: bool = True,
    crib: bytes | None = None,
    beam_width: int = 12,
    xor_top: int = 2,
) -> list[MagicResult]:
    """
    Explora transformaciones por niveles usando beam search (conservando los mejores K estados).
    Evita explosion combinatoria y permite combinar capas como hex -> xor -> gzip -> b64.
    """
    if not data:
        return []

    crib_low = crib.lower() if crib else None
    ops = registry.magic_operations()

    initial_score = _score_with_crib(data, crib_low)
    root = MagicResult(data=data, path=(), score=initial_score)

    all_results: list[MagicResult] = [root]
    visited: set[bytes] = {data}
    frontier: list[MagicResult] = [root]

    for _depth in range(max_depth):
        next_layer: list[MagicResult] = []

        for state in frontier:
            current = state.data
            path = state.path
            current_score = score_plaintext(current)

            # 1. Transformaciones registradas con auto_magic=True
            for op in ops:
                assert op.detect is not None and op.decode is not None
                if not op.detect(current):
                    continue
                try:
                    nxt = op.decode(current, {})
                except Exception:
                    continue

                if not nxt or nxt in visited:
                    continue

                visited.add(nxt)
                new_result = MagicResult(
                    data=nxt,
                    path=path + (op.name,),
                    score=_score_with_crib(nxt, crib_low),
                )
                all_results.append(new_result)
                next_layer.append(new_result)

            # 2. Probar reverse si parece b64/hex invertido (ej. '==' al inicio)
            stripped = current.strip()
            if stripped.startswith((b"=", b"==")):
                rev = encodings.decode_reverse(stripped)
                if rev not in visited:
                    visited.add(rev)
                    rev_res = MagicResult(
                        data=rev,
                        path=path + ("reverse",),
                        score=_score_with_crib(rev, crib_low),
                    )
                    all_results.append(rev_res)
                    next_layer.append(rev_res)

            # 3. Fuerza bruta XOR de 1 byte (conservar los mejores xor_top que mejoren score)
            if try_xor:
                candidates = xor.xor_brute_1byte(current, top=xor_top, crib=crib)
                for cand in candidates:
                    if cand.data in visited:
                        continue
                    # Comparar contra el score puro + bonus si hay mejora real
                    if cand.score > current_score + 15.0:
                        visited.add(cand.data)
                        xor_res = MagicResult(
                            data=cand.data,
                            path=path + (f"xor(0x{cand.key:02x})",),
                            score=cand.score,
                        )
                        all_results.append(xor_res)
                        next_layer.append(xor_res)

        if not next_layer:
            break

        next_layer.sort(key=lambda r: r.score, reverse=True)
        frontier = next_layer[:beam_width]

    all_results.sort(key=lambda r: r.score, reverse=True)
    return all_results[:top]
