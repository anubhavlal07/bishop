from __future__ import annotations

from math import comb, sqrt

Z95 = 1.959963984540054


def wilson(successes: int, total: int, z: float = Z95) -> tuple[float, float]:
    if total <= 0:
        return (0.0, 1.0)
    p = successes / total
    denominator = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denominator
    margin = z * sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    low = 0.0 if successes == 0 else max(0.0, centre - margin)
    high = 1.0 if successes == total else min(1.0, centre + margin)
    return (round(low, 4), round(high, 4))


def proportion(flags: list[bool]) -> dict[str, object]:
    successes, total = sum(flags), len(flags)
    return {
        "successes": successes,
        "eligible": total,
        "rate": round(successes / total, 4) if total else None,
        "ci95": list(wilson(successes, total)) if total else None,
    }


def mcnemar_exact(only_first: int, only_second: int) -> float:
    n = only_first + only_second
    if n == 0:
        return 1.0
    tail = sum(comb(n, i) for i in range(min(only_first, only_second) + 1)) / 2**n
    return round(min(1.0, 2 * tail), 4)
