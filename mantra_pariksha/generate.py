"""Diceware-style passphrase generation with the `secrets` CSPRNG."""

from __future__ import annotations

import math
import secrets
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import List

SYMBOLS = "!#$%&*+-=?@^_~"


@lru_cache(maxsize=1)
def wordlist() -> List[str]:
    """EFF large wordlist (7776 words, about 12.9 bits each)."""
    text = resources.files("mantra_pariksha").joinpath(
        "data/eff_large_wordlist.txt").read_text(encoding="utf-8")
    words = [w.strip() for w in text.splitlines() if w.strip()]
    return sorted(set(words))


@dataclass
class Passphrase:
    text: str
    entropy_bits: float


def generate(words: int = 6, separator: str = "-", capitalize: bool = False,
             add_digit: bool = False, add_symbol: bool = False) -> Passphrase:
    if words < 1:
        raise ValueError("words must be >= 1")
    wl = wordlist()
    chosen = [secrets.choice(wl) for _ in range(words)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    bits = words * math.log2(len(wl))
    if add_digit:
        k = secrets.randbelow(words)
        chosen[k] += str(secrets.randbelow(10))
        bits += math.log2(10 * words)
    if add_symbol:
        k = secrets.randbelow(words)
        chosen[k] += secrets.choice(SYMBOLS)
        bits += math.log2(len(SYMBOLS) * words)
    return Passphrase(separator.join(chosen), bits)
