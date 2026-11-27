"""Password strength analysis.

The estimator works like a small, dependency-free cousin of zxcvbn:

1. find every pattern match in the password (common-password dictionary,
   l33t and reversed variants, keyboard walks, sequences, repeats, dates),
2. assign each match a guess count an attacker trying that pattern first
   would need,
3. pick the cheapest way to cover the whole password with matches plus
   brute-forced leftover characters (dynamic programming over positions).

The result is a guess count; crack times follow from attacker guess rates.
"""

from __future__ import annotations

import math
import re
import string
from dataclasses import dataclass, field
from datetime import date
from functools import lru_cache
from importlib import resources
from itertools import product
from typing import Dict, List, Optional, Tuple

REFERENCE_YEAR = date.today().year
MIN_SUBSTRING = 3


# ---------------------------------------------------------------- data ---

@lru_cache(maxsize=1)
def common_passwords() -> Dict[str, int]:
    """Map of lowercase common password -> popularity rank (1 = most used)."""
    text = resources.files("mantra_pariksha").joinpath(
        "data/common_passwords.txt").read_text(encoding="utf-8")
    ranks: Dict[str, int] = {}
    for i, line in enumerate(text.splitlines(), start=1):
        word = line.strip().lower()
        if word and word not in ranks:
            ranks[word] = i
    return ranks


@lru_cache(maxsize=1)
def english_words() -> frozenset:
    """Common English words (the EFF large wordlist, also used by the
    passphrase generator)."""
    text = resources.files("mantra_pariksha").joinpath(
        "data/eff_large_wordlist.txt").read_text(encoding="utf-8")
    return frozenset(w.strip().lower() for w in text.splitlines() if w.strip())


MIN_WORD = 4


# ------------------------------------------------------------ charsets ---

CHARSETS = [
    ("lowercase", string.ascii_lowercase),
    ("uppercase", string.ascii_uppercase),
    ("digits", string.digits),
    ("symbols", string.punctuation + " "),
]


def charset_classes(pw: str) -> List[str]:
    found = []
    for name, chars in CHARSETS:
        if any(c in chars for c in pw):
            found.append(name)
    if any(ord(c) > 127 for c in pw):
        found.append("unicode")
    return found


def pool_size(pw: str) -> int:
    sizes = {"lowercase": 26, "uppercase": 26, "digits": 10,
             "symbols": len(string.punctuation) + 1, "unicode": 100}
    return max(1, sum(sizes[c] for c in charset_classes(pw)))


def naive_entropy(pw: str) -> float:
    """Classic length * log2(pool) estimate (an upper bound)."""
    if not pw:
        return 0.0
    return len(pw) * math.log2(pool_size(pw))


# ------------------------------------------------------------- matches ---

@dataclass
class Match:
    kind: str          # dictionary, keyboard, sequence, repeat, date, year
    i: int             # start index (inclusive)
    j: int             # end index (inclusive)
    token: str
    guesses: float
    info: Dict[str, object] = field(default_factory=dict)

    @property
    def length(self) -> int:
        return self.j - self.i + 1

    def describe(self) -> str:
        k = self.kind
        if k == "dictionary":
            bits = [f"common password #{self.info['rank']}"]
            if self.info.get("l33t"):
                bits.append("l33t")
            if self.info.get("reversed"):
                bits.append("reversed")
            return ", ".join(bits)
        if k == "word":
            bits = ["English word"]
            if self.info.get("l33t"):
                bits.append("l33t")
            if self.info.get("reversed"):
                bits.append("reversed")
            return ", ".join(bits)
        if k == "keyboard":
            return f"keyboard walk, {self.info['turns']} turn(s)"
        if k == "sequence":
            return f"{self.info['direction']} {self.info['alphabet']} sequence"
        if k == "repeat":
            return f"'{self.info['unit_len']}'-char unit repeated " \
                   f"{self.info['count']}x"
        if k == "date":
            return f"date ({self.info['format']})"
        if k == "year":
            return "year"
        return k


L33T_TABLE: Dict[str, Tuple[str, ...]] = {
    "4": ("a",), "@": ("a",), "8": ("b",), "(": ("c",), "{": ("c",),
    "3": ("e",), "6": ("g",), "9": ("g",), "1": ("i", "l"), "!": ("i",),
    "|": ("i", "l"), "0": ("o",), "$": ("s",), "5": ("s",), "7": ("t",),
    "+": ("t",), "2": ("z",), "%": ("x",),
}
_MAX_L33T_VARIANTS = 64


def _l33t_variants(token: str) -> List[Tuple[str, int]]:
    """Return (decoded, substitutions) variants of a lowercase token."""
    positions = [(k, c) for k, c in enumerate(token) if c in L33T_TABLE]
    if not positions:
        return []
    choices = [L33T_TABLE[c] for _, c in positions]
    out = []
    for combo in product(*choices):
        chars = list(token)
        for (k, _), rep in zip(positions, combo):
            chars[k] = rep
        out.append(("".join(chars), len(positions)))
        if len(out) >= _MAX_L33T_VARIANTS:
            break
    return out


def _nck(n: int, k: int) -> int:
    return math.comb(n, k) if 0 <= k <= n else 0


def _uppercase_variations(token: str) -> int:
    if token.islower() or not any(c.isalpha() for c in token):
        return 1
    if token.isupper() or (token[0].isupper() and token[1:].islower()) or \
            (token[-1].isupper() and token[:-1].islower()):
        return 2
    upper = sum(1 for c in token if c.isupper())
    lower = sum(1 for c in token if c.islower())
    return max(2, sum(_nck(upper + lower, k)
                      for k in range(1, min(upper, lower) + 1)))


def dictionary_matches(pw: str) -> List[Match]:
    ranks = common_passwords()
    words = english_words()
    lower = pw.lower()
    n = len(pw)
    found: List[Match] = []
    for i in range(n):
        for j in range(i, n):
            if j - i + 1 < MIN_SUBSTRING and not (i == 0 and j == n - 1):
                continue
            tok_l = lower[i:j + 1]
            tok = pw[i:j + 1]
            upper_var = _uppercase_variations(tok)
            cands = [(tok_l, 0, False), (tok_l[::-1], 0, True)]
            for dec, subs in _l33t_variants(tok_l):
                cands.append((dec, subs, False))
            best: Optional[Match] = None
            for word, subs, rev in cands:
                rank = ranks.get(word)
                kind = "dictionary"
                if rank is None:
                    if len(word) < MIN_WORD or word not in words:
                        continue
                    # Plain English word: assume an attacker tries the
                    # whole word list uniformly.
                    rank = len(words)
                    kind = "word"
                if rev and word == tok_l:
                    continue  # palindrome; already covered
                g = rank * upper_var * (2 if rev else 1) * (2 ** subs if subs else 1)
                if best is None or g < best.guesses:
                    best = Match(kind, i, j, tok, float(g),
                                 {"rank": rank, "word": word,
                                  "l33t": subs > 0, "reversed": rev})
            if best:
                found.append(best)
    return found


# Keyboard layout: (row, x) coordinates with the usual row stagger.
_ROWS = [
    ("`1234567890-=", "~!@#$%^&*()_+", 0.0),
    ("qwertyuiop[]\\", "QWERTYUIOP{}|", 1.5),
    ("asdfghjkl;'", "ASDFGHJKL:\"", 1.75),
    ("zxcvbnm,./", "ZXCVBNM<>?", 2.25),
]
_KEYPOS: Dict[str, Tuple[int, float, bool]] = {}
for _r, (_plain, _shift, _off) in enumerate(_ROWS):
    for _c, (_p, _s) in enumerate(zip(_plain, _shift)):
        _KEYPOS[_p] = (_r, _c + _off, False)
        _KEYPOS[_s] = (_r, _c + _off, True)
_KEYBOARD_STARTS = 47
_KEYBOARD_DEGREE = 4.6


def _key_step(a: str, b: str) -> Optional[Tuple[int, int]]:
    pa, pb = _KEYPOS.get(a), _KEYPOS.get(b)
    if not pa or not pb:
        return None
    dr = pb[0] - pa[0]
    dx = pb[1] - pa[1]
    if dr == 0 and abs(dx) == 1:
        return (0, 1 if dx > 0 else -1)
    if abs(dr) == 1 and abs(dx) <= 1.0:
        return (dr, 0 if abs(dx) <= 0.5 else (1 if dx > 0 else -1))
    return None


def keyboard_matches(pw: str, min_len: int = 4) -> List[Match]:
    found = []
    n = len(pw)
    i = 0
    while i < n - 1:
        j = i
        turns = 1
        last_dir = None
        shifted = 0
        while j + 1 < n:
            step = _key_step(pw[j], pw[j + 1])
            if step is None:
                break
            if last_dir is not None and step != last_dir:
                turns += 1
            last_dir = step
            j += 1
        if j - i + 1 >= min_len:
            tok = pw[i:j + 1]
            shifted = sum(1 for c in tok if _KEYPOS[c][2])
            g = _KEYBOARD_STARTS * len(tok) * _KEYBOARD_DEGREE ** (turns - 1)
            if 0 < shifted < len(tok):
                g *= sum(_nck(len(tok), k)
                         for k in range(1, min(shifted, len(tok) - shifted) + 1))
            elif shifted:
                g *= 2
            found.append(Match("keyboard", i, j, tok, g, {"turns": turns}))
            i = j
        else:
            i += 1
    return found


def sequence_matches(pw: str, min_len: int = 3) -> List[Match]:
    found = []
    n = len(pw)
    i = 0
    while i < n - 1:
        delta = ord(pw[i + 1]) - ord(pw[i])
        if delta not in (1, -1) or not _same_class(pw[i], pw[i + 1]):
            i += 1
            continue
        j = i + 1
        while j + 1 < n and ord(pw[j + 1]) - ord(pw[j]) == delta and \
                _same_class(pw[j], pw[j + 1]):
            j += 1
        if j - i + 1 >= min_len:
            tok = pw[i:j + 1]
            first = tok[0]
            if first in "aAzZ01":
                base = 4
            elif first.isdigit():
                base = 10
            else:
                base = 26
            g = base * len(tok) * (2 if delta < 0 else 1)
            alphabet = "digit" if first.isdigit() else (
                "uppercase" if first.isupper() else "lowercase")
            found.append(Match("sequence", i, j, tok, float(g), {
                "direction": "ascending" if delta > 0 else "descending",
                "alphabet": alphabet}))
            i = j
        else:
            i += 1
    return found


def _same_class(a: str, b: str) -> bool:
    return (a.isdigit() and b.isdigit()) or \
        (a.islower() and b.islower()) or (a.isupper() and b.isupper())


_REPEAT_RE = re.compile(r"(.+?)\1+")


def repeat_matches(pw: str) -> List[Match]:
    found = []
    i = 0
    n = len(pw)
    while i < n:
        m = _REPEAT_RE.match(pw, i)
        if not m:
            i += 1
            continue
        # Prefer the shortest repeating unit; regex is lazy so group(1) is it.
        unit = m.group(1)
        tok = m.group(0)
        count = len(tok) // len(unit)
        if (len(unit) == 1 and count >= 3) or (len(unit) > 1 and count >= 2):
            unit_guesses = estimate_guesses(unit)
            found.append(Match("repeat", i, i + len(tok) - 1, tok,
                               unit_guesses * count,
                               {"unit_len": len(unit), "count": count}))
            i += len(tok)
        else:
            i += 1
    return found


_DATE_SEP_RE = re.compile(
    r"(?<!\d)(\d{1,4})([\s/\\_.-])(\d{1,2})\2(\d{1,4})(?!\d)")
_DIGITS_RE = re.compile(r"\d{4,8}")


def _year_ok(y: int) -> bool:
    return 1900 <= y <= 2099


def _expand_year(y: int, digits: int) -> int:
    if digits == 2:
        return 1900 + y if y > 50 else 2000 + y
    return y


def _valid_dmy(d: int, m: int, y: int) -> bool:
    try:
        date(y, m, d)
        return True
    except ValueError:
        return False


def _date_guesses(year: int, sep: bool) -> float:
    space = max(abs(year - REFERENCE_YEAR), 20)
    return 365.0 * space * (4 if sep else 1)


def date_matches(pw: str) -> List[Match]:
    found = []
    for m in _DATE_SEP_RE.finditer(pw):
        a, b, c = m.group(1), m.group(3), m.group(4)
        cands = []
        if len(a) == 4:
            cands.append((int(c), int(b), int(a), "yyyy-mm-dd"))
        elif len(c) in (2, 4):
            y = _expand_year(int(c), len(c))
            cands.append((int(a), int(b), y, "dd-mm-yyyy"))
            cands.append((int(b), int(a), y, "mm-dd-yyyy"))
        for d, mo, y, fmt in cands:
            if _year_ok(y) and _valid_dmy(d, mo, y):
                found.append(Match("date", m.start(), m.end() - 1, m.group(0),
                                   _date_guesses(y, True), {"format": fmt}))
                break
    for m in re.finditer(r"(?=(\d{4,8}))", pw):
        # Overlapping digit windows: try each length starting here.
        start = m.start()
        run = m.group(1)
        for L in range(4, len(run) + 1):
            tok = run[:L]
            hit = _parse_compact_date(tok)
            if hit:
                found.append(Match("date", start, start + L - 1, tok,
                                   _date_guesses(hit[0], False),
                                   {"format": hit[1]}))
            if L == 4 and _year_ok(int(tok)):
                found.append(Match("year", start, start + 3, tok,
                                   float(max(abs(int(tok) - REFERENCE_YEAR), 20)),
                                   {}))
    return found


def _parse_compact_date(tok: str) -> Optional[Tuple[int, str]]:
    L = len(tok)
    tries = []
    if L == 8:
        tries = [(tok[0:2], tok[2:4], tok[4:8], "ddmmyyyy"),
                 (tok[2:4], tok[0:2], tok[4:8], "mmddyyyy"),
                 (tok[6:8], tok[4:6], tok[0:4], "yyyymmdd")]
    elif L == 6:
        tries = [(tok[0:2], tok[2:4], tok[4:6], "ddmmyy"),
                 (tok[2:4], tok[0:2], tok[4:6], "mmddyy"),
                 (tok[4:6], tok[2:4], tok[0:2], "yymmdd")]
    elif L in (5, 7):
        # d/m/yy style without padding (e.g. 1101990 -> 1-10-1990)
        if L == 7:
            tries = [(tok[0:1], tok[1:3], tok[3:7], "dmmyyyy"),
                     (tok[0:2], tok[2:3], tok[3:7], "ddmyyyy")]
    for d, m, y, fmt in tries:
        yi = _expand_year(int(y), len(y))
        if _year_ok(yi) and _valid_dmy(int(d), int(m), yi):
            return yi, fmt
    return None


def find_matches(pw: str) -> List[Match]:
    matches: List[Match] = []
    matches += dictionary_matches(pw)
    matches += keyboard_matches(pw)
    matches += sequence_matches(pw)
    matches += repeat_matches(pw)
    matches += date_matches(pw)
    return matches


# --------------------------------------------------------- estimation ---

def _cover(pw: str, matches: List[Match]) -> Tuple[float, List[Match]]:
    """Minimum log2(guesses) cover of `pw` by matches + brute-force chars."""
    n = len(pw)
    char_bits = math.log2(pool_size(pw))
    by_end: Dict[int, List[Match]] = {}
    for m in matches:
        by_end.setdefault(m.j, []).append(m)
    best = [0.0] + [math.inf] * n
    back: List[Optional[Match]] = [None] * (n + 1)
    for k in range(1, n + 1):
        best[k] = best[k - 1] + char_bits
        back[k] = None
        for m in by_end.get(k - 1, []):
            cost = best[m.i] + math.log2(max(m.guesses, 1.0))
            if cost < best[k]:
                best[k] = cost
                back[k] = m
    seq: List[Match] = []
    k = n
    while k > 0:
        m = back[k]
        if m is None:
            k -= 1
        else:
            seq.append(m)
            k = m.i
    seq.reverse()
    # Small cost for the attacker having to pick which patterns to combine.
    bits = best[n] + (math.log2(len(seq)) if len(seq) > 1 else 0.0)
    return min(bits, naive_entropy(pw)), seq


def estimate_guesses(pw: str) -> float:
    if not pw:
        return 1.0
    bits, _ = _cover(pw, _non_repeat_matches(pw))
    return max(2.0 ** bits, 1.0)


def _non_repeat_matches(pw: str) -> List[Match]:
    # Used when sizing a repeat unit, to avoid unbounded recursion.
    return dictionary_matches(pw) + keyboard_matches(pw) + \
        sequence_matches(pw) + date_matches(pw)


ATTACKERS = [
    ("online, throttled", "web login with rate limiting (100 guesses/hour)",
     100 / 3600),
    ("online, unthrottled", "no rate limiting (10 guesses/s)", 10.0),
    ("offline, slow hash", "bcrypt/scrypt/Argon2, one GPU (10k guesses/s)",
     1e4),
    ("offline, fast hash", "unsalted MD5/SHA-1 on a GPU rig (10B guesses/s)",
     1e10),
    ("offline, cluster", "large cracking cluster, fast hash (1T guesses/s)",
     1e12),
]


def human_time(seconds: float) -> str:
    if seconds < 1:
        return "instant"
    units = [("second", 60), ("minute", 60), ("hour", 24), ("day", 30.44),
             ("month", 12), ("year", 100)]
    value = seconds
    for name, size in units:
        if value < size:
            v = int(round(value))
            return f"{v} {name}{'s' if v != 1 else ''}"
        value /= size
    if value < 1e6:
        return "centuries"
    return "longer than the age of the universe" if value > 1.38e8 \
        else "millions of years"


SCORE_LABELS = ["very weak", "weak", "fair", "strong", "very strong"]


def score_for(guesses: float) -> int:
    lg = math.log10(max(guesses, 1))
    for score, limit in enumerate((3, 6, 8, 10)):
        if lg < limit:
            return score
    return 4


@dataclass
class Report:
    length: int
    classes: List[str]
    naive_bits: float
    bits: float
    guesses: float
    score: int
    sequence: List[Match]
    crack_times: List[Tuple[str, str, float, str]]
    feedback: List[str]
    breach_count: Optional[int] = None

    @property
    def label(self) -> str:
        return SCORE_LABELS[self.score]

    def to_dict(self, show_tokens: bool = False) -> dict:
        def tok(m: Match) -> str:
            return m.token if show_tokens else "*" * m.length
        return {
            "length": self.length,
            "character_classes": self.classes,
            "naive_entropy_bits": round(self.naive_bits, 2),
            "estimated_entropy_bits": round(self.bits, 2),
            "guesses": self.guesses,
            "guesses_log10": round(math.log10(max(self.guesses, 1)), 2),
            "score": self.score,
            "rating": self.label,
            "patterns": [{"type": m.kind, "start": m.i, "end": m.j,
                          "token": tok(m), "description": m.describe(),
                          "guesses": m.guesses} for m in self.sequence],
            "crack_times": [{"attacker": a, "scenario": d,
                             "seconds": s, "display": h}
                            for a, d, s, h in self.crack_times],
            "feedback": self.feedback,
            "breach_count": self.breach_count,
        }


def _feedback(pw: str, seq: List[Match], score: int) -> List[str]:
    tips: List[str] = []
    kinds = {m.kind for m in seq}
    if "dictionary" in kinds:
        if any(m.length == len(pw) for m in seq if m.kind == "dictionary"):
            tips.append("This is one of the most common passwords; attackers "
                        "try it first.")
        else:
            tips.append("Contains a common password; word lists are tried "
                        "before anything else.")
        if any(m.info.get("l33t") for m in seq if m.kind == "dictionary"):
            tips.append("Predictable substitutions like '@' for 'a' or '0' "
                        "for 'o' add very little.")
        if any(m.info.get("reversed") for m in seq if m.kind == "dictionary"):
            tips.append("Reversed words are just as easy to guess.")
    if "word" in kinds and "dictionary" not in kinds:
        n_words = sum(1 for m in seq if m.kind == "word")
        if n_words < 5 and score < 4:
            tips.append("Built from dictionary words; use more random words "
                        "(6+) rather than a memorable phrase.")
        if any(m.info.get("l33t") for m in seq if m.kind == "word"):
            tips.append("Predictable substitutions like '@' for 'a' or '0' "
                        "for 'o' add very little.")
    if "keyboard" in kinds:
        tips.append("Keyboard walks like 'qwerty' or '1qaz' are in every "
                    "cracking ruleset.")
    if "sequence" in kinds:
        tips.append("Avoid sequences like 'abc' or '6789'.")
    if "repeat" in kinds:
        tips.append("Repeated characters or chunks ('aaa', 'abcabc') barely "
                    "increase strength.")
    if kinds & {"date", "year"}:
        tips.append("Avoid dates and years, especially ones tied to you.")
    if len(pw) < 12:
        tips.append("Use at least 12-16 characters; length beats complexity.")
    if len(charset_classes(pw)) == 1 and len(pw) < 20:
        tips.append("Only one character type is used; a longer password or "
                    "a passphrase helps more than adding symbols.")
    if score < 3:
        tips.append("Try 'mantra-pariksha generate' for a random passphrase, "
                    "and use a password manager.")
    return tips


def analyze(pw: str) -> Report:
    matches = find_matches(pw)
    bits, seq = _cover(pw, matches)
    guesses = max(2.0 ** bits, 1.0)
    score = score_for(guesses)
    times = []
    for name, desc, rate in ATTACKERS:
        secs = guesses / 2 / rate  # on average the hit comes halfway
        times.append((name, desc, secs, human_time(secs)))
    return Report(len(pw), charset_classes(pw), naive_entropy(pw), bits,
                  guesses, score, seq, times, _feedback(pw, seq, score))
