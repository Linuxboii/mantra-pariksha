"""Have I Been Pwned "Pwned Passwords" lookup using k-anonymity.

Only the first five hex characters of the password's SHA-1 hash leave the
machine. The API answers with every known hash suffix sharing that prefix,
and the match is done locally. Response padding is requested so the size of
the reply does not leak the prefix's popularity either.
"""

from __future__ import annotations

import hashlib
import urllib.error
import urllib.request
from typing import Callable, Optional, Tuple

from . import __version__

API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
USER_AGENT = f"mantra-pariksha/{__version__} (password auditor)"

Fetcher = Callable[[str], str]


class BreachCheckError(Exception):
    pass


def sha1_split(password: str) -> Tuple[str, str]:
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def http_fetch(prefix: str, timeout: float = 10.0) -> str:
    if len(prefix) != 5 or any(c not in "0123456789ABCDEF" for c in prefix):
        raise ValueError("prefix must be 5 uppercase hex characters")
    req = urllib.request.Request(
        API_URL.format(prefix=prefix),
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise BreachCheckError(f"breach lookup failed: {exc}") from exc


def parse_range(body: str, suffix: str) -> int:
    suffix = suffix.upper()
    for line in body.splitlines():
        part, _, count = line.strip().partition(":")
        if part.upper() == suffix:
            try:
                return int(count)  # padding entries carry a count of 0
            except ValueError:
                return 0
    return 0


def pwned_count(password: str, fetch: Optional[Fetcher] = None) -> int:
    """Return how many times `password` appears in known breaches."""
    prefix, suffix = sha1_split(password)
    body = (fetch or http_fetch)(prefix)
    return parse_range(body, suffix)
