"""Is this password in a known data breach? Free check with Have I Been Pwned's "Pwned Passwords".

The password never leaves this computer: Warden sends only the first 5 characters of its SHA-1 fingerprint
(k-anonymity), gets back every leaked fingerprint that starts with them, and compares the rest here.
No account or API key is needed. If the internet is not reachable, the check is skipped (never blocks).
"""
from __future__ import annotations

import hashlib
import os
import urllib.error
import urllib.request
from typing import Callable, Optional

RANGE = "https://api.pwnedpasswords.com/range/{prefix}"


def _fetch(prefix: str) -> str:
    req = urllib.request.Request(RANGE.format(prefix=prefix),
                                 headers={"User-Agent": "Warden security assistant", "Add-Padding": "true"})
    with urllib.request.urlopen(req, timeout=4) as r:          # noqa: S310 (fixed https endpoint)
        return r.read().decode("utf-8", errors="replace")


fetch: Callable[[str], str] = _fetch      # swappable in tests


def enabled() -> bool:
    return os.getenv("WARDEN_PWNED_CHECK", "1") != "0"


def times_leaked(password: str) -> Optional[int]:
    """How many times this password appears in breaches (0 = not found), or None if Warden could not check."""
    if not password or not enabled():
        return None
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()   # noqa: S324 (the API's format, not storage)
    prefix, rest = digest[:5], digest[5:]
    try:
        body = fetch(prefix)
    except (urllib.error.URLError, OSError, ValueError):
        return None
    for line in body.splitlines():
        suffix, _, count = line.strip().partition(":")
        if suffix.upper() == rest:
            try:
                return int(count)        # padding lines have count 0
            except ValueError:
                return 0
    return 0
