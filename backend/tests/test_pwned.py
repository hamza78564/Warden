"""Free leaked-password check (Pwned Passwords): only a 5-character prefix leaves the computer."""
import hashlib

import pytest

from warden import pwned
from warden.auth import AuthError, check_password_rules


def _fake_range(leaked: dict):
    sent = []
    def fetch(prefix):
        sent.append(prefix)
        lines = ["0000000000000000000000000000000000A:0"]          # padding line
        for pw, n in leaked.items():
            h = hashlib.sha1(pw.encode()).hexdigest().upper()
            if h.startswith(prefix):
                lines.append(f"{h[5:]}:{n}")
        return "\r\n".join(lines)
    return fetch, sent


def test_counts_and_only_sends_a_prefix(monkeypatch):
    monkeypatch.setenv("WARDEN_PWNED_CHECK", "1")
    fetch, sent = _fake_range({"Summer2024!x": 1234})
    monkeypatch.setattr(pwned, "fetch", fetch)
    assert pwned.times_leaked("Summer2024!x") == 1234
    assert pwned.times_leaked("correct-horse-battery-staple-91") == 0
    assert all(len(p) == 5 for p in sent) and "Summer" not in "".join(sent)


def test_offline_never_blocks(monkeypatch):
    monkeypatch.setenv("WARDEN_PWNED_CHECK", "1")
    def down(prefix):
        raise OSError("no network")
    monkeypatch.setattr(pwned, "fetch", down)
    assert pwned.times_leaked("whatever-123-ABC") is None
    check_password_rules("Blue-Horse-Lamp-42", "me@example.com")          # accepted


def test_leaked_password_is_refused_for_warden_accounts(monkeypatch):
    monkeypatch.setenv("WARDEN_PWNED_CHECK", "1")
    fetch, _ = _fake_range({"Blue-Horse-Lamp-42": 3})
    monkeypatch.setattr(pwned, "fetch", fetch)
    with pytest.raises(AuthError, match="appeared in data breaches"):
        check_password_rules("Blue-Horse-Lamp-42", "me@example.com")
    check_password_rules("Green-Kettle-Moon-77", "me@example.com")
