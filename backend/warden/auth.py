"""Sign-in for Warden: users, passwords, sessions, roles. No web framework in here, so it is easy to test.

Design for a program that runs on the owner's own computer:
  * passwords are stored only as salted scrypt hashes;
  * a session is a random token; only its hash is stored, so a copy of the database cannot be used to sign in;
  * repeated wrong passwords lock the account for a while (and slow down one address);
  * roles: owner (everything), admin (everything except managing people), viewer (read only).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

ROLES = ("owner", "admin", "viewer")
SESSION_DAYS = 7
MIN_PASSWORD = 10
LOCK_AFTER = 5            # wrong passwords in a row
MAX_LOCK_MINUTES = 60
IP_LIMIT = 20             # sign-in attempts per address ...
IP_WINDOW = 600           # ... per 10 minutes
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL, role TEXT NOT NULL, pw_hash TEXT NOT NULL, created_at TEXT NOT NULL,
  failed INTEGER NOT NULL DEFAULT 0, locked_until TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, tenant TEXT NOT NULL,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL, last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reset_links (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created_by INTEGER NOT NULL,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL
);
"""
RESET_LINK_HOURS = 24
_BAD_LINK = "This link does not work any more. It may have been used already or be older than 24 hours. Ask the owner of Warden for a new one."


class AuthError(Exception):
    """Something the person can fix; the message is safe to show them."""


class NeedsCode(Exception):
    """Password was right, but this account also needs its 6-digit code. Carries a short-lived ticket."""

    def __init__(self, ticket: str):
        super().__init__("code required")
        self.ticket = ticket


# ---------------------------------------------------------------------- two-step sign-in (TOTP, RFC 6238)
TOTP_STEP = 30
TICKET_MINUTES = 5
TICKET_TRIES = 5
RECOVERY_COUNT = 8


def totp_code(secret_b32: str, step: int) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    mac = hmac.new(key, step.to_bytes(8, "big"), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    return f"{(int.from_bytes(mac[o:o + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


def _clean_code(code: str) -> str:
    return "".join(ch for ch in (code or "") if ch.isalnum()).upper()


def _recovery_hash(code: str) -> str:
    return hashlib.sha256(_clean_code(code).encode()).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(d: datetime) -> str:
    return d.isoformat(timespec="seconds")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    n, r, p = 2 ** 14, 8, 1
    dk = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=32)
    b = lambda x: base64.b64encode(x).decode()
    return f"scrypt${n}${r}${p}${b(salt)}${b(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, dk = stored.split("$")
        if scheme != "scrypt":
            return False
        calc = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except Exception:
        return False


_DUMMY = hash_password("not-a-real-password")  # so a missing user costs the same time as a wrong password


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def check_password_rules(password: str, email: str = "") -> None:
    if len(password) < MIN_PASSWORD:
        raise AuthError(f"Use at least {MIN_PASSWORD} characters. A few random words make a strong password.")
    if email and password.lower() == email.lower():
        raise AuthError("The password cannot be your email address.")
    if len(password) > 200:
        raise AuthError("That password is too long.")
    low = password.lower()
    if len(set(low)) < 6:
        raise AuthError("That password repeats the same few characters. Use a mix of different letters, numbers or words.")
    if low in _COMMON or (len(password) < 16 and any(c in low for c in _COMMON_PARTS)):
        raise AuthError("That password is too common and easy to guess. Try a few random words instead.")
    if _is_sequence(low):
        raise AuthError("That password is a simple sequence. Try a few random words instead.")
    local = email.split("@")[0].lower() if email else ""
    if len(local) >= 6 and local in low:
        raise AuthError("The password should not contain your email name.")
    kinds = sum([any(c.islower() for c in password), any(c.isupper() for c in password),
                 any(c.isdigit() for c in password), any(not c.isalnum() for c in password)])
    if kinds < 2 and len(password) < 16:
        raise AuthError("Mix at least two kinds of characters (letters, numbers, symbols), or use 16+ characters.")
    from .pwned import times_leaked
    seen = times_leaked(password)          # None when offline: never blocks
    if seen:
        raise AuthError(f"This password has appeared in data breaches ({seen:,} times), so attackers try it first. "
                        "Please choose a different one. A few random words work well.")


_COMMON = {"password12", "password123", "password1234", "qwertyuiop", "qwerty12345", "1234567890",
           "12345678910", "iloveyou123", "admin12345", "welcome123", "letmein123", "changeme123"}
_COMMON_PARTS = ("password", "qwerty", "123456", "abcdef", "letmein", "iloveyou", "admin123")


def _is_sequence(s: str) -> bool:
    if len(s) < 8:
        return False
    steps = {ord(b) - ord(a) for a, b in zip(s, s[1:])}
    return len(steps) == 1 and steps <= {1, -1, 0}


class Auth:
    def __init__(self, store, local_tenant: str = "demo") -> None:
        self.store = store
        self.local_tenant = local_tenant
        self._ip: dict[str, list[float]] = {}
        self._lock = threading.Lock()
        self._tickets: dict[str, dict] = {}
        store.db.executescript(SCHEMA)
        cols = {r[1] for r in store.db.execute("PRAGMA table_info(users)")}
        for col, kind in (("totp_secret", "TEXT"), ("totp_pending", "TEXT"), ("totp_on", "INTEGER NOT NULL DEFAULT 0"),
                          ("totp_last", "INTEGER NOT NULL DEFAULT 0"), ("recovery", "TEXT")):
            if col not in cols:
                store.db.execute(f"ALTER TABLE users ADD COLUMN {col} {kind}")
        store.db.commit()
        # older versions kept two-step keys as plain text: encrypt them
        for r in store.db.execute("SELECT id, totp_secret, totp_pending FROM users").fetchall():
            for col in ("totp_secret", "totp_pending"):
                if r[col] and not store.box.is_sealed(r[col]):
                    store.db.execute(f"UPDATE users SET {col} = ? WHERE id = ?", (store.box.seal(r[col]), r["id"]))
        store.db.commit()

    @property
    def db(self):
        return self.store.db

    # ------------------------------------------------------------------ users
    @staticmethod
    def _public(row) -> dict:
        keys = row.keys()
        return {"id": row["id"], "email": row["email"], "name": row["name"], "role": row["role"],
                "created_at": row["created_at"], "two_step": bool(row["totp_on"]) if "totp_on" in keys else False}

    def needs_setup(self) -> bool:
        return self.db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0

    def _validate_new(self, email: str, name: str, role: str, password: str) -> tuple[str, str]:
        email, name = email.strip(), name.strip()
        if not _EMAIL.match(email):
            raise AuthError("That email address does not look right.")
        if not name:
            raise AuthError("Please enter a name.")
        if role not in ROLES:
            raise AuthError("Unknown role.")
        check_password_rules(password, email)
        if self.db.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
            raise AuthError("Someone with this email already exists.")
        return email, name[:80]

    def create_owner(self, email: str, name: str, password: str) -> dict:
        """First-run only: the very first account becomes the owner."""
        if not self.needs_setup():
            raise AuthError("Warden is already set up. Please sign in.")
        return self._insert(self.local_tenant, email, name, "owner", password)

    def add_user(self, email: str, name: str, role: str, password: str) -> dict:
        return self._insert(self.local_tenant, email, name, role, password)

    def _insert(self, tenant: str, email: str, name: str, role: str, password: str) -> dict:
        email, name = self._validate_new(email, name, role, password)
        cur = self.db.execute("INSERT INTO users(tenant, email, name, role, pw_hash, created_at) VALUES (?,?,?,?,?,?)",
                              (tenant, email, name, role, hash_password(password), _iso(_now())))
        self.db.commit()
        return self._public(self.db.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone())

    def users(self) -> list[dict]:
        return [self._public(r) for r in self.db.execute("SELECT * FROM users ORDER BY id")]

    def _owners(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM users WHERE role = 'owner'").fetchone()[0]

    def delete_user(self, user_id: int, acting_id: int) -> None:
        row = self.db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise AuthError("That person was not found.")
        if row["id"] == acting_id:
            raise AuthError("You cannot remove your own account.")
        if row["role"] == "owner" and self._owners() <= 1:
            raise AuthError("There must always be at least one owner.")
        self.db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        self.db.execute("DELETE FROM reset_links WHERE user_id = ?", (user_id,))
        self.db.execute("DELETE FROM users WHERE id = ?", (user_id,))
        self.db.commit()

    def reset_password(self, user_id: int, new_password: str, turn_off_two_step: bool = False) -> None:
        row = self.db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise AuthError("That person was not found.")
        check_password_rules(new_password, row["email"])
        self.db.execute("UPDATE users SET pw_hash = ?, failed = 0, locked_until = NULL WHERE id = ?",
                        (hash_password(new_password), user_id))
        if turn_off_two_step:
            self._clear_two_step(user_id)
        self.db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))  # everyone is signed out
        self.db.execute("DELETE FROM reset_links WHERE user_id = ?", (user_id,))  # old links stop working
        self.db.commit()

    def change_password(self, user_id: int, old: str, new: str, keep_token: Optional[str] = None) -> None:
        row = self.db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row or not verify_password(old, row["pw_hash"]):
            raise AuthError("Your current password is not right.")
        check_password_rules(new, row["email"])
        self.db.execute("UPDATE users SET pw_hash = ? WHERE id = ?", (hash_password(new), user_id))
        keep = _token_hash(keep_token) if keep_token else ""
        self.db.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", (user_id, keep))
        self.db.execute("DELETE FROM reset_links WHERE user_id = ?", (user_id,))
        self.db.commit()

    # ------------------------------------------------------------------ change email (the email is the sign-in name)
    def _new_email(self, user_id: int, new_email: str) -> tuple:
        row = self.db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise AuthError("That person was not found.")
        new_email = new_email.strip()
        if not _EMAIL.match(new_email) or len(new_email) > 200:
            raise AuthError("That email address does not look right.")
        if new_email.lower() == row["email"].lower():
            raise AuthError("That is already the email for this account.")
        if self.db.execute("SELECT 1 FROM users WHERE email = ? AND id != ?", (new_email, user_id)).fetchone():
            raise AuthError("Someone else already uses this email.")
        return row, new_email

    def change_own_email(self, user_id: int, new_email: str, password: str, code: str = "",
                         keep_token: Optional[str] = None) -> dict:
        """You change your own email. Needs your password, and your phone code if two-step is on,
        so someone who finds your computer unlocked cannot take the account."""
        row, new_email = self._new_email(user_id, new_email)
        if not verify_password(password, row["pw_hash"]):
            raise AuthError("Your current password is not right.")
        if row["totp_on"]:
            if not code.strip():
                raise AuthError("Type the 6-digit code from your phone too.")
            if not (self._check_totp(row, code) or self._use_recovery(row, code)):
                raise AuthError("That code is not right. Use the newest code from your phone.")
        return self._set_email(row, new_email, keep_token)

    def change_email_for(self, user_id: int, new_email: str, acting_id: int) -> dict:
        """The owner fixes someone else's email (People list). They are signed out and sign in with the new one."""
        if user_id == acting_id:
            raise AuthError("To change your own email, use Your account.")
        row, new_email = self._new_email(user_id, new_email)
        return self._set_email(row, new_email, None)

    def _set_email(self, row, new_email: str, keep_token: Optional[str]) -> dict:
        self.db.execute("UPDATE users SET email = ? WHERE id = ?", (new_email, row["id"]))
        keep = _token_hash(keep_token) if keep_token else ""
        self.db.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", (row["id"], keep))
        self.db.execute("DELETE FROM reset_links WHERE user_id = ?", (row["id"],))
        self.db.commit()
        return {"old": row["email"], "user": self._public(self.db.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone())}

    # ------------------------------------------------------------------ one-time reset links (OWASP forgot-password rules)
    def reset_link_create(self, user_id: int, acting_id: int) -> dict:
        """The owner makes a link for someone who forgot their password. Random, one use, 24 hours, only its hash is kept.
        Making a new one cancels the old one. The person's password keeps working until they actually use the link."""
        row = self.db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise AuthError("That person was not found.")
        if row["id"] == acting_id:
            raise AuthError("To change your own password, use Settings → Your account.")
        token = secrets.token_urlsafe(32)
        now = _now()
        self.db.execute("DELETE FROM reset_links WHERE user_id = ? OR expires_at < ?", (user_id, _iso(now)))
        self.db.execute("INSERT INTO reset_links VALUES (?,?,?,?,?)", (_token_hash(token), user_id, acting_id, _iso(now),
                                                                       _iso(now + timedelta(hours=RESET_LINK_HOURS))))
        self.db.commit()
        return {"token": token, "expires_at": _iso(now + timedelta(hours=RESET_LINK_HOURS)), "name": row["name"]}

    def _link_row(self, token: str, ip: str = ""):
        self._throttle(ip)
        if not token or len(token) > 100:
            raise AuthError(_BAD_LINK)
        link = self.db.execute("SELECT * FROM reset_links WHERE token_hash = ?", (_token_hash(token),)).fetchone()
        if not link or datetime.fromisoformat(link["expires_at"]) < _now():
            raise AuthError(_BAD_LINK)
        row = self.db.execute("SELECT * FROM users WHERE id = ?", (link["user_id"],)).fetchone()
        if not row:
            raise AuthError(_BAD_LINK)
        return link, row

    def reset_link_check(self, token: str, ip: str = "") -> dict:
        _, row = self._link_row(token, ip)
        return {"name": row["name"], "email": row["email"], "two_step": bool(row["totp_on"])}

    def reset_link_use(self, token: str, new_password: str, ip: str = "") -> dict:
        """Sets the new password. Two-step sign-in stays on, so the link is never a way around the phone code."""
        link, row = self._link_row(token, ip)
        check_password_rules(new_password, row["email"])
        # delete first: if two requests race, only one finds the link
        cur = self.db.execute("DELETE FROM reset_links WHERE token_hash = ?", (link["token_hash"],))
        if cur.rowcount != 1:
            self.db.commit()
            raise AuthError(_BAD_LINK)
        self.db.execute("UPDATE users SET pw_hash = ?, failed = 0, locked_until = NULL WHERE id = ?",
                        (hash_password(new_password), row["id"]))
        self.db.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
        self.db.execute("DELETE FROM reset_links WHERE user_id = ?", (row["id"],))
        self.db.commit()
        return self._public(row)

    def reset_links_open(self) -> dict:
        """user id -> when their unused link expires (so the People list can show it)."""
        now = _iso(_now())
        return {r["user_id"]: r["expires_at"] for r in
                self.db.execute("SELECT user_id, expires_at FROM reset_links WHERE expires_at >= ?", (now,))}

    def reset_link_cancel(self, user_id: int) -> None:
        self.db.execute("DELETE FROM reset_links WHERE user_id = ?", (user_id,))
        self.db.commit()

    # ------------------------------------------------------------------ sign in / out
    def _throttle(self, ip: str) -> None:
        if not ip:
            return
        now = time.monotonic()
        with self._lock:
            hits = [t for t in self._ip.get(ip, []) if now - t < IP_WINDOW]
            if len(hits) >= IP_LIMIT:
                self._ip[ip] = hits
                raise AuthError("Too many attempts. Please wait a few minutes and try again.")
            hits.append(now)
            self._ip[ip] = hits

    def login(self, email: str, password: str, ip: str = "") -> tuple[str, dict]:
        self._throttle(ip)
        row = self.db.execute("SELECT * FROM users WHERE email = ?", (email.strip(),)).fetchone()
        if row and row["locked_until"] and datetime.fromisoformat(row["locked_until"]) > _now():
            mins = max(1, int((datetime.fromisoformat(row["locked_until"]) - _now()).total_seconds() // 60) + 1)
            raise AuthError(f"Too many wrong passwords. This account is locked for about {mins} more minute(s).")
        ok = verify_password(password, row["pw_hash"] if row else _DUMMY)
        if not row or not ok:
            if row:
                failed = row["failed"] + 1
                locked = None
                if failed >= LOCK_AFTER:
                    minutes = min(MAX_LOCK_MINUTES, 2 ** (failed - LOCK_AFTER))  # 1, 2, 4, 8 ... minutes
                    locked = _iso(_now() + timedelta(minutes=minutes))
                self.db.execute("UPDATE users SET failed = ?, locked_until = ? WHERE id = ?", (failed, locked, row["id"]))
                self.db.commit()
            raise AuthError("Wrong email or password.")
        if row["totp_on"]:
            # the password alone is not enough: hand out a short ticket for the code step.
            # the wrong-password counter is only reset once the code is right too.
            ticket = secrets.token_urlsafe(24)
            with self._lock:
                now_m = time.monotonic()
                self._tickets = {k: v for k, v in self._tickets.items() if v["until"] > now_m}
                self._tickets[_token_hash(ticket)] = {"user_id": row["id"], "until": now_m + TICKET_MINUTES * 60, "tries": 0}
            raise NeedsCode(ticket)
        self.db.execute("UPDATE users SET failed = 0, locked_until = NULL WHERE id = ?", (row["id"],))
        return self._new_session(row), self._public(row)

    def login_code(self, ticket: str, code: str, ip: str = "") -> tuple[str, dict]:
        """Second step: the 6-digit code from the phone app, or one of the backup codes."""
        self._throttle(ip)
        key = _token_hash(ticket or "")
        with self._lock:
            t = self._tickets.get(key)
            if not t or t["until"] < time.monotonic():
                self._tickets.pop(key, None)
                raise AuthError("This sign-in took too long. Please start again with your password.")
            t["tries"] += 1
            if t["tries"] > TICKET_TRIES:
                self._tickets.pop(key, None)
                raise AuthError("Too many wrong codes. Please start again with your password.")
        row = self.db.execute("SELECT * FROM users WHERE id = ?", (t["user_id"],)).fetchone()
        if not row or not row["totp_on"]:
            raise AuthError("Please start again with your password.")
        if row["locked_until"] and datetime.fromisoformat(row["locked_until"]) > _now():
            raise AuthError("This account is locked for a few minutes. Please try again later.")
        if row["totp_secret"] and self.store.box.open(row["totp_secret"]) is None and not self._use_recovery(row, code):
            raise AuthError("This computer can't read your two-step key (was Warden's data moved from another PC?). "
                            "Use one of your backup codes, or run Reset-Password.bat and turn two-step sign-in off.")
        if not (self._check_totp(row, code) or self._use_recovery(row, code)):
            failed = row["failed"] + 1
            locked = _iso(_now() + timedelta(minutes=min(MAX_LOCK_MINUTES, 2 ** (failed - LOCK_AFTER)))) if failed >= LOCK_AFTER else None
            self.db.execute("UPDATE users SET failed = ?, locked_until = ? WHERE id = ?", (failed, locked, row["id"]))
            self.db.commit()
            raise AuthError("That code is not right. Check the time on your phone and try the newest code.")
        with self._lock:
            self._tickets.pop(key, None)
        self.db.execute("UPDATE users SET failed = 0, locked_until = NULL WHERE id = ?", (row["id"],))
        row = self.db.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
        return self._new_session(row), self._public(row)

    def _new_session(self, row) -> str:
        token = secrets.token_urlsafe(32)
        now = _now()
        self.db.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",
                        (_token_hash(token), row["id"], row["tenant"], _iso(now), _iso(now + timedelta(days=SESSION_DAYS)), _iso(now)))
        self.db.execute("DELETE FROM sessions WHERE expires_at < ?", (_iso(now),))
        self.db.commit()
        return token

    # ------------------------------------------------------------------ two-step setup
    def _check_totp(self, row, code: str, secret: Optional[str] = None) -> bool:
        code = _clean_code(code)
        stored = self.store.box.open(row["totp_secret"]) if row["totp_secret"] else None
        secret = secret or stored
        if not secret or len(code) != 6 or not code.isdigit():
            return False
        now_step = int(time.time()) // TOTP_STEP
        for step in (now_step - 1, now_step, now_step + 1):    # allow a phone clock that is ~30 s off
            if hmac.compare_digest(totp_code(secret, step), code):
                if secret == stored and step <= (row["totp_last"] or 0):
                    return False                                # the same code cannot be used twice
                if secret == stored:
                    self.db.execute("UPDATE users SET totp_last = ? WHERE id = ?", (step, row["id"]))
                    self.db.commit()
                return True
        return False

    def _use_recovery(self, row, code: str) -> bool:
        import json as _json
        left = _json.loads(row["recovery"] or "[]")
        h = _recovery_hash(code)
        if len(_clean_code(code)) < 8 or h not in left:
            return False
        left.remove(h)
        self.db.execute("UPDATE users SET recovery = ? WHERE id = ?", (_json.dumps(left), row["id"]))
        self.db.commit()
        return True

    def two_step_status(self, user_id: int) -> dict:
        import json as _json
        row = self.db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise AuthError("That person was not found.")
        return {"on": bool(row["totp_on"]), "backup_codes_left": len(_json.loads(row["recovery"] or "[]")) if row["totp_on"] else 0}

    def two_step_begin(self, user_id: int, issuer: str = "Warden") -> dict:
        """Make a new secret (not active yet) and the picture to scan."""
        from urllib.parse import quote
        from .qr import qr_svg
        row = self.db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise AuthError("That person was not found.")
        if row["totp_on"]:
            raise AuthError("Two-step sign-in is already on. Turn it off first to set up a new phone.")
        secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
        self.db.execute("UPDATE users SET totp_pending = ? WHERE id = ?", (self.store.box.seal(secret), user_id))
        self.db.commit()
        label = quote(f"{issuer}:{row['email']}", safe="")
        uri = f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period={TOTP_STEP}"
        grouped = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
        return {"secret": grouped, "uri": uri, "qr_svg": qr_svg(uri)}

    def two_step_confirm(self, user_id: int, code: str) -> list[str]:
        """The first code from the phone proves the scan worked. Returns backup codes (shown once)."""
        import json as _json
        row = self.db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row or not row["totp_pending"]:
            raise AuthError("Start the setup again, please.")
        pending = self.store.box.open(row["totp_pending"])
        if not pending or not self._check_totp(row, code, secret=pending):
            raise AuthError("That code is not right. Type the 6 digits your phone shows now.")
        codes = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}".upper() for _ in range(RECOVERY_COUNT)]
        self.db.execute("UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_on = 1, totp_last = ?, "
                        "recovery = ? WHERE id = ?",
                        (int(time.time()) // TOTP_STEP, _json.dumps([_recovery_hash(c) for c in codes]), user_id))
        self.db.commit()
        return codes

    def two_step_off(self, user_id: int, password: str) -> None:
        row = self.db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row or not verify_password(password, row["pw_hash"]):
            raise AuthError("Your password is not right.")
        self._clear_two_step(user_id)
        self.db.commit()

    def _clear_two_step(self, user_id: int) -> None:
        self.db.execute("UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_on = 0, totp_last = 0, "
                        "recovery = NULL WHERE id = ?", (user_id,))

    def start_session(self, user_id: int) -> str:
        """Used right after first-run setup, so the new owner does not have to sign in twice."""
        row = self.db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        token = secrets.token_urlsafe(32)
        now = _now()
        self.db.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",
                        (_token_hash(token), row["id"], row["tenant"], _iso(now), _iso(now + timedelta(days=SESSION_DAYS)), _iso(now)))
        self.db.commit()
        return token

    def user_for_session(self, token: Optional[str]) -> Optional[dict]:
        if not token:
            return None
        s = self.db.execute("SELECT * FROM sessions WHERE token_hash = ?", (_token_hash(token),)).fetchone()
        if not s:
            return None
        now = _now()
        if datetime.fromisoformat(s["expires_at"]) < now:
            self.db.execute("DELETE FROM sessions WHERE token_hash = ?", (s["token_hash"],))
            self.db.commit()
            return None
        u = self.db.execute("SELECT * FROM users WHERE id = ?", (s["user_id"],)).fetchone()
        if not u:
            return None
        if now - datetime.fromisoformat(s["last_seen"]) > timedelta(hours=1):  # sliding expiry, cheap
            self.db.execute("UPDATE sessions SET last_seen = ?, expires_at = ? WHERE token_hash = ?",
                            (_iso(now), _iso(now + timedelta(days=SESSION_DAYS)), s["token_hash"]))
            self.db.commit()
        return {**self._public(u), "tenant": u["tenant"]}

    def logout(self, token: Optional[str]) -> None:
        if token:
            self.db.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))
            self.db.commit()
