"""Keeps saved secrets unreadable to anyone who copies Warden's data folder or a backup.

What is protected: the Telegram bot token, the AI service key and the two-step sign-in keys.
(Passwords, session tokens, device keys and backup codes were never stored at all, only their hashes.)

How:
* On Windows, with DPAPI: Windows encrypts the value with a key tied to your Windows account. A copy of
  the database is useless on another computer or under another account.
* Elsewhere (or if DPAPI is unavailable), with AES-256-GCM and a random key kept in a separate file
  (``.secret-key``, readable only by you). A copy of the database alone, or a backup, is then useless.

Values look like ``enc:dpapi:...`` or ``enc:aes:...``. Plain values from older versions are converted on start.
If a value can't be decrypted here (for example the data was moved to another PC), it is treated as not set,
so the person simply enters it again.
"""
from __future__ import annotations

import base64
import logging
import os
import secrets
from pathlib import Path
from typing import Optional

log = logging.getLogger("warden.secrets")
PREFIX = "enc:"
ENTROPY = b"Warden secret box v1"


# ----------------------------------------------------------------------------- Windows DPAPI
def _dpapi():
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    sig = [ctypes.POINTER(BLOB), wintypes.LPCWSTR, ctypes.POINTER(BLOB), ctypes.c_void_p, ctypes.c_void_p,
           wintypes.DWORD, ctypes.POINTER(BLOB)]
    crypt32.CryptProtectData.argtypes = sig
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(BLOB), ctypes.c_void_p, ctypes.POINTER(BLOB), ctypes.c_void_p,
                                           ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(BLOB)]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    UI_FORBIDDEN = 0x01

    def blob(data: bytes):
        buf = ctypes.create_string_buffer(data, len(data))
        return BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    def run(fn, data: bytes, describe: bool) -> bytes:
        inp, keep1 = blob(data)
        ent, keep2 = blob(ENTROPY)
        out = BLOB()
        args = (ctypes.byref(inp), "Warden" if describe else None, ctypes.byref(ent), None, None, UI_FORBIDDEN, ctypes.byref(out))
        if not fn(*args):
            raise OSError(ctypes.get_last_error(), "DPAPI call failed")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))

    return (lambda d: run(crypt32.CryptProtectData, d, True)), (lambda d: run(crypt32.CryptUnprotectData, d, False))


class SecretBox:
    def __init__(self, folder: Optional[Path]):
        self.folder = folder
        self._protect = self._unprotect = None
        self._aes_key: Optional[bytes] = None
        self.mode = "plain"
        if os.name == "nt":
            try:
                self._protect, self._unprotect = _dpapi()
                if self._unprotect(self._protect(b"warden self-test")) == b"warden self-test":
                    self.mode = "dpapi"
            except Exception as exc:     # fall back below; never stop Warden from starting
                log.warning("Windows DPAPI is not available (%s); using an encrypted key file instead", exc)
                self._protect = self._unprotect = None
        if self.mode == "plain" and self._aes_available():
            self.mode = "aes"
        if self.mode == "plain":
            log.warning("Saved secrets are not encrypted: install the 'cryptography' package (Install-Warden.bat does it).")

    # -------------------------------------------------------------- AES with a key file
    @staticmethod
    def _aes_available() -> bool:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
            return True
        except ImportError:
            return False

    def _key(self) -> bytes:
        if self._aes_key:
            return self._aes_key
        if self.folder is None:
            self._aes_key = secrets.token_bytes(32)          # in-memory database: a key for this run only
            return self._aes_key
        path = self.folder / ".secret-key"
        if path.exists():
            self._aes_key = base64.b64decode(path.read_text().strip())
        else:
            self.folder.mkdir(parents=True, exist_ok=True)
            self._aes_key = secrets.token_bytes(32)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(base64.b64encode(self._aes_key).decode())
        return self._aes_key

    # -------------------------------------------------------------- public
    @staticmethod
    def is_sealed(value) -> bool:
        return isinstance(value, str) and value.startswith(PREFIX)

    def seal(self, text: Optional[str]) -> Optional[str]:
        if not text or self.is_sealed(text):
            return text
        data = text.encode("utf-8")
        if self.mode == "dpapi":
            return PREFIX + "dpapi:" + base64.b64encode(self._protect(data)).decode()
        if self.mode == "aes":
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            nonce = secrets.token_bytes(12)
            return PREFIX + "aes:" + base64.b64encode(nonce + AESGCM(self._key()).encrypt(nonce, data, ENTROPY)).decode()
        return text

    def open(self, value: Optional[str]) -> Optional[str]:
        """The plain text, or None if this computer/account can't decrypt it."""
        if not value or not self.is_sealed(value):
            return value
        try:
            kind, b64 = value[len(PREFIX):].split(":", 1)
            raw = base64.b64decode(b64)
            if kind == "dpapi":
                if self._unprotect is None:
                    self._protect, self._unprotect = _dpapi()
                return self._unprotect(raw).decode("utf-8")
            if kind == "aes":
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
                return AESGCM(self._key()).decrypt(raw[:12], raw[12:], ENTROPY).decode("utf-8")
        except Exception as exc:
            log.warning("a saved secret could not be decrypted on this computer (%s); it must be entered again",
                        exc.__class__.__name__)
        return None
