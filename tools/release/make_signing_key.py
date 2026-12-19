"""Make the key pair that signs Warden updates (run once, on the computer you build releases on).

    python tools/release/make_signing_key.py

* The PRIVATE key is saved in your user folder (default: ~/.warden/release-signing-key.pem). Keep it secret
  and back it up offline: whoever has it can publish updates that every Warden will trust. Never commit it.
* The PUBLIC key is written to installer/release-public-key.txt; the installer build puts it inside Warden.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=str(Path.home() / ".warden" / "release-signing-key.pem"))
    p.add_argument("--public-out", default=str(ROOT / "installer" / "release-public-key.txt"))
    p.add_argument("--force", action="store_true", help="replace an existing key (old installs will reject new updates!)")
    a = p.parse_args()
    out = Path(a.out)
    if out.exists() and not a.force:
        raise SystemExit(f"A signing key already exists at {out}. Keep using it (use --force only if you really mean it).")
    key = Ed25519PrivateKey.generate()
    out.parent.mkdir(parents=True, exist_ok=True)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    pub_out = Path(a.public_out)
    pub_out.parent.mkdir(parents=True, exist_ok=True)
    pub_out.write_text(pub + "\n")
    print(f"Private key (keep it secret, back it up offline): {out}")
    print(f"Public key: {pub}")
    print(f"Saved the public key to {pub_out}")


if __name__ == "__main__":
    main()
