"""Write latest.json for a new Warden installer, signed with your private release key.

    python tools/release/sign_release.py --installer dist/Warden-Setup-0.3.0.exe --version 0.3.0 \
        --url https://github.com/<you>/warden-releases/releases/download/v0.3.0/Warden-Setup-0.3.0.exe \
        --notes "What changed, in one or two lines" --out dist/latest.json

Upload BOTH files (the installer and latest.json) to the release. Every Warden checks latest.json, verifies the
signature with the public key built into it, and only then offers the update.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
from warden.updates import signed_message, verify_feed  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--installer", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--url", required=True)
    p.add_argument("--key", default=str(Path.home() / ".warden" / "release-signing-key.pem"))
    p.add_argument("--notes", default="")
    p.add_argument("--out", default="latest.json")
    a = p.parse_args()
    if not a.url.startswith("https://"):
        raise SystemExit("The download address must start with https://")
    sha = hashlib.sha256(Path(a.installer).read_bytes()).hexdigest()
    key = serialization.load_pem_private_key(Path(a.key).read_bytes(), password=None)
    sig = base64.b64encode(key.sign(signed_message(a.version, a.url, sha))).decode()
    feed = {"version": a.version, "url": a.url, "sha256": sha, "signature": sig, "notes": a.notes[:500],
            "published": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    verify_feed(feed, pub)                      # check our own work before anyone downloads it
    Path(a.out).write_text(json.dumps(feed, indent=2))
    print(f"Wrote {a.out} for version {a.version} (installer SHA-256 {sha[:16]}...)")


if __name__ == "__main__":
    main()
