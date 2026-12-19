"""Read sign-in and mailbox security events from Google Workspace and Microsoft 365.

Google Workspace  — Admin SDK Reports API (login activity), with an admin signing in once in the browser
                    (OAuth "desktop app" flow with PKCE; Warden keeps only a refresh token, encrypted).
Microsoft 365     — Office 365 Management Activity API (Audit.AzureActiveDirectory + Audit.Exchange), with an
                    app registration (client credentials) that may only read the audit feed.

Both are read-only: Warden never changes anything in the mailbox or the directory.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Optional

TIMEOUT = 30


class EmailError(RuntimeError):
    """A problem the person can act on; the message is safe to show."""


def http(method: str, url: str, *, form: Optional[dict] = None, body=None, token: Optional[str] = None,
         timeout: float = TIMEOUT) -> tuple[dict, object]:
    """Returns (headers, parsed JSON). Swappable in tests."""
    data, headers = None, {"User-Agent": "Warden", "Accept": "application/json"}
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:   # noqa: S310 (fixed https endpoints)
            raw = r.read().decode("utf-8", errors="replace")
            return dict(r.headers.items()), (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        try:
            err = json.loads(exc.read().decode("utf-8", errors="replace"))
        except Exception:
            err = {}
        raise EmailError(_explain(exc.code, err)) from exc
    except urllib.error.URLError as exc:
        raise EmailError(f"Could not reach {urllib.parse.urlparse(url).hostname}: {exc.reason}") from exc


def _explain(code: int, err) -> str:
    detail = ""
    if isinstance(err, dict):
        e = err.get("error")
        if isinstance(e, dict):                       # Microsoft / Google API style: {"error": {"code": ..., "message": ...}}
            detail = f"{e.get('code', '')} {e.get('message', '')}".strip()
        else:                                         # OAuth style: {"error": "invalid_grant", "error_description": ...}
            detail = " ".join(str(x) for x in (e, err.get("error_description")) if x)
    if code in (401, 403):
        return ("Access was refused. Check that the account is an administrator and the permissions were granted."
                + (f" ({detail[:200]})" if detail else ""))
    return f"The service answered with an error ({code}). {detail[:300]}".strip()


# ============================================================================ Google Workspace
GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"
GOOGLE_SCOPE = ("https://www.googleapis.com/auth/admin.reports.audit.readonly "
                "https://www.googleapis.com/auth/admin.directory.user.readonly")   # login activity; user list for 2-step status
GOOGLE_ACTIVITY = "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/login"


def google_auth_url(client_id: str, redirect_uri: str) -> tuple[str, str, str]:
    """(url to open, state, PKCE verifier)."""
    verifier = secrets.token_urlsafe(64)[:96]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(24)
    q = {"client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code", "scope": GOOGLE_SCOPE,
         "access_type": "offline", "prompt": "consent", "state": state, "code_challenge": challenge,
         "code_challenge_method": "S256", "include_granted_scopes": "true"}
    return GOOGLE_AUTH + "?" + urllib.parse.urlencode(q), state, verifier


def google_exchange(client_id: str, client_secret: str, code: str, verifier: str, redirect_uri: str) -> str:
    _, tok = http("POST", GOOGLE_TOKEN, form={"client_id": client_id, "client_secret": client_secret, "code": code,
                                              "code_verifier": verifier, "grant_type": "authorization_code",
                                              "redirect_uri": redirect_uri})
    if not tok.get("refresh_token"):
        raise EmailError("Google did not give Warden lasting access. Remove Warden's access in your Google account "
                         "(Security → Third-party access) and connect again.")
    return tok["refresh_token"]


def google_access_token(cfg: dict) -> str:
    _, tok = http("POST", GOOGLE_TOKEN, form={"client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
                                              "refresh_token": cfg["refresh_token"], "grant_type": "refresh_token"})
    if not tok.get("access_token"):
        raise EmailError("Google refused to renew access. Connect Google Workspace again.")
    return tok["access_token"]


def google_fetch(cfg: dict, since: datetime, max_pages: int = 20) -> list[dict]:
    token = google_access_token(cfg)
    items, page = [], None
    for _ in range(max_pages):
        q = {"startTime": since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"), "maxResults": 1000}
        if page:
            q["pageToken"] = page
        _, data = http("GET", GOOGLE_ACTIVITY + "?" + urllib.parse.urlencode(q), token=token)
        items += data.get("items") or []
        page = data.get("nextPageToken")
        if not page:
            break
    return items


# ============================================================================ Microsoft 365
MS_TOKEN = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
MS_FEED = "https://manage.office.com/api/v1.0/{tenant}/activity/feed"
MS_SCOPE = "https://manage.office.com/.default"
CONTENT_TYPES = ("Audit.AzureActiveDirectory", "Audit.Exchange")
GUID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")


def ms_check_tenant(tenant: str) -> str:
    tenant = (tenant or "").strip()
    if not GUID.match(tenant):
        raise EmailError("The Directory (tenant) ID looks wrong. Copy it from the app's Overview page (it looks like "
                         "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).")
    return tenant.lower()


def ms_token(cfg: dict) -> str:
    tenant = ms_check_tenant(cfg["tenant"])
    _, tok = http("POST", MS_TOKEN.format(tenant=tenant), form={"client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
                                                                "scope": MS_SCOPE, "grant_type": "client_credentials"})
    if not tok.get("access_token"):
        raise EmailError("Microsoft did not give Warden access. Check the Application (client) ID and the client secret.")
    return tok["access_token"]


def ms_start(cfg: dict, token: Optional[str] = None) -> None:
    """Turn on the audit feeds (once). 'Already enabled' is fine."""
    token = token or ms_token(cfg)
    tenant = ms_check_tenant(cfg["tenant"])
    for ct in CONTENT_TYPES:
        try:
            http("POST", f"{MS_FEED.format(tenant=tenant)}/subscriptions/start?contentType={ct}&PublisherIdentifier={tenant}",
                 body={}, token=token)
        except EmailError as exc:
            if "AF20024" not in str(exc) and "already enabled" not in str(exc).lower():
                raise


def ms_fetch(cfg: dict, since: datetime, until: datetime, seen: set, max_blobs: int = 500) -> tuple[list[dict], list[str]]:
    """New audit records between since and until. Returns (records, ids of the content blobs read)."""
    token = ms_token(cfg)
    tenant = ms_check_tenant(cfg["tenant"])
    floor = datetime.now(timezone.utc) - timedelta(days=7) + timedelta(minutes=5)   # Microsoft keeps 7 days
    since = max(since, floor)
    records, read = [], []
    for ct in CONTENT_TYPES:
        start = since
        while start < until and len(read) < max_blobs:
            end = min(start + timedelta(hours=24), until)            # at most 24 hours per request
            url = (f"{MS_FEED.format(tenant=tenant)}/subscriptions/content?contentType={ct}"
                   f"&startTime={start.strftime('%Y-%m-%dT%H:%M:%S')}&endTime={end.strftime('%Y-%m-%dT%H:%M:%S')}"
                   f"&PublisherIdentifier={tenant}")
            while url:
                headers, blobs = http("GET", url, token=token)
                for b in blobs or []:
                    cid = b.get("contentId")
                    if not cid or cid in seen or len(read) >= max_blobs:
                        continue
                    uri = b.get("contentUri") or ""
                    if not uri.startswith("https://manage.office.com/"):
                        continue
                    _, recs = http("GET", uri, token=token)
                    records += [r for r in (recs or []) if isinstance(r, dict)]
                    read.append(cid)
                nxt = {k.lower(): v for k, v in (headers or {}).items()}.get("nextpageuri")
                url = nxt if nxt and nxt.startswith("https://manage.office.com/") else None
            start = end
    return records, read
