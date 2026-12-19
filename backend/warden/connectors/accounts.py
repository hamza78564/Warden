"""Account protection: who in the team signs in to email without two-step sign-in, and whose email address
appeared in a known data breach.

Google Workspace  — Admin SDK Directory API (isEnrolledIn2Sv), with the same Google connection as email monitoring
                    (needs the extra read-only scope admin.directory.user.readonly; older connections reconnect once).
Microsoft 365     — Microsoft Graph: each user's registered sign-in methods (needs the application permissions
                    User.Read.All and UserAuthenticationMethod.Read.All, with admin consent).
Have I Been Pwned — optional; needs your own API key (haveibeenpwned.com/API/Key). Only email addresses are sent.

All read-only. Nothing is changed in the directory.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Optional

from .email import EmailError, google_access_token, http, ms_check_tenant

GOOGLE_USERS = "https://admin.googleapis.com/admin/directory/v1/users"
GRAPH = "https://graph.microsoft.com/v1.0"
MS_TOKEN = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
HIBP = "https://haveibeenpwned.com/api/v3/breachedaccount/{account}?truncateResponse=false"
MAX_USERS = 300
# Sign-in methods that are a real second step (a password, an email reset address or a temporary pass are not)
MS_STRONG = ("microsoftAuthenticator", "phoneAuthentication", "fido2", "softwareOath", "windowsHelloForBusiness",
             "platformCredential")


def google_users(cfg: dict) -> list[dict]:
    token = google_access_token(cfg)
    out, page = [], None
    while len(out) < MAX_USERS:
        q = {"customer": "my_customer", "maxResults": 500, "projection": "basic",
             "fields": "users(primaryEmail,isEnrolledIn2Sv,isEnforcedIn2Sv,suspended,archived),nextPageToken"}
        if page:
            q["pageToken"] = page
        try:
            _, data = http("GET", GOOGLE_USERS + "?" + urllib.parse.urlencode(q), token=token)
        except EmailError as exc:
            if "Access was refused" in str(exc) or "insufficient" in str(exc).lower():
                raise EmailError("Google did not allow Warden to read the user list. Connect Google Workspace again "
                                 "(Sources → Email) so Warden can ask for the read-only “user list” permission.") from exc
            raise
        for u in data.get("users") or []:
            if u.get("suspended") or u.get("archived"):
                continue
            out.append({"email": u.get("primaryEmail", ""), "two_step": bool(u.get("isEnrolledIn2Sv")),
                        "enforced": bool(u.get("isEnforcedIn2Sv"))})
        page = data.get("nextPageToken")
        if not page:
            break
    return out


def ms_graph_token(cfg: dict) -> str:
    tenant = ms_check_tenant(cfg["tenant"])
    _, tok = http("POST", MS_TOKEN.format(tenant=tenant), form={
        "client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
        "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"})
    if not tok.get("access_token"):
        raise EmailError("Microsoft did not give Warden access to Microsoft Graph.")
    return tok["access_token"]


def ms_users(cfg: dict) -> list[dict]:
    token = ms_graph_token(cfg)
    hint = ("Microsoft did not allow Warden to read users' sign-in methods. In Microsoft Entra → App registrations → "
            "Warden → API permissions, add Microsoft Graph application permissions User.Read.All and "
            "UserAuthenticationMethod.Read.All, then press “Grant admin consent”.")
    try:
        _, data = http("GET", GRAPH + "/users?$select=id,userPrincipalName,accountEnabled,userType&$top=999", token=token)
    except EmailError as exc:
        if "Access was refused" in str(exc):
            raise EmailError(hint) from exc
        raise
    out = []
    for u in (data.get("value") or [])[:MAX_USERS]:
        if not u.get("accountEnabled") or (u.get("userType") or "Member") != "Member":
            continue
        try:
            _, m = http("GET", f"{GRAPH}/users/{urllib.parse.quote(u['id'])}/authentication/methods", token=token)
        except EmailError as exc:
            if "Access was refused" in str(exc):
                raise EmailError(hint) from exc
            raise
        kinds = [str(x.get("@odata.type", "")).rsplit(".", 1)[-1] for x in m.get("value") or []]
        strong = any(k.startswith(MS_STRONG) for k in kinds)
        out.append({"email": u.get("userPrincipalName", ""), "two_step": strong, "enforced": False})
    return out


def _hibp_get(url: str, key: str) -> tuple[int, object, dict]:
    req = urllib.request.Request(url, headers={"hibp-api-key": key, "user-agent": "Warden security assistant"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:     # noqa: S310 (fixed https endpoint)
            return r.status, json.loads(r.read().decode() or "[]"), dict(r.headers.items())
    except urllib.error.HTTPError as exc:
        return exc.code, None, dict(exc.headers.items()) if exc.headers else {}
    except urllib.error.URLError as exc:
        raise EmailError(f"Could not reach haveibeenpwned.com: {exc.reason}") from exc


def breaches(emails: list[str], key: str, get: Callable = _hibp_get, sleep: Callable = time.sleep) -> dict[str, list[dict]]:
    """{email: [{name, date, passwords}]} for addresses that appear in known breaches. Respects the rate limit."""
    out: dict[str, list[dict]] = {}
    for i, email in enumerate(emails[:MAX_USERS]):
        for _ in range(3):
            status, data, headers = get(HIBP.format(account=urllib.parse.quote(email)), key)
            if status == 429:
                sleep(float(headers.get("retry-after") or headers.get("Retry-After") or 7))
                continue
            break
        if status == 401:
            raise EmailError("Have I Been Pwned refused the API key. Check it in Settings → Account protection.")
        if status == 200 and isinstance(data, list):
            out[email] = [{"name": b.get("Title") or b.get("Name", ""), "date": b.get("BreachDate", ""),
                           "passwords": "Passwords" in (b.get("DataClasses") or [])} for b in data]
        if i + 1 < len(emails):
            sleep(6.5)        # the smallest plan allows 10 lookups a minute
    return out


def summarize(provider: str, users: list[dict], leaked: Optional[dict] = None) -> dict:
    no = sorted(u["email"] for u in users if not u["two_step"])
    return {"provider": provider, "provider_label": {"google": "Google Workspace", "microsoft": "Microsoft 365"}.get(provider, provider),
            "users_total": len(users), "without_2fa": no,
            "leaked": {e: b for e, b in (leaked or {}).items() if b}}
