"""HTTP API (FastAPI). Run:  uvicorn warden.api:app --reload

Sign-in: people use the dashboard (email + password, cookie session). The first person to open Warden
creates the owner account. Machines (the Windows collector) use ``X-API-Key`` and may only send data.
``WARDEN_DEV_MODE=1`` skips sign-in for developers and tests: never use it on a real computer.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
from typing import Literal, Optional
from urllib.parse import urlparse

from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse, FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .auth import Auth, AuthError, NeedsCode
from .gateway import Devices, Gateway, linux_install_command, windows_install_command
from .team import PORT as TEAM_PORT, TeamCertificates, TeamServer
from .updates import Updater
from .connectors.email import EmailError
from .llm import LLMError
from .normalize import NORMALIZERS, UnknownSourceType
from .service import NotFound, PlanLimit, WardenService
from .store import Store

DEV = os.getenv("WARDEN_DEV_MODE") == "1"
store = Store(os.getenv("WARDEN_DB", "data/warden.db"))
service = WardenService(store)
LOCAL_TENANT = "demo"  # the one team whose data lives on this computer
store.ensure_tenant(LOCAL_TENANT, os.getenv("WARDEN_DEMO_NAME", "My team"), plan="growth")
# older versions could name the team after the example data ("Sarah"); reports should say "My team"
store.db.execute("UPDATE tenants SET name = 'My team' WHERE id = ? AND name = 'Sarah'", (LOCAL_TENANT,)); store.db.commit()
auth = Auth(store, LOCAL_TENANT)
devices = Devices(store)
updater = Updater(__version__, on_new=lambda feed: store.add_notification(
    LOCAL_TENANT, "update", f"Warden {feed['version']} is available",
    (feed.get("notes") or "A newer version is ready.") + " Open Settings to update.", "/settings"))
gateway = Gateway(service, devices, Path(store.path).resolve().parent / "gateway")
team_certs = TeamCertificates(Path(store.path).resolve().parent / "team", store.box)
from .watchdog import Watchdog  # noqa: E402
watchdog = Watchdog(service, devices, LOCAL_TENANT)
SESSION_COOKIE = "warden_session"

# Hide the interactive API docs unless developing; they would also need outside scripts (CSP blocks those).
app = FastAPI(title="Warden", version=__version__,
              description="AI security assistant for small teams: fewer alerts, clear decisions.",
              docs_url="/docs" if DEV else None, redoc_url=None, openapi_url="/openapi.json" if DEV else None)
team = TeamServer(app, team_certs)
LOCAL_HOSTS = {h.strip().lower() for h in os.getenv("WARDEN_ALLOWED_HOSTS", "127.0.0.1,localhost,testserver").split(",")}


def is_remote(request: Request) -> bool:
    """True when the request came in through team access (another computer)."""
    return bool(request.scope.get("warden.remote"))


def _host_name(host: str) -> str:
    host = (host or "").strip().lower()
    if host.startswith("["):                       # [ipv6]:port
        return host[1:host.find("]")] if "]" in host else host
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


@app.middleware("http")
async def _host_guard(request: Request, call_next):
    """Only answer to this computer's own names. A web page that points its own domain at Warden
    (DNS rebinding) is refused, on this computer and on the team address alike."""
    allowed = team.allowed_hosts() if is_remote(request) else LOCAL_HOSTS
    if _host_name(request.headers.get("host", "")) not in allowed:
        return JSONResponse({"detail": "Invalid host header"}, status_code=400)
    return await call_next(request)


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if not DEV:
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self'; img-src 'self' data:; "
                                                   "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp

if os.getenv("WARDEN_CORS_ORIGINS"):
    app.add_middleware(CORSMiddleware, allow_origins=os.environ["WARDEN_CORS_ORIGINS"].split(","),
                       allow_methods=["*"], allow_headers=["*"])


@app.on_event("startup")
def _backups_on_start() -> None:
    from . import backup
    try:
        backup.start_background(store.path)
    except Exception as exc:
        import logging
        logging.getLogger("warden").warning("could not start backups: %s", exc)


@app.on_event("startup")
def _entrance_on_start() -> None:
    """Re-open the entrance for other computers if it was on before."""
    if (store.get_setting("_global", "gateway", {}) or {}).get("enabled"):
        try:
            gateway.start()
        except Exception as exc:  # never block the server from starting
            import logging
            logging.getLogger("warden").warning("could not open the entrance for other computers: %s", exc)


@app.on_event("shutdown")
def _entrance_on_stop() -> None:
    gateway.stop()


@app.on_event("startup")
def _watchdog_on_start() -> None:
    if not DEV:
        watchdog.start_background()


@app.on_event("startup")
def _team_on_start() -> None:
    if (store.get_setting("_global", "team", {}) or {}).get("enabled") and not DEV:
        try:
            team.start()
        except Exception as exc:
            import logging
            logging.getLogger("warden").warning("could not start team access: %s", exc)


@app.on_event("shutdown")
def _team_on_stop() -> None:
    team.stop()


@app.on_event("startup")
def _updates_on_start() -> None:
    updater.start_background()


@app.on_event("startup")
def _email_on_start() -> None:
    service.start_email_background(LOCAL_TENANT)


@app.on_event("startup")
def _reanalyze_on_start() -> None:
    """Apply the current rules to everything already stored (e.g. after an update)."""
    for tenant_id in store.tenant_ids():
        try:
            if store.events(tenant_id):
                service.analyze(tenant_id, actor="startup")
        except Exception as exc:  # never block the server from starting
            import logging
            logging.getLogger("warden").warning("startup analysis failed for %s: %s", tenant_id, exc)


@app.exception_handler(NotFound)
async def _nf(_: Request, exc: NotFound):
    return JSONResponse({"detail": f"Not found: {exc}"}, status_code=404)


@app.exception_handler(PlanLimit)
async def _pl(_: Request, exc: PlanLimit):
    return JSONResponse({"detail": str(exc), "upgrade": True}, status_code=402)


@app.exception_handler(AuthError)
async def _ae(_: Request, exc: AuthError):
    return JSONResponse({"detail": str(exc)}, status_code=400)


@app.exception_handler(ValueError)
async def _ve(_: Request, exc: ValueError):
    return JSONResponse({"detail": str(exc)}, status_code=422)


class Caller(BaseModel):
    tenant: str
    user: str
    role: str = "owner"            # owner | admin | viewer | collector
    user_id: Optional[int] = None


# A machine key may only send data and read what the drill script needs.
KEY_READ_PATHS = {"/api/v1/incidents", "/api/v1/system"}
KEY_WRITE_PREFIXES = ("/api/v1/ingest/", "/api/v1/heartbeat", "/api/v1/health/report", "/api/v1/health/fixes/next",
                      "/api/v1/health/fixes/result")


def _same_origin(request: Request) -> None:
    """Browsers always send Origin on writes; refuse the ones that come from another website."""
    origin = request.headers.get("origin")
    if origin and urlparse(origin).netloc != request.headers.get("host", ""):
        raise HTTPException(403, "Request blocked: it came from a different website.")


def caller(request: Request,
           x_api_key: Optional[str] = Header(default=None),
           x_warden_user: Optional[str] = Header(default=None),
           warden_session: Optional[str] = Cookie(default=None)) -> Caller:
    path = request.url.path
    unsafe = request.method not in ("GET", "HEAD", "OPTIONS")
    remote = is_remote(request)
    u = auth.user_for_session(warden_session)
    if u:
        if remote and not u.get("two_step") and path not in ENROLL_PATHS:
            # from another computer, two-step sign-in is required: set it up first, then everything opens
            raise HTTPException(403, "Turn on two-step sign-in to use Warden from this computer.")
        if unsafe:
            _same_origin(request)
            if u["role"] == "viewer" and not path.startswith("/api/v1/auth/"):
                raise HTTPException(403, "Your account can only view. Ask the owner for more access.")
        return Caller(tenant=u["tenant"], user=u["email"], role=u["role"], user_id=u["id"])
    if remote:      # machine keys and developer mode only ever work on the Warden computer itself
        raise HTTPException(401, "Please sign in.")
    if x_api_key:
        t = store.tenant_for_key(x_api_key)
        if not t:
            raise HTTPException(401, "Invalid API key")
        ok = path.startswith(KEY_WRITE_PREFIXES) if unsafe else path in KEY_READ_PATHS
        if not ok:
            raise HTTPException(403, "This key can only send data to Warden.")
        return Caller(tenant=t["id"], user=(x_warden_user or "collector")[:80], role="collector")
    if DEV:
        return Caller(tenant=LOCAL_TENANT, user=(x_warden_user or "owner")[:80])
    raise HTTPException(401, "Please sign in.")


# what someone without two-step sign-in may still do from another computer: set it up, or leave
ENROLL_PATHS = {"/api/v1/auth/status", "/api/v1/auth/logout", "/api/v1/auth/two-step",
                "/api/v1/auth/two-step/begin", "/api/v1/auth/two-step/confirm"}


def local_only(request: Request, what: str) -> None:
    if is_remote(request):
        raise HTTPException(403, f"{what} only works on the computer where Warden is installed.")


def owner_only(c: Caller) -> None:
    if c.role != "owner":
        raise HTTPException(403, "Only the owner can do this.")


# ----------------------------------------------------------------------------- sign in
class SetupIn(BaseModel):
    name: str = Field(max_length=80)
    email: str = Field(max_length=200)
    password: str = Field(max_length=200)


class LoginIn(BaseModel):
    email: str = Field(max_length=200)
    password: str = Field(max_length=200)


class PasswordIn(BaseModel):
    old_password: str = Field(max_length=200)
    new_password: str = Field(max_length=200)


class UserIn(BaseModel):
    name: str = Field(max_length=80)
    email: str = Field(max_length=200)
    role: Literal["owner", "admin", "viewer"] = "viewer"
    password: str = Field(max_length=200)


class ResetIn(BaseModel):
    password: str = Field(max_length=200)
    turn_off_two_step: bool = False


class OwnEmailIn(BaseModel):
    email: str = Field(max_length=200)
    password: str = Field(max_length=200)
    code: str = Field(default="", max_length=40)


class EmailIn(BaseModel):
    email: str = Field(max_length=200)


class LinkIn(BaseModel):
    token: str = Field(max_length=100)


class LinkUseIn(BaseModel):
    token: str = Field(max_length=100)
    password: str = Field(max_length=200)


class CodeIn(BaseModel):
    ticket: str = Field(max_length=200)
    code: str = Field(max_length=40)


class ConfirmIn(BaseModel):
    code: str = Field(max_length=40)


class OffIn(BaseModel):
    password: str = Field(max_length=200)


def _start_cookie(request: Request, response: Response, token: str) -> None:
    response.set_cookie(SESSION_COOKIE, token, max_age=7 * 24 * 3600, httponly=True, samesite="strict",
                        secure=(request.url.scheme == "https"), path="/")


@app.get("/api/v1/auth/status")
def auth_status(request: Request, warden_session: Optional[str] = Cookie(default=None)):
    remote = is_remote(request)
    u = auth.user_for_session(warden_session)
    if u is None and DEV and not remote:
        u = {"name": "Developer", "email": "dev@localhost", "role": "owner", "id": 0}
    return {"setup_required": auth.needs_setup() and not DEV and not remote,
            "remote": remote,
            "computer": _computer_name(),
            "needs_two_step_setup": bool(remote and u and not u.get("two_step") and u.get("id")),
            "user": {"name": u["name"], "email": u["email"], "role": u["role"]} if u else None}


@app.post("/api/v1/auth/setup")
def auth_setup(body: SetupIn, request: Request, response: Response):
    local_only(request, "Creating the first account")
    _same_origin(request)
    user = auth.create_owner(body.email, body.name, body.password)
    _start_cookie(request, response, auth.start_session(user["id"]))
    store.audit(LOCAL_TENANT, f"user:{user['email']}", "setup", {"owner": user["email"]})
    return {"user": user}


@app.post("/api/v1/auth/login")
def auth_login(body: LoginIn, request: Request, response: Response):
    _same_origin(request)
    try:
        token, user = auth.login(body.email, body.password, request.client.host if request.client else "")
    except NeedsCode as nc:
        return {"needs_code": True, "ticket": nc.ticket}
    _start_cookie(request, response, token)
    store.audit(LOCAL_TENANT, f"user:{user['email']}", "login", _where(request))
    return {"user": user}


@app.post("/api/v1/auth/login/code")
def auth_login_code(body: CodeIn, request: Request, response: Response):
    _same_origin(request)
    token, user = auth.login_code(body.ticket, body.code, request.client.host if request.client else "")
    _start_cookie(request, response, token)
    store.audit(LOCAL_TENANT, f"user:{user['email']}", "login", {"two_step": True, **_where(request)})
    return {"user": user}


def _computer_name() -> str:
    """The Warden computer's name, so people always know which Warden they are in."""
    import socket
    return socket.gethostname().split(".")[0][:40]


def _where(request: Request) -> dict:
    """For the activity log: which computer a sign-in came from."""
    return {"from": request.client.host if request.client else "?"} if is_remote(request) else {}


def _own(c: Caller) -> int:
    if c.user_id is None:
        raise HTTPException(400, "Sign in with your own account first.")
    return c.user_id


@app.get("/api/v1/auth/two-step")
def two_step_status(c: Caller = Depends(caller)):
    return auth.two_step_status(_own(c))


@app.post("/api/v1/auth/two-step/begin")
def two_step_begin(c: Caller = Depends(caller)):
    return auth.two_step_begin(_own(c))


@app.post("/api/v1/auth/two-step/confirm")
def two_step_confirm(body: ConfirmIn, request: Request, c: Caller = Depends(caller)):
    codes = auth.two_step_confirm(_own(c), body.code)
    ip = request.client.host if request.client else "?"
    store.audit(c.tenant, f"user:{c.user}", "two_step_on", {"from": ip if is_remote(request) else "this computer"})
    if is_remote(request):
        # someone who only knew the password could do this too, so the owner always hears about it
        service.tell_owner(c.tenant, f"{c.user} set up two-step sign-in from another computer",
                           f"From {ip}. If this was not them, remove or reset their account in Settings → People.")
    return {"backup_codes": codes}


@app.post("/api/v1/auth/two-step/off")
def two_step_off(body: OffIn, request: Request, c: Caller = Depends(caller)):
    if is_remote(request):
        raise HTTPException(403, "Two-step sign-in is required when you use Warden from another computer. "
                                 "To turn it off, do it on the computer where Warden is installed.")
    auth.two_step_off(_own(c), body.password)
    store.audit(c.tenant, f"user:{c.user}", "two_step_off", {})
    return {"ok": True}


@app.post("/api/v1/auth/logout")
def auth_logout(request: Request, response: Response, warden_session: Optional[str] = Cookie(default=None)):
    _same_origin(request)
    auth.logout(warden_session)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@app.post("/api/v1/auth/password")
def auth_password(body: PasswordIn, c: Caller = Depends(caller), warden_session: Optional[str] = Cookie(default=None)):
    if c.user_id is None:
        raise HTTPException(400, "Sign in with your own account to change a password.")
    auth.change_password(c.user_id, body.old_password, body.new_password, keep_token=warden_session)
    store.audit(c.tenant, f"user:{c.user}", "change_password", {})
    return {"ok": True}


@app.post("/api/v1/auth/email")
def auth_email(body: OwnEmailIn, c: Caller = Depends(caller), warden_session: Optional[str] = Cookie(default=None)):
    out = auth.change_own_email(_own(c), body.email, body.password, body.code, keep_token=warden_session)
    store.audit(c.tenant, f"user:{out['user']['email']}", "change_email", {"from": out["old"], "to": out["user"]["email"]})
    return {"user": out["user"]}


@app.post("/api/v1/users/{user_id}/email")
def user_email(user_id: int, body: EmailIn, c: Caller = Depends(caller)):
    owner_only(c)
    out = auth.change_email_for(user_id, body.email, c.user_id or -1)
    store.audit(c.tenant, f"user:{c.user}", "change_email", {"id": user_id, "from": out["old"], "to": out["user"]["email"]})
    return out["user"]


@app.get("/api/v1/users")
def list_users(c: Caller = Depends(caller)):
    owner_only(c)
    links = auth.reset_links_open()
    return [{**u, "reset_link_until": links.get(u["id"])} for u in auth.users()]


@app.post("/api/v1/users")
def add_user(body: UserIn, c: Caller = Depends(caller)):
    owner_only(c)
    user = auth.add_user(body.email, body.name, body.role, body.password)
    store.audit(c.tenant, f"user:{c.user}", "add_user", {"email": user["email"], "role": user["role"]})
    return user


@app.delete("/api/v1/users/{user_id}")
def delete_user(user_id: int, c: Caller = Depends(caller)):
    owner_only(c)
    auth.delete_user(user_id, c.user_id or -1)
    store.audit(c.tenant, f"user:{c.user}", "delete_user", {"id": user_id})
    return {"ok": True}


@app.post("/api/v1/users/{user_id}/reset")
def reset_user(user_id: int, body: ResetIn, c: Caller = Depends(caller)):
    owner_only(c)
    auth.reset_password(user_id, body.password, turn_off_two_step=body.turn_off_two_step)
    store.audit(c.tenant, f"user:{c.user}", "reset_password", {"id": user_id, "two_step_off": body.turn_off_two_step})
    return {"ok": True}


@app.post("/api/v1/users/{user_id}/reset-link")
def make_reset_link(user_id: int, c: Caller = Depends(caller)):
    owner_only(c)
    out = auth.reset_link_create(user_id, c.user_id or -1)
    store.audit(c.tenant, f"user:{c.user}", "reset_link_made", {"id": user_id})
    return out


@app.delete("/api/v1/users/{user_id}/reset-link")
def cancel_reset_link(user_id: int, c: Caller = Depends(caller)):
    owner_only(c)
    auth.reset_link_cancel(user_id)
    store.audit(c.tenant, f"user:{c.user}", "reset_link_cancelled", {"id": user_id})
    return {"ok": True}


@app.post("/api/v1/auth/reset-link/check")
def check_reset_link(body: LinkIn, request: Request):
    _same_origin(request)
    return auth.reset_link_check(body.token, request.client.host if request.client else "")


@app.post("/api/v1/auth/reset-link/use")
def use_reset_link(body: LinkUseIn, request: Request):
    _same_origin(request)
    user = auth.reset_link_use(body.token, body.password, request.client.host if request.client else "")
    store.audit(LOCAL_TENANT, f"user:{user['email']}", "reset_link_used", {})
    return {"ok": True, "two_step": user["two_step"]}


# ----------------------------------------------------------------------------- other computers
class EntranceIn(BaseModel):
    enabled: bool


class DeviceIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    kind: Literal["linux", "windows"] = "linux"


def _device_view(d: dict) -> dict:
    return {k: d[k] for k in ("id", "name", "kind", "created_at", "last_seen", "host")}


@app.get("/api/v1/devices")
def list_devices(c: Caller = Depends(caller)):
    owner_only(c)
    return {"entrance": gateway.status(), "devices": [_device_view(d) for d in devices.list(LOCAL_TENANT)]}


@app.post("/api/v1/devices/entrance")
def set_entrance(body: EntranceIn, request: Request, c: Caller = Depends(caller)):
    owner_only(c)
    if body.enabled:
        local_only(request, "Opening the entrance for other computers")
        try:
            gateway.start()
        except Exception as exc:
            raise HTTPException(400, str(exc) or "Could not open the entrance.")
    else:
        gateway.stop()
    store.set_setting("_global", "gateway", {"enabled": body.enabled})
    store.audit(LOCAL_TENANT, f"user:{c.user}", "entrance", {"enabled": body.enabled})
    return gateway.status()


@app.post("/api/v1/devices")
def add_device(body: DeviceIn, c: Caller = Depends(caller)):
    owner_only(c)
    if not gateway.running:
        raise HTTPException(400, "Turn on 'Let other computers send events' first.")
    try:
        dev, key = devices.add(LOCAL_TENANT, body.name, body.kind)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    st = gateway.status()
    store.audit(LOCAL_TENANT, f"user:{c.user}", "add_device", {"name": dev["name"], "kind": dev["kind"]})
    make = windows_install_command if dev["kind"] == "windows" else linux_install_command
    return {"device": _device_view(dev), "command": make(st["addresses"], st["port"], st["fingerprint"], key, dev["name"])}


@app.delete("/api/v1/devices/{dev_id}")
def remove_device(dev_id: str, c: Caller = Depends(caller)):
    owner_only(c)
    try:
        devices.remove(LOCAL_TENANT, dev_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    store.audit(LOCAL_TENANT, f"user:{c.user}", "remove_device", {"id": dev_id})
    return {"ok": True}


# ----------------------------------------------------------------------------- email accounts
class GoogleStartIn(BaseModel):
    client_id: str = Field(max_length=300)
    client_secret: str = Field(max_length=300)


class MicrosoftIn(BaseModel):
    tenant: str = Field(max_length=100)
    client_id: str = Field(max_length=100)
    client_secret: str = Field(max_length=300)


def _redirect_uri(request: Request) -> str:
    return f"http://127.0.0.1:{request.url.port or 8000}"     # Google allows this loopback address for desktop apps


@app.get("/api/v1/email")
def email_status(request: Request, c: Caller = Depends(caller)):
    owner_only(c)
    return {**service.email_status(), "redirect_uri": _redirect_uri(request)}


@app.post("/api/v1/email/google/start")
def email_google_start(body: GoogleStartIn, request: Request, c: Caller = Depends(caller)):
    owner_only(c)
    local_only(request, "Connecting Google")
    try:
        return {"auth_url": service.google_start(body.client_id, body.client_secret, _redirect_uri(request))}
    except EmailError as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/v1/email/microsoft/connect")
def email_microsoft_connect(body: MicrosoftIn, c: Caller = Depends(caller)):
    owner_only(c)
    try:
        return service.microsoft_connect(c.tenant, c.user, body.tenant, body.client_id, body.client_secret)
    except EmailError as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/v1/email/{provider}/disconnect")
def email_disconnect(provider: str, c: Caller = Depends(caller)):
    owner_only(c)
    if provider not in ("google", "microsoft"):
        raise HTTPException(404, "Unknown email provider.")
    return service.email_disconnect(c.tenant, c.user, provider)


@app.post("/api/v1/email/sync")
def email_sync(c: Caller = Depends(caller)):
    owner_only(c)
    return service.email_sync(c.tenant)


def _google_callback(request: Request):
    """Google sends the admin back to http://127.0.0.1:<port>/?state=…&code=… after they approve."""
    from urllib.parse import quote
    q = request.query_params
    if q.get("error"):
        return RedirectResponse("/sources?email_error=" + quote("Google sign-in was cancelled."), status_code=303)
    try:
        service.google_finish(LOCAL_TENANT, q.get("state", ""), q.get("code", ""))
    except EmailError as exc:
        return RedirectResponse("/sources?email_error=" + quote(str(exc)[:300]), status_code=303)
    return RedirectResponse("/sources?email=google", status_code=303)


# ----------------------------------------------------------------------------- updates
@app.get("/api/v1/updates")
def update_status(c: Caller = Depends(caller)):
    return updater.status()


@app.post("/api/v1/updates/check")
def update_check(c: Caller = Depends(caller)):
    owner_only(c)
    return updater.check(force=True)


@app.post("/api/v1/updates/install")
def update_install(request: Request, c: Caller = Depends(caller)):
    owner_only(c)
    local_only(request, "Installing an update")   # Windows asks for permission on that computer's screen
    try:
        out = updater.install()
    except RuntimeError as exc:
        raise HTTPException(400, str(exc))
    store.audit(LOCAL_TENANT, f"user:{c.user}", "update", {"to": (updater.available or {}).get("version")})
    return out


# ----------------------------------------------------------------------------- ingest + analyse
@app.post("/api/v1/ingest/{source_type}")
async def ingest(source_type: str, request: Request, c: Caller = Depends(caller), analyze: bool = True):
    if source_type not in NORMALIZERS:
        raise HTTPException(404, f"Unknown source type. Use one of: {', '.join(NORMALIZERS)}")
    if int(request.headers.get("content-length") or 0) > 50 * 1024 * 1024:
        raise HTTPException(413, "Payload too large; send batches under 50 MB")
    raw = (await request.body()).decode("utf-8", errors="replace")
    if len(raw) > 50 * 1024 * 1024:
        raise HTTPException(413, "Payload too large; send batches under 50 MB")
    ctype = request.headers.get("content-type", "")
    try:
        try:
            payload = json.loads(raw) if "json" in ctype or raw.lstrip()[:1] in ("{", "[") else raw
        except json.JSONDecodeError:
            payload = raw  # e.g. Wazuh alerts.json: one JSON object per line
        out = service.ingest(c.tenant, source_type, payload, actor=f"api:{c.user}")
    except (UnknownSourceType, KeyError, TypeError) as exc:
        raise HTTPException(422, f"Could not read this {source_type} data: {exc}") from exc
    if analyze:  # always: also applies improved rules to logs received earlier
        out["analysis"] = service.analyze(c.tenant)
    return out


@app.post("/api/v1/analyze")
def analyze(c: Caller = Depends(caller)):
    return service.analyze(c.tenant, actor=f"user:{c.user}")


@app.post("/api/v1/demo/clear")
def clear_demo(c: Caller = Depends(caller)):
    return service.clear_demo(c.tenant, c.user)


@app.post("/api/v1/demo/load")
def load_demo(c: Caller = Depends(caller)):
    return service.load_demo(c.tenant)


# ----------------------------------------------------------------------------- read
@app.get("/api/v1/summary")
def summary(hours: int = 24, c: Caller = Depends(caller)):
    return service.summary(c.tenant, hours)


@app.get("/api/v1/incidents")
def incidents(status: Optional[str] = None, c: Caller = Depends(caller)):
    return service.incidents(c.tenant, status)


@app.get("/api/v1/incidents/deleted")
def deleted_incidents(c: Caller = Depends(caller)):
    """Everyone can see what was deleted, by whom and why. (Must stay above /incidents/{inc_id}.)"""
    return service.deleted_incidents(c.tenant)


@app.get("/api/v1/incidents/{inc_id}")
def incident(inc_id: str, c: Caller = Depends(caller)):
    view = service.incident_view(c.tenant, inc_id)
    if c.role != "collector":
        service.record_view(c.tenant, inc_id, c.user)
    return view


@app.post("/api/v1/incidents/{inc_id}/restore")
def restore_incident(inc_id: str, c: Caller = Depends(caller)):
    if c.role not in ("owner", "admin"):
        raise HTTPException(403, "Only the owner or an admin can restore incidents.")
    inc = service.restore_incident(c.tenant, inc_id, c.user)
    return {"ok": True, "id": inc.id}


@app.get("/api/v1/sources")
def sources(c: Caller = Depends(caller)):
    return service.sources(c.tenant)


@app.get("/api/v1/kpis")
def kpis(c: Caller = Depends(caller)):
    return service.kpis(c.tenant)


@app.get("/api/v1/audit")
def audit(limit: int = 300, c: Caller = Depends(caller)):
    """The activity log. Read-only: nothing in Warden can edit or delete it."""
    owner_only(c)
    rows = store.audit_log(c.tenant, min(limit, 2000))
    if c.tenant != "_global":
        rows += [r for r in store.audit_log("_global", min(limit, 2000))]
    rows.sort(key=lambda r: r["ts"], reverse=True)
    return rows[:min(limit, 2000)]


@app.get("/api/v1/runs/last")
def last_run(c: Caller = Depends(caller)):
    return store.last_run(c.tenant) or {}


@app.get("/api/v1/notifications")
def notifications(c: Caller = Depends(caller)):
    return service.notifications(c.tenant)


@app.post("/api/v1/notifications/read")
def notifications_read(c: Caller = Depends(caller)):
    store.mark_notifications_read(c.tenant)
    return {"ok": True}


@app.post("/api/v1/notifications/clear")
def notifications_clear(c: Caller = Depends(caller)):
    return {"cleared": store.dismiss_all_notifications(c.tenant)}


@app.delete("/api/v1/notifications/{nid}")
def notification_dismiss(nid: int, c: Caller = Depends(caller)):
    if not store.dismiss_notification(c.tenant, nid):
        raise NotFound(f"notification {nid}")
    return {"ok": True}


@app.get("/api/v1/plan")
def plan(c: Caller = Depends(caller)):
    p = service.plan(c.tenant)
    return {**p, "features": sorted(p["features"])}


# ----------------------------------------------------------------------------- respond
@app.post("/api/v1/incidents/{inc_id}/ack")
def ack(inc_id: str, c: Caller = Depends(caller)):
    return {"acknowledged_at": service.acknowledge(c.tenant, inc_id, c.user).acknowledged_at}


@app.post("/api/v1/incidents/{inc_id}/actions/{action_id}/approve")
def approve(inc_id: str, action_id: str, c: Caller = Depends(caller)):
    return service.approve_action(c.tenant, inc_id, action_id, c.user)


@app.post("/api/v1/incidents/{inc_id}/actions/{action_id}/do")
def do_action(inc_id: str, action_id: str, c: Caller = Depends(caller)):
    """"Do it for me": the Windows collector on that computer does the step (owner or admin)."""
    if c.role not in ("owner", "admin"):
        raise HTTPException(403, "Only the owner or an admin can do this.")
    try:
        return service.request_incident_fix(c.tenant, inc_id, action_id, c.user)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@app.delete("/api/v1/incidents/{inc_id}")
def delete_incident(inc_id: str, reason: str = "", c: Caller = Depends(caller)):
    service.delete_incident(c.tenant, inc_id, c.user, reason[:500])
    return {"ok": True}


@app.post("/api/v1/incidents/clear-closed")
def clear_closed(c: Caller = Depends(caller)):
    return {"deleted": service.delete_incidents(c.tenant, c.user, "closed")}


@app.post("/api/v1/incidents/{inc_id}/resolve")
def resolve(inc_id: str, c: Caller = Depends(caller)):
    return {"status": service.resolve(c.tenant, inc_id, c.user).status}


class FeedbackIn(BaseModel):
    verdict: Literal["false_positive", "confirmed"]


@app.post("/api/v1/incidents/{inc_id}/feedback")
def feedback(inc_id: str, body: FeedbackIn, c: Caller = Depends(caller)):
    inc = service.feedback(c.tenant, inc_id, body.verdict, c.user)
    return {"status": inc.status, "user_feedback": inc.user_feedback}


class AskTurn(BaseModel):
    q: str = Field(max_length=2000)
    a: str = Field(max_length=6000)


class AskIn(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    history: list[AskTurn] = Field(default_factory=list, max_length=10)


@app.post("/api/v1/incidents/{inc_id}/ask")
def ask(inc_id: str, body: AskIn, c: Caller = Depends(caller)):
    return service.ask(c.tenant, inc_id, body.question, c.user, [t.model_dump() for t in body.history])


class RatingIn(BaseModel):
    kind: Literal["nps", "csat"]
    score: int = Field(ge=0, le=10)
    comment: str = Field(default="", max_length=2000)


@app.post("/api/v1/ratings")
def rate(body: RatingIn, c: Caller = Depends(caller)):
    service.rate(c.tenant, body.kind, body.score, body.comment, c.user)
    return {"ok": True}


# ----------------------------------------------------------------------------- reports
@app.get("/api/v1/incidents/{inc_id}/report.{fmt}")
def incident_report(inc_id: str, fmt: Literal["md", "pdf"], c: Caller = Depends(caller)):
    data = service.incident_report(c.tenant, inc_id, fmt)
    return _download(data, f"warden-{inc_id}.{fmt}", fmt)


@app.get("/api/v1/reports/weekly.{fmt}")
def weekly(fmt: Literal["md", "pdf"], c: Caller = Depends(caller)):
    return _download(service.weekly_report(c.tenant, fmt), f"warden-weekly.{fmt}", fmt)


# Where customers send false-alarm reports (Warden's makers). Empty: they can still copy or download the report.
SUPPORT_EMAIL = os.environ.get("WARDEN_SUPPORT_EMAIL", "").strip()


@app.get("/api/v1/incidents/{inc_id}/false-alarm-report")
def false_alarm_report(inc_id: str, note: str = "", c: Caller = Depends(caller)):
    """What would be sent to Warden's makers about this false alarm, with names and addresses removed."""
    from . import fp_report
    return {"report": fp_report.build(service.incident(c.tenant, inc_id), __version__, note), "send_to": SUPPORT_EMAIL}


@app.get("/api/v1/reports/noisy-rules")
def noisy_rules(c: Caller = Depends(caller)):
    """Rules that raised the most incidents in the last 30 days, and how many were nothing."""
    from . import fp_report
    since = datetime.now(timezone.utc) - timedelta(days=30)
    incs = [i for i in service.store.incidents(c.tenant) if i.opened_at.isoformat() >= since.isoformat()]
    return {"rules": fp_report.noisy_rules(incs), "send_to": SUPPORT_EMAIL}


@app.get("/api/v1/reports/readiness.{fmt}")
def readiness(fmt: Literal["md", "pdf"], c: Caller = Depends(caller)):
    """Answers for cyber-insurance forms and customers' security questions, from Warden's own checks."""
    people = auth.users() if c.role in ("owner", "admin") else []
    return _download(service.readiness_report(c.tenant, fmt, people), f"warden-security-readiness.{fmt}", fmt)


def _download(data: bytes, filename: str, fmt: str) -> Response:
    mt = "application/pdf" if fmt == "pdf" else "text/markdown; charset=utf-8"
    return Response(data, media_type=mt, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/healthz")
def health():
    return {"ok": True, "version": __version__, "engine": service.llm.name if service.llm else "rules (offline)",
            "rag": {"chunks": len(service.kb.chunks), "embedder": service.kb.embedder.name,
                    "store": service.kb.store.backend}}


# ---------------------------------------------------------------- settings, alerts, system
class AlertSettingsIn(BaseModel):
    enabled: bool = True
    telegram_token: Optional[str] = Field(default=None, max_length=120)
    telegram_chat_id: Optional[str] = Field(default=None, max_length=40, pattern=r"^(-?\d{1,20}|@\w{3,32})?$")
    min_severity: Literal["high", "medium"] = "high"


class TelegramIn(BaseModel):
    telegram_token: Optional[str] = Field(default=None, max_length=120)
    telegram_chat_id: Optional[str] = Field(default=None, max_length=40, pattern=r"^(-?\d{1,20}|@\w{3,32})?$")


class HeartbeatIn(BaseModel):
    host: str = Field(max_length=120)


@app.get("/api/v1/settings/alerts")
def get_alerts(c: Caller = Depends(caller)):
    return service.alert_settings(c.tenant)


@app.put("/api/v1/settings/alerts")
def put_alerts(body: AlertSettingsIn, c: Caller = Depends(caller)):
    return service.save_alert_settings(c.tenant, c.user, enabled=body.enabled, token=body.telegram_token,
                                       chat_id=body.telegram_chat_id, min_severity=body.min_severity)


@app.post("/api/v1/settings/alerts/find-chat")
def find_chat(body: TelegramIn, c: Caller = Depends(caller)):
    return service.find_telegram_chat(c.tenant, body.telegram_token)


@app.post("/api/v1/settings/alerts/test")
def test_alert(body: TelegramIn, c: Caller = Depends(caller)):
    return service.test_alert(c.tenant, c.user, body.telegram_token, body.telegram_chat_id)


class AiIn(BaseModel):
    provider: Literal["off", "groq", "anthropic", "ollama"]
    key: Optional[str] = Field(default=None, max_length=300)
    model: str = Field(default="", max_length=120)
    url: str = Field(default="", max_length=200)


class AiModelsIn(BaseModel):
    provider: Literal["groq", "anthropic", "ollama"]
    key: Optional[str] = Field(default=None, max_length=300)
    url: str = Field(default="", max_length=200)


def _admin(c: Caller) -> None:
    if c.role not in ("owner", "admin"):
        raise HTTPException(403, "Only an owner or admin can change this.")


@app.get("/api/v1/settings/ai")
def get_ai(c: Caller = Depends(caller)):
    return service.ai_settings()


@app.put("/api/v1/settings/ai")
def put_ai(body: AiIn, c: Caller = Depends(caller)):
    _admin(c)
    return service.save_ai_settings(c.user, body.provider, body.key, body.model, body.url)


@app.post("/api/v1/settings/ai/models")
def ai_models(body: AiModelsIn, c: Caller = Depends(caller)):
    _admin(c)
    try:
        return {"models": service.ai_models(body.provider, body.key, body.url)}
    except LLMError as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/v1/settings/ai/test")
def ai_test(c: Caller = Depends(caller)):
    _admin(c)
    return service.test_ai(c.user)


@app.post("/api/v1/settings/ai/reexplain")
def ai_reexplain(c: Caller = Depends(caller)):
    _admin(c)
    return service.reexplain(c.tenant, c.user)


@app.post("/api/v1/heartbeat")
def heartbeat(body: HeartbeatIn, c: Caller = Depends(caller)):
    service.heartbeat(c.tenant, body.host)
    return {"ok": True}


class HealthIn(BaseModel):
    host: str = Field(max_length=120)
    data: dict


@app.post("/api/v1/health/report")
def health_report(body: HealthIn, c: Caller = Depends(caller)):
    """The Windows collector's health snapshot (BitLocker, updates, antivirus, accounts, ...)."""
    try:
        return service.report_health(c.tenant, body.host, body.data)
    except ValueError as exc:
        raise HTTPException(413, str(exc))


@app.get("/api/v1/health")
def health_list(c: Caller = Depends(caller)):
    return {"computers": service.health(c.tenant)}


class FixIn(BaseModel):
    host: str = Field(max_length=120)
    fix: str = Field(max_length=40)
    param: str = Field(default="", max_length=64)


@app.post("/api/v1/health/fix")
def health_fix(body: FixIn, c: Caller = Depends(caller)):
    """Ask the collector on that computer to fix one health problem (owner or admin)."""
    if c.role not in ("owner", "admin"):
        raise HTTPException(403, "Only the owner or an admin can fix computers.")
    try:
        return service.request_fix(c.tenant, body.host, body.fix, body.param, c.user)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


class FixPollIn(BaseModel):
    host: str = Field(max_length=120)


@app.post("/api/v1/health/fixes/next")
def health_fixes_next(body: FixPollIn, c: Caller = Depends(caller)):
    return {"fixes": service.next_fixes(c.tenant, body.host), "recheck": service.take_recheck(c.tenant, body.host)}


@app.post("/api/v1/health/recheck")
def health_recheck(body: FixPollIn, c: Caller = Depends(caller)):
    """Ask that computer to run its health check now (after someone fixed something)."""
    service.request_recheck(c.tenant, body.host, c.user)
    return {"ok": True}


class FixResultIn(BaseModel):
    host: str = Field(max_length=120)
    id: str = Field(max_length=40)
    ok: bool
    message: str = Field(default="", max_length=2000)


@app.post("/api/v1/health/fixes/result")
def health_fixes_result(body: FixResultIn, c: Caller = Depends(caller)):
    service.fix_result(c.tenant, body.host, body.id, body.ok, body.message)
    return {"ok": True}


class PasswordCheckIn(BaseModel):
    password: str = Field(min_length=1, max_length=200)


@app.post("/api/v1/tools/password-check")
def password_check(body: PasswordCheckIn, c: Caller = Depends(caller)):
    """Free leaked-password check (k-anonymity). The password is not stored or logged, and never sent in full."""
    from .pwned import times_leaked
    n = times_leaked(body.password)
    return {"checked": n is not None, "count": n or 0}


@app.get("/api/v1/accounts")
def accounts_view(c: Caller = Depends(caller)):
    _admin(c)
    return service.accounts_view(c.tenant)


@app.post("/api/v1/accounts/check")
def accounts_check(c: Caller = Depends(caller)):
    _admin(c)
    service.check_accounts(c.tenant, c.user, background=True)
    return {"started": True}


class HibpIn(BaseModel):
    key: Optional[str] = Field(default=None, max_length=64)       # None: keep the saved key
    emails: Optional[list[str]] = Field(default=None, max_length=50)


@app.put("/api/v1/settings/hibp")
def set_hibp(body: HibpIn, c: Caller = Depends(caller)):
    owner_only(c)
    try:
        if body.key is not None:
            service.set_hibp_key(c.tenant, c.user, body.key)
        if body.emails is not None:
            service.set_extra_emails(c.tenant, c.user, body.emails)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True}


class BackupConfirmIn(BaseModel):
    host: str = Field(max_length=120)
    confirmed: bool = True


@app.post("/api/v1/health/backup")
def health_backup(body: BackupConfirmIn, c: Caller = Depends(caller)):
    _admin(c)
    service.confirm_backup(c.tenant, body.host, c.user, body.confirmed)
    return {"ok": True}


@app.get("/api/v1/changes")
def changes(c: Caller = Depends(caller)):
    """The dashboard asks this every few seconds and reloads only when the value changes."""
    return {"stamp": store.change_stamp(c.tenant)}


@app.get("/api/v1/system")
def system(c: Caller = Depends(caller)):
    return service.system_status(c.tenant)


# ----------------------------------------------------------------------------- team access
class TeamIn(BaseModel):
    enabled: bool


def _firewall_ready() -> Optional[bool]:
    """Windows only: is the 'Warden - team access' firewall rule there? (None = cannot tell)"""
    if os.name != "nt":
        return None
    import subprocess
    try:
        r = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule", "name=Warden - team access"],
                           capture_output=True, text=True, timeout=5, creationflags=0x08000000)
        return r.returncode == 0 and "Warden - team access" in r.stdout
    except Exception:
        return None


def _team_view(request: Request) -> dict:
    urls = team.urls() if team.running else []
    out = {"on": team.running, "port": TEAM_PORT, "error": team.error, "urls": urls,
           "here": not is_remote(request), "firewall": _firewall_ready() if not is_remote(request) else None}
    if team.running:
        out["fingerprint"] = team_certs.ca_fingerprint()
        out["command"] = team_certs.windows_setup_command(urls[0]) if urls else ""
        users = auth.users()
        out["without_two_step"] = [u["name"] for u in users if not u.get("two_step")]
    return out


@app.get("/api/v1/team")
def team_status(request: Request, c: Caller = Depends(caller)):
    if c.role != "owner":    # everyone may learn the team address (for reset links), only the owner the details
        return {"on": team.running, "urls": team.urls() if team.running else []}
    return _team_view(request)


@app.post("/api/v1/team")
def team_set(body: TeamIn, request: Request, c: Caller = Depends(caller)):
    owner_only(c)
    if body.enabled:
        local_only(request, "Turning on team access")
        if DEV:
            raise HTTPException(400, "Team access is not available in developer mode.")
        try:
            team.start()
        except Exception as exc:
            raise HTTPException(400, str(exc) or "Could not turn on team access.")
    else:
        team.stop()
    store.set_setting("_global", "team", {"enabled": body.enabled})
    store.audit(LOCAL_TENANT, f"user:{c.user}", "team_access", {"enabled": body.enabled})
    return _team_view(request)


@app.get("/team/warden-team.cer", include_in_schema=False)
def team_certificate():
    """The Warden team certificate (public; not a secret). For Macs and phones, which install it by hand."""
    return Response(team_certs.ca_der(), media_type="application/pkix-cert",
                    headers={"Content-Disposition": 'attachment; filename="warden-team.cer"'})


# ----------------------------------------------------------------------------- dashboard
DIST = Path(os.getenv("WARDEN_FRONTEND_DIST", Path(__file__).resolve().parents[2] / "frontend" / "dist"))
if DIST.exists():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str, request: Request):
        if not path and not is_remote(request) and request.query_params.get("state") and (request.query_params.get("code") or request.query_params.get("error")):
            return _google_callback(request)
        f = DIST / path
        if path and f.is_file() and DIST in f.resolve().parents:
            return FileResponse(f)
        return FileResponse(DIST / "index.html")
