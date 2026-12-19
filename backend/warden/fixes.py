"""One-click fixes for health-check problems ("Fix it for me").

How it works, and why it is safe:
  * Only the fixes listed here exist. Each is a fixed PowerShell action inside the Windows collector
    (Invoke-WardenFix in Collect-WindowsEvents.ps1); the server never sends commands or scripts.
  * A fix is offered only when the computer's latest health check shows the problem, and only an owner or admin
    can ask for it. The one parameter (an account name) is checked here and again on the computer.
  * The collector on that computer picks the request up (it runs as SYSTEM), does it, and reports back.
    Everything is written to the activity log.
"""
from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone
from typing import Optional

ACCOUNT_NAME = re.compile(r"^[\w .\-]{1,64}$")

# id -> (button label, what will happen, health check it fixes)
FIXES = {
    "firewall_on": ("Turn the firewall on", "Switches Windows Firewall on for every network type.", "firewall"),
    "rdp_off": ("Turn Remote Desktop off", "Nobody will be able to connect to this computer with Remote Desktop "
                "until it is switched on again in Settings.", "remote_desktop"),
    "rdp_nla_on": ("Require Network Level Authentication", "Remote Desktop stays on, but people must sign in before "
                   "they see the remote screen.", "remote_desktop"),
    "defender_realtime_on": ("Turn real-time protection on", "Microsoft Defender starts checking files again as they "
                             "are opened.", "antivirus"),
    "defender_update": ("Update Defender now", "Downloads Microsoft Defender's newest virus list.", "antivirus"),
    "guest_off": ("Turn the Guest account off", "The Guest account can no longer sign in.", "accounts"),
    "builtin_admin_off": ("Turn the built-in Administrator off", "The account called “Administrator” can no longer "
                          "sign in. Your own administrator account keeps working.", "accounts"),
    "disable_account": ("Turn off {param}", "The account “{param}” can no longer sign in. Its files stay; you can "
                        "switch it back on in Settings → Accounts.", "accounts"),
    "protect_start": ("Turn on Defender's extra protections",
                      "Switches on 3 protections Microsoft says are safe on every computer (they stop password theft, "
                      "booby-trapped drivers and a common way attackers hide). The others start in test mode: for now "
                      "they only note what they would have stopped, so nothing you use breaks. Folder protection "
                      "against ransomware starts in test mode too.", "defender_extra"),
    "protect_full": ("Switch the tested protections on",
                     "Switches on the protections that would not have stopped anything you use. If one ever stops a "
                     "program you need, Warden shows it and you can let that program work with one click.",
                     "defender_extra"),
    "reconnect": ("Reconnect this computer", "Removes Warden's network block. Do it only once the problem is dealt with.",
                  "isolation"),
    # Only from an incident ("Do it for me"): the incident says which computer, program, task or account
    "isolate": ("Cut {host} off the network", "Blocks every connection in and out except to Warden, so Warden can "
                "still watch it and reconnect it. Do not turn the computer off.", ""),
    "full_scan": ("Run a full Defender scan", "Checks every file. It can take an hour; the computer stays usable.", ""),
    "stop_program": ("Stop the program and have Defender check it", "Stops every running copy of {param} and asks "
                     "Defender to check the file (Defender removes it if it is harmful).", ""),
    "allow_program": ("Let this program work", "Defender's extra protections and folder protection will no longer "
                      "stop {param}. Its virus checks still apply. Do this only if you know the program.", ""),
    "remove_exclusion": ("Remove the Defender exclusion", "Defender will check {param} again.", ""),
    "delete_task": ("Delete the scheduled task", "Stops {param} from ever running again.", ""),
    "remove_admin": ("Take admin rights away from {param}", "The account keeps working but can no longer control "
                     "the computer. Warden will not do it if it is the only administrator.", ""),
}

# Defender's attack surface reduction rules (the collector has the same lists). Microsoft calls the first three
# "standard protection": safe to switch on everywhere without testing. The others can stop programs some offices
# rely on (Office macros, management tools), so they start in test mode and are switched on once nothing was hit.
ASR_STANDARD = {
    "56a863a9-875e-4185-98a7-b882c64b5ce5": "booby-trapped drivers",
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "stealing passwords from Windows' memory",
    "e6db77e5-3df2-4cf1-b95a-636979351e5b": "hiding programs in Windows' management system (WMI)",
}
ASR_TEST = {
    "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c": "Adobe Reader starting other programs",
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "Office starting other programs",
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "programs arriving by email",
    "5beb7efe-fd9a-4556-801d-275e5ffc04cc": "disguised scripts",
    "d3e037e1-3eb8-44c8-a917-57927947596d": "scripts starting downloaded programs",
    "3b576869-a4ec-4529-8536-b80a7769e899": "Office creating program files",
    "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84": "Office pushing code into other programs",
    "26190899-1602-49e8-8b27-eb1d0a1ce869": "Outlook starting other programs",
    "d1e49aac-8f56-4280-b9ba-993a6d77406c": "remote commands through PsExec and WMI",
    "33ddedf1-c6e0-47cb-833e-de6133960387": "restarting into Safe Mode",
    "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4": "unknown programs from USB sticks",
    "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb": "copied or disguised Windows tools",
    "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b": "Office macros calling Windows directly",
    "c1db55ab-c21a-4637-bb3f-a12568109d35": "ransomware-like programs",
}
ASR_NAMES = {**ASR_STANDARD, **ASR_TEST}
INCIDENT_FIXES = {"protect_start", "isolate", "full_scan", "stop_program", "allow_program", "remove_exclusion", "delete_task",
                  "remove_admin", "defender_realtime_on", "disable_account", "reconnect"}


def defender_active(d: dict) -> bool:
    """The extra protections only work when Microsoft Defender is the antivirus doing the work."""
    others = [o for o in (d.get("other_av") or []) if o and "defender" not in str(o).lower()]
    return bool(d.get("present")) and d.get("realtime") is not False and d.get("av_enabled") is not False and not others


def protection_state(d: dict, audit: Optional[dict] = None) -> dict:
    """Which extra protections are on, in test mode or off, and what test mode would have stopped (7 days)."""
    asr = {str(k).lower(): int(v) for k, v in (d.get("asr") or {}).items()}
    audit = audit or {}
    hits = {k.lower(): n for k, n in (audit.get("asr") or {}).items()}
    on = [g for g in ASR_NAMES if asr.get(g) == 1]
    testing = [g for g in ASR_TEST if asr.get(g) == 2]
    clean = [g for g in testing if not hits.get(g)]
    cfa = int(d.get("cfa") or 0)
    return {"standard_on": all(asr.get(g) == 1 for g in ASR_STANDARD), "on": on, "testing": testing,
            "clean": clean, "hit": {g: hits[g] for g in testing if hits.get(g)},
            "off": [g for g in ASR_NAMES if asr.get(g, 0) == 0], "cfa": cfa, "cfa_hits": int(audit.get("cfa") or 0),
            "pua": int(d.get("pua") or 0)}


def offered(snapshot: dict, now: Optional[datetime] = None) -> dict[str, list[dict]]:
    """Fixes that make sense for this computer right now, per health check id."""
    from .health import UNUSED_DAYS, _days
    now = now or datetime.now(timezone.utc)
    s = snapshot or {}
    out: dict[str, list[dict]] = {}
    if s.get("platform") == "linux":
        return out                    # Linux fixes are shown as commands to run, not done by the collector

    def add(fid, param=""):
        label, what, check = FIXES[fid]
        out.setdefault(check, []).append({"fix": fid, "param": param, "label": label.format(param=param, host=""),
                                          "what": what.format(param=param, host="")})

    if any(p.get("enabled") is False for p in s.get("firewall") or []):
        add("firewall_on")
    rdp = s.get("rdp") or {}
    if rdp.get("enabled"):
        add("rdp_off")
        if rdp.get("nla") is False:
            add("rdp_nla_on")
    d = s.get("defender") or {}
    if d.get("present") and d.get("realtime") is False:
        add("defender_realtime_on")
    if d.get("present") and isinstance(d.get("signature_age_days"), (int, float)) and d["signature_age_days"] > 3:
        add("defender_update")
    if "asr" in d and defender_active(d):
        st = protection_state(d, s.get("_audit"))
        if not st["standard_on"] or len(st["off"]) == len(ASR_NAMES) or st["cfa"] == 0:
            add("protect_start")
        full = st["clean"] + (["cfa"] if st["cfa"] == 2 and not st["cfa_hits"] else [])
        if full:
            add("protect_full", ",".join(full))
    if s.get("isolated"):
        add("reconnect")
    users = [u for u in s.get("users") or [] if u.get("enabled")]
    admins = [u for u in users if u.get("admin")]
    if any(str(u.get("rid")) == "501" for u in users):
        add("guest_off")
    if any(str(u.get("rid")) == "500" for u in admins) and len(admins) > 1:
        add("builtin_admin_off")
    for u in users:
        if str(u.get("rid")) in ("500", "501", "503", "504") or not ACCOUNT_NAME.match(str(u.get("name") or "")):
            continue
        last = _days(u.get("last_logon"), now)
        others = [a for a in admins if a is not u]
        if last is not None and last > UNUSED_DAYS and (not u.get("admin") or others):
            add("disable_account", u["name"])
    return out


def label(fix: str, param: str = "", host: str = "") -> str:
    return FIXES[fix][0].format(param=param, host=host or "this computer")


def what(fix: str, param: str = "", host: str = "") -> str:
    return FIXES[fix][1].format(param=param, host=host or "this computer")


def new_job(fix: str, param: str, user: str) -> dict:
    return {"id": secrets.token_hex(6), "fix": fix, "param": param, "status": "queued", "requested_by": user,
            "requested_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "result": ""}
