"""Computer health check: scoring, wording, and what Warden refuses to guess."""
from datetime import datetime, timedelta, timezone

from warden.health import BAD, GOOD, UNKNOWN, WARN, evaluate

NOW = datetime(2026, 11, 21, 12, tzinfo=timezone.utc)
ago = lambda d: (NOW - timedelta(days=d)).isoformat()

HEALTHY = {
    "os": {"caption": "Microsoft Windows 11 Pro"},
    "bitlocker": {"status": "on"},
    "updates": {"last_install": ago(5), "reboot_pending": False, "missing": 0, "missing_security": 0},
    "defender": {"present": True, "av_enabled": True, "realtime": True, "signature_age_days": 0, "tamper_protected": True},
    "users": [{"name": "Goat", "enabled": True, "rid": "1001", "admin": True, "last_logon": ago(0), "password_required": True},
              {"name": "Administrator", "enabled": False, "rid": "500", "admin": True, "last_logon": None, "password_required": True},
              {"name": "Guest", "enabled": False, "rid": "501", "admin": False, "last_logon": None, "password_required": False}],
    "rdp": {"enabled": False, "nla": True},
    "firewall": [{"profile": p, "enabled": True} for p in ("Domain", "Private", "Public")],
    "backup": {"onedrive": [{"user": "Goat", "folders": ["Desktop", "Documents"]}], "file_history": [], "products": []},
}


def status(r, cid):
    return next(c for c in r["checks"] if c["id"] == cid)["status"]


def test_a_well_kept_computer_scores_100():
    r = evaluate(HEALTHY, now=NOW)
    assert r["score"] == 100 and r["to_fix"] == 0
    assert all(c["status"] == GOOD for c in r["checks"])


def test_stolen_laptop_risks_are_bad_and_come_first():
    snap = {**HEALTHY, "bitlocker": {"status": "off"}, "rdp": {"enabled": True, "nla": False},
            "firewall": [{"profile": "Public", "enabled": False}, {"profile": "Private", "enabled": True}]}
    r = evaluate(snap, now=NOW)
    assert [c["id"] for c in r["checks"][:3]] == ["bitlocker", "remote_desktop", "firewall"]
    assert r["score"] == 60 and r["to_fix"] == 3          # 40 of 100 points lost
    fw = next(c for c in r["checks"] if c["id"] == "firewall")
    assert "Public" in fw["detail"] and fw["fix"]


def test_unseen_backup_is_not_called_missing_and_not_counted():
    snap = {**HEALTHY, "backup": {"onedrive": [], "file_history": [], "products": []}}
    r = evaluate(snap, now=NOW)
    b = next(c for c in r["checks"] if c["id"] == "backup")
    assert b["status"] == UNKNOWN and "could not confirm" in b["detail"].lower() and r["score"] == 100
    assert status(evaluate(snap, now=NOW, backup_confirmed="2026-11-20"), "backup") == GOOD


def test_home_edition_gets_advice_not_a_failure():
    r = evaluate({**HEALTHY, "bitlocker": {"status": "not_available"}}, now=NOW)
    b = next(c for c in r["checks"] if c["id"] == "bitlocker")
    assert b["status"] == WARN and "Device encryption" in b["fix"]


def test_updates_and_antivirus():
    assert status(evaluate({**HEALTHY, "updates": {"last_install": ago(45)}}, now=NOW), "updates") == BAD
    assert status(evaluate({**HEALTHY, "updates": {"last_install": ago(2), "reboot_pending": True}}, now=NOW), "updates") == WARN
    off = {**HEALTHY["defender"], "realtime": False}
    assert status(evaluate({**HEALTHY, "defender": off}, now=NOW), "antivirus") == BAD
    other = {"present": True, "av_enabled": False, "realtime": False, "other_av": ["ESET Security"]}
    r = evaluate({**HEALTHY, "defender": other}, now=NOW)
    assert status(r, "antivirus") == GOOD and "ESET" in r["checks"][-1]["detail"] + "".join(c["detail"] for c in r["checks"])


def test_accounts_flags_guest_no_password_and_forgotten_accounts():
    users = HEALTHY["users"] + [
        {"name": "olduser", "enabled": True, "rid": "1003", "admin": False, "last_logon": ago(200), "password_required": True}]
    r = evaluate({**HEALTHY, "users": users}, now=NOW)
    acc = next(c for c in r["checks"] if c["id"] == "accounts")
    assert acc["status"] == WARN and "olduser (200 days)" in acc["detail"]
    users[2] = {**users[2], "enabled": True}       # Guest switched on
    assert status(evaluate({**HEALTHY, "users": users}, now=NOW), "accounts") == BAD


def test_nothing_readable_gives_no_score():
    r = evaluate({}, now=NOW)
    assert r["score"] is None and all(c["status"] == UNKNOWN for c in r["checks"])


def test_service_notifies_once_then_only_when_something_breaks(tmp_path):
    from warden.service import WardenService
    from warden.store import Store
    st = Store(str(tmp_path / "w.db")); st.ensure_tenant("t", "T", plan="growth")
    svc = WardenService(st, use_env_llm=False)
    svc.report_health("t", "GOATT", {**HEALTHY, "rdp": {"enabled": True, "nla": True}})
    first = [n for n in st.notifications("t") if n["kind"] == "health"]
    assert len(first) == 1 and "GOATT" in first[0]["title"]
    svc.report_health("t", "GOATT", {**HEALTHY, "rdp": {"enabled": True, "nla": True}})     # same again: quiet
    svc.report_health("t", "GOATT", {**HEALTHY, "bitlocker": {"status": "off"}})             # encryption switched off
    titles = [n["title"] for n in st.notifications("t") if n["kind"] == "health"]
    assert len(titles) == 2 and any("BitLocker" in t for t in titles)
    pcs = svc.health("t")
    assert pcs[0]["host"] == "GOATT" and pcs[0]["stale"] is False
    svc.confirm_backup("t", "GOATT", "me")
    assert any(a["action"] == "backup_confirmed" for a in st.audit_log("t"))


def test_home_edition_with_encryption_off_points_to_device_encryption():
    r = evaluate({**HEALTHY, "os": {"caption": "Microsoft Windows 11 Home"}, "bitlocker": {"status": "off"}}, now=NOW)
    b = next(c for c in r["checks"] if c["id"] == "bitlocker")
    assert b["status"] == WARN and "Device encryption" in b["fix"] and "Manage BitLocker" not in b["fix"]
    assert b["title"] == "Disk encryption"
    pro = evaluate({**HEALTHY, "bitlocker": {"status": "off"}}, now=NOW)       # Pro: BitLocker is right there
    assert status(pro, "bitlocker") == BAD


def test_sysmon_is_optional_and_never_lowers_the_score():
    off = evaluate({**HEALTHY, "sysmon": {"installed": False}}, now=NOW, sysmon_command="powershell -File Install-Sysmon.ps1")
    s = next(c for c in off["checks"] if c["id"] == "sysmon")
    assert s["status"] == "off" and off["score"] == 100 and off["to_fix"] == 0
    assert s["command"].endswith("Install-Sysmon.ps1") and off["checks"][-1]["id"] == "sysmon"
    stopped = evaluate({**HEALTHY, "sysmon": {"installed": True, "running": False}}, now=NOW)
    assert status(stopped, "sysmon") == BAD and stopped["score"] == 100 and stopped["to_fix"] == 1
    old = evaluate({**HEALTHY, "sysmon": {"installed": True, "running": True, "warden_config": "AA", "latest_config": "BB"}}, now=NOW)
    assert status(old, "sysmon") == WARN
    mine = evaluate({**HEALTHY, "sysmon": {"installed": True, "running": True, "warden_config": "aa", "latest_config": "AA"}}, now=NOW)
    assert status(mine, "sysmon") == GOOD
    assert "sysmon" not in [c["id"] for c in evaluate(HEALTHY, now=NOW)["checks"]]      # older collectors


def test_sysmon_settings_file_records_what_the_rules_need():
    import os
    import xml.etree.ElementTree as ET
    from tests.test_win_commands import SYSMON_ATTACKS
    root = ET.parse(os.path.join(os.path.dirname(__file__), "..", "..", "collectors", "windows", "sysmon-warden.xml")).getroot()
    assert root.get("schemaversion")

    def rules(tag):
        out = []
        for el in root.iter(tag):
            out.append((el.get("onmatch"), [(c.tag, c.get("condition"), (c.text or "").lower()) for c in el]))
        return out

    def logged(tag, field, value):
        v = value.lower()
        test = {"is": lambda a: v == a, "contains": lambda a: a in v, "end with": lambda a: v.endswith(a),
                "begin with": lambda a: v.startswith(a)}
        for onmatch, conds in rules(tag):
            hit = any(t == field and test[c](a) for t, c, a in conds)
            if onmatch == "include" and hit or onmatch == "exclude" and not hit:
                return True
        return False

    where = {10: ("ProcessAccess", "TargetImage"), 11: ("FileCreate", "TargetFilename"), 12: ("RegistryEvent", "TargetObject"),
             13: ("RegistryEvent", "TargetObject"), 17: ("PipeEvent", "PipeName"), 8: ("CreateRemoteThread", "SourceImage"),
             20: ("WmiEvent", "Name"), 25: ("ProcessTampering", "Image")}
    for eid, d, _ in SYSMON_ATTACKS:
        tag, field = where[eid]
        assert logged(tag, field, d[field]), (eid, d)
    assert not logged("NetworkConnect", "Image", r"C:\x.exe") and not logged("ImageLoad", "Image", r"C:\x.exe")


def test_sysmon_coming_on_says_connected_and_wakes_the_page(tmp_path):
    from warden.service import WardenService
    from warden.store import Store
    st = Store(str(tmp_path / "w.db")); st.ensure_tenant("t", "T", plan="growth")
    svc = WardenService(st, use_env_llm=False)
    svc.report_health("t", "GOATT", {**HEALTHY, "sysmon": {"installed": False}})
    stamp = st.change_stamp("t")
    svc.report_health("t", "GOATT", {**HEALTHY, "sysmon": {"installed": True, "running": True}})
    assert st.change_stamp("t") != stamp                       # the open Health page reloads by itself
    titles = [n["title"] for n in st.notifications("t")]
    assert "Sysmon is connected on GOATT" in titles
    svc.report_health("t", "GOATT", {**HEALTHY, "sysmon": {"installed": True, "running": False}})   # stopped
    assert any("Stronger detection (Sysmon) needs attention" in t for t in [n["title"] for n in st.notifications("t")])


def test_readiness_report_answers_insurance_questions(tmp_path):
    from warden.service import WardenService
    from warden.store import Store
    st = Store(str(tmp_path / "w.db")); st.ensure_tenant("t", "Corner Shop", plan="growth")
    svc = WardenService(st, use_env_llm=False)
    svc.report_health("t", "GOATT", {**HEALTHY, "sysmon": {"installed": True, "running": True}})
    svc.report_health("t", "AHMAD-LAPTOP", {**HEALTHY, "bitlocker": {"status": "off"},
                                            "backup": {"onedrive": [], "file_history": [], "products": []}})
    md = svc.readiness_report("t", "md", people=[{"two_step": True}, {"two_step": False}]).decode()
    assert "# Security readiness — Corner Shop" in md
    assert "| Are laptops and computers encrypted? | Partly | 1 of 2 computers OK, 1 not |" in md
    assert "| Are backups made? | Partly |" in md and "offline" in md
    assert "| Is two-step sign-in used for the security dashboard (Warden)? | Partly | 1 of 2 people |" in md
    assert "Sysmon detailed logging on 1" in md
    assert "**AHMAD-LAPTOP — Disk encryption (BitLocker):**" in md
    assert "Unknown | Connect Google Workspace or Microsoft 365" in md
    pdf = svc.readiness_report("t", "pdf")
    assert pdf[:4] == b"%PDF"


def test_one_click_fix_round_trip(tmp_path):
    import os, re as _re
    import pytest as _pytest
    from warden.fixes import FIXES, offered
    from warden.service import WardenService
    from warden.store import Store
    st = Store(str(tmp_path / "w.db")); st.ensure_tenant("t", "T", plan="growth")
    svc = WardenService(st, use_env_llm=False)
    users = HEALTHY["users"] + [{"name": "olduser", "enabled": True, "rid": "1003", "admin": False,
                                 "last_logon": ago(200), "password_required": True}]
    snap = {**HEALTHY, "firewall": [{"profile": "Public", "enabled": False}], "rdp": {"enabled": True, "nla": False},
            "users": users}
    svc.report_health("t", "GOATT", snap)
    pc = svc.health("t")[0]
    fw = next(c for c in pc["checks"] if c["id"] == "firewall")
    assert [f["fix"] for f in fw["fixes"]] == ["firewall_on"]
    rdp = next(c for c in pc["checks"] if c["id"] == "remote_desktop")
    assert {f["fix"] for f in rdp["fixes"]} == {"rdp_off", "rdp_nla_on"}
    acc = next(c for c in pc["checks"] if c["id"] == "accounts")
    assert [(f["fix"], f["param"]) for f in acc["fixes"]] == [("disable_account", "olduser")]
    # only offered fixes, only with offered parameters
    with _pytest.raises(ValueError):
        svc.request_fix("t", "GOATT", "disable_account", "Goat", "me")      # an account in use is not offered
    with _pytest.raises(ValueError):
        svc.request_fix("t", "GOATT", "format_disk", "", "me")
    job = svc.request_fix("t", "GOATT", "firewall_on", "", "me")
    assert svc.request_fix("t", "GOATT", "firewall_on", "", "me")["id"] == job["id"]      # no double requests
    handed = svc.next_fixes("t", "GOATT")
    assert handed == [{"id": job["id"], "fix": "firewall_on", "param": ""}] and svc.next_fixes("t", "GOATT") == []
    svc.fix_result("t", "GOATT", job["id"], True, "The firewall is on for every network type.")
    j = svc.fix_jobs("t", "GOATT")[0]
    assert j["status"] == "done" and j["label"] == "Turn the firewall on"
    assert any(n["title"] == "Done on GOATT: Turn the firewall on" for n in st.notifications("t"))
    actions = [a["action"] for a in st.audit_log("t")]
    assert "fix_requested" in actions and "fix_done" in actions
    # the collector knows every fix, and only those
    ps = open(os.path.join(os.path.dirname(__file__), "..", "..", "collectors", "windows", "Collect-WindowsEvents.ps1"),
              encoding="utf-8").read()
    body = ps[ps.index("function Invoke-WardenFix("):ps.index("function Invoke-WardenFixes")]
    assert set(_re.findall(r'^\s{4}"(\w+)" \{', body, _re.M)) == set(FIXES)


def test_fix_requests_time_out_when_the_computer_is_away(tmp_path):
    from datetime import timedelta as _td
    from warden.service import WardenService
    from warden.store import Store
    st = Store(str(tmp_path / "w.db")); st.ensure_tenant("t", "T", plan="growth")
    svc = WardenService(st, use_env_llm=False)
    svc.report_health("t", "GOATT", {**HEALTHY, "firewall": [{"profile": "Public", "enabled": False}]})
    job = svc.request_fix("t", "GOATT", "firewall_on", "", "me")
    jobs = st.get_setting("t", "fixjobs:GOATT")
    jobs[0]["requested_at"] = (NOW - _td(hours=1)).isoformat()
    st.set_setting("t", "fixjobs:GOATT", jobs)
    assert svc.fix_jobs("t", "GOATT")[0]["status"] == "failed"


KALI = {"platform": "linux", "os": {"caption": "Kali GNU/Linux Rolling"},
        "encryption": {"root_encrypted": False},
        "ssh": {"installed": True, "running": True, "root_login": "yes", "password_login": True},
        "firewall": {"tool": None, "active": False},
        "updates": {"manager": "apt", "missing": 120, "missing_security": 0, "last_install": ago(3),
                    "last_refresh": ago(1), "auto": False, "reboot_pending": False},
        "accounts": {"users": ["kali"], "admins": ["kali"], "uid0_others": []}}


def test_linux_health_has_its_own_checks_and_commands():
    r = evaluate(KALI, now=NOW)
    by = {c["id"]: c for c in r["checks"]}
    assert set(by) == {"disk_encryption", "updates", "auto_updates", "firewall", "ssh", "accounts"}
    assert by["firewall"]["status"] == BAD and "ufw allow OpenSSH" in by["firewall"]["command"]
    assert by["ssh"]["status"] == BAD and "PermitRootLogin no" in by["ssh"]["fix"]
    assert by["updates"]["status"] == WARN and by["updates"]["command"].startswith("sudo apt update")
    assert r["platform"] == "linux" and not any(c.get("fixes") for c in r["checks"])      # no one-click fixes on Linux
    good = evaluate({**KALI, "encryption": {"root_encrypted": True}, "ssh": {"installed": True, "running": False},
                     "firewall": {"tool": "ufw", "active": True},
                     "updates": {"manager": "apt", "missing": 0, "last_install": ago(2), "last_refresh": ago(0), "auto": True}},
                    now=NOW)
    assert good["score"] == 100
    worse = evaluate({**KALI, "accounts": {"users": ["kali"], "admins": [], "uid0_others": ["toor2"]}}, now=NOW)
    assert next(c for c in worse["checks"] if c["id"] == "accounts")["status"] == BAD


def test_computers_without_a_health_check_are_listed_with_a_reason(tmp_path):
    from warden.service import WardenService
    from warden.store import Store
    st = Store(str(tmp_path / "w.db")); st.ensure_tenant("t", "T", plan="growth")
    svc = WardenService(st, use_env_llm=False)
    svc.ingest("t", "linux", [{"host": "kali", "ts": NOW.isoformat(), "ident": "sshd", "id": "1",
                              "msg": "Failed password for root from 10.0.0.5 port 22 ssh2"}])
    svc.report_health("t", "GOATT", HEALTHY)
    pcs = {pc["host"]: pc for pc in svc.health("t")}
    assert pcs["kali"]["missing"] and pcs["kali"]["platform"] == "linux" and pcs["GOATT"].get("missing") is None
    svc.report_health("t", "kali", KALI)
    pcs = {pc["host"]: pc for pc in svc.health("t")}
    assert not pcs["kali"].get("missing") and pcs["kali"]["platform"] == "linux"
    md = svc.readiness_report("t", "md").decode()
    assert "| Is remote sign-in (SSH) on Linux computers protected? | No | 0 of 1 computers OK, 1 not |" in md
    assert "| Is antivirus running and up to date? | Yes | 1 of 1 computers OK |" in md       # Linux does not count here


def test_nftables_that_allows_everything_is_not_a_firewall():
    on_but_open = evaluate({**KALI, "firewall": {"tool": "nftables", "active": True, "filters": False}}, now=NOW)
    fw = next(c for c in on_but_open["checks"] if c["id"] == "firewall")
    assert fw["status"] == BAD and "allow everything" in fw["detail"] and "ufw enable" in fw["command"]
    off = evaluate({**KALI, "firewall": {"tool": "nftables", "active": False, "filters": False}}, now=NOW)
    assert "ufw enable" in next(c for c in off["checks"] if c["id"] == "firewall")["command"]
    real = evaluate({**KALI, "firewall": {"tool": "nftables", "active": True, "filters": True}}, now=NOW)
    assert next(c for c in real["checks"] if c["id"] == "firewall")["status"] == GOOD


def test_check_again_now_reaches_the_collector_once(tmp_path):
    from warden.service import WardenService
    from warden.store import Store
    st = Store(str(tmp_path / "w.db")); st.ensure_tenant("t", "T", plan="growth")
    svc = WardenService(st, use_env_llm=False)
    svc.report_health("t", "GOATT", HEALTHY)
    svc.request_recheck("t", "GOATT", "me")
    assert svc.health("t")[0]["recheck_pending"] is True
    assert svc.take_recheck("t", "GOATT") is True and svc.take_recheck("t", "GOATT") is False
    assert svc.health("t")[0]["recheck_pending"] is False


def test_message_about_a_withdrawn_incident_says_so_and_has_no_dead_link(tmp_path):
    from warden.service import WardenService, WITHDRAWN
    from warden.store import Store
    st = Store(str(tmp_path / "w.db")); st.ensure_tenant("t", "T", plan="growth")
    svc = WardenService(st, use_env_llm=False)
    st.add_notification("t", "decision", "A program's code was swapped", "Needs your decision · ...", "/incidents/inc-gone")
    st.add_notification("t", "source", "Health check", "...", "/health/pc-GOATT")
    svc.analyze("t")
    by_title = {n["title"]: n for n in st.notifications("t")}
    gone = by_title["A program's code was swapped"]
    assert gone["link"] == "" and gone["body"] == WITHDRAWN and gone["kind"] == "handled"
    assert by_title["Health check"]["link"] == "/health/pc-GOATT"


def test_first_check_after_a_fix_records_whether_it_took(tmp_path):
    from warden.service import WardenService
    from warden.store import Store
    st = Store(str(tmp_path / "w.db")); st.ensure_tenant("t", "T", plan="growth")
    svc = WardenService(st, use_env_llm=False)
    off = {**HEALTHY, "firewall": [{"profile": "Private", "enabled": False}, {"profile": "Public", "enabled": True}]}
    svc.report_health("t", "GOATT", off)
    job = svc.request_fix("t", "GOATT", "firewall_on", "", "me")
    svc.next_fixes("t", "GOATT"); svc.fix_result("t", "GOATT", job["id"], True, "on")
    svc.report_health("t", "GOATT", HEALTHY)                 # the fix took
    svc.report_health("t", "GOATT", off)                     # later someone switched it off again: not the fix's fault
    assert svc.fix_jobs("t", "GOATT")[-1]["took"] is True
    job2 = svc.request_fix("t", "GOATT", "firewall_on", "", "me")
    svc.next_fixes("t", "GOATT"); svc.fix_result("t", "GOATT", job2["id"], True, "on")
    svc.report_health("t", "GOATT", off)                     # said done, but the check still finds it off
    assert svc.fix_jobs("t", "GOATT")[-1]["took"] is False
    # a fix from before this was recorded, already followed by other checks, is not judged by a later one
    jobs = svc.fix_jobs("t", "GOATT"); jobs[0].pop("took"); jobs[0]["finished_at"] = "2026-01-01T00:00:00+00:00"; st.set_setting("t", "fixjobs:GOATT", jobs)
    svc.report_health("t", "GOATT", off)
    assert svc.fix_jobs("t", "GOATT")[0]["took"] is None


def test_windows_collector_only_runs_an_update_warden_vouches_for():
    import os
    """No PowerShell here, so this checks the safeguards are in the script: fingerprint from the heartbeat, the
    pinned connection, a syntax check before the file is replaced, and same-command-line restart."""
    ps = open(os.path.join(os.path.dirname(__file__), "..", "..", "collectors", "windows", "Collect-WindowsEvents.ps1"),
              encoding="utf-8-sig").read()
    upd = ps[ps.index("function Update-WardenCollector"):ps.index("function Restart-WardenCollector")]
    assert "(Get-WardenSha $data) -ne $want" in upd and "Test-WardenScript $tmp" in upd
    assert upd.index("Get-WardenSha $data") < upd.index("Move-Item")
    assert "/v1/collector/windows" in upd and "https://" in upd       # same pinned connection as everything else
    assert "$hbr.collector_sha256" in ps and "Restart-WardenCollector" in ps


def _asr(standard, test):
    from warden.fixes import ASR_STANDARD, ASR_TEST
    return {**{g: standard for g in ASR_STANDARD}, **{g: test for g in ASR_TEST}}


def test_defender_extra_protections_off_then_test_mode_then_on(tmp_path):
    from warden.fixes import ASR_TEST
    from warden.service import WardenService
    from warden.store import Store
    st = Store(str(tmp_path / "w.db")); st.ensure_tenant("t", "T", plan="growth")
    svc = WardenService(st, use_env_llm=False)
    off = {**HEALTHY, "defender": {**HEALTHY["defender"], "asr": {}, "cfa": 0, "pua": 0, "netprot": 0}}
    svc.report_health("t", "PC1", off)
    c = next(c for c in svc.health("t")[0]["checks"] if c["id"] == "defender_extra")
    assert c["status"] == "warn" and [f["fix"] for f in c["fixes"]] == ["protect_start"]
    job = svc.request_fix("t", "PC1", "protect_start", "", "me")
    svc.next_fixes("t", "PC1"); svc.fix_result("t", "PC1", job["id"], True, "ok")
    testing = {**HEALTHY, "defender": {**off["defender"], "asr": _asr(1, 2), "cfa": 2, "pua": 1}}
    svc.report_health("t", "PC1", testing)
    # just switched on: the fix worked, and "nothing hit in the first minutes" is not offered as evidence
    pc = svc.health("t")[0]
    c = next(c for c in pc["checks"] if c["id"] == "defender_extra")
    assert c["status"] == "good" and "Test mode started" in c["detail"] and not c.get("fixes")
    assert pc["fix_jobs"][-1]["took"] is True
    # test mode: one rule would have stopped something; the rest can be switched on
    noisy = next(iter(ASR_TEST))
    svc.ingest("t", "windows", {"events": [{"event_id": 1122, "computer": "PC1", "record_id": 9, "ts": ago(1)[:19] + "Z",
                                            "log": "Microsoft-Windows-Windows Defender/Operational",
                                            "data": {"ID": noisy.upper(), "Process Name": "C:\\Tools\\old.exe", "Path": "x"}}]})
    svc.report_health("t", "PC1", testing)
    c = next(c for c in svc.health("t")[0]["checks"] if c["id"] == "defender_extra")
    assert c["status"] == "warn" and "would have stopped" in c["detail"]
    full = next(f for f in c["fixes"] if f["fix"] == "protect_full")
    assert noisy not in full["param"] and full["param"].endswith(",cfa") and len(full["param"].split(",")) == len(ASR_TEST)
    # all on
    svc.report_health("t", "PC1", {**testing, "defender": {**testing["defender"], "asr": _asr(1, 1), "cfa": 1}})
    assert next(c for c in svc.health("t")[0]["checks"] if c["id"] == "defender_extra")["status"] == "good"
    # switched off again after Warden switched them on: a warning sign
    svc.report_health("t", "PC1", off)
    assert next(c for c in svc.health("t")[0]["checks"] if c["id"] == "defender_extra")["status"] == "bad"
    # another antivirus doing the work: not offered, not counted
    other = {**off, "defender": {**off["defender"], "other_av": ["Norton 360"]}}
    svc.report_health("t", "PC2", other)
    c = next(c for c in next(p for p in svc.health("t") if p["host"] == "PC2")["checks"] if c["id"] == "defender_extra")
    assert c["status"] == "off" and not c.get("fixes")


def test_collector_and_server_know_the_same_defender_rules():
    import os, re as _re
    from warden.fixes import ASR_STANDARD, ASR_TEST
    ps = open(os.path.join(os.path.dirname(__file__), "..", "..", "collectors", "windows", "Collect-WindowsEvents.ps1"),
              encoding="utf-8").read()
    def ids(var):
        block = ps[ps.index("$" + var + " = @("):]
        block = block[:block.index(")")]
        return set(_re.findall(r'"([0-9a-f-]{36})"', block))
    assert ids("AsrStandard") == set(ASR_STANDARD) and ids("AsrTest") == set(ASR_TEST)
    # Defender's ids for these protections are collected
    q = ps[ps.index("@{ LogName = $DefenderLog;"):]
    for eid in ("1121", "1122", "1124", "1126"):
        assert eid in q[:q.index("StartTime")]
