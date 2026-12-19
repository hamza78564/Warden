import json
from datetime import datetime, timezone

from warden import fp_report
from warden.normalize import normalize
from warden.schema import Incident


def _incident(raws, **kw):
    evs = normalize("windows", raws)
    now = datetime.now(timezone.utc)
    return Incident(id="inc-1", key="actor:GOATT\\Goat", opened_at=now, updated_at=now, event_ids=[e.id for e in evs],
                    alert_count=len(evs), actors=["GOATT\\Goat"], resources=["host:GOATT"], indicators=[], events=evs, **kw)


RAW = {"ts": "2026-11-21T17:48:13.9578739Z", "event_id": 25, "computer": "GOATT", "log": "Microsoft-Windows-Sysmon/Operational",
       "record_id": 2631, "os_installed": "2025-08-16T14:53:59Z",
       "data": {"Image": r"C:\Users\Goat\AppData\Local\Temp\upd.exe", "Type": "Image is replaced", "User": "GOATT\\Goat",
                "ProcessGuid": "{18d4e580-d95d-6b01-670a-00000000ba03}", "ProcessId": "9108",
                "CommandLine": r"upd.exe --mail hamza@example.com --to 192.168.1.68 --sid S-1-5-21-1111-2222-3333-1001"}}


def test_report_keeps_what_explains_the_rule_and_hides_who_and_where():
    inc = _incident([RAW])
    rep = fp_report.build(inc, "0.6.1", note="This is my updater on GOATT")
    text = json.dumps(rep)
    for secret in ("Goat", "GOATT", "hamza@example.com", "192.168.1.68", "S-1-5-21-1111", "18d4e580", "2025-08-16"):
        assert secret.lower() not in text.lower(), secret
    raw = rep["events"][0]["raw"]["data"]
    assert raw["Image"] == r"C:\Users\<user>\AppData\Local\Temp\upd.exe" and raw["Type"] == "Image is replaced"
    assert rep["rule"] == "process_tampering" and rep["note"] == "This is my updater on <name>"
    assert rep["warden_version"] == "0.6.1" and rep["events"][0]["tags"]


def test_noisy_rules_counts_false_alarms_per_rule():
    a = _incident([RAW]); a.user_feedback = "false_positive"
    b = _incident([RAW])
    rows = fp_report.noisy_rules([a, b])
    assert rows[0]["rule"] == "process_tampering" and rows[0]["incidents"] == 2 and rows[0]["false_alarms"] == 1
