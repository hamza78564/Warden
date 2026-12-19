import json
from pathlib import Path

from warden.normalize import normalize
from warden.schema import Outcome, Severity

DATA = Path(__file__).resolve().parents[2] / "sample_data"


def test_cloudtrail_console_login_failure_and_success():
    payload = json.loads((DATA / "cloudtrail.json").read_text())
    events = normalize("cloudtrail", payload)
    logins = [e for e in events if e.action == "ConsoleLogin"]
    fails = [e for e in logins if e.outcome is Outcome.failure]
    ok = [e for e in logins if e.outcome is Outcome.success]
    assert len(fails) == 40 and len(ok) == 1
    assert "no_mfa" in ok[0].tags
    assert ok[0].actor.name == "dev" and ok[0].actor.ip == "185.220.101.41"
    assert events == sorted(events, key=lambda e: e.timestamp)


def test_cloudtrail_denied_s3_and_open_sg():
    events = normalize("cloudtrail", json.loads((DATA / "cloudtrail.json").read_text()))
    denied = [e for e in events if e.action == "s3:GetObject" and e.outcome is Outcome.denied]
    assert denied and denied[0].resource == "s3://acme-customer-backups/2026-11-17/db.dump.gz"
    sg = [e for e in events if e.action == "ec2:AuthorizeSecurityGroupIngress"][0]
    assert "open_to_world" in sg.tags and sg.severity is Severity.medium
    assert sg.actor.name == "github-deploy"


def test_vpc_flow_text():
    events = normalize("vpc_flow", (DATA / "vpc_flow.txt").read_text())
    probes = [e for e in events if "blocked_probe" in e.tags]
    assert len(probes) == 31
    assert all(e.outcome is Outcome.denied for e in probes)


def test_auth_and_gcp():
    a = normalize("auth", json.loads((DATA / "auth.json").read_text()))
    assert any(e.actor.name == "ahmed@acme.io" and e.actor.ip == "94.200.41.77" for e in a)
    g = normalize("gcp_audit", json.loads((DATA / "gcp_audit.json").read_text()))
    assert len(g) == 25 and g[0].source == "gcp:acme-analytics"
    assert g[0].actor.type.value == "service"


def test_unknown_source():
    import pytest
    from warden.normalize import UnknownSourceType
    with pytest.raises(UnknownSourceType):
        normalize("nope", {})
