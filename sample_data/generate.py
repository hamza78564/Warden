"""Generate a realistic demo dataset for Warden.

Scenario on 2026-11-18 (UTC):
  1. Brute force against the AWS console user "dev" from a known-bad IP,
     followed by a successful login without MFA, discovery calls and a denied
     attempt to read customer backups. (should be HIGH)
  2. Search-engine crawlers probing closed ports (VPC Flow REJECT). (FALSE POSITIVE)
  3. Ahmed logging into the app from a new IP with MFA and his usual browser. (LOW)
  4. The deploy pipeline role opening port 443 to the world on a web SG. (MEDIUM, expected)
  5. Background noise: normal service calls and GCP reads. (no incident)

Run:  python sample_data/generate.py  -> writes sample_data/*.json|txt
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).parent
ACCOUNT = "123456789012"
ATTACKER = "185.220.101.41"
DAY = datetime(2026, 11, 18, tzinfo=timezone.utc)
UA_ATTACK = "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0"
UA_AHMED = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 Safari/17.6"

rnd = random.Random(7)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def ct(event_name: str, t: datetime, *, source="signin.amazonaws.com", ip=ATTACKER, user="dev",
       ua=UA_ATTACK, identity_type="IAMUser", error=None, req=None, resp=None, extra=None, key=None):
    rec = {
        "eventVersion": "1.09",
        "eventID": f"ct-{event_name}-{int(t.timestamp())}-{rnd.randint(1000, 9999)}",
        "eventTime": iso(t),
        "eventSource": source,
        "eventName": event_name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": ip,
        "userAgent": ua,
        "userIdentity": {
            "type": identity_type,
            "principalId": "AIDA" + "X" * 16,
            "arn": f"arn:aws:iam::{ACCOUNT}:user/{user}" if identity_type == "IAMUser"
                   else f"arn:aws:sts::{ACCOUNT}:assumed-role/{user}/session",
            "accountId": ACCOUNT,
            **({"userName": user} if identity_type == "IAMUser" else {}),
            **({"accessKeyId": key} if key else {}),
        },
        "recipientAccountId": ACCOUNT,
        "requestParameters": req,
        "responseElements": resp,
    }
    if error:
        rec["errorCode"] = error
        rec["errorMessage"] = "Access Denied" if error == "AccessDenied" else error
    if extra:
        rec["additionalEventData"] = extra
    return rec


def cloudtrail() -> dict:
    recs = []
    # 1. brute force: 40 failures 09:42 -> 09:53:30
    t = DAY.replace(hour=9, minute=42)
    for i in range(40):
        recs.append(ct("ConsoleLogin", t + timedelta(seconds=18 * i), error="Failed authentication",
                       resp={"ConsoleLogin": "Failure"}, extra={"MFAUsed": "No", "LoginTo": "https://console.aws.amazon.com/"}))
    # success at 09:54 without MFA
    recs.append(ct("ConsoleLogin", DAY.replace(hour=9, minute=54), resp={"ConsoleLogin": "Success"},
                   extra={"MFAUsed": "No", "LoginTo": "https://console.aws.amazon.com/"}))
    key = "ASIAZ3EXAMPLE7Q2F"
    recs.append(ct("GetCallerIdentity", DAY.replace(hour=9, minute=55), source="sts.amazonaws.com", key=key))
    recs.append(ct("ListBuckets", DAY.replace(hour=9, minute=56), source="s3.amazonaws.com", key=key))
    recs.append(ct("ListUsers", DAY.replace(hour=9, minute=57), source="iam.amazonaws.com", key=key))
    recs.append(ct("GetObject", DAY.replace(hour=9, minute=58), source="s3.amazonaws.com", key=key,
                   error="AccessDenied", req={"bucketName": "acme-customer-backups", "key": "2026-11-17/db.dump.gz"}))

    # Earlier, legitimate activity by "dev" (gives the graph its blast radius)
    for h in (14, 15, 16):
        recs.append(ct("GetObject", (DAY - timedelta(days=1)).replace(hour=h), source="s3.amazonaws.com",
                       ip="10.0.3.15", ua="aws-cli/2.17.0", req={"bucketName": "acme-app-assets", "key": "logo.png"},
                       key="AKIAZ3EXAMPLE7Q2F"))
    recs.append(ct("GetSecretValue", (DAY - timedelta(days=1)).replace(hour=16, minute=30),
                   source="secretsmanager.amazonaws.com", ip="10.0.3.15", ua="aws-cli/2.17.0",
                   req={"secretId": "prod/db-password"}, key="AKIAZ3EXAMPLE7Q2F"))

    # 4. deploy pipeline opens 443 to the world
    recs.append(ct("AuthorizeSecurityGroupIngress", DAY.replace(hour=8, minute=12), source="ec2.amazonaws.com",
                   ip="140.82.112.33", ua="aws-sdk-go-v2/1.30 github-actions", user="github-deploy",
                   identity_type="AssumedRole",
                   req={"groupId": "sg-0web443", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 443,
                        "toPort": 443, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}))

    # 5. noise from services
    for i in range(60):
        recs.append(ct("DescribeInstances", DAY.replace(hour=1) + timedelta(minutes=13 * i), source="ec2.amazonaws.com",
                       ip="10.0.1.20", ua="aws-sdk-python/1.35", user="monitoring", identity_type="AssumedRole"))
    rnd.shuffle(recs)
    return {"Records": recs}


def vpc_flow() -> str:
    lines = ["version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status"]
    crawlers = ["66.249.66.1", "66.249.66.87", "40.77.167.12"]
    ports = [21, 23, 25, 445, 1433, 3306, 3389, 5900, 8080, 8443, 9200]
    base = int(DAY.replace(hour=3).timestamp())
    n = 0
    for c in crawlers:
        for p in ports:
            if n >= 31:
                break
            lines.append(f"2 {ACCOUNT} eni-0a1b2c3d {c} 10.0.2.10 {rnd.randint(30000, 60000)} {p} 6 1 44 {base + n * 97} {base + n * 97 + 60} REJECT OK")
            n += 1
    # normal accepted web traffic
    for i in range(80):
        src = f"{rnd.randint(11, 200)}.{rnd.randint(0, 255)}.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}"
        lines.append(f"2 {ACCOUNT} eni-0a1b2c3d {src} 10.0.2.10 {rnd.randint(30000, 60000)} 443 6 12 9100 {base + i * 300} {base + i * 300 + 60} ACCEPT OK")
    return "\n".join(lines) + "\n"


def auth() -> list[dict]:
    evs = []
    # Ahmed's usual logins from Amman office IP over the past days
    for d in range(1, 6):
        evs.append({"ts": iso((DAY - timedelta(days=d)).replace(hour=8, minute=30)), "event": "login_success",
                    "user": "ahmed@acme.io", "ip": "82.212.70.14", "user_agent": UA_AHMED, "app": "acme-web", "mfa": True})
    # 3. new city today (Dubai) with MFA, same browser
    evs.append({"ts": iso(DAY.replace(hour=7, minute=5)), "event": "mfa_success", "user": "ahmed@acme.io",
                "ip": "94.200.41.77", "user_agent": UA_AHMED, "app": "acme-web"})
    evs.append({"ts": iso(DAY.replace(hour=7, minute=5, second=20)), "event": "login_success", "user": "ahmed@acme.io",
                "ip": "94.200.41.77", "user_agent": UA_AHMED, "app": "acme-web", "mfa": True})
    # normal users
    for i, u in enumerate(["sara@acme.io", "lina@acme.io", "omar@acme.io"]):
        evs.append({"ts": iso(DAY.replace(hour=8, minute=i * 7)), "event": "login_success", "user": u,
                    "ip": "82.212.70.14", "user_agent": UA_AHMED, "app": "acme-web", "mfa": True})
    return evs


def gcp() -> list[dict]:
    out = []
    for i in range(25):
        out.append({
            "insertId": f"gcp-{i:04d}",
            "timestamp": iso(DAY.replace(hour=2) + timedelta(minutes=17 * i)),
            "logName": "projects/acme-analytics/logs/cloudaudit.googleapis.com%2Fdata_access",
            "resource": {"type": "gcs_bucket", "labels": {"project_id": "acme-analytics"}},
            "protoPayload": {
                "serviceName": "storage.googleapis.com",
                "methodName": "storage.objects.list",
                "resourceName": "projects/_/buckets/acme-events",
                "authenticationInfo": {"principalEmail": "etl@acme-analytics.iam.gserviceaccount.com"},
                "requestMetadata": {"callerIp": "10.128.0.5", "callerSuppliedUserAgent": "gcloud-python"},
                "status": {},
            },
        })
    return out


def main() -> None:
    (OUT / "cloudtrail.json").write_text(json.dumps(cloudtrail(), indent=1))
    (OUT / "vpc_flow.txt").write_text(vpc_flow())
    (OUT / "auth.json").write_text(json.dumps(auth(), indent=1))
    (OUT / "gcp_audit.json").write_text(json.dumps(gcp(), indent=1))
    print("wrote sample data to", OUT)


if __name__ == "__main__":
    main()


# ----------------------------------------------------------------------------- Windows + Wazuh
PC = "SARA-LAPTOP"
_rec = [1000]


def win(event_id: int, t: datetime, log="Security", **data):
    _rec[0] += 1
    return {"ts": t.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"), "event_id": event_id, "computer": PC, "log": log,
            "record_id": _rec[0], "data": data}


def windows() -> list[dict]:
    ev = []
    t0 = DAY.replace(hour=2, minute=10)
    # noise that the collector/normalizer drops
    for i in range(20):
        ev.append(win(4624, DAY.replace(hour=0) + timedelta(minutes=7 * i), TargetUserName="SYSTEM", LogonType="5", IpAddress="-"))
    ev.append(win(4624, DAY.replace(hour=0, minute=3), TargetUserName=f"{PC}$", LogonType="3", IpAddress="-"))
    # RDP password guessing from another machine on the network, then success
    for i in range(25):
        ev.append(win(4625, t0 + timedelta(seconds=20 * i), TargetUserName="Administrator", LogonType="10",
                      IpAddress="192.168.1.77", WorkstationName="KALI", Status="0xc000006d", SubStatus="0xc000006a"))
    t1 = t0 + timedelta(minutes=9)
    ev.append(win(4624, t1, TargetUserName="Administrator", LogonType="10", IpAddress="192.168.1.77", WorkstationName="KALI"))
    ev.append(win(4720, t1 + timedelta(minutes=2), SubjectUserName="Administrator", TargetUserName="support_tmp",
                  TargetSid="S-1-5-21-1111-2222-3333-1004"))
    ev.append(win(4732, t1 + timedelta(minutes=2, seconds=30), SubjectUserName="Administrator", TargetUserName="Administrators",
                  MemberName="-", MemberSid="S-1-5-21-1111-2222-3333-1004"))
    ev.append(win(7045, t1 + timedelta(minutes=4), log="System", ServiceName="UpdaterSvc",
                  ImagePath="C:\\Users\\Public\\upd.exe", ServiceType="user mode service", StartType="auto start",
                  AccountName="LocalSystem"))
    ev.append(win(1102, t1 + timedelta(minutes=6), SubjectUserName="Administrator"))
    # Sara: normal morning sign-in, later three typos at the lock screen
    ev.append(win(4624, DAY.replace(hour=8), TargetUserName="sara", LogonType="2", IpAddress="127.0.0.1"))
    for i in range(3):
        ev.append(win(4625, DAY.replace(hour=13, minute=5, second=10 * i), TargetUserName="sara", LogonType="7", IpAddress="127.0.0.1"))
    ev.append(win(4624, DAY.replace(hour=13, minute=5, second=40), TargetUserName="sara", LogonType="7", IpAddress="127.0.0.1"))
    return ev


def wazuh_alerts() -> str:
    lines = []
    t = DAY.replace(hour=4, minute=20)
    for i in range(12):
        lines.append(json.dumps({
            "timestamp": (t + timedelta(seconds=15 * i)).strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
            "rule": {"level": 5, "description": "sshd: Attempt to login using a non-existent user", "id": "5710",
                     "groups": ["syslog", "sshd", "invalid_login", "authentication_failed"],
                     "mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"]}},
            "agent": {"id": "001", "name": "web-01", "ip": "10.0.0.5"},
            "manager": {"name": "wazuh-manager"}, "id": f"1763439600.{1000 + i}",
            "data": {"srcip": "45.155.205.10", "srcuser": "admin", "srcport": str(40000 + i)},
            "location": "/var/log/auth.log", "decoder": {"name": "sshd"},
        }))
    lines.append(json.dumps({
        "timestamp": DAY.replace(hour=5).strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
        "rule": {"level": 5, "description": "Logon failure - Unknown user or bad password.", "id": "60122",
                 "groups": ["windows", "windows_security", "authentication_failed"]},
        "agent": {"id": "002", "name": "OFFICE-PC", "ip": "10.0.0.9"}, "id": "1763442000.5000",
        "data": {"win": {"system": {"eventID": "4625", "computer": "OFFICE-PC"},
                         "eventdata": {"targetUserName": "omar", "logonType": "2", "ipAddress": "-"}}},
    }))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    (OUT / "windows_events.json").write_text(json.dumps(windows(), indent=1))
    (OUT / "wazuh_alerts.json").write_text(wazuh_alerts())
    print("wrote windows + wazuh sample data")
