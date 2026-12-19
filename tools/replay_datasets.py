"""Replay public attack recordings (OTRF Security-Datasets) through Warden and score what it catches.

    python tools/replay_datasets.py <folder with datasets/atomic> [--out report.md]

Each recording is fed exactly the way Warden's Windows collector would see it: only the logs and event IDs
the collector reads, with the same filters (for example, process starts only when the command line looks bad).
Each recording gets a fresh, empty Warden, so results do not leak into each other.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
import tempfile
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

from warden.service import WardenService  # noqa: E402
from warden.store import Store  # noqa: E402
from warden.normalize import sysmon  # noqa: E402
from warden.normalize.win_commands import COLLECTOR_CHILDREN, COLLECTOR_PARENTS, COLLECTOR_PREFILTER, plain_command  # noqa: E402

WITH_SYSMON = False   # --sysmon: the computer also runs Sysmon and Warden reads it

DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
COLLECTED = {"Security": {4624, 4625, 4740, 4720, 4728, 4732, 4756, 1102, 4688, 4698, 4699, 4701, 4702},
             "System": {7045},
             DEFENDER: {1116, 1117, 1118, 1119, 5001, 5007, 5010, 5012, 1121, 1122, 1123, 1124, 1125, 1126, 5013},
             POWERSHELL: {4104}}
SUSPICIOUS = re.compile(COLLECTOR_PREFILTER)   # the same filter the collector uses


def risky_parent_sent(d: dict) -> bool:
    """The collector also sends a document/web program or an auto-elevating tool starting a script host."""
    return bool(re.search(COLLECTOR_PARENTS, str(d.get("ParentProcessName") or "").lower())
                and re.search(COLLECTOR_CHILDREN, str(d.get("NewProcessName") or "").lower()))
SKIP_USERS = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "-", ""}
META = {"SourceName", "Level", "Keywords", "Channel", "Hostname", "TimeCreated", "@timestamp", "EventID", "Message",
        "Task", "RecordNumber", "ProcessID", "ThreadID", "EventType", "Severity", "SeverityValue", "Opcode",
        "EventReceivedTime", "SourceModuleName", "SourceModuleType", "ExecutionProcessID", "ExecutionThreadID",
        "Version", "ActivityID", "ProviderGuid", "OpcodeValue", "Category", "AccountName", "AccountType", "Domain",
        "UserID", "port", "host", "@version", "tags", "EventTime"}
CANON = {k.lower(): k for k in list(COLLECTED) + [SYSMON]}
SEV = ["info", "low", "medium", "high", "critical"]


def collector_keeps(log: str, eid: int, d: dict, level: str) -> bool:
    """Mirror of Get-WardenRecords in Collect-WindowsEvents.ps1."""
    if log == SYSMON:
        return WITH_SYSMON and eid in sysmon.EVENT_IDS and sysmon.keeps(eid, d)
    if log == "Security" and eid == 1102:
        return False   # the lab clears the log before every recording; counting that would flatter the score
    if eid not in COLLECTED.get(log, ()):
        return False
    if log == POWERSHELL and str(level).lower() not in ("3", "warning"):
        return False
    if eid in (4624, 4625):
        u = str(d.get("TargetUserName") or "")
        if u.upper() in SKIP_USERS or u.endswith("$") or u.startswith(("DWM-", "UMFD-")):
            return False
        if eid == 4624 and str(d.get("LogonType")) == "5":
            return False
    if eid == 4688 and log == "Security" and not (SUSPICIOUS.search(str(d.get("CommandLine") or "").lower())
                                                  or SUSPICIOUS.search(plain_command(str(d.get("CommandLine") or "")))
                                                  or risky_parent_sent(d)):
        return False
    if log == "Security" and eid in (4698, 4699, 4701, 4702):
        task = str(d.get("TaskName") or "")
        if eid in (4699, 4701) and "warden" not in task.lower():
            return False
        if eid == 4702 and task.startswith("\\Microsoft\\"):
            return False
        content = d.pop("TaskContent", None)
        if content:
            cmd = re.search(r"<Command>(.*?)</Command>", content, re.S)
            args = re.search(r"<Arguments>(.*?)</Arguments>", content, re.S)
            author = re.search(r"<Author>(.*?)</Author>", content, re.S)
            run_as = re.search(r"<UserId>(.*?)</UserId>", content, re.S)
            d["TaskCommand"] = cmd.group(1) if cmd else ""
            d["TaskArguments"] = args.group(1) if args else ""
            d["TaskAuthor"] = author.group(1) if author else ""
            d["TaskRunAs"] = run_as.group(1) if run_as else ""
    if log == POWERSHELL:
        sb, sp = str(d.get("ScriptBlockText") or ""), str(d.get("Path") or "").lower()
        if "$__cmdletization" in sb or "\\windowspowershell\\" in sp or int("0" + str(d.get("MessageNumber") or "0")) > 1:
            return False
        if len(sb) > 4000:
            d["ScriptBlockText"] = sb[:4000] + " ..."
    return True


def read_recording(path: str):
    if path.lower().endswith((".json", ".jsonl", ".b64l")):     # one recording per file (tools/Convert-Evtx.ps1)
        import base64
        b64 = path.lower().endswith(".b64l")
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(base64.b64decode(line).decode("utf-8-sig") if b64 else line)
                    except ValueError:
                        continue
        return
    zf = zipfile.ZipFile(path)
    for name in zf.namelist():
        if name.startswith("__MACOSX") or not name.lower().endswith(".json"):
            continue
        with zf.open(name) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except ValueError:
                        continue


def _when(v) -> datetime:
    t = datetime.fromisoformat(str(v).replace("Z", "+00:00").replace(" ", "T"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def to_records(raw: list[dict]) -> tuple[list[dict], Counter]:
    seen = Counter()
    out = []
    for i, r in enumerate(raw):
        log, eid = r.get("Channel") or "", int(r.get("EventID") or 0)
        log = CANON.get(log.lower(), log)   # older recordings write "security"
        seen[log] += 1
        d = {k: ("" if v is None else str(v)) for k, v in r.items() if k not in META}
        if not collector_keeps(log, eid, d, r.get("Level")):
            continue
        out.append({"event_id": eid, "computer": (r.get("Hostname") or "lab").split(".")[0].upper(), "record_id": i + 1,
                    "ts": r.get("TimeCreated") or r.get("@timestamp"), "log": log, "data": d})
    if out:   # move the recording to "a few minutes ago", keeping the gaps between events
        times = [_when(x["ts"]) for x in out]
        shift = datetime.now(timezone.utc) - timedelta(minutes=2) - max(times)
        for x, t in zip(out, times):
            x["ts"] = (t + shift).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return out, seen


def replay(records: list[dict]) -> list:
    with tempfile.TemporaryDirectory() as tmp:
        st = Store(os.path.join(tmp, "w.db"))
        st.ensure_tenant("t", "T", plan="growth")
        svc = WardenService(st, use_env_llm=False)
        for i in range(0, len(records), 2000):
            svc.ingest("t", "windows", {"events": records[i:i + 2000]})
        svc.analyze("t")
        return list(st.incidents("t"))


def load_metadata(root: str) -> dict:
    import yaml
    meta = {}
    for p in glob.glob(os.path.join(root, "_metadata", "SDWIN-*.yaml")):
        try:
            m = yaml.safe_load(open(p, encoding="utf-8"))
        except Exception:
            continue
        tech = ", ".join(sorted({(a.get("technique") or "") + ("." + str(a["sub-technique"]) if a.get("sub-technique") else "")
                                 for a in (m.get("attack_mappings") or []) if a.get("technique")}))
        for f in m.get("files") or []:
            meta[os.path.basename(f.get("link") or "")] = {"title": m.get("title", ""), "technique": tech}
    return meta


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("root", help="folder that has windows/ and _metadata/ (datasets/atomic)")
    ap.add_argument("--out", default="replay-report.md")
    ap.add_argument("--json", default="replay-results.json")
    ap.add_argument("--sysmon", action="store_true", help="also read Sysmon events (as if Sysmon were installed)")
    a = ap.parse_args()
    global WITH_SYSMON
    WITH_SYSMON = a.sysmon
    meta = load_metadata(a.root)
    results = []
    base = os.path.join(a.root, "windows") if os.path.isdir(os.path.join(a.root, "windows")) else a.root
    files = [f for ext in ("zip", "jsonl", "json", "b64l") for f in glob.glob(os.path.join(base, "**", "*." + ext), recursive=True)]
    for z in sorted(files):
        raw = list(read_recording(z))
        if not raw:
            continue   # network captures only
        recs, seen = to_records(raw)
        incs = replay(recs) if recs else []
        top = max((SEV.index(i.verdict.severity.value) for i in incs), default=-1)
        m = meta.get(os.path.basename(z), {})
        results.append({"file": os.path.relpath(z, a.root), "title": m.get("title") or os.path.basename(z),
                        "technique": m.get("technique", ""), "tactic": z.split(os.sep)[-2],
                        "events": len(raw), "sent": len(recs), "sysmon": seen.get(SYSMON, 0),
                        "logs": dict(seen.most_common()),
                        "top": SEV[top] if top >= 0 else "none",
                        "incidents": [{"severity": i.verdict.severity.value, "title": i.verdict.title} for i in incs]})
        print(f"{results[-1]['top']:>8}  sent {len(recs):>5}  {results[-1]['title']}", flush=True)
    json.dump(results, open(a.json, "w"), indent=1)
    caught = [r for r in results if r["top"] in ("medium", "high", "critical")]
    weak = [r for r in results if r["top"] in ("info", "low")]
    blind = [r for r in results if r["sent"] == 0]
    missed = [r for r in results if r["top"] == "none" and r["sent"] > 0]
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(f"# Warden replay report\n\n{len(results)} attack recordings.\n\n")
        f.write(f"- Caught (medium or worse): **{len(caught)}**\n- Seen but rated low/info: **{len(weak)}**\n"
                f"- Logs reached Warden but nothing was raised: **{len(missed)}**\n"
                f"- Nothing reached Warden (the collector does not read those logs): **{len(blind)}**\n\n")
        for name, rows in (("Caught", caught), ("Rated low", weak), ("Missed", missed), ("Not visible to the collector", blind)):
            f.write(f"## {name}\n\n| Attack | Technique | Sent | Result |\n|---|---|---|---|\n")
            for r in rows:
                res = "; ".join(f"{i['severity']}: {i['title']}" for i in r["incidents"][:3]) or "-"
                f.write(f"| {r['title']} | {r['technique']} | {r['sent']}/{r['events']} | {res.replace('|', '/')} |\n")
            f.write("\n")
    print(f"\ncaught {len(caught)}  low {len(weak)}  missed {len(missed)}  not visible {len(blind)}  -> {a.out}")


if __name__ == "__main__":
    main()
