# Warden — AI security assistant for small teams

Warden watches your cloud and sign-in logs, groups hundreds of alerts into a few
incidents, explains each one in plain language, and proposes response steps
that run only after you click. Built for founders and small teams with no
security staff.

```
logs ──► normalize ──► detect + correlate ──► enrich ──► MITRE + RAG ──► verdict ──► graph ──► playbook ──► dashboard / reports
         (3.1)          (3.2)                  (3.4)      (4.3)           (3.3)       (3.5)     (3.6)        (3.7)
```

## Quick start (5 minutes)

```bash
pip install -r requirements.txt
cp .env.example .env                       # WARDEN_DEV_MODE=1 is set for local use
cd frontend && npm install && npm run build && cd ..
PYTHONPATH=backend WARDEN_DEV_MODE=1 uvicorn warden.api:app --port 8000
# open http://localhost:8000 and click “Load example data”
```

Or with Docker: `docker compose up --build`.

Without the dashboard: `PYTHONPATH=backend python -m warden.cli demo` prints the
agent trace and the incidents found in the example data.

Run the tests: `pytest` (from the repo root).

## Try it on your own Windows computer

Double-click `collectors/windows/Send-To-Warden.bat` (asks for admin rights) while Warden is running.
It reads the Windows Security log and sends the last 24 hours to Warden. Full guide in Arabic:
[`docs/WINDOWS_GUIDE_AR.md`](docs/WINDOWS_GUIDE_AR.md). Wazuh users: upload `alerts.json` on the
Sources page or run `python -m warden.cli pull-wazuh ...`.

## What the example data shows

`sample_data/generate.py` builds one day of realistic logs (256 events, 77 alerts):

| Situation | Warden's verdict | Status |
|---|---|---|
| 40 failed AWS console logins from a Tor exit node, then a success without MFA, discovery calls, a denied read of customer backups | **High risk**, 44 alerts → 1 incident | Needs a decision |
| Googlebot / Bingbot probing closed ports | **False alarm**, 31 alerts → 1 incident | Closed automatically |
| Ahmed signs in from the UAE with MFA and his usual browser | **Low** | Closed automatically |
| CI/CD role opens port 443 to the internet | **Medium**, expected | Watching |
| Windows: 25 wrong RDP passwords from another PC, then a new admin account, a new service and a cleared log | **Critical**, 30 alerts → 1 incident with exact commands to fix | Needs a decision |
| Windows: three typos at the lock screen | **Low** | Closed automatically |

Only 44 of 77 alerts need a person (43% reduction here; with real noise volumes
the share handled automatically is much higher — that is the KPI in spec 9).

## How each part of the spec is implemented

| Spec | Where | Notes |
|---|---|---|
| 3.1 Ingestion & normalization | `backend/warden/normalize/` | CloudTrail, GCP Audit, app sign-in logs, VPC Flow (text or JSON), Windows Event Log, Wazuh alerts → `UnifiedEvent` (id, timestamp, source, source_type, actor, action, resource, outcome, severity, tags, raw) |
| 3.2 Dedup & correlation | `correlate.py`, `llm.LLMMergeAdvisor` | Behavioural detectors (brute force, success after failures, new location/device), grouping by entity + time window, then LLM-assisted merging of related groups (rule fallback) |
| 3.3 Explainable verdict | `triage.py` | critical / high / medium / low / false positive + confidence, plain-language title, story, reasons, evidence, next step. LLM writes it when configured; transparent rules otherwise |
| 3.4 Enrichment | `enrich.py` | Bundled offline intel + AbuseIPDB, VirusTotal, AlienVault OTX, MISP, MaxMind GeoIP (keys via env) |
| 3.5 Attack path | `graph.py` | Address → account → key → resources, with *reached / tried / could reach next* (blast radius from the identity's history) |
| 3.6 Playbooks | `playbooks.py` | Block IP, pause user, disable key, close open rule, restore logging; guides for manual steps. Dry run unless `WARDEN_ENABLE_LIVE_ACTIONS=1` |
| 3.7 Dashboard & reports | `frontend/`, `report.py` | React dashboard (the calm design), incident + weekly reports in PDF / Markdown |
| 4.3 RAG | `rag.py`, `knowledge/` | STIX loader for MITRE ATT&CK, Markdown guides, 1000/150 recursive chunking, MiniLM or TF-IDF embeddings, FAISS or numpy store |
| 4.4 Multi-agent | `agents.py` | Collector, Enrichment, MITRE, Graph, Analyst, Playbook, IOC-Correlation, Orchestrator (policy + trace of every step) |
| 5 Workflow | `service.py` | ingest → analyze → show → approve → report; re-analysis keeps your decisions |
| 6 Integrations | `connectors/aws.py`, `notify.py` | CloudTrail pull via assumed read-only role; Slack, Teams, PagerDuty, Jira, Linear |
| 7 Pricing | `service.PLANS` | Free / Starter / Growth / Scale limits (alerts per month, sources, features) enforced on ingest |
| 8 Security & privacy | `iam/`, `store.py`, `llm.py` | Read-only role with ExternalId, separate optional responder role with no delete rights, per-tenant data separation, hashed API keys, audit log, Ollama for local models, prompt-injection fencing of log data, manual-only for destructive steps |
| 9 KPIs | `kpi.py`, `GET /api/v1/kpis` | Alert reduction, MTTA, decision accuracy from your feedback, active days, NPS/CSAT |

## API

All routes are under `/api/v1` and need `X-API-Key` (create one with
`python -m warden.cli create-tenant --id acme --name "Acme" --plan growth`).

| Method | Path | |
|---|---|---|
| POST | `/ingest/{cloudtrail\|gcp_audit\|auth\|vpc_flow}` | send logs (JSON or VPC text); analyses by default |
| POST | `/analyze` | re-run the agents |
| GET | `/summary` · `/incidents` · `/incidents/{id}` | dashboard data |
| POST | `/incidents/{id}/actions/{action_id}/approve` | human approval → execute (dry run by default) |
| POST | `/incidents/{id}/feedback` | `{"verdict": "false_positive" \| "confirmed"}` — Warden learns from it |
| POST | `/incidents/{id}/ask` | ask a question about the incident |
| GET | `/incidents/{id}/report.pdf\|md` · `/reports/weekly.pdf\|md` | exports |
| GET | `/kpis` · `/sources` · `/audit` · `/plan` · `/runs/last` | metrics, audit trail |

Interactive docs: `http://localhost:8000/docs`.

## Connecting AWS

1. Create the role in `iam/warden-readonly-role.json` (read-only, ExternalId required).
2. `python -m warden.cli pull-aws --tenant acme --role-arn <arn> --external-id <id> --bucket <cloudtrail-bucket>`
   (needs `pip install boto3`). Run it on a schedule, or push logs to `/ingest/cloudtrail` from a Lambda.

## Choosing the AI model

Set `WARDEN_LLM_PROVIDER` to `anthropic`, `openai` (GPT-4o), `gemini` or
`ollama` (local Llama 3) plus the matching key. With `none`, Warden still works
using its rule engine. Every verdict records which engine produced it.

## Honest status of this MVP

- **Tested here:** normalization, detection, correlation, enrichment (offline),
  RAG retrieval, rule verdicts, LLM path (with a fake model, incl. prompt fencing and fallback),
  graph, playbooks + approval + audit, learning from feedback, plan limits, tenant isolation,
  PDF/Markdown reports, KPIs, Windows and Wazuh mapping — 19 tests. The React dashboard was built and clicked through in a headless browser.
- **Written but not run here** (no network in the build environment): the FastAPI layer `api.py`
  (it only maps routes to `service.py`, which is tested), real calls to LLM and threat-intel APIs,
  boto3 actions, the S3 and Wazuh-indexer pullers, the PowerShell collector (no Windows here to run it), notifications, and `npm run build` with Vite (the same source was bundled with esbuild).
  Run `pytest` and the quick start on your machine first.
- **Deliberate MVP choices vs. the spec:** SQLite instead of PostgreSQL (same interface, swap later);
  direct API ingestion instead of Kafka; raw events stored in the database instead of Elasticsearch;
  plain-Python orchestrator whose agents can be moved into LangGraph later.
- **Correction to the spec:** AWS Security Groups cannot deny an IP (they are allow-only), so blocking uses a
  Network ACL deny rule or a WAF IP set.
- The bundled threat intel and MITRE subset are starter data. Add API keys and drop the full
  `enterprise-attack.json` into `WARDEN_KB_DIR` for real coverage.


## Run by itself, live collection, phone alerts

- `Install-Warden.bat` (double-click): starts Warden when you sign in, installs the live Windows collector
  (new events reach Warden within ~10 seconds) and turns on Windows auditing. `Uninstall-Warden.bat` removes it.
- Database backups run automatically (daily, last 7 kept in `data/backups`).
- Settings page: Telegram alerts for urgent incidents. See `docs/AUTO_START_AND_ALERTS_AR.md`.

## Sign-in (v0.2)

The first person to open Warden creates the owner account. Roles: owner / admin / viewer. Passwords use scrypt,
sessions are cookies (HttpOnly, SameSite=Strict), the Windows collector uses a private key that only allows sending data.
Details: `docs/SIGN_IN_AR.md`. `WARDEN_DEV_MODE=1` disables sign-in and is for developers only.
