"""Command line: python -m warden.cli <command>

  create-tenant --id acme --name "Acme" [--plan growth]   prints an API key (shown once)
  demo --tenant demo                                       loads sample data and analyses it
  ingest --tenant acme --type cloudtrail --file x.json     ingest a file
  analyze --tenant acme                                    run the agents
  pull-aws --tenant acme --role-arn ... --external-id ... --bucket ... [--prefix ...]
  kpis --tenant acme
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .service import PLANS, WardenService
from .store import Store


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="warden")
    p.add_argument("--db", default=os.getenv("WARDEN_DB", "data/warden.db"))
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-tenant")
    c.add_argument("--id", required=True)
    c.add_argument("--name", required=True)
    c.add_argument("--plan", default="free", choices=sorted(PLANS))
    ck = sub.add_parser("collector-key", help="make a new key for the Windows collector and save it to a file")
    ck.add_argument("--tenant", default="demo")
    ck.add_argument("--out", required=True)
    rp = sub.add_parser("reset-password", help="set a new password for a person (run this on the computer where Warden is installed)")
    rp.add_argument("--email", default="")
    d = sub.add_parser("demo")
    d.add_argument("--tenant", default="demo")
    i = sub.add_parser("ingest")
    i.add_argument("--tenant", required=True)
    i.add_argument("--type", required=True)
    i.add_argument("--file", required=True)
    a = sub.add_parser("analyze")
    a.add_argument("--tenant", required=True)
    k = sub.add_parser("kpis")
    k.add_argument("--tenant", required=True)
    w = sub.add_parser("pull-aws")
    w.add_argument("--tenant", required=True)
    w.add_argument("--role-arn", required=True)
    w.add_argument("--external-id", required=True)
    w.add_argument("--bucket", required=True)
    w.add_argument("--prefix", default="AWSLogs/")
    w.add_argument("--since-hours", type=int, default=24)
    w.add_argument("--region", default="us-east-1")
    z = sub.add_parser("pull-wazuh")
    z.add_argument("--tenant", required=True)
    z.add_argument("--url", default="https://localhost:9200")
    z.add_argument("--user", default="admin")
    z.add_argument("--password", required=True)
    z.add_argument("--since-hours", type=int, default=24)
    z.add_argument("--min-level", type=int, default=3)
    z.add_argument("--insecure", action="store_true", help="skip TLS checks (self-signed local indexer)")
    args = p.parse_args(argv)

    # collector-key runs as administrator during install, maybe under another Windows account: leave secrets alone
    store = Store(args.db, seal_old_secrets=args.cmd != "collector-key")
    if args.cmd == "create-tenant":
        key = store.create_tenant(args.id, args.name, args.plan)
        print(f"Tenant {args.id} created on the {args.plan} plan.\nAPI key (store it now, it is not shown again):\n{key}")
        return
    if args.cmd == "collector-key":
        import secrets as _secrets
        store.ensure_tenant(args.tenant, "My team", plan="growth")
        key = "wdn_" + _secrets.token_urlsafe(24)
        store.set_api_key(args.tenant, key)
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(key)
        print(f"Collector key saved to {args.out}")
        return
    if args.cmd == "reset-password":
        import getpass
        from .auth import Auth, AuthError
        auth = Auth(store)
        users = auth.users()
        if not users:
            print("There are no accounts yet. Open Warden in the browser to create the first one.")
            return
        row = None
        if args.email.strip():
            row = next((u for u in users if u["email"].lower() == args.email.strip().lower()), None)
            if not row:
                print("No account with that email.")
        if row is None:
            print("Accounts on this computer:")
            for i, u in enumerate(users, 1):
                extra = ", two-step on" if u.get("two_step") else ""
                print(f"  {i}. {u['name']}  <{u['email']}>  ({u['role']}{extra})")
            if len(users) == 1:
                row = users[0]
            else:
                pick = input(f"Which one? Type its number (1-{len(users)}): ").strip()
                if not pick.isdigit() or not 1 <= int(pick) <= len(users):
                    print("That is not one of the numbers. Nothing changed.")
                    return
                row = users[int(pick) - 1]
        print()
        print(f"Setting a new password for {row['email']}")
        print("At least 10 characters, not repetitive or common. Example: three random words and a number.")
        pw = getpass.getpass("New password (nothing shows while you type): ")
        if pw != getpass.getpass("Type it again: "):
            print("The two passwords were different. Nothing changed.")
            return
        off = False
        if row.get("two_step"):
            print("Two-step sign-in stays on: after this you still type the code from your phone.")
            off = input("Did you lose your phone AND your backup codes? Then type y to turn two-step off [y/N]: ").strip().lower() in ("y", "yes")
        try:
            auth.reset_password(row["id"], pw, turn_off_two_step=off)
        except AuthError as e:
            print(f"Not changed: {e}")
            return
        print("Done. Sign in with the new password. All old sessions were signed out.")
        return
    svc = WardenService(store)
    if args.cmd == "demo":
        store.ensure_tenant(args.tenant, "My team", plan="growth")
        out = svc.load_demo(args.tenant)
        print(json.dumps(out["analysis"]["trace"], indent=2))
        for inc in svc.store.incidents(args.tenant):
            print(f"- [{inc.verdict.severity.value}] {inc.status:11} {inc.verdict.title}")
    elif args.cmd == "ingest":
        raw = Path(args.file).read_text()
        payload = raw if args.type == "vpc_flow" else json.loads(raw)
        print(svc.ingest(args.tenant, args.type, payload, actor="cli"))
    elif args.cmd == "analyze":
        print(json.dumps(svc.analyze(args.tenant, actor="cli"), indent=2, default=str))
    elif args.cmd == "kpis":
        print(json.dumps(svc.kpis(args.tenant), indent=2))
    elif args.cmd == "pull-wazuh":
        from .connectors.wazuh import pull

        if os.getenv("WARDEN_DEV_MODE") == "1":
            store.ensure_tenant(args.tenant, args.tenant, plan="growth")
        total = 0
        for batch in pull(args.url, args.user, args.password, args.since_hours, args.min_level, args.insecure):
            total += svc.ingest(args.tenant, "wazuh", batch, actor="wazuh-pull")["stored"]
        print(f"stored {total} new events")
        print(json.dumps(svc.analyze(args.tenant, actor="wazuh-pull")["trace"], indent=2))
    elif args.cmd == "pull-aws":
        from .connectors.aws import cloudtrail_batches, session_for_role

        sess = session_for_role(args.role_arn, args.external_id, args.region)
        total = 0
        for batch in cloudtrail_batches(sess, args.bucket, args.prefix, args.since_hours):
            total += svc.ingest(args.tenant, "cloudtrail", batch, actor="aws-pull")["stored"]
        print(f"stored {total} new events")
        print(json.dumps(svc.analyze(args.tenant, actor="aws-pull")["trace"], indent=2))


if __name__ == "__main__":
    main()
