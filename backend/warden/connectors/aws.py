"""Pull CloudTrail logs from S3 using a read-only IAM role (spec 5, step 1; spec 8).

The customer creates ``iam/warden-readonly-role.json`` (trust policy with an
ExternalId) and gives Warden the role ARN. Warden assumes it with short-lived
STS credentials for every pull — no long-term keys are stored.

    python -m warden.cli pull-aws --tenant acme \
        --role-arn arn:aws:iam::123456789012:role/WardenReadOnly --external-id <id> \
        --bucket my-cloudtrail-bucket --prefix AWSLogs/123456789012/CloudTrail/ --since-hours 24

Requires ``boto3`` (``pip install boto3``).
"""
from __future__ import annotations

import gzip
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Iterator

log = logging.getLogger(__name__)


def session_for_role(role_arn: str, external_id: str, region: str = "us-east-1"):
    import boto3

    creds = boto3.client("sts").assume_role(RoleArn=role_arn, RoleSessionName="warden-readonly",
                                            ExternalId=external_id, DurationSeconds=3600)["Credentials"]
    return boto3.Session(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                         aws_session_token=creds["SessionToken"], region_name=region)


def cloudtrail_batches(session, bucket: str, prefix: str, since_hours: int = 24) -> Iterator[dict]:
    """Yield ``{"Records": [...]}`` batches from CloudTrail log files newer than ``since_hours``."""
    s3 = session.client("s3")
    cutoff = datetime.now(timezone.utc) - timedelta(hours=since_hours)
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["LastModified"] < cutoff or not obj["Key"].endswith(".json.gz"):
                continue
            body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            try:
                yield json.loads(gzip.decompress(body))
            except (OSError, json.JSONDecodeError) as exc:
                log.warning("skipping %s: %s", obj["Key"], exc)
