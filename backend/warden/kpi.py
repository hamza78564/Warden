"""Success metrics (spec 9).

* alert_reduction  — share of alerts that needed no human (target 80–90%)
* mtta_minutes     — mean time from incident opened to acknowledged by a person
* decision_accuracy— of incidents the user gave feedback on, how often Warden's
                     false-positive / real call matched the user's
* retention        — days with human activity in the last 30 days
* nps / csat       — from in-app ratings
"""
from __future__ import annotations

from statistics import mean
from typing import Optional

from .schema import Incident, Severity

NEEDS_HUMAN = {"open"}


def compute(incidents: list[Incident], total_alerts: int, nps_scores: list[int], csat_scores: list[int],
            active_days: int) -> dict:
    human_alerts = sum(i.alert_count for i in incidents if i.status in NEEDS_HUMAN)
    reduction: Optional[float] = None
    if total_alerts:
        reduction = round(100 * (1 - human_alerts / total_alerts), 1)

    acks = [(i.acknowledged_at - (i.detected_at or i.updated_at)).total_seconds() / 60
            for i in incidents if i.acknowledged_at and i.status != "auto_closed"]
    mtta = round(mean(acks), 1) if acks else None

    judged = [i for i in incidents if i.user_feedback and i.verdict]
    correct = sum(1 for i in judged
                  if (i.verdict.severity is Severity.false_positive) == (i.user_feedback == "false_positive"))
    fp_total = sum(1 for i in judged if i.user_feedback == "false_positive")
    fp_caught = sum(1 for i in judged if i.user_feedback == "false_positive"
                    and i.verdict.severity is Severity.false_positive)

    nps = None
    if nps_scores:
        promoters = sum(1 for s in nps_scores if s >= 9)
        detractors = sum(1 for s in nps_scores if s <= 6)
        nps = round(100 * (promoters - detractors) / len(nps_scores))

    return {
        "alerts_total": total_alerts,
        "alerts_needing_human": human_alerts,
        "alert_reduction_pct": reduction,
        "alert_reduction_target_pct": [80, 90],
        "incidents_total": len(incidents),
        "incidents_open": sum(1 for i in incidents if i.status == "open"),
        "incidents_auto_closed": sum(1 for i in incidents if i.status == "auto_closed"),
        "mtta_minutes": mtta,
        "decision_accuracy_pct": round(100 * correct / len(judged), 1) if judged else None,
        "false_positive_recall_pct": round(100 * fp_caught / fp_total, 1) if fp_total else None,
        "feedback_count": len(judged),
        "active_days_30d": active_days,
        "nps": nps,
        "csat_avg": round(mean(csat_scores), 2) if csat_scores else None,
    }
