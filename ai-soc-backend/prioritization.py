"""Offline event-time replay of the SOC routing baseline. CLI output is JSON Lines."""

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from itertools import groupby
import json

from database import list_alerts


POLICY = "rules-v1"
WINDOW = timedelta(minutes=10)
BURST_THRESHOLD = 3


def event_time(alert):
    for field in ("timestamp", "@timestamp"):
        try:
            stamp = datetime.fromisoformat(alert[field])
            if stamp.utcoffset() is not None:
                return stamp.astimezone(timezone.utc)
        except (KeyError, ValueError, TypeError, OverflowError):
            continue
    return None


def decide(alert, stamp, count):
    rule = alert.get("rule")
    raw = rule.get("level") if isinstance(rule, dict) else None
    level = None
    if type(raw) is int and 0 <= raw <= 16:
        level = raw
    elif isinstance(raw, str) and raw.strip() in {str(n) for n in range(17)}:
        level = int(raw)

    reasons = []
    score = level
    if level is None:
        priority, route = "unrated", "human_review"
        reasons.append("Missing or invalid Wazuh severity requires review.")
    else:
        reasons.append(f"Wazuh severity {level}.")
        if count is not None and count >= BURST_THRESHOLD:
            score = min(16, level + 2)
            reasons.append(f"{count} prior host alerts within 10 minutes triggered the burst rule.")
        if score >= 13:
            priority, route = "critical", "human_review"
        elif score >= 9:
            priority, route = "high", "investigate"
        elif score >= 4:
            priority, route = "medium", "quick_summary"
        else:
            priority, route = "low", "archive"

    if count is None:
        reasons.append("Host or event time unavailable for the 10-minute count.")
    return {
        "policy": POLICY, "manager": alert["manager"]["name"], "alert_id": alert["id"],
        "timestamp": stamp.isoformat() if stamp else None,
        "features": {"rule_level": level, "prior_host_alerts_10m": count},
        "score": score, "priority": priority, "route": route, "reasons": reasons,
    }


def prioritize(alerts):
    """Replay unique stored alerts. Only strictly earlier events influence a decision."""
    dated = []
    decisions = []
    for alert in alerts:
        stamp = event_time(alert)
        if stamp is None:
            decisions.append(decide(alert, None, None))
        else:
            dated.append((stamp, alert))
    dated.sort(key=lambda item: item[0])
    history = defaultdict(deque)
    for stamp, group in groupby(dated, key=lambda item: item[0]):
        hosts = []
        for _, alert in group:
            agent = alert.get("agent")
            agent_id = agent.get("id") if isinstance(agent, dict) else None
            count = None
            if isinstance(agent_id, str) and agent_id.strip():
                host = (alert["manager"]["name"], agent_id)
                times = history[host]
                while times and stamp - times[0] > WINDOW:
                    times.popleft()
                count = len(times)
                hosts.append(host)
            decisions.append(decide(alert, stamp, count))
        for host in hosts:
            history[host].append(stamp)

    # Unrated alerts need human review and head the queue.
    decisions.sort(key=lambda row: (-(17 if row["score"] is None else row["score"]),
                                    row["manager"], row["alert_id"]))
    return decisions


if __name__ == "__main__":
    for decision in prioritize(list_alerts()):
        print(json.dumps(decision))
