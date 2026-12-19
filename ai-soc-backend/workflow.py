"""Route a stored alert and investigate using only the local SQLite snapshot and Ollama."""
import argparse
from datetime import timedelta
import json
import os
from typing import TypedDict

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context

from analyst import AnalystError, evidence_fields, generate
from database import list_alerts
from prioritization import event_time, prioritize


class State(TypedDict, total=False):
    alert: dict
    snapshot: list
    priority: dict
    related: list
    lookup: dict
    model: str
    report: dict
    status: str


def triage(state):
    alert = state["alert"]
    decision = next(d for d in prioritize(state["snapshot"])
                    if (d["manager"], d["alert_id"]) == (alert["manager"]["name"], alert["id"]))
    return {"priority": decision}


def route(state):
    return state["priority"]["route"]


def lookup(state):
    alert = state["alert"]
    fields = evidence_fields(alert)
    agent = fields.get("/agent/id")
    stamp = event_time(alert)
    guid_path = "/data/win/eventdata/processGuid"
    guid = fields.get(guid_path)
    matches = []
    if isinstance(agent, str) and agent.strip() and stamp is not None:
        for other in state["snapshot"]:
            if other["manager"]["name"] != alert["manager"]["name"] or other["id"] == alert["id"]:
                continue
            when = event_time(other)
            if when is None or not stamp - timedelta(minutes=30) <= when <= stamp:
                continue
            item = evidence_fields(other)
            if item.get("/agent/id") != agent:
                continue
            same_process = (isinstance(guid, str) and bool(guid.strip())
                            and str(item.get(guid_path, "")).casefold() == guid.casefold())
            reason = "same_process_guid" if same_process else "same_host_time_window"
            matches.append((same_process, when, other["id"], reason, other))
    matches.sort(key=lambda m: m[:3], reverse=True)
    selected = [{"match": reason, "alert": other} for _, _, _, reason, other in matches[:3]]
    return {"related": selected, "lookup": {
        "source": "local_sqlite", "lookback_minutes": 30, "candidate_count": len(matches),
        "status": "searched" if stamp is not None and isinstance(agent, str) and agent.strip()
                  else "missing_host_or_time",
        "selected": [{"alert_id": row["alert"]["id"], "match": row["match"]} for row in selected]}}


def summarize(state):
    fields = evidence_fields(state["alert"])
    if state.get("related"):
        fields = evidence_fields({"primary": state["alert"], "related": state["related"]})
    model = os.environ.get("SOC_OLLAMA_MODEL", "qwen3.5:9b")
    report = generate(fields, state["priority"], model)
    return {"model": model, "report": report}


def build_graph():
    graph = StateGraph(State)
    graph.add_node("triage", triage)
    graph.add_node("lookup", lookup)
    graph.add_node("summarize", summarize)
    graph.add_node("archive", lambda _: {"status": "archived"})
    graph.add_node("review", lambda _: {"status": "awaiting_human_review"})
    graph.add_node("complete", lambda _: {"status": "completed"})
    graph.add_edge(START, "triage")
    graph.add_conditional_edges("triage", route, {"archive": "archive", "quick_summary": "summarize",
                                                  "investigate": "lookup", "human_review": "lookup"})
    graph.add_edge("lookup", "summarize")
    graph.add_conditional_edges("summarize", route, {"quick_summary": "complete",
                                                     "investigate": "complete", "human_review": "review"})
    for node in ("archive", "review", "complete"):
        graph.add_edge(node, END)
    return graph.compile()


GRAPH = build_graph()


def investigate(manager, alert_id):
    snapshot = list_alerts()
    alert = next((a for a in snapshot if a["id"] == alert_id and a["manager"]["name"] == manager), None)
    if alert is None:
        raise LookupError("Stored alert not found")
    with tracing_context(enabled=False):
        state = GRAPH.invoke({"alert": alert, "snapshot": snapshot})
    return {key: state[key] for key in ("priority", "status", "lookup", "model", "report") if key in state}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manager")
    parser.add_argument("alert_id")
    args = parser.parse_args()
    try:
        print(json.dumps(investigate(args.manager, args.alert_id), indent=2))
    except (LookupError, AnalystError) as exc:
        parser.exit(1, f"{exc}\n")
