import json
import sqlite3
from contextlib import closing
from pathlib import Path

DB = Path(__file__).with_name("alerts.sqlite3")


def connect():
    conn = sqlite3.connect(DB)
    conn.execute("""CREATE TABLE IF NOT EXISTS alerts (
        manager TEXT NOT NULL, alert_id TEXT NOT NULL, payload TEXT NOT NULL,
        PRIMARY KEY (manager, alert_id)
    )""")
    return conn


def insert_alert(conn, alert):
    manager = alert["manager"]["name"]
    alert_id = alert["id"]
    if not all(isinstance(v, str) and v.strip() for v in (manager, alert_id)):
        raise ValueError("Expected nonempty manager.name and id")
    result = conn.execute(
        """INSERT INTO alerts VALUES (?, ?, ?)
           ON CONFLICT(manager, alert_id) DO NOTHING""",
        (manager, alert_id, json.dumps(alert)),
    )
    return result.rowcount == 1


def import_alert(alert):
    with closing(connect()) as conn, conn:
        return insert_alert(conn, alert)


def list_alerts():
    with closing(connect()) as conn:
        rows = conn.execute("SELECT payload FROM alerts ORDER BY rowid DESC")
        return [json.loads(row[0]) for row in rows]
