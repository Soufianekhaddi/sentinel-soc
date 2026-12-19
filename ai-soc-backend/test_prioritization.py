import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import database
from main import alert_priorities, alerts
from prioritization import prioritize


def event(identifier, minute=10, level=7, agent="a", manager="m"):
    return {"id": str(identifier), "manager": {"name": manager}, "agent": {"id": agent},
            "rule": {"level": level}, "timestamp": f"2026-12-13T12:{minute:02}:00Z"}


class BaselineTests(unittest.TestCase):
    def test_route_boundaries(self):
        for level, route in [(0,"archive"),(3,"archive"),("4","quick_summary"),(8,"quick_summary"),
                             (9,"investigate"),(12,"investigate"),(13,"human_review"),(16,"human_review")]:
            with self.subTest(level=level):
                self.assertEqual(prioritize([event(1, level=level)])[0]["route"], route)

    def test_history_isolated_and_causal(self):
        rows = [event(0, 0), event(1, 1), event(2, 2), event(3, 10), event(4, 10, level=16),
                event(5, 10, agent="b"), event(6, 10, manager="other"), event(7, 22)]
        results = prioritize(rows)
        self.assertEqual(results, prioritize(reversed(rows)))
        by_id = {r["alert_id"]: r for r in results}
        self.assertEqual(by_id["3"]["features"]["prior_host_alerts_10m"], 3)
        self.assertEqual((by_id["3"]["score"], by_id["3"]["route"]), (9,"investigate"))
        self.assertEqual(by_id["4"]["score"],16)
        for key in ("5","6","7"):
            self.assertEqual(by_id[key]["features"]["prior_host_alerts_10m"],0)

    def test_missing_fields(self):
        for invalid in (None, True, -1, 17, "unknown", 5.5):
            row = event(1, level=invalid)
            del row["timestamp"]
            decision = prioritize([row])[0]
            self.assertEqual((decision["score"], decision["route"]),(None,"human_review"))
            self.assertIsNone(decision["features"]["prior_host_alerts_10m"])
        row = event(2, agent=None)
        row["@timestamp"] = row.pop("timestamp")
        decision = prioritize([row])[0]
        self.assertIsNotNone(decision["timestamp"])
        self.assertIsNone(decision["features"]["prior_host_alerts_10m"])

    def test_saved_sample_via_backend(self):
        sample = json.loads(Path(__file__).with_name("sample_alert.json").read_text())
        with TemporaryDirectory() as folder, patch.object(database, "DB", Path(folder)/"test.sqlite3"):
            database.import_alert(sample)
            database.import_alert(sample)
            decision, = alert_priorities()
            self.assertEqual((decision["score"], decision["route"]), (15,"human_review"))
            self.assertEqual(alerts(), [sample])
