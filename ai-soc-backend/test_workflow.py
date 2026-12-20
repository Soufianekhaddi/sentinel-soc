import copy
from datetime import timedelta
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

import main
from main import app
from prioritization import event_time


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.alert = json.loads(Path(__file__).with_name("sample_alert.json").read_text())
        self.rows = [self.alert]
        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        store = patch("workflow.list_alerts", return_value=self.rows)
        analyst = patch("workflow.generate", return_value={"summary": "offline fixture"})
        session = patch.object(main, "require_session", return_value="test")
        csrf = patch.object(main, "ensure_csrf", return_value=None)
        self.generate = analyst.start()
        store.start()
        session.start()
        csrf.start()
        self.addCleanup(store.stop)
        self.addCleanup(analyst.stop)
        self.addCleanup(session.stop)
        self.addCleanup(csrf.stop)
        self.url = f"/api/alerts/{self.alert['manager']['name']}/{self.alert['id']}/investigation"

    def test_routes(self):
        for level, route, status, lookup, calls in [
            (2, "archive", "archived", False, 0),
            (6, "quick_summary", "completed", False, 1),
            (10, "investigate", "completed", True, 1),
            (15, "human_review", "awaiting_human_review", True, 1),
        ]:
            with self.subTest(route=route):
                self.generate.reset_mock()
                self.alert["rule"]["level"] = level
                response = self.client.post(self.url)
                self.assertEqual(response.status_code, 200, response.text)
                result = response.json()
                self.assertEqual((result["priority"]["route"], result["status"]), (route, status))
                self.assertEqual("lookup" in result, lookup)
                self.assertEqual(self.generate.call_count, calls)
                if lookup:
                    self.assertEqual(result["lookup"]["candidate_count"], 0)

    def test_related_event_scope_and_provenance(self):
        for ident, minutes in [("process", -10), ("host", -2), ("old", -31), ("future", 1),
                               ("other-host", -1), ("other-manager", -1)]:
            row = copy.deepcopy(self.alert)
            row["id"] = ident
            row["timestamp"] = (event_time(self.alert) + timedelta(minutes=minutes)).isoformat()
            if ident == "process":
                row["data"]["win"]["system"]["eventID"] = "1"
            if ident == "host":
                row["data"]["win"]["eventdata"]["processGuid"] = "different"
            if ident == "other-host":
                row["agent"]["id"] = "different"
            if ident == "other-manager":
                row["manager"]["name"] = "different"
            self.rows.append(row)
        result = self.client.post(self.url).json()
        self.assertEqual(result["lookup"]["selected"], [
            {"alert_id": "process", "match": "same_process_guid"},
            {"alert_id": "host", "match": "same_host_time_window"}])
        fields = self.generate.call_args.args[0]
        self.assertEqual(fields["/related/0/alert/data/win/system/eventID"], "1")
        self.assertEqual(fields["/primary/data/win/system/eventID"], "11")

    def test_unknown_alert(self):
        self.assertEqual(self.client.post("/api/alerts/missing/unknown/investigation").status_code, 404)
        self.generate.assert_not_called()
