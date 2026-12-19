"""Offline restart regression test using the project sample and a temporary SQLite DB."""

from contextlib import closing
import json
import multiprocessing
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import database
from wazuh_collector import SORT_FIELDS, checkpoint, collect


def sample_hits():
    sample = json.loads(Path(__file__).with_name("sample_alert.json").read_text(encoding="utf-8-sig"))
    hits = []
    for number in range(1, 8):
        alert = dict(sample, id=str(number))
        key = [sample["timestamp"], sample["manager"]["name"], alert["id"], "wazuh-alerts-test"]
        hits.append({"_source": alert, "sort": key})
    return hits


def page(hits, query):
    assert query["sort"] == [{field: "asc"} for field in SORT_FIELDS]
    after = query.get("search_after", [])
    return sorted((hit for hit in hits if hit["sort"] > after),
                  key=lambda hit: hit["sort"])[:query["size"]]


def interrupted_run(db_path):
    database.DB = db_path
    hits = sample_hits()
    with closing(database.connect()) as db:
        # Stop after alert 3 was written, before the second page can commit.
        db.create_function("stop_process", 0, lambda: os._exit(17))
        db.execute("""CREATE TEMP TRIGGER stop_mid_batch AFTER INSERT ON alerts
                      WHEN NEW.alert_id = '3' BEGIN SELECT stop_process(); END""")
        collect(db, "offline", lambda query: page(hits, query), 2)


class CollectorTests(unittest.TestCase):
    def test_restart_and_replay(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.sqlite3"
            hits = sample_hits()
            with patch.object(database, "DB", path):
                # Model a DB already populated by the single-alert importer.
                database.import_alert(hits[0]["_source"])
                child = multiprocessing.get_context("spawn").Process(target=interrupted_run, args=(path,))
                child.start()
                child.join(10)
                self.assertEqual(child.exitcode, 17)
                self.assertEqual(len(database.list_alerts()), 2)
                with closing(database.connect()) as db:
                    self.assertEqual(checkpoint(db, "offline"), hits[1]["sort"])
                    seen = []
                    def fetch(query):
                        seen.append(query.get("search_after"))
                        return page(hits, query)

                    self.assertEqual(collect(db, "offline", fetch, 2), 5)
                    self.assertEqual(seen[0], hits[1]["sort"])
                    self.assertEqual(collect(db, "offline", fetch, 3), 0)
                    late = dict(hits[0]["_source"], id="0")
                    key = list(hits[0]["sort"])
                    key[2] = "0"
                    hits.append({"_source": late, "sort": key})
                    self.assertEqual(collect(db, "offline", fetch, 2), 1)
                    self.assertCountEqual(database.list_alerts(), [hit["_source"] for hit in hits])
                    self.assertIsNone(checkpoint(db, "offline"))


if __name__ == "__main__":
    unittest.main()
