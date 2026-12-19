"""Collect Wazuh alerts in restartable batches. Each completed pass covers all retained indices."""

import argparse
from contextlib import closing
from getpass import getpass
from http.client import HTTPException
import json
import os
import sqlite3

from database import connect, insert_alert
from wazuh_importer import IndexerConnection, add_connection_options, search


# manager.name and id form the existing SQLite alert identity. The index
# disambiguates copies of the same alert in different daily indices.
SORT_FIELDS = ("timestamp", "manager.name", "id", "_index")


def checkpoint(db, source):
    row = db.execute("SELECT cursor FROM collector_state WHERE source = ?", (source,)).fetchone()
    return json.loads(row[0]) if row else None


def collect(db, source, fetch, batch_size):
    db.execute("CREATE TABLE IF NOT EXISTS collector_state (source TEXT PRIMARY KEY, cursor TEXT NOT NULL)")
    cursor = checkpoint(db, source)
    imported = 0
    while True:
        query = {"size": batch_size, "sort": [{field: "asc"} for field in SORT_FIELDS]}
        if cursor is not None:
            query["search_after"] = cursor
        hits = fetch(query)
        with db:
            db.execute("BEGIN IMMEDIATE")
            if checkpoint(db, source) != cursor:
                raise ValueError("Another collector updated this checkpoint. Rerun to resume.")
            if not hits:
                # A fresh pass also picks up late-indexed alerts with older timestamps.
                db.execute("DELETE FROM collector_state WHERE source = ?", (source,))
                return imported
            last = hits[-1]["sort"]
            if not isinstance(last, list) or len(last) != len(SORT_FIELDS) or last == cursor:
                raise ValueError("Invalid pagination cursor from indexer")
            for hit in hits:
                imported += insert_alert(db, hit["_source"])
            db.execute("INSERT OR REPLACE INTO collector_state (source, cursor) VALUES (?, ?)",
                       (source, json.dumps(last)))
        cursor = last


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_connection_options(parser)
    parser.add_argument("--batch-size", type=int, default=250)
    args = parser.parse_args()
    if not 1 <= args.batch_size <= 10000:
        parser.error("--batch-size must be between 1 and 10000")
    try:
        password = os.environ.get("WAZUH_INDEXER_PASSWORD") or getpass(f"Password for {args.user}: ")
        with closing(IndexerConnection(args.peer, args.port, args.tls_name, args.ca_file)) as conn, closing(connect()) as db:
            def fetch(query):
                return search(conn, args.user, password, query)

            count = collect(db, f"{args.peer}:{args.port}/{args.user}", fetch, args.batch_size)
        print(f"Collection complete. Imported {count} new alerts this run.")
    except (HTTPException, OSError, sqlite3.Error, ValueError, KeyError, TypeError, EOFError) as exc:
        parser.exit(1, f"Collection failed: {exc}\n")


if __name__ == "__main__":
    main()
