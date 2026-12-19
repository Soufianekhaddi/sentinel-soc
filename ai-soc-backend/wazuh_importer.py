"""Import the latest Wazuh Indexer alert into the local SOC database."""

import argparse
import base64
from contextlib import closing
from getpass import getpass
from http.client import HTTPSConnection, HTTPException
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl

from database import import_alert


class IndexerConnection(HTTPSConnection):
    """Connect over Tailscale and verify the address on the indexer certificate."""

    def __init__(self, peer, port, tls_name, ca_file):
        super().__init__(tls_name, port, timeout=10,
                         context=ssl.create_default_context(cafile=ca_file))
        self.peer = peer

    def connect(self):
        with socket.create_connection((self.peer, self.port), self.timeout) as raw:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def search(connection, user, password, query=None):
    token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
    headers = {"Authorization": f"Basic {token}", "Accept": "application/json"}
    path = "/wazuh-alerts-*/_search"
    if query is None:
        connection.request("GET", path + "?size=1&sort=timestamp:desc", headers=headers)
    else:
        headers["Content-Type"] = "application/json"
        connection.request("POST", path, body=json.dumps(query), headers=headers)
    with connection.getresponse() as response:
        if response.status != 200:
            raise ValueError(f"Indexer returned HTTP {response.status} {response.reason}")
        result = json.load(response)

    if result["timed_out"] or result["_shards"]["failed"]:
        raise ValueError("Indexer returned incomplete search results")
    hits = result["hits"]["hits"]
    if not isinstance(hits, list):
        raise ValueError("Expected a list of indexer hits")
    return hits


def fetch_latest(connection, user, password):
    hits = search(connection, user, password)
    if not hits:
        return None
    alert = hits[0]["_source"]
    if not isinstance(alert, dict):
        raise ValueError("Expected an alert object in _source")
    return alert


def add_connection_options(parser):
    parser.add_argument("--peer", default="100.118.251.125", help="Indexer TCP address")
    parser.add_argument("--port", type=int, default=9200)
    parser.add_argument("--tls-name", default="127.0.0.1", help="Identity on the TLS certificate")
    parser.add_argument("--ca-file", type=Path, default=Path(__file__).resolve().parent.parent / "root-ca.pem")
    parser.add_argument("--user", default="pfa_reader")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_connection_options(parser)
    args = parser.parse_args()
    try:
        password = os.environ.get("WAZUH_INDEXER_PASSWORD") or getpass(f"Password for {args.user}: ")
        with closing(IndexerConnection(args.peer, args.port, args.tls_name, args.ca_file)) as conn:
            alert = fetch_latest(conn, args.user, password)
        if alert is None:
            print("No alerts found")
            return
        inserted = import_alert(alert)
    except (OSError, HTTPException, ValueError, KeyError, TypeError, EOFError, sqlite3.Error) as exc:
        parser.exit(1, f"Import failed: {exc}\n")
    print("Imported" if inserted else "Already imported")


if __name__ == "__main__":
    main()
