"""Owned localhost protocol fixtures; events are not independently verified evidence."""
import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

if os.environ.get("VERAXIV_SDK_TEST_INSTALLED") != "1":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from veraxiv.client import Client, ProtocolError, WaitAborted


def event(identifier, **changes):
    return {"schema_version": "1.0", "tenant_id": "tenant-a", "event_id": identifier,
            "action_id": "action-1", "action_version": 1, "event_type": "action.proposed",
            "occurred_at": "2026-10-15T00:00:00.000Z", "refs": [], **changes}


def page(events, cursor=None):
    return {"schema_version": "1.0", "events": events, **({"next_cursor": cursor} if cursor else {})}


class EventTraversalTests(unittest.TestCase):
    def fixture(self, pages):
        state = {"calls": 0, "credentials": 0, "requests": []}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                state["requests"].append((self.path, self.headers.get("Authorization")))
                raw = json.dumps(pages[min(state["calls"], len(pages) - 1)]).encode()
                state["calls"] += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01))
        thread.start()
        def cleanup():
            server.shutdown()
            server.server_close()
            thread.join()
        self.addCleanup(cleanup)
        def credential():
            state["credentials"] += 1
            return f'fresh-{state["credentials"]}'
        return Client(f"http://127.0.0.1:{server.server_port}", credential), state

    def test_follows_cursor_with_fresh_credentials(self):
        client, state = self.fixture([page([event("e1")], "cursor-2"), page([event("e2")])])
        observed = list(client.actions.iter_events("action-1", limit=1, max_pages=2))
        self.assertEqual([item["event_id"] for item in observed], ["e1", "e2"])
        self.assertEqual(state["calls"], 2)
        self.assertEqual(state["credentials"], 2)
        self.assertEqual(parse_qs(urlsplit(state["requests"][1][0]).query)["cursor"], ["cursor-2"])
        self.assertEqual(state["requests"][1][1], "Bearer fresh-2")

    def test_invalid_bounds_and_initial_cancellation_before_credentials(self):
        client, state = self.fixture([page([])])
        for options in ({"limit": 0}, {"limit": 101}, {"max_pages": 0}, {"max_pages": 101}, {"limit": True}, {"cursor": "private?selector"}):
            with self.assertRaises(ValueError):
                list(client.actions.iter_events("action-1", **options))
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(WaitAborted):
            list(client.actions.iter_events("action-1", cancel=cancel))
        self.assertEqual(state["credentials"], 0)
        self.assertEqual(state["calls"], 0)

    def test_bad_page_is_rejected_before_yield(self):
        for index, bad in enumerate((page([event("e1", action_id="foreign-action")]),
                    page([event("e1"), event("e2", tenant_id="foreign-tenant")]),
                    page([event("e1"), event("e1")]), page([], "cursor-2"),
                    page([event("e1"), event("e2")]))):
            client, state = self.fixture([bad])
            with self.assertRaises(ProtocolError) as failure:
                next(client.actions.iter_events("action-1", limit=1 if index == 4 else 2))
            self.assertEqual(failure.exception.code, "EVENT_PAGE_INVALID")
            self.assertEqual(state["calls"], 1)

    def test_cross_page_tenant_duplicate_and_cycle_refuse(self):
        for bad in (page([event("e2", tenant_id="foreign-tenant")]), page([event("e1")]),
                    page([event("e2")], "cursor-2")):
            client, state = self.fixture([page([event("e1")], "cursor-2"), bad])
            iterator = client.actions.iter_events("action-1")
            self.assertEqual(next(iterator)["event_id"], "e1")
            with self.assertRaises(ProtocolError) as failure:
                next(iterator)
            self.assertEqual(failure.exception.code, "EVENT_PAGE_INVALID")
            self.assertEqual(state["calls"], 2)

    def test_close_cancel_and_budget_do_not_prefetch_or_silently_truncate(self):
        client, state = self.fixture([page([event("e1")], "cursor-2")])
        iterator = client.actions.iter_events("action-1")
        self.assertEqual(next(iterator)["event_id"], "e1")
        iterator.close()
        self.assertEqual(state["calls"], 1)
        cancel = threading.Event()
        iterator = client.actions.iter_events("action-1", cancel=cancel)
        next(iterator)
        cancel.set()
        with self.assertRaises(WaitAborted):
            next(iterator)
        self.assertEqual(state["calls"], 2)
        with self.assertRaises(ProtocolError) as failure:
            list(client.actions.iter_events("action-1", max_pages=1))
        self.assertEqual(failure.exception.code, "EVENT_PAGE_LIMIT")
        self.assertEqual(state["calls"], 3)
