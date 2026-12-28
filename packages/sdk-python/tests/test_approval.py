"""Owned HTTP approval transport cases; not native MFA qualification."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import threading
import unittest

if os.environ.get("VERAXIV_SDK_TEST_INSTALLED") != "1":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from veraxiv.client import Client, ClientError, ActionHandle
STATE = json.loads((Path(__file__).parent / "fixtures/action-state-proposed.json").read_text())

class ApprovalTests(unittest.TestCase):
    def setUp(self):
        owner = self
        self.requests = []
        self.workload_reads = 0
        self.status = 200
        self.extra_headers = {}
        self.payload = {"schema_version": "1.0", "operation_id": "approval-1", "action_id": "action-1", "state": dict(STATE)}
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                owner.requests.append((self.command, self.path, self.headers.get("Authorization"), json.loads(raw)))
                self.respond(owner.status, owner.payload)
            def do_GET(self):
                owner.requests.append((self.command, self.path, self.headers.get("Authorization"), None))
                self.respond(200, STATE)
            def respond(self, status, value):
                raw = value if isinstance(value, bytes) else json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                for key, value in owner.extra_headers.items(): self.send_header(key, value)
                self.end_headers()
                self.wfile.write(raw)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        def workload():
            self.workload_reads += 1
            return "workload-original"
        self.client = Client(f"http://127.0.0.1:{self.server.server_port}", workload, sleep=lambda _: None)

    def test_original_human_bearer_exact_body_both_dispositions_and_following_workload(self):
        handle = ActionHandle(self.client, "action-1")
        for disposition in ("APPROVED", "DENIED"):
            result = handle.approve(disposition, "approval-idem", "human-original.proof")
            self.assertEqual(result["action_id"], "action-1")
            self.assertEqual(self.requests[-1], ("POST", "/v1/actions/action-1/approvals", "Bearer human-original.proof", {"schema_version": "1.0", "disposition": disposition, "idempotency_key": "approval-idem"}))
        self.assertEqual(self.workload_reads, 0)
        self.client.actions.get("action-1")
        self.assertEqual(self.requests[-1][2], "Bearer workload-original")
        self.assertEqual(self.workload_reads, 1)

    def test_invalid_inputs_and_precancel_before_network(self):
        for action, disposition, key, token in [("bad/id", "APPROVED", "key", "proof"), ("action-1", "ALLOW", "key", "proof"), ("action-1", "DENIED", "bad key", "proof"), *[("action-1", "DENIED", "key", token) for token in ("", "a\r\nb", "日本語", "x" * 16385, None)]]:
            with self.assertRaises((ClientError, ValueError)):
                self.client.actions.approve(action, disposition, key, token)
        cancel = threading.Event(); cancel.set()
        with self.assertRaises(ClientError):
            self.client.actions.approve("action-1", "DENIED", "key", "proof", cancel=cancel)
        self.assertEqual(self.requests, [])
        self.assertEqual(self.workload_reads, 0)

    def test_outer_or_nested_foreign_action_refuses(self):
        for nested in (False, True):
            self.payload = {"schema_version": "1.0", "operation_id": "approval-1", "action_id": "action-1", "state": dict(STATE)}
            if nested: self.payload["state"]["action_id"] = "other-action"
            else: self.payload["action_id"] = "other-action"
            with self.assertRaises(ClientError) as failure:
                self.client.actions.approve("action-1", "APPROVED", "key", "proof")
            self.assertEqual(failure.exception.code, "RESPONSE_BINDING_INVALID")

    def test_invalid_or_authority_injected_response_refuses(self):
        for payload in (b"not-json", {**self.payload, "allow": True}):
            self.payload = payload
            with self.assertRaises(ClientError) as failure:
                self.client.actions.approve("action-1", "APPROVED", "key", "proof")
            self.assertEqual(failure.exception.code, "RESPONSE_SCHEMA_INVALID")

    def test_provider_failure_never_retries_or_falls_back_and_redacts_proof(self):
        self.status = 503
        self.payload = {"error": {"code": "UNAVAILABLE", "message": "reject human-private.proof", "request_id": "request-1", "retryable": True}}
        with self.assertRaises(ClientError) as failure:
            self.client.actions.approve("action-1", "DENIED", "key", "human-private.proof")
        self.assertEqual(failure.exception.code, "UNAVAILABLE")
        self.assertNotIn("human-private.proof", str(failure.exception))
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.workload_reads, 0)

    def test_redirect_refuses_instead_of_forwarding_human_proof(self):
        self.status = 307
        self.extra_headers = {"Location": f"http://127.0.0.1:{self.server.server_port}/redirect-target"}
        with self.assertRaises(ClientError):
            self.client.actions.approve("action-1", "APPROVED", "key", "proof")
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.workload_reads, 0)
