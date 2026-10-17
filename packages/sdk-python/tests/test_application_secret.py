"""Owned HTTP byte transport; not native identity/source qualification."""
import json
import os
from pathlib import Path
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
if os.environ.get("VERAXIV_SDK_TEST_INSTALLED") != "1":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from veraxiv.client import Client, ClientError

class ApplicationSecretTests(unittest.TestCase):
    def setUp(self):
        self.requests = []
        self.credentials = 0
        self.value = bytes([0, 255, 13, 10, 7])
        self.mode = "valid"
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                owner.requests.append((self.command, self.path, self.headers.get("Authorization"), self.headers.get("Accept"), json.loads(body)))
                if owner.mode in ("refused", "redirect"):
                    self.send_response(503 if owner.mode == "refused" else 302)
                    self.send_header("Location", owner.endpoint + "/must-not-follow")
                    self.end_headers()
                    self.wfile.write(b"SYNTHETIC_PRIVATE_ERROR_BODY")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json" if owner.mode == "json" else "application/octet-stream")
                self.send_header("Cache-Control", "public" if owner.mode == "public" else "no-store")
                length = "16385" if owner.mode == "oversized" else "10" if owner.mode == "slow" else "0" if owner.mode == "empty" else str(len(owner.value))
                self.send_header("Content-Length", length)
                self.end_headers()
                try:
                    if owner.mode == "slow":
                        for _ in range(10):
                            self.wfile.write(b"x")
                            self.wfile.flush()
                            time.sleep(.06)
                    elif owner.mode == "truncated": self.wfile.write(owner.value[:2])
                    elif owner.mode != "empty": self.wfile.write(owner.value)
                except (BrokenPipeError, ConnectionResetError): pass
            def do_GET(self):
                owner.requests.append(("GET", self.path))
                self.send_response(500)
                self.end_headers()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.endpoint = "http://127.0.0.1:" + str(self.server.server_port)
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        def credential():
            self.credentials += 1
            return "original-workload-proof"
        self.client = Client(endpoint=self.endpoint, credential=credential, max_read_attempts=4)
    def test_exact_original_request_returns_mutable_binary_value_once(self):
        value = self.client.actions.read_secret("read-a", "execute-a")
        self.assertIsInstance(value, bytearray)
        self.assertEqual(bytes(value), self.value)
        self.assertEqual(self.requests, [("POST", "/v1/actions/read-a/read-secret", "Bearer original-workload-proof", "application/octet-stream", {"schema_version": "1.0", "idempotency_key": "execute-a"})])
        self.assertEqual(self.credentials, 1)
        value[:] = b"\0" * len(value)
        self.assertEqual(value, bytearray(5))
    def test_refusal_and_redirect_never_read_error_body_or_retry(self):
        for mode in ("refused", "redirect"):
            self.mode = mode
            before = len(self.requests)
            with self.assertRaises(ClientError) as result:
                self.client.actions.read_secret("read-a", "execute-a")
            self.assertEqual(result.exception.code, "SECRET_READ_REFUSED")
            self.assertFalse(result.exception.retryable)
            self.assertNotIn("SYNTHETIC", str(result.exception))
            self.assertEqual(len(self.requests), before + 1)
    def test_invalid_or_incomplete_framing_cannot_return_value(self):
        for mode in ("json", "public", "oversized", "empty", "truncated"):
            self.mode = mode
            with self.assertRaises(ClientError) as result:
                self.client.actions.read_secret("read-a", "execute-a")
            self.assertEqual(result.exception.code, "SECRET_RESPONSE_INVALID", mode)
    def test_trickled_response_cannot_restart_total_deadline(self):
        self.mode = "slow"
        self.client.timeout = .15
        started = time.monotonic()
        with self.assertRaises(ClientError) as result:
            self.client.actions.read_secret("read-a", "execute-a")
        self.assertEqual(result.exception.code, "TRANSPORT_ERROR")
        self.assertLess(time.monotonic() - started, .5)
        self.assertEqual(self.credentials, 1)
        self.assertEqual(len(self.requests), 1)
    def test_invalid_ids_and_pre_cancel_do_not_acquire_credentials(self):
        for action, key in (("../other", "execute-a"), ("read-a", ""), ("read-a?tenant=b", "execute-a")):
            with self.assertRaises(ValueError): self.client.actions.read_secret(action, key)
        stopped = threading.Event()
        stopped.set()
        with self.assertRaises(ClientError): self.client.actions.read_secret("read-a", "execute-a", cancel=stopped)
        self.assertEqual(self.credentials, 0)
        self.assertEqual(self.requests, [])
if __name__ == "__main__": unittest.main()
