"""Owned loopback HTTP protocol cases, not native authority/provider evidence."""
import copy
import json
import os
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import threading
import unittest

if os.environ.get("VERAXIV_SDK_TEST_INSTALLED") != "1":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from veraxiv.client import Client, ClientError, ProtocolError


def fixture():
    return json.loads((Path(__file__).parent / "fixtures/application-secret-normalization.json").read_text())


@contextmanager
def server(response, status=200):
    calls = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            calls.append((self.path, self.headers.get("Authorization"), json.loads(body)))
            raw = response if isinstance(response, bytes) else json.dumps(response).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
    service = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=service.serve_forever)
    worker.start()
    try:
        yield f"http://127.0.0.1:{service.server_port}", calls
    finally:
        service.shutdown()
        service.server_close()
        worker.join(timeout=5)
        if worker.is_alive():
            raise AssertionError("owned HTTP worker did not stop")


class ApplicationSecretNormalizationTests(unittest.TestCase):
    def test_exact_original_workload_request_and_proposal(self):
        sample = fixture()
        with server(sample["response"]) as (endpoint, calls):
            result = Client(endpoint, lambda: "test-secret").actions.normalize_application_secret(sample["request"])
            self.assertEqual(result, sample["response"]["proposal"])
            self.assertEqual(calls, [("/v1/actions/normalize/native-application-secret-read", "Bearer test-secret", sample["request"])])

    def test_malformed_bounded_input_before_credentials(self):
        calls = []
        client = Client("http://127.0.0.1:1", lambda: calls.append(True) or "test-secret")
        for changes in [{}, {**fixture()["request"], "token": "forbidden"}, {**fixture()["request"], "idempotency_key": "a" * 32769}]:
            with self.assertRaises(ProtocolError):
                client.actions.normalize_application_secret(changes)
        self.assertEqual(calls, [])

    def test_image_and_each_immutable_reference_substitution_refuse(self):
        for field in ("purpose", "idempotency_key", "delegation_chain", "task_refs", "artifact_refs", "context_refs"):
            with self.subTest(field=field):
                sample = fixture()
                proposal = sample["response"]["proposal"]
                if field == "purpose":
                    proposal["parameters"][field] = "sha256:" + "c" * 64
                elif field == "idempotency_key":
                    proposal[field] = "other-proposal"
                else:
                    proposal[field] = [{"id": "other-ref", "digest": "sha256:" + "c" * 64}]
                with server(sample["response"]) as (endpoint, _):
                    with self.assertRaises(ProtocolError) as failure:
                        Client(endpoint, lambda: "test-secret").actions.normalize_application_secret(sample["request"])
                    self.assertEqual(failure.exception.code, "NORMALIZATION_BINDING_MISMATCH")

    def test_credential_callback_cannot_mutate_captured_input(self):
        sample = fixture()
        expected = copy.deepcopy(sample["request"])
        def credential():
            sample["request"].clear()
            return "test-secret"
        with server(sample["response"]) as (endpoint, calls):
            result = Client(endpoint, credential).actions.normalize_application_secret(sample["request"])
            self.assertEqual(calls[0][2], expected)
            self.assertEqual(result, sample["response"]["proposal"])

    def test_duplicate_response_wrapper_refuses(self):
        with server(b'{"schema_version":"1.0","schema_version":"1.0","proposal":{}}') as (endpoint, calls):
            with self.assertRaises(ProtocolError):
                Client(endpoint, lambda: "test-secret").actions.normalize_application_secret(fixture()["request"])
            self.assertEqual(len(calls), 1)

    def test_provider_outage_never_retries_normalization_post(self):
        error = {"error": {"code": "UNAVAILABLE", "message": "temporary", "request_id": "request-1", "retryable": True}}
        with server(error, 503) as (endpoint, calls):
            with self.assertRaises(ClientError):
                Client(endpoint, lambda: "test-secret", max_read_attempts=4).actions.normalize_application_secret(fixture()["request"])
            self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
