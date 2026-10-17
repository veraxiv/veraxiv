"""Owned loopback SDK protocol checks; no native SQL execution/authority claim."""
import copy
import json
from pathlib import Path
import unittest

from test_application_secret_normalization import server
from veraxiv.client import Client, ClientError, ProtocolError


def fixture():
    return json.loads((Path(__file__).parent / "fixtures/postgres-normalization.json").read_text())


class PostgresNormalizationTests(unittest.TestCase):
    def test_exact_http_input_survives_credential_mutation(self):
        sample = fixture()
        value = copy.deepcopy(sample["request"])
        def credential():
            value["native_request"]["sql"] = "DELETE FROM app.sessions WHERE id=99"
            value["delegation_chain"].clear()
            value["native_request"]["password"] = "must-not-send"
            return "test-secret"
        with server(sample["response"]) as (endpoint, calls):
            result = Client(endpoint, credential).actions.normalize_postgres(value)
            self.assertEqual(result, sample["response"]["proposal"])
            self.assertEqual(calls, [("/v1/actions/normalize/postgres-destructive-sql", "Bearer test-secret", sample["request"])])

    def test_malformed_size_unicode_and_authority_input_before_credentials(self):
        original = fixture()["request"]
        variants = [{}, {**original, "tenant_id": "forged"},
                    {**original, "native_request": {"sql": "x", "password": "forbidden"}},
                    {**original, "native_request": {"sql": "界" * 6000}},
                    {**original, "native_request": {"sql": "\ud800"}},
                    {**original, "native_request": {"sql": ""}},
                    {**original, "delegation_chain": [{"id": "grant", "digest": ["sha256:" + "a" * 64]}]}]
        credentials = []
        client = Client("http://127.0.0.1:1", lambda: credentials.append(True) or "test-secret")
        for value in variants:
            with self.subTest(value_type=type(value).__name__), self.assertRaises(ProtocolError):
                client.actions.normalize_postgres(value)
        self.assertEqual(credentials, [])

    def test_every_submitted_response_binding_refuses_substitution(self):
        for field in ("request_digest", "idempotency_key", "delegation_chain", "task_refs", "artifact_refs", "context_refs"):
            with self.subTest(field=field):
                sample = fixture()
                proposal = sample["response"]["proposal"]
                if field == "request_digest":
                    proposal["parameters"][field] = "sha256:" + "b" * 64
                elif field == "idempotency_key":
                    proposal[field] = "changed-key"
                else:
                    proposal[field] = [{"id": "changed-ref", "digest": "sha256:" + "a" * 64}]
                with server(sample["response"]) as (endpoint, calls):
                    with self.assertRaises(ProtocolError):
                        Client(endpoint, lambda: "test-secret").actions.normalize_postgres(sample["request"])
                    self.assertEqual(len(calls), 1)

    def test_malformed_duplicate_and_authority_response_refuses(self):
        sample = fixture()
        responses = [b"not-json", b'{"schema_version":"1.0","proposal":{},"proposal":{}}',
                     {**sample["response"], "authority": "ALLOW"}]
        for response in responses:
            with server(response) as (endpoint, calls):
                with self.assertRaises(ProtocolError):
                    Client(endpoint, lambda: "test-secret").actions.normalize_postgres(sample["request"])
                self.assertEqual(len(calls), 1)

    def test_post_failure_is_not_retried(self):
        sample = fixture()
        with server({"error": "unavailable"}, status=503) as (endpoint, calls):
            with self.assertRaises(ClientError):
                Client(endpoint, lambda: "test-secret", max_read_attempts=3).actions.normalize_postgres(sample["request"])
            self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
