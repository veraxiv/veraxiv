import json
import hashlib
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
from pathlib import Path
import sys
import threading
import time
import unittest

if os.environ.get("VERAXIV_SDK_TEST_INSTALLED") != "1":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from veraxiv.client import ApiError, Client, ClientError, ProtocolError, WaitAborted

STATE = json.loads((Path(__file__).resolve().parent / "fixtures/action-state-proposed.json").read_text())
PROPOSAL = {
    "schema_version": "1.0", "action_type": "local.conformance", "delegation_chain": [{"id": "grant-1", "digest": "sha256:" + "a" * 64}],
    "task_refs": [], "artifact_refs": [], "context_refs": [], "idempotency_key": "propose-1",
    "normalizer_id": "local-conformance", "normalizer_version": "1.0",
    "resource": {"provider": "local", "type": "conformance", "id": "resource-1", "environment": "sandbox"},
    "parameters": {"content_digest": "sha256:" + "b" * 64},
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    calls = 0
    response_mode = None
    bodies = []

    def log_message(self, *_):
        pass

    def _respond(self, status, body, headers=None):
        raw = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        for key, value in (headers or {}).items(): self.send_header(key, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        type(self).calls += 1
        if type(self).response_mode == "approval":
            pending = {**STATE, "authorization": "REQUIRE_APPROVAL", "approval_status": "WAITING_APPROVAL"}
            approved = {**pending, "approval_status": "APPROVED"}
            self._respond(200, pending if type(self).calls == 1 else approved)
        elif type(self).response_mode == "retry" and type(self).calls == 1:
            self._respond(503, {"error": {"code": "UNAVAILABLE", "message": "retry", "request_id": "req-1", "retryable": True}}, {"Retry-After": "0.2"})
        elif self.path.startswith("/v1/actions/action-1/events"):
            from urllib.parse import parse_qs, urlsplit
            query = parse_qs(urlsplit(self.path).query)
            type(self).event_query = query
            self._respond(200, {"schema_version": "1.0", "events": [{"schema_version": "1.0", "tenant_id": "tenant-a", "event_id": "event:2", "action_id": "action-1", "action_version": 2, "event_type": "action.proposed", "occurred_at": "2026-10-08T00:00:00.000Z", "refs": []}], "next_cursor": "event:3"})
        elif type(self).response_mode == "unknown":
            self._respond(200, {**STATE, "allow": True})
        elif self.path.endswith("/decision"):
            self._respond(200, {"schema_version": "1.0", "status": "PENDING", "action_id": "action-1", "state": STATE})
        else:
            self._respond(200, STATE)

    def do_POST(self):
        type(self).calls += 1
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        type(self).bodies.append(json.loads(body))
        if type(self).response_mode == "ambiguous":
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            return
        if self.path.endswith('/task-reference'):
            submitted=json.loads(body)
            canonical=lambda value:json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
            digest='sha256:'+hashlib.sha256(canonical(submitted['document'])).hexdigest()
            action='other-action' if type(self).response_mode=='task-other-action' else 'action-1'
            evidence='task-ref-'+hashlib.sha256(canonical({'action_id':action,'task_id':submitted['task_id'],'digest':digest})).hexdigest()
            result={'content_digest':digest,'evidence_id':evidence,'trust_class':'agent_asserted'}
            if type(self).response_mode=='task-wrong-digest':result['content_digest']='sha256:'+'f'*64
            if type(self).response_mode=='task-trust':result['trust_class']='third_party_signed'
            if type(self).response_mode=='task-extra':result['allow']=True
            if type(self).response_mode=='task-duplicate':
                raw=json.dumps(result).replace('"trust_class": "agent_asserted"','"trust_class":"agent_asserted","trust_class":"agent_asserted"').encode()
                self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw);return
            self._respond(200,result);return
        self._respond(201, {"schema_version": "1.0", "action_id": "action-1", "operation_id": "op-1", "state": STATE})


class ClientTests(unittest.TestCase):
    def setUp(self):
        Handler.calls = 0
        Handler.bodies = []
        Handler.event_query = {}
        Handler.response_mode = None
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join)
        self.addCleanup(self.server.shutdown)
        self.client = Client(f"http://127.0.0.1:{self.server.server_port}", lambda: "test-secret", sleep=lambda _: None, jitter=lambda: 0)

    def test_get_action_strictly_validates_real_http_response(self):
        self.assertEqual(self.client.actions.get("action-1")["action_id"], "action-1")

    def test_task_reference_posts_exact_captured_document_and_bound_result(self):
        result=self.client.actions.register_task_reference('action-1','task-1',{'purpose':'日本語','checked':True})
        expected='sha256:'+hashlib.sha256('{"checked":true,"purpose":"日本語"}'.encode()).hexdigest()
        self.assertEqual(result['content_digest'],expected);self.assertEqual(result['trust_class'],'agent_asserted')
        self.assertEqual(Handler.bodies[0],{'schema_version':'1.0','task_id':'task-1','document':{'purpose':'日本語','checked':True}})

    def test_task_reference_invalid_or_unbounded_documents_fail_before_network(self):
        for document in [[],None,{'content':'x'*32769},{'number':float('nan')}]:
            with self.assertRaises(ProtocolError):self.client.actions.register_task_reference('action-1','task-1',document)
        self.assertEqual(Handler.calls,0)

    def test_task_reference_wrong_content_digest_is_not_accepted(self):
        Handler.response_mode='task-wrong-digest'
        with self.assertRaises(ProtocolError) as error:self.client.actions.register_task_reference('action-1','task-1',{'checked':True})
        self.assertEqual(error.exception.code,'RESPONSE_BINDING_INVALID')

    def test_task_reference_other_action_binding_is_not_accepted(self):
        Handler.response_mode='task-other-action'
        with self.assertRaises(ProtocolError) as error:self.client.actions.register_task_reference('action-1','task-1',{'checked':True})
        self.assertEqual(error.exception.code,'RESPONSE_BINDING_INVALID')

    def test_task_reference_cannot_upgrade_agent_assertion_trust(self):
        Handler.response_mode='task-trust'
        with self.assertRaises(ProtocolError):self.client.actions.register_task_reference('action-1','task-1',{'checked':True})

    def test_task_reference_extra_or_duplicate_response_fields_are_refused(self):
        for mode in ['task-extra','task-duplicate']:
            Handler.response_mode=mode
            with self.assertRaises(ProtocolError):self.client.actions.register_task_reference('action-1','task-1',{'checked':True})

    def test_task_reference_ambiguous_mutation_is_not_replayed(self):
        Handler.response_mode='ambiguous'
        with self.assertRaises(ClientError):self.client.actions.register_task_reference('action-1','task-1',{'checked':True})
        self.assertEqual(Handler.calls,1)

    def test_task_reference_captures_document_before_credential_callback(self):
        document={'checked':True}
        def credential():document['checked']=False;return 'test-secret'
        self.client.credential=credential
        self.client.actions.register_task_reference('action-1','task-1',document)
        self.assertEqual(Handler.bodies[0]['document'],{'checked':True});self.assertEqual(document,{'checked':False})

    def test_get_events_reads_strict_bounded_page(self):
        events = self.client.actions.get_events("action-1", cursor="event:2", limit=25)
        self.assertEqual(Handler.event_query, {"cursor": ["event:2"], "limit": ["25"]})
        self.assertEqual(events["events"][0]["event_id"], "event:2")
        self.assertEqual(events["next_cursor"], "event:3")

    def test_get_events_rejects_bad_cursor_and_limit_before_network(self):
        with self.assertRaises(ValueError):
            self.client.actions.get_events("action-1", cursor="bad cursor")
        with self.assertRaises(ValueError):
            self.client.actions.get_events("action-1", limit=101)
        self.assertEqual(Handler.calls, 0)

    def test_unknown_wire_fields_are_rejected(self):
        Handler.response_mode = "unknown"
        with self.assertRaisesRegex(ProtocolError, "response did not match"):
            self.client.actions.get("action-1")

    def test_invalid_proposal_fails_before_network(self):
        with self.assertRaisesRegex(ProtocolError, "request did not match"):
            self.client.actions.propose({"action_type": "arbitrary.shell"})
        self.assertEqual(Handler.calls, 0)

    def test_ambiguous_mutation_is_never_replayed(self):
        Handler.response_mode = "ambiguous"
        with self.assertRaises(Exception):
            self.client.actions.execute_managed("action-1", "execute-1")
        self.assertEqual(Handler.calls, 1)

    def test_get_retries_503_with_retry_after(self):
        Handler.response_mode = "retry"
        sleeps = []
        self.client.sleep = sleeps.append
        self.assertEqual(self.client.actions.get("action-1")["action_id"], "action-1")
        self.assertEqual(Handler.calls, 2)
        self.assertEqual(sleeps, [.2])

    def test_external_recording_forces_sdk_gated_assurance(self):
        self.client.actions.record_execution("action-1", idempotency_key="external-1", result="UNKNOWN", evidence_refs=[])
        self.assertEqual(Handler.bodies[0]["assurance"], "SDK_GATED")

    def test_wait_obeys_cancel_event_without_claiming_cancelled_action(self):
        cancelled = threading.Event()
        cancelled.set()
        with self.assertRaises(WaitAborted):
            self.client.wait_for_decision("action-1", deadline_ms=int(time.time() * 1000) + 1000, cancel=cancelled)
        self.assertEqual(Handler.calls, 0)

    def test_approval_polling_returns_disposition_without_authorizing_action(self):
        Handler.response_mode = "approval"
        self.client.sleep = lambda _: None
        result = self.client.actions.wait_for_approval("action-1", deadline_ms=int(time.time() * 1000) + 5000)
        self.assertEqual(Handler.calls, 2)
        self.assertEqual(result["approval_status"], "APPROVED")
        self.assertEqual(result["authorization"], "REQUIRE_APPROVAL")

    def test_typed_api_error_redacts_credential(self):
        original = Handler.do_GET
        def forbidden(handler):
            Handler.calls += 1
            handler._respond(403, {"error": {"code": "FORBIDDEN", "message": "test-secret leaked", "request_id": "req-forbidden", "retryable": False}})
        Handler.do_GET = forbidden
        try:
            with self.assertRaises(ApiError) as raised:
                self.client.actions.get("action-1")
        finally:
            Handler.do_GET = original
        self.assertNotIn("test-secret", str(raised.exception))
        self.assertEqual(raised.exception.request_id, "req-forbidden")


if __name__ == "__main__":
    unittest.main(verbosity=2)
