"""Synchronous HTTP client with strict generated wire-contract validation."""
from __future__ import annotations

from dataclasses import dataclass
from email.utils import parsedate_to_datetime
import json
import hashlib
import random
import re
import socket
import threading
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .contracts.decode import decode
from .contracts.runtime import canonicalize, parse

MAX_BODY = 1_048_576
ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
CredentialProvider = Callable[[], str]


class ClientError(RuntimeError):
    def __init__(self, code: str, message: str, *, request_id: str | None = None,
                 status: int | None = None, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.request_id = request_id
        self.status = status
        self.retryable = retryable


class AuthenticationError(ClientError):
    pass


class ApiError(ClientError):
    pass


class ProtocolError(ClientError):
    pass


class DeadlineExceeded(ClientError):
    pass


class WaitAborted(ClientError):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _valid_id(value: str, label: str) -> str:
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError(f"{label} must be a valid Veraxiv identifier")
    return value


def _retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        seconds = float(value)
        if seconds >= 0:
            return min(30.0, seconds)
    except ValueError:
        pass
    try:
        return min(30.0, max(0.0, (parsedate_to_datetime(value).timestamp() - time.time())))
    except (TypeError, ValueError, OverflowError):
        return None


def _abort(event: threading.Event | None):
    if event is not None and event.is_set():
        raise WaitAborted("ABORTED", "Wait stopped observing; server or target work was not cancelled")


@dataclass(frozen=True)
class DecisionResult:
    status: str
    state: dict[str, Any]
    decision: dict[str, Any] | None = None


class Client:
    def __init__(self, endpoint: str, credential: CredentialProvider, *, timeout: float = 10.0,
                 max_read_attempts: int = 3, sleep: Callable[[float], None] = time.sleep,
                 jitter: Callable[[], float] = random.random):
        from urllib.parse import urlsplit
        parsed = urlsplit(endpoint)
        loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
            raise ValueError("endpoint must use HTTPS (HTTP is allowed only for loopback development)")
        if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("endpoint must be an absolute URL without credentials, query, or fragment")
        if not 0.1 <= timeout <= 120:
            raise ValueError("timeout must be between 0.1 and 120 seconds")
        if not 1 <= max_read_attempts <= 4:
            raise ValueError("max_read_attempts must be between 1 and 4")
        if not callable(credential):
            raise TypeError("credential provider is required")
        self.endpoint = endpoint.rstrip("/")
        self.credential = credential
        self.timeout = timeout
        self.max_read_attempts = max_read_attempts
        self.sleep = sleep
        self.jitter = jitter
        self.opener = build_opener(_NoRedirect())
        self.actions = Actions(self)

    def _call(self, schema: str, path: str, *, method: str, body: Any = None,
              request_schema: str | None = None, cancel: threading.Event | None = None,
              credential: CredentialProvider | None = None):
        is_read = method == "GET"
        encoded: bytes | None = None
        if body is not None:
            try:
                encoded = json.dumps(body, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
                if len(encoded) > MAX_BODY:
                    raise ValueError("request exceeded the 1 MiB contract limit")
                if request_schema:
                    decode(request_schema, encoded)
            except Exception as exc:
                raise ProtocolError("REQUEST_SCHEMA_INVALID", "request did not match the Veraxiv wire contract") from exc
        for attempt in range(1, self.max_read_attempts + 1):
            _abort(cancel)
            try:
                token = (credential if credential is not None else self.credential)()
            except Exception as exc:
                raise AuthenticationError("CREDENTIAL_INVALID", "credential provider failed") from exc
            if not isinstance(token, str) or not token.strip() or "\r" in token or "\n" in token:
                raise AuthenticationError("CREDENTIAL_INVALID", "credential provider returned an invalid credential")
            headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
            if encoded is not None:
                headers["Content-Type"] = "application/json"
            request = Request(self.endpoint + path, data=encoded, headers=headers, method=method)
            try:
                with self.opener.open(request, timeout=self.timeout) as response:
                    raw = response.read(MAX_BODY + 1)
                    status = response.status
                    request_id = response.headers.get("X-Request-Id")
                    retry_header = response.headers.get("Retry-After")
            except HTTPError as response:
                status = response.code
                request_id = response.headers.get("X-Request-Id")
                retry_header = response.headers.get("Retry-After")
                raw = response.read(MAX_BODY + 1)
                response.close()
                if is_read and attempt < self.max_read_attempts and status in (429, 503):
                    self.sleep(_retry_after(retry_header) if _retry_after(retry_header) is not None else min(2.0, .15 * 2 ** (attempt - 1)) * (.75 + self.jitter() * .5))
                    continue
                if len(raw) <= MAX_BODY:
                    try:
                        error = decode("error", raw)["error"]
                        message = error["message"].replace(token, "[REDACTED]")
                        raise ApiError(error["code"], message, request_id=error["request_id"] or request_id,
                                       status=status, retryable=error["retryable"])
                    except ApiError:
                        raise
                    except Exception as exc:
                        raise ApiError("API_ERROR_INVALID", "Veraxiv API returned an invalid error response",
                                       request_id=request_id, status=status, retryable=status in (429, 503)) from exc
                raise ApiError("API_ERROR", "Veraxiv API request failed", request_id=request_id,
                               status=status, retryable=status in (429, 503))
            except (URLError, TimeoutError, OSError) as exc:
                if is_read and attempt < self.max_read_attempts:
                    self.sleep(min(2.0, .15 * 2 ** (attempt - 1)) * (.75 + self.jitter() * .5))
                    continue
                raise ClientError("TRANSPORT_ERROR", "transport failed; mutation outcome may be unknown", retryable=True) from exc
            if len(raw) > MAX_BODY:
                raise ProtocolError("RESPONSE_TOO_LARGE", "response exceeded the 1 MiB contract limit", request_id=request_id, status=status)
            try:
                return decode(schema, raw)
            except Exception as exc:
                raise ProtocolError("RESPONSE_SCHEMA_INVALID", "response did not match the Veraxiv wire contract", request_id=request_id, status=status) from exc
        raise ClientError("TRANSPORT_ERROR", "read retry budget exhausted", retryable=True)

    def wait_for_decision(self, action_id: str, *, deadline_ms: int, cancel: threading.Event | None = None) -> DecisionResult:
        if not isinstance(deadline_ms, int) or deadline_ms <= int(time.time() * 1000):
            raise ValueError("deadline_ms must be an absolute future Unix epoch timestamp")
        delay = .1
        while int(time.time() * 1000) < deadline_ms:
            _abort(cancel)
            result = self.actions.get_decision(action_id, cancel=cancel)
            if result["status"] == "DECIDED":
                return DecisionResult("DECIDED", result["state"], result["decision"])
            self.sleep(min(delay, max(0, (deadline_ms - int(time.time() * 1000)) / 1000)))
            delay = min(2.0, delay * 1.7)
        raise DeadlineExceeded("DEADLINE_EXCEEDED", "decision wait elapsed; action may still be pending")

    def wait_for_approval(self, action_id: str, *, deadline_ms: int, cancel: threading.Event | None = None):
        if not isinstance(deadline_ms, int) or deadline_ms <= int(time.time() * 1000):
            raise ValueError("deadline_ms must be an absolute future Unix epoch timestamp")
        delay = .1
        while int(time.time() * 1000) < deadline_ms:
            _abort(cancel)
            state = self.actions.get(action_id, cancel=cancel)
            if state["authorization"] != "EVALUATING" and not (
                state["authorization"] == "REQUIRE_APPROVAL" and state["approval_status"] == "WAITING_APPROVAL"
            ):
                return state
            self.sleep(min(delay, max(0, (deadline_ms - int(time.time() * 1000)) / 1000)))
            delay = min(2.0, delay * 1.7)
        raise DeadlineExceeded("DEADLINE_EXCEEDED", "approval observation elapsed; approval and action state may still be pending")


class Actions:
    def read_secret(self, action_id: str, idempotency_key: str, *, cancel: threading.Event | None = None) -> bytearray:
        """One managed original-workload read, with no retries/error-body decoding.

        The caller owns the returned mutable bytes and should overwrite them
        after use. This cannot erase every Python, TLS or OS internal copy.
        A lost response may leave the action spent; do not retry it.
        """
        action_id = _valid_id(action_id, "action_id")
        idempotency_key = _valid_id(idempotency_key, "idempotency_key")
        _abort(cancel)
        deadline = time.monotonic() + self.client.timeout
        try:
            token = self.client.credential()
        except Exception:
            raise AuthenticationError("CREDENTIAL_INVALID", "credential provider failed") from None
        if not isinstance(token, str) or not token.strip() or "\r" in token or "\n" in token:
            raise AuthenticationError("CREDENTIAL_INVALID", "credential provider returned an invalid credential")
        body = json.dumps({"schema_version": "1.0", "idempotency_key": idempotency_key}, separators=(",", ":")).encode()
        request = Request(self.client.endpoint + f"/v1/actions/{quote(action_id, safe='')}/read-secret", data=body,
                          headers={"Accept": "application/octet-stream", "Accept-Encoding": "identity",
                                   "Content-Type": "application/json", "Authorization": f"Bearer {token}"}, method="POST")
        value = bytearray()
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError()
            with self.client.opener.open(request, timeout=remaining) as response:
                if response.status != 200:
                    raise ApiError("SECRET_READ_REFUSED", "secret read refused; action may already be spent", status=response.status)
                lengths = response.headers.get_all("Content-Length", [])
                if (len(lengths) != 1 or not re.fullmatch(r"[1-9][0-9]*", lengths[0]) or int(lengths[0]) > 16384
                        or response.headers.get("Content-Type") != "application/octet-stream"
                        or response.headers.get("Cache-Control") != "no-store"
                        or response.headers.get("Content-Encoding") is not None
                        or response.headers.get("Transfer-Encoding") is not None):
                    raise ProtocolError("SECRET_RESPONSE_INVALID", "invalid secret response framing")
                length = int(lengths[0])
                # urllib's CPython HTTPResponse owns this socket. Set the
                # remaining total deadline before each single buffered/raw read,
                # so trickled bytes cannot restart a full socket timeout. Custom
                # transports without that bounded socket fail closed.
                peer = getattr(getattr(getattr(response, "fp", None), "raw", None), "_sock", None)
                if not isinstance(peer, socket.socket) or not callable(getattr(response, "read1", None)):
                    raise ProtocolError("SECRET_RESPONSE_INVALID", "bounded secret response transport unavailable")
                while len(value) < length:
                    _abort(cancel)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError()
                    peer.settimeout(remaining)
                    chunk = response.read1(min(4096, length - len(value)))
                    if not chunk:
                        raise ProtocolError("SECRET_RESPONSE_INVALID", "incomplete secret response; action may already be spent")
                    value.extend(chunk)
                if time.monotonic() >= deadline:
                    raise TimeoutError()
                _abort(cancel)
            return value
        except HTTPError as response:
            status = response.code
            response.close()
            value[:] = b"\0" * len(value)
            raise ApiError("SECRET_READ_REFUSED", "secret read refused; action may already be spent", status=status) from None
        except ClientError:
            value[:] = b"\0" * len(value)
            raise
        except Exception:
            value[:] = b"\0" * len(value)
            raise ClientError("TRANSPORT_ERROR", "secret read transport failed; action may already be spent") from None

    def normalize_postgres(self, input: dict[str, Any], *, cancel: threading.Event | None = None) -> dict[str, Any]:
        """Stage exact SQL at the configured native boundary; grants no permission."""
        try:
            raw = json.dumps(input, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
            if len(raw) > 1_048_576:
                raise ValueError("normalization input too large")
            captured = decode("postgres-normalization-request", raw)
            sql = captured["native_request"]["sql"].encode("utf-8")
            if len(sql) > 16_384:
                raise ValueError("SQL input too large")
            digest = "sha256:" + hashlib.sha256(sql).hexdigest()
        except Exception as exc:
            raise ProtocolError("REQUEST_SCHEMA_INVALID", "invalid bounded SQL normalization input") from exc
        response = self.client._call("action-normalization-response", "/v1/actions/normalize/postgres-destructive-sql", method="POST", body=captured, request_schema="postgres-normalization-request", cancel=cancel)
        proposal = response["proposal"]
        if (proposal["action_type"] not in ("database.write", "database.delete")
                or proposal["normalizer_id"] != "postgres-destructive-sql"
                or proposal["normalizer_version"] != "1.0"
                or proposal["parameters"]["request_digest"] != digest
                or any(proposal[field] != captured[field] for field in ("idempotency_key", "delegation_chain", "task_refs", "artifact_refs", "context_refs"))):
            raise ProtocolError("NORMALIZATION_BINDING_MISMATCH", "normalization response changed submitted bindings")
        return proposal

    def normalize_application_secret(self, input: dict[str, Any], *, cancel: threading.Event | None = None) -> dict[str, Any]:
        """Request trusted normalization only; this returns no permission."""
        try:
            raw = json.dumps(input, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
            if len(raw) > 32768:
                raise ValueError("normalization input too large")
            captured = decode("application-secret-normalization-request", raw)
        except Exception as exc:
            raise ProtocolError("REQUEST_SCHEMA_INVALID", "invalid bounded application secret normalization input") from exc
        response = self.client._call("action-normalization-response", "/v1/actions/normalize/native-application-secret-read", method="POST", body=captured, request_schema="application-secret-normalization-request", cancel=cancel)
        proposal = response["proposal"]
        if (proposal["action_type"] != "secret.read"
                or proposal["normalizer_id"] != "native-application-secret-read"
                or proposal["normalizer_version"] != "1.0"
                or proposal["parameters"]["purpose"] != captured["native_request"]["purpose"]
                or proposal["resource"]["secret_id"] != captured["native_request"]["secret_id"]
                or any(proposal[field] != captured[field] for field in ("idempotency_key", "delegation_chain", "task_refs", "artifact_refs", "context_refs"))):
            raise ProtocolError("NORMALIZATION_BINDING_MISMATCH", "normalization response changed submitted bindings")
        return proposal

    def __init__(self, client: Client):
        self.client = client

    def propose(self, proposal: dict[str, Any]) -> "ActionHandle":
        result = self.client._call("operation-response", "/v1/actions", method="POST", body=proposal, request_schema="action-proposal")
        return ActionHandle(self.client, result["action_id"])

    def register_task_reference(self, action_id: str, task_id: str, document: dict[str, Any], *, cancel: threading.Event | None = None):
        action_id = _valid_id(action_id, "action_id")
        task_id = _valid_id(task_id, "task_id")
        try:
            if not isinstance(document, dict):
                raise ValueError("task document must be an object")
            raw = json.dumps(document, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
            if len(raw) > 32 * 1024:
                raise ValueError("task document too large")
            # Own the strict JSON copy before invoking an external credential callback.
            captured = parse(raw)
            digest = "sha256:" + hashlib.sha256(canonicalize(raw)).hexdigest()
            binding = json.dumps({"action_id": action_id, "task_id": task_id, "digest": digest}, separators=(",", ":")).encode()
            evidence_id = "task-ref-" + hashlib.sha256(canonicalize(binding)).hexdigest()
        except Exception as exc:
            raise ProtocolError("REQUEST_SCHEMA_INVALID", "invalid bounded task document") from exc
        result = self.client._call("task-reference-result", f"/v1/actions/{quote(action_id, safe='')}/task-reference", method="POST",
                                   body={"schema_version": "1.0", "task_id": task_id, "document": captured}, request_schema="task-reference-request", cancel=cancel)
        if result["content_digest"] != digest or result["evidence_id"] != evidence_id or result["trust_class"] != "agent_asserted":
            raise ProtocolError("RESPONSE_BINDING_INVALID", "task reference response did not match the submitted document")
        return result

    def get(self, action_id: str, *, cancel: threading.Event | None = None):
        action_id = _valid_id(action_id, "action_id")
        return self.client._call("action-state", f"/v1/actions/{quote(action_id, safe='')}", method="GET", cancel=cancel)

    def get_decision(self, action_id: str, *, cancel: threading.Event | None = None):
        action_id = _valid_id(action_id, "action_id")
        return self.client._call("decision-response", f"/v1/actions/{quote(action_id, safe='')}/decision", method="GET", cancel=cancel)

    def wait_for_approval(self, action_id: str, *, deadline_ms: int, cancel: threading.Event | None = None):
        return self.client.wait_for_approval(action_id, deadline_ms=deadline_ms, cancel=cancel)

    def authorize(self, action_id: str, idempotency_key: str):
        body = {"schema_version": "1.0", "idempotency_key": _valid_id(idempotency_key, "idempotency_key")}
        return self.client._call("operation-response", f"/v1/actions/{quote(_valid_id(action_id, 'action_id'), safe='')}/evaluate", method="POST", body=body, request_schema="evaluate-request")

    def approve(self, action_id: str, disposition: str, idempotency_key: str, human_token: str,
                *, cancel: threading.Event | None = None):
        """Submit original human proof for this request; native services decide authority."""
        action_id = _valid_id(action_id, "action_id")
        _valid_id(idempotency_key, "idempotency_key")
        if disposition not in ("APPROVED", "DENIED"):
            raise ProtocolError("REQUEST_SCHEMA_INVALID", "approval disposition is invalid")
        if not isinstance(human_token, str) or not re.fullmatch(r"[A-Za-z0-9._~-]{1,16384}", human_token):
            raise AuthenticationError("CREDENTIAL_INVALID", "a dedicated human credential is required")
        result = self.client._call("operation-response", f"/v1/actions/{quote(action_id, safe='')}/approvals",
                                   method="POST", body={"schema_version": "1.0", "disposition": disposition,
                                                        "idempotency_key": idempotency_key},
                                   request_schema="approval-request", cancel=cancel, credential=lambda: human_token)
        if result["action_id"] != action_id or result["state"]["action_id"] != action_id:
            raise ProtocolError("RESPONSE_BINDING_INVALID", "approval response did not match requested action")
        return result

    def execute_managed(self, action_id: str, idempotency_key: str):
        body = {"schema_version": "1.0", "idempotency_key": _valid_id(idempotency_key, "idempotency_key")}
        result = self.client._call("operation-response", f"/v1/actions/{quote(_valid_id(action_id, 'action_id'), safe='')}/execute", method="POST", body=body, request_schema="execute-request")
        return ExecutionHandle(self.client, result["action_id"], result["operation_id"])

    def record_execution(self, action_id: str, *, idempotency_key: str, result: str, evidence_refs: list[dict[str, str]]):
        body = {"schema_version": "1.0", "idempotency_key": _valid_id(idempotency_key, "idempotency_key"), "result": result, "evidence_refs": evidence_refs, "assurance": "SDK_GATED"}
        return self.client._call("operation-response", f"/v1/actions/{quote(_valid_id(action_id, 'action_id'), safe='')}/execution", method="POST", body=body, request_schema="external-execution-request")

    def get_receipt(self, action_id: str, *, cancel: threading.Event | None = None):
        action_id = _valid_id(action_id, "action_id")
        return self.client._call("receipt-response", f"/v1/actions/{quote(action_id, safe='')}/receipt", method="GET", cancel=cancel)

    def get_events(self, action_id: str, *, cursor: str | None = None, limit: int | None = None,
                   cancel: threading.Event | None = None):
        action_id = _valid_id(action_id, "action_id")
        query: dict[str, str] = {}
        if cursor is not None:
            query["cursor"] = _valid_id(cursor, "cursor")
        if limit is not None:
            if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
                raise ValueError("limit must be between 1 and 100")
            query["limit"] = str(limit)
        suffix = "?" + urlencode(query) if query else ""
        return self.client._call("events-response", f"/v1/actions/{quote(action_id, safe='')}/events{suffix}",
                                 method="GET", cancel=cancel)

    def iter_events(self, action_id: str, *, cursor: str | None = None, limit: int = 100,
                    max_pages: int = 100, cancel: threading.Event | None = None):
        """Traverse current cursor history; events do not prove authority or receipts."""
        action_id = _valid_id(action_id, "action_id")
        if cursor is not None:
            cursor = _valid_id(cursor, "cursor")
        if any(not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 100 for value in (limit, max_pages)):
            raise ValueError("event page size and budget must be between 1 and 100")
        cursors = {cursor} if cursor is not None else set()
        events: set[str] = set()
        tenant = None
        for _ in range(max_pages):
            _abort(cancel)
            page = self.get_events(action_id, cursor=cursor, limit=limit, cancel=cancel)
            _abort(cancel)
            ids: set[str] = set()
            page_tenant = tenant
            for event in page["events"]:
                if page_tenant is None:
                    page_tenant = event["tenant_id"]
                if (event["action_id"] != action_id or event["tenant_id"] != page_tenant
                        or event["event_id"] in events or event["event_id"] in ids):
                    raise ProtocolError("EVENT_PAGE_INVALID", "event page changed traversal bindings")
                ids.add(event["event_id"])
            next_cursor = page.get("next_cursor")
            if len(page["events"]) > limit or (next_cursor is not None and (not page["events"] or next_cursor in cursors)):
                raise ProtocolError("EVENT_PAGE_INVALID", "event continuation did not advance")
            tenant = page_tenant
            events.update(ids)
            if next_cursor is not None:
                cursors.add(next_cursor)
            for event in page["events"]:
                _abort(cancel)
                yield event
            _abort(cancel)
            if next_cursor is None:
                return
            cursor = next_cursor
        raise ProtocolError("EVENT_PAGE_LIMIT", "event page budget exhausted with continuation remaining")

    def verify_receipt(self, bundle: dict[str, Any]):
        return self.client._call("verification-result", "/v1/receipts/verify", method="POST", body=bundle, request_schema="receipt-bundle")


class ActionHandle:
    def __init__(self, client: Client, action_id: str):
        self.client = client
        self.id = action_id

    def get(self, *, cancel: threading.Event | None = None): return self.client.actions.get(self.id, cancel=cancel)
    def get_decision(self, *, cancel: threading.Event | None = None): return self.client.actions.get_decision(self.id, cancel=cancel)
    def approve(self, disposition: str, idempotency_key: str, human_token: str, *, cancel: threading.Event | None = None):
        return self.client.actions.approve(self.id, disposition, idempotency_key, human_token, cancel=cancel)
    def authorize(self, idempotency_key: str): return self.client.actions.authorize(self.id, idempotency_key)
    def wait_for_decision(self, *, deadline_ms: int, cancel: threading.Event | None = None): return self.client.wait_for_decision(self.id, deadline_ms=deadline_ms, cancel=cancel)
    def wait_for_approval(self, *, deadline_ms: int, cancel: threading.Event | None = None): return self.client.wait_for_approval(self.id, deadline_ms=deadline_ms, cancel=cancel)
    def execute_managed(self, idempotency_key: str): return self.client.actions.execute_managed(self.id, idempotency_key)
    def record_execution(self, **kwargs): return self.client.actions.record_execution(self.id, **kwargs)
    def get_receipt(self, *, cancel: threading.Event | None = None): return self.client.actions.get_receipt(self.id, cancel=cancel)
    def get_events(self, *, cursor: str | None = None, limit: int | None = None,
                   cancel: threading.Event | None = None):
        return self.client.actions.get_events(self.id, cursor=cursor, limit=limit, cancel=cancel)


class ExecutionHandle:
    def __init__(self, client: Client, action_id: str, operation_id: str):
        self.client = client
        self.action_id = action_id
        self.id = operation_id

    def wait_for_outcome(self, *, deadline_ms: int, cancel: threading.Event | None = None):
        if not isinstance(deadline_ms, int) or deadline_ms <= int(time.time() * 1000):
            raise ValueError("deadline_ms must be an absolute future Unix epoch timestamp")
        delay = .1
        terminal_execution = {"EXECUTED", "EXECUTION_FAILED", "OUTCOME_UNKNOWN"}
        terminal_reconciliation = {"VERIFIED", "DRIFT_DETECTED", "RECONCILIATION_FAILED", "INDETERMINATE"}
        while int(time.time() * 1000) < deadline_ms:
            _abort(cancel)
            state = self.client.actions.get(self.action_id, cancel=cancel)
            if state["execution"] in terminal_execution and state["reconciliation"] in terminal_reconciliation:
                return state
            self.client.sleep(min(delay, max(0, (deadline_ms - int(time.time() * 1000)) / 1000)))
            delay = min(2.0, delay * 1.7)
        raise DeadlineExceeded("DEADLINE_EXCEEDED", "execution wait elapsed; target work may still be running")
