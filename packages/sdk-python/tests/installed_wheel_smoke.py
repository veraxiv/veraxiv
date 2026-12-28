"""Smoke test the wheel from an isolated install, outside the repository tree."""
from veraxiv import Client
from veraxiv.contracts.decode import decode
from veraxiv.contracts.runtime import Invalid, SCHEMAS


client = Client("http://127.0.0.1:8000", lambda: "local-only")
assert client.endpoint == "http://127.0.0.1:8000"
assert {"action-state", "task-reference-request", "task-reference-result"}.issubset(SCHEMAS)
try:
    decode("action-state", b"{}")
except Invalid:
    pass
else:
    raise AssertionError("installed SDK accepted an invalid action state")
print(f"installed_python_sdk=verified schemas={len(SCHEMAS)}")
