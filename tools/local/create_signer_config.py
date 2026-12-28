"""Create a private, throwaway local policy-signing configuration."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import secrets


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--issuer", required=True)
    args = parser.parse_args()
    if not args.tenant or len(args.tenant) > 128 or not args.issuer or len(args.issuer) > 256:
        parser.error("tenant and issuer must be bounded non-empty values")
    if args.output.exists() or args.output.is_symlink():
        parser.error("output already exists; refusing to replace signing material")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    encode = lambda value: base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")
    data = {
        "tenant_id": args.tenant,
        "issuer": args.issuer,
        "bundle_key_id": "local-bundle-" + secrets.token_hex(8),
        "bundle_seed": encode(secrets.token_bytes(32)),
        "activation_key_id": "local-activation-" + secrets.token_hex(8),
        "activation_seed": encode(secrets.token_bytes(32)),
        "not_before": now.isoformat().replace("+00:00", "Z"),
        "not_after": (now + timedelta(days=90)).isoformat().replace("+00:00", "Z"),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(args.output, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, separators=(",", ":"))
            stream.write("\n")
    except BaseException:
        args.output.unlink(missing_ok=True)
        raise
    print(f"created_private_signer_config={args.output} mode=0600 uid={os.getuid()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
