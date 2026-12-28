"""Local PostgreSQL backup and safe restore-to-new-database tooling."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import unquote, urlparse


DATABASE_NAME = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
RESTORE_NAME = re.compile(r"^veraxiv_restore_[a-z0-9_]{1,40}$")


def connection_env(value: str, *, restore: bool = False) -> tuple[dict[str, str], str]:
    try:
        parsed = urlparse(value)
        database = unquote(parsed.path.removeprefix("/"))
        host = parsed.hostname or ""
        port = str(parsed.port or 5432)
        user = unquote(parsed.username or "")
        password = unquote(parsed.password or "")
    except ValueError as error:
        raise ValueError("DATABASE_URL_INVALID") from error
    if parsed.scheme not in {"postgres", "postgresql"} or host not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("LOCAL_LOOPBACK_DATABASE_REQUIRED")
    if not DATABASE_NAME.fullmatch(database) or not user or not password:
        raise ValueError("DATABASE_URL_INVALID")
    if restore and not RESTORE_NAME.fullmatch(database):
        raise ValueError("RESTORE_TARGET_MUST_BE_NEW_VERAXIV_DATABASE")
    env = {**os.environ, "PGHOST": host, "PGPORT": port, "PGUSER": user, "PGPASSWORD": password, "PGDATABASE": database}
    query = dict(part.split("=", 1) for part in parsed.query.split("&") if "=" in part)
    if query.get("sslmode"):
        env["PGSSLMODE"] = query["sslmode"]
    return env, database


def command(binary: str, args: list[str], env: dict[str, str], *, capture: bool = True) -> str:
    executable = shutil.which(binary)
    if not executable:
        raise ValueError(f"REQUIRED_TOOL_MISSING_{binary.upper()}")
    result = subprocess.run([executable, *args], env=env, text=True, capture_output=capture, timeout=600, check=False)
    if result.returncode:
        raise ValueError(f"{binary.upper()}_FAILED")
    return result.stdout if capture else ""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_new(path: Path, value: dict) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, separators=(",", ":"))
        stream.write("\n")


def backup(database_url: str, output: Path) -> None:
    env, database = connection_env(database_url)
    output = Path(os.path.abspath(output))
    manifest_path = output.with_suffix(output.suffix + ".manifest.json")
    if output.exists() or output.is_symlink() or manifest_path.exists() or manifest_path.is_symlink():
        raise ValueError("BACKUP_OUTPUT_EXISTS_OR_SYMLINK")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="veraxiv-backup-", dir=output.parent) as temporary:
        candidate = Path(temporary) / "database.dump"
        command("pg_dump", ["--format=custom", "--no-owner", "--no-acl", "--file", str(candidate)], env)
        os.chmod(candidate, 0o600)
        digest = sha256(candidate)
        size = candidate.stat().st_size
        os.link(candidate, output)
        os.chmod(output, 0o600)
        write_new(manifest_path, {"format": "veraxiv-local-postgres-backup/v1", "database": database, "bytes": size, "sha256": digest})
    print(f"backup_created bytes={size} sha256={digest}")


def restore(database_url: str, source: Path, *, confirm_empty_database: bool) -> None:
    if not confirm_empty_database:
        raise ValueError("EXPLICIT_EMPTY_RESTORE_CONFIRMATION_REQUIRED")
    env, database = connection_env(database_url, restore=True)
    if source.is_symlink() or not source.is_file():
        raise ValueError("BACKUP_FILE_INVALID")
    source = Path(os.path.abspath(source))
    manifest_path = source.with_suffix(source.suffix + ".manifest.json")
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("BACKUP_MANIFEST_INVALID")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if set(manifest) != {"format", "database", "bytes", "sha256"} or manifest["format"] != "veraxiv-local-postgres-backup/v1":
        raise ValueError("BACKUP_MANIFEST_INVALID")
    if manifest["bytes"] != source.stat().st_size or manifest["sha256"] != sha256(source):
        raise ValueError("BACKUP_DIGEST_MISMATCH")
    if not RESTORE_NAME.fullmatch(database):
        raise ValueError("RESTORE_TARGET_MUST_BE_NEW_VERAXIV_DATABASE")
    count = command("psql", ["--no-psqlrc", "--tuples-only", "--no-align", "--command",
        "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND c.relkind IN ('r','p','v','m','S','f')"], env).strip()
    if count != "0":
        raise ValueError("RESTORE_TARGET_NOT_EMPTY")
    command("pg_restore", ["--exit-on-error", "--single-transaction", "--no-owner", "--no-acl", "--dbname", database, str(source)], env)
    restored = command("psql", ["--no-psqlrc", "--tuples-only", "--no-align", "--command",
        "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND c.relkind IN ('r','p','v','m','S','f')"], env).strip()
    if not restored.isdigit() or int(restored) == 0:
        raise ValueError("RESTORE_VERIFICATION_FAILED")
    print(f"restore_loaded target={database} objects={restored} backup_sha256={manifest['sha256']} history_verification=REQUIRED")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="operation", required=True)
    create = subparsers.add_parser("backup")
    create.add_argument("--output", type=Path, required=True)
    recover = subparsers.add_parser("restore")
    recover.add_argument("--input", type=Path, required=True)
    recover.add_argument("--confirm-empty-database", action="store_true")
    args = parser.parse_args()
    try:
        if args.operation == "backup":
            url = os.environ.get("VERAXIV_BACKUP_DATABASE_URL", "")
            backup(url, args.output)
        else:
            url = os.environ.get("VERAXIV_RESTORE_DATABASE_URL", "")
            restore(url, args.input, confirm_empty_database=args.confirm_empty_database)
    except Exception as error:
        code = str(error) if isinstance(error, ValueError) else "LOCAL_DATABASE_OPERATION_FAILED"
        print(code.replace("\n", " ")[:160], file=__import__("sys").stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
