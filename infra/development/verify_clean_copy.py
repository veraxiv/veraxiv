#!/usr/bin/env python3
"""Run the T00 clean-checkout bootstrap in the host-side harness gate."""

from __future__ import annotations

import argparse
import json
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
IGNORED = {
    ".git",
    ".harness",
    ".pnpm-store",
    ".tools",
    ".sites-runtime",
    "graphify-out",
    ".next",
    ".turbo",
    ".venv",
    ".wrangler",
    "__pycache__",
    "dist",
    "node_modules",
    "playwright-report",
    "target",
    "test-results",
}
MAX_OUTPUT = 5000


class VerificationError(RuntimeError):
    pass


def _ignore(_directory: str, names: list[str]) -> set[str]:
    return {name for name in names if name in IGNORED or name == ".env" or name.startswith(".env.")}


def _copy_source_snapshot(source: Path, destination: Path) -> dict[str, object]:
    completed = subprocess.run(
        ["git", "-C", str(source), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if completed.returncode:
        raise VerificationError("could not enumerate checkout source files with git")
    names = [os.fsdecode(item) for item in completed.stdout.split(b"\0") if item]
    source_files: list[tuple[str, Path]] = []
    for name in names:
        relative = Path(name)
        if any(part in IGNORED or part == ".env" or part.startswith(".env.") for part in relative.parts):
            continue
        path = source / relative
        if path.is_symlink():
            raise VerificationError(f"source symlink is not allowed: {name}")
        if path.is_file():
            source_files.append((relative.as_posix(), path))

    destination.mkdir(parents=True)
    digest = hashlib.sha256()
    for name, path in sorted(source_files):
        payload = path.read_bytes()
        digest.update(name.encode("utf-8") + b"\0" + payload + b"\0")
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)

    manifest = source / "infra" / "development" / "toolchain.json"
    lockfiles = json.loads(manifest.read_text(encoding="utf-8"))["lockfiles"]
    lock_digests = {
        entry["path"]: hashlib.sha256((source / entry["path"]).read_bytes()).hexdigest()
        for entry in lockfiles
    }
    return {
        "source_file_count": len(source_files),
        "source_sha256": digest.hexdigest(),
        "toolchain_manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        "lockfile_sha256": lock_digests,
    }


def _check_no_source_symlinks(source: Path) -> None:
    for current, directories, files in os.walk(source, topdown=True, followlinks=False):
        base = Path(current)
        relative = base.relative_to(source)
        if any(part in IGNORED for part in relative.parts):
            directories[:] = []
            continue
        kept = []
        for name in directories:
            path = base / name
            if name in IGNORED:
                continue
            if path.is_symlink():
                raise VerificationError(f"source symlink is not allowed: {path.relative_to(source)}")
            kept.append(name)
        directories[:] = kept
        for name in files:
            path = base / name
            if name not in IGNORED and path.is_symlink():
                raise VerificationError(f"source symlink is not allowed: {path.relative_to(source)}")


def _clean_environment(home: Path) -> dict[str, str]:
    allowed = (
        "LANG",
        "LC_ALL",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "TZ",
    )
    environment = {name: os.environ[name] for name in allowed if os.environ.get(name)}
    environment.update({"HOME": str(home), "PATH": os.defpath})
    return environment


def _run(name: str, argv: list[str], cwd: Path, environment: dict[str, str], timeout: int) -> dict[str, object]:
    completed = subprocess.run(
        argv,
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    result = {
        "step": name,
        "argv": argv,
        "exit_code": completed.returncode,
        "output_tail": completed.stdout[-MAX_OUTPUT:],
    }
    print(json.dumps(result, sort_keys=True), flush=True)
    if completed.returncode:
        raise VerificationError(f"{name} exited {completed.returncode}")
    return {**result, "stdout": completed.stdout}


def verify() -> dict[str, object]:
    if sys.version_info[:3] != (3, 12, 13):
        raise VerificationError("clean-copy verification must run under Python 3.12.13")
    _check_no_source_symlinks(ROOT)
    with tempfile.TemporaryDirectory(prefix="veraxiv-t00-clean-") as temporary:
        workspace = Path(temporary) / "checkout"
        source_evidence = _copy_source_snapshot(ROOT, workspace)
        home = Path(temporary) / "home"
        home.mkdir()
        environment = _clean_environment(home)
        python = sys.executable
        _run("bootstrap", [python, "infra/development/bootstrap.py"], workspace, environment, 1800)

        tools = workspace / ".tools"
        environment["PATH"] = os.pathsep.join(
            [str(tools / "node" / "bin"), str(tools / "go" / "bin"), str(tools / "cargo" / "bin"), os.defpath]
        )
        environment["RUSTUP_HOME"] = str(tools / "rustup")
        environment["CARGO_HOME"] = str(tools / "cargo")
        environment["COREPACK_HOME"] = str(tools / "corepack")
        prerequisites = _run(
            "pinned-prerequisites",
            [python, "infra/development/check.py", "--json"],
            workspace,
            environment,
            60,
        )
        prerequisite_report = json.loads(str(prerequisites["stdout"]))
        _run("acceptance-gate", [python, "harness/gate.py", "T00"], workspace, environment, 1800)
        _run(
            "web-frozen-lockfile",
            [str(tools / "node" / "bin" / "pnpm"), "install", "--frozen-lockfile"],
            workspace / "apps" / "web",
            environment,
            1800,
        )
        return {
            **source_evidence,
            "host": prerequisite_report["host"],
            "tool_versions": {
                item["id"]: item.get("reported")
                for item in prerequisite_report["checks"]
                if item.get("status") == "PASS" and item.get("reported")
            },
            "lockfiles": [
                item for item in prerequisite_report["checks"] if item["id"] == "dependency_lockfile"
            ],
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args(argv)
    try:
        evidence = verify()
    except (OSError, subprocess.SubprocessError, VerificationError) as exc:
        print(json.dumps({"status": "BLOCKED", "error": f"{type(exc).__name__}: {exc}"}, sort_keys=True))
        return 1
    print(json.dumps({"status": "PASS", "summary": "Clean-copy bootstrap, prerequisite, acceptance and frozen-lockfile gates passed.", "evidence": evidence}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
