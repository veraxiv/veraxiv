#!/usr/bin/env python3
"""Fail-closed, read-only verifier for the repository's pinned dev prerequisites.

This command never installs tools, edits profiles, starts services, or reads
credentials. It reports prerequisites only; it is not a product-service check.
"""

from __future__ import annotations

import argparse
import json
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "infra" / "development" / "toolchain.json"
REQUIRED_FIELDS = {
    "id", "command", "version_args", "version_pattern", "version", "role", "source", "artifact_digests"
}
ROLES = {"required", "container_profile"}


class SetupError(ValueError):
    pass


def _load_manifest(path: Path = MANIFEST) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SetupError(f"cannot read toolchain manifest: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise SetupError("unsupported or malformed toolchain manifest")
    hosts = data.get("supported_hosts")
    if not isinstance(hosts, list) or not hosts:
        raise SetupError("manifest has no supported host matrix")
    tools = data.get("tools")
    if not isinstance(tools, list) or not tools:
        raise SetupError("manifest has no tools")
    lockfiles = data.get("lockfiles")
    if not isinstance(lockfiles, list):
        raise SetupError("manifest has no dependency lockfile policy")
    for lock in lockfiles:
        if (
            not isinstance(lock, dict)
            or not isinstance(lock.get("path"), str)
            or not isinstance(lock.get("mode"), str)
            or not isinstance(lock.get("lockfile_version"), str)
            or Path(lock["path"]).is_absolute()
            or ".." in Path(lock["path"]).parts
        ):
            raise SetupError("invalid dependency lockfile policy")
    seen: set[str] = set()
    for item in tools:
        if not isinstance(item, dict) or not REQUIRED_FIELDS.issubset(item):
            raise SetupError("tool entry is missing required fields")
        if not all(isinstance(item[field], str) and item[field] for field in ("id", "command", "version", "source")):
            raise SetupError("tool identifiers, commands, versions and source URLs must be non-empty strings")
        if item["id"] in seen:
            raise SetupError("duplicate tool identifier")
        seen.add(item["id"])
        if item["role"] not in ROLES:
            raise SetupError(f"invalid prerequisite role for {item['id']}")
        if not isinstance(item["version_args"], list) or not all(isinstance(arg, str) for arg in item["version_args"]):
            raise SetupError(f"invalid version arguments for {item['id']}")
        if not isinstance(item["artifact_digests"], dict):
            raise SetupError(f"invalid artifact digest map for {item['id']}")
        # A deliberately absent artifact map is not an acquisition recipe. Keep
        # check mode useful while preventing a future installer from treating it
        # as verified input.
        for target, digest in item["artifact_digests"].items():
            if not isinstance(target, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(digest)):
                raise SetupError(f"invalid SHA-256 digest for {item['id']} / {target}")
        try:
            re.compile(item["version_pattern"])
        except (TypeError, re.error) as exc:
            raise SetupError(f"invalid version pattern for {item['id']}") from exc
    artifacts = data.get("artifacts", {})
    if not isinstance(artifacts, dict):
        raise SetupError("invalid artifact catalog")
    for host, host_items in artifacts.items():
        if not isinstance(host, str) or not isinstance(host_items, dict):
            raise SetupError("invalid host artifact catalog")
        for name, spec in host_items.items():
            if not isinstance(spec, dict) or not isinstance(spec.get("url"), str) or not spec["url"].startswith("https://"):
                raise SetupError(f"invalid HTTPS artifact URL for {host}/{name}")
            if not re.fullmatch(r"[0-9a-f]{64}", str(spec.get("sha256", ""))):
                raise SetupError(f"invalid artifact SHA-256 for {host}/{name}")
            if name == "rustup_init":
                rustup_version = spec.get("version")
                if not isinstance(rustup_version, str) or f"/archive/{rustup_version}/" not in spec["url"]:
                    raise SetupError(f"rustup-init must use its versioned archive path for {host}")
    pnpm = next((item for item in tools if item["id"] == "pnpm"), None)
    rustup_tool = next((item for item in tools if item["id"] == "rustup"), None)
    if (
        pnpm is None
        or not re.fullmatch(r"[0-9a-f]{128}", str(pnpm.get("integrity_sha512", "")))
        or rustup_tool is None
    ):
        raise SetupError("pnpm integrity or pinned rustup version is missing")
    for host_items in artifacts.values():
        if host_items.get("rustup_init", {}).get("version") != rustup_tool["version"]:
            raise SetupError("rustup-init version does not match the pinned rustup tool")
    return data


def _host_key() -> tuple[str, str]:
    os_name = {"Darwin": "darwin", "Linux": "linux"}.get(platform.system(), platform.system().lower())
    arch = {"aarch64": "arm64", "x86_64": "x86_64", "AMD64": "x86_64"}.get(platform.machine(), platform.machine())
    return os_name, arch


def _check_tool(item: dict[str, Any], env: dict[str, str], timeout: float) -> dict[str, Any]:
    # Verify the interpreter that is actually running the checker. PATH may
    # point at a different python3 than the bootstrap interpreter.
    executable = sys.executable if item["id"] == "python" else shutil.which(item["command"], path=env.get("PATH"))
    result: dict[str, Any] = {"id": item["id"], "expected": item["version"], "path": executable, "status": "MISSING"}
    if executable is None:
        return result
    try:
        completed = subprocess.run(
            [executable, *item["version_args"]],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            env=env,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        result.update(status="ERROR", detail=type(exc).__name__)
        return result
    observed = completed.stdout.strip().splitlines()
    output = observed[0] if observed else ""
    result["reported"] = output[:200]
    if completed.returncode != 0:
        result["status"] = "ERROR"
        result["exit_code"] = completed.returncode
        return result
    match = re.fullmatch(item["version_pattern"], output)
    if match is None or match.groupdict().get("version") != item["version"]:
        result["status"] = "MISMATCH"
        return result
    result["status"] = "PASS"
    return result


def _check_lockfiles(manifest: dict[str, Any], root: Path = ROOT) -> list[dict[str, Any]]:
    pnpm = next((item for item in manifest["tools"] if item["id"] == "pnpm"), None)
    if pnpm is None:
        return [{"id": "dependency_lockfiles", "status": "INCOMPLETE", "detail": "pnpm pin is missing"}]
    if not manifest["lockfiles"]:
        return [{"id": "dependency_lockfiles", "status": "INCOMPLETE", "detail": "no dependency lockfiles are declared"}]
    manager_spec = f"pnpm@{pnpm['version']}+sha512.{pnpm['integrity_sha512']}"
    results: list[dict[str, Any]] = []
    for entry in manifest["lockfiles"]:
        relative = Path(entry["path"])
        lockfile = root / relative
        result: dict[str, Any] = {"id": "dependency_lockfile", "path": relative.as_posix()}
        package_json = lockfile.parent / "package.json"
        # Reject symlinks in every path component, not only at the leaf. A
        # checkout/apps/web symlink could otherwise make an external lock and
        # package.json appear to be repository-owned inputs.
        symlink_component: str | None = None
        for candidate in (lockfile, package_json):
            current = root
            for part in candidate.relative_to(root).parts:
                current = current / part
                if current.is_symlink():
                    symlink_component = current.relative_to(root).as_posix()
                    break
            if symlink_component is not None:
                break
        if symlink_component is not None:
            result.update(status="ESCAPES", detail=f"repository lock path contains symlink component: {symlink_component}")
            results.append(result)
            continue
        if not lockfile.is_file() or not package_json.is_file():
            result.update(status="MISSING", detail="lockfile or adjacent package.json is missing")
            results.append(result)
            continue
        root_resolved = root.resolve()
        lock_resolved = lockfile.resolve()
        package_resolved = package_json.resolve()
        if not lock_resolved.is_relative_to(root_resolved) or not package_resolved.is_relative_to(root_resolved):
            result.update(status="ESCAPES", detail="lockfile or adjacent package.json resolves outside the checkout")
            results.append(result)
            continue
        try:
            package = json.loads(package_resolved.read_text(encoding="utf-8"))
            first_line = lock_resolved.read_text(encoding="utf-8").splitlines()[0]
        except (OSError, UnicodeError, json.JSONDecodeError, IndexError) as exc:
            result.update(status="INVALID", detail=type(exc).__name__)
            results.append(result)
            continue
        if not isinstance(package, dict):
            result.update(status="INVALID", detail="package.json must contain a JSON object")
            results.append(result)
            continue
        match = re.fullmatch(r"lockfileVersion:\s*['\"]?([^'\"\s]+)['\"]?", first_line)
        observed_version = match.group(1) if match else None
        result["sha256"] = hashlib.sha256(lock_resolved.read_bytes()).hexdigest()
        result["lockfile_version"] = observed_version
        result["status"] = (
            "PASS"
            if entry["mode"] == "pnpm --frozen-lockfile"
            and observed_version == entry["lockfile_version"]
            and package.get("packageManager") == manager_spec
            else "MISMATCH"
        )
        if result["status"] != "PASS":
            result["detail"] = "lock mode, lockfile version, or package-manager integrity pin is incompatible"
        results.append(result)
    return results


def verify(*, containers: bool = False, path: str | None = None, manifest_path: Path = MANIFEST, environment: dict[str, str] | None = None) -> dict[str, Any]:
    manifest = _load_manifest(manifest_path)
    key = _host_key()
    supported = any((entry.get("os"), entry.get("arch")) == key for entry in manifest["supported_hosts"])
    env = dict(environment if environment is not None else os.environ)
    if path is not None:
        env["PATH"] = path
    report: dict[str, Any] = {
        "host": {"os": key[0], "arch": key[1]},
        "supported_host": supported,
        "manifest_status": manifest.get("status", "UNSPECIFIED"),
        "checks": [],
    }
    if not supported:
        report["status"] = "BLOCKED"
        report["reason"] = "host is not explicitly supported by the manifest"
        return report
    for item in manifest["tools"]:
        if item["role"] == "container_profile" and not containers:
            continue
        report["checks"].append(_check_tool(item, env, timeout=20.0 if item["id"] == "pnpm" else 4.0))
    report["checks"].extend(_check_lockfiles(manifest))
    catalog = manifest.get("artifacts", {}).get(f"{key[0]}-{key[1]}", {})
    artifact_acquisition_ready = all(
        isinstance(catalog.get(name), dict) and bool(catalog[name].get("url")) and bool(catalog[name].get("sha256"))
        for name in ("node", "go", "rustup_init")
    ) and bool(catalog.get("rustup_init", {}).get("version"))
    report["checks"].append({
        "id": "verified_tool_artifacts",
        "status": "PASS" if artifact_acquisition_ready else "INCOMPLETE",
        "detail": "host has pinned HTTPS archive SHA-256 values plus exact rustup and pnpm integrity pins" if artifact_acquisition_ready else "host artifact catalog is incomplete",
    })
    failures = [check for check in report["checks"] if check["status"] != "PASS"]
    if containers:
        # `docker --version` is only a client check. A live daemon is required
        # for the explicitly requested container profile.
        docker = shutil.which("docker", path=env.get("PATH"))
        daemon = {"id": "docker_daemon", "status": "MISSING"}
        if docker:
            try:
                completed = subprocess.run(
                    [docker, "info", "--format", "{{.ServerVersion}}"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                    check=False,
                    env=env,
                    shell=False,
                )
                server = completed.stdout.strip()
                if completed.returncode == 0 and server:
                    daemon.update(status="PASS", server_version=server[:80])
                else:
                    daemon.update(status="UNAVAILABLE", detail="daemon did not return server information")
            except (OSError, subprocess.TimeoutExpired) as exc:
                daemon.update(status="UNAVAILABLE", detail=type(exc).__name__)
        report["checks"].append(daemon)
        failures = [check for check in report["checks"] if check["status"] != "PASS"]
    report["status"] = "PASS" if not failures else "BLOCKED"
    report["artifact_acquisition_ready"] = artifact_acquisition_ready
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--containers", action="store_true", help="also require exact Docker versions and a reachable daemon")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)
    try:
        result = verify(containers=args.containers)
    except SetupError as exc:
        result = {"status": "BLOCKED", "reason": str(exc)}
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(f"development prerequisites: {result['status']}")
        for check in result.get("checks", []):
            detail = check.get("reported", check.get("detail", check.get("server_version", "")))
            print(f"{check['id']}: {check['status']} {detail}".rstrip())
        if result.get("reason"):
            print(result["reason"])
        if not result.get("artifact_acquisition_ready", False):
            print("verified tool artifact digests are incomplete; no acquisition is enabled")
    return 0 if result.get("status") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
