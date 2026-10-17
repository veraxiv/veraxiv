#!/usr/bin/env python3
"""Install the pinned development tools into this checkout's .tools directory."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

import check as devcheck


ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / ".tools"
MAX_DOWNLOAD = 600 * 1024 * 1024
SOURCE_OVERRIDES = (
    "RUSTUP_DIST_SERVER", "RUSTUP_DIST_ROOT", "RUSTUP_UPDATE_ROOT",
    "COREPACK_NPM_REGISTRY", "COREPACK_NPM_URL", "COREPACK_INTEGRITY_KEYS",
)


def _reject_source_overrides(environment: dict[str, str]) -> None:
    present = [name for name in SOURCE_OVERRIDES if name in environment]
    if present:
        # Values may contain credentials; diagnostics disclose names only.
        raise devcheck.SetupError("toolchain source overrides are forbidden: " + ", ".join(present))


def _host_id() -> str:
    os_name, arch = devcheck._host_key()
    arch = {"x86_64": "x86_64", "arm64": "arm64"}.get(arch, arch)
    return f"{os_name}-{arch}"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verified_download(spec: dict, destination: Path) -> Path:
    url = spec.get("url")
    expected = spec.get("sha256")
    parsed = urllib.parse.urlparse(url or "")
    if parsed.scheme != "https" or not parsed.hostname:
        raise devcheck.SetupError("artifact URL must use HTTPS")
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise devcheck.SetupError("artifact SHA-256 is missing or malformed")
    if destination.is_symlink():
        raise devcheck.SetupError(f"cached artifact must not be a symlink: {destination.name}")
    if destination.exists():
        if _sha256(destination) != expected:
            raise devcheck.SetupError(f"existing cached artifact has the wrong digest: {destination.name}")
        return destination

    request = urllib.request.Request(url, headers={"User-Agent": "veraxiv-dev-bootstrap/1"})
    with urllib.request.urlopen(request, timeout=60) as response:
        final_url = urllib.parse.urlparse(response.geturl())
        if final_url.scheme != "https":
            raise devcheck.SetupError("artifact redirected to a non-HTTPS URL")
        total = 0
        digest = hashlib.sha256()
        fd, temporary_name = tempfile.mkstemp(prefix="download-", dir=destination.parent)
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "wb") as output:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_DOWNLOAD:
                        raise devcheck.SetupError("artifact exceeds configured size limit")
                    digest.update(chunk)
                    output.write(chunk)
            if digest.hexdigest() != expected:
                raise devcheck.SetupError(f"SHA-256 mismatch for {destination.name}")
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)
    return destination


def _install_archive(archive: Path, archive_root: str, destination: Path) -> None:
    if destination.exists():
        raise devcheck.SetupError(f"refusing to overwrite existing {destination.relative_to(ROOT)}")
    staging = Path(tempfile.mkdtemp(prefix="extract-", dir=TOOLS))
    try:
        with tarfile.open(archive, mode="r:*") as bundle:
            members = bundle.getmembers()
            roots = {Path(member.name).parts[0] for member in members if Path(member.name).parts}
            if roots != {archive_root}:
                raise devcheck.SetupError("archive has an unexpected top-level layout")
            # Python's data filter rejects traversal and links escaping staging.
            bundle.extractall(staging, members=members, filter="data")
        extracted = staging / archive_root
        if not extracted.is_dir():
            raise devcheck.SetupError("expected archive root is missing")
        os.replace(extracted, destination)
    except (tarfile.TarError, tarfile.FilterError, OSError) as exc:
        raise devcheck.SetupError(f"safe archive extraction failed: {type(exc).__name__}") from exc
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def _tool_env() -> dict[str, str]:
    env = dict(os.environ)
    _reject_source_overrides(env)
    env["RUSTUP_HOME"] = str(TOOLS / "rustup")
    env["CARGO_HOME"] = str(TOOLS / "cargo")
    env["COREPACK_HOME"] = str(TOOLS / "corepack")
    env["PATH"] = os.pathsep.join(
        [str(TOOLS / "node" / "bin"), str(TOOLS / "go" / "bin"), str(TOOLS / "cargo" / "bin"), env.get("PATH", "")]
    )
    return env


def _prepare_tools_directory() -> None:
    expected = ROOT.resolve() / ".tools"
    if TOOLS.is_symlink():
        raise devcheck.SetupError("workspace .tools tool root is a symlink")
    TOOLS.mkdir(exist_ok=True)
    if not TOOLS.is_dir() or TOOLS.resolve() != expected:
        raise devcheck.SetupError("workspace .tools directory resolves outside the checkout")
    for relative in (
        "cache",
        "node",
        "node/bin",
        "go",
        "go/bin",
        "rustup",
        "cargo",
        "cargo/bin",
        "corepack",
    ):
        managed = TOOLS / relative
        if managed.is_symlink():
            raise devcheck.SetupError(f"managed tool directory is a symlink: {relative}")
        if managed.exists() and (not managed.is_dir() or not managed.resolve().is_relative_to(expected)):
            raise devcheck.SetupError(f"managed tool path resolves outside the workspace: {relative}")


def bootstrap() -> dict:
    _reject_source_overrides(dict(os.environ))
    if not sys.version_info[:3] == (3, 12, 13):
        raise devcheck.SetupError("bootstrap requires the pinned host Python 3.12.13")
    manifest = devcheck._load_manifest()
    host = _host_id()
    artifacts = manifest.get("artifacts", {}).get(host)
    if not isinstance(artifacts, dict) or not {"node", "go", "rustup_init"}.issubset(artifacts):
        raise devcheck.SetupError(f"no complete verified tool catalog for {host}")
    _prepare_tools_directory()

    cache = TOOLS / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    for name in ("node", "go"):
        spec = artifacts[name]
        filename = Path(urllib.parse.urlparse(spec["url"]).path).name
        downloaded = _verified_download(spec, cache / filename)
        target = TOOLS / name
        if target.exists():
            tool = next(item for item in manifest["tools"] if item["id"] == name)
            local_env = dict(os.environ)
            local_env["PATH"] = str(target / "bin") + os.pathsep + local_env.get("PATH", "")
            if devcheck._check_tool(tool, local_env, timeout=10)["status"] != "PASS":
                raise devcheck.SetupError(f"existing {target.relative_to(ROOT)} installation is not the pinned version")
        else:
            _install_archive(downloaded, spec["archive_root"], target)

    rustup_spec = artifacts["rustup_init"]
    rustup_path = _verified_download(rustup_spec, cache / "rustup-init")
    rustup_path.chmod(0o755)
    env = _tool_env()
    rustup_home = Path(env["RUSTUP_HOME"])
    cargo_home = Path(env["CARGO_HOME"])
    rust_version = next(item["version"] for item in manifest["tools"] if item["id"] == "rustc")
    rustup = cargo_home / "bin" / "rustup"
    if rustup.exists():
        subprocess.run([str(rustup), "default", rust_version], cwd=ROOT, env=env, stdin=subprocess.DEVNULL, check=True, timeout=120)
    elif rustup_home.exists() or cargo_home.exists():
        raise devcheck.SetupError("partial workspace Rust installation exists; refusing to overwrite it")
    else:
        rustup_home.mkdir(parents=True)
        cargo_home.mkdir(parents=True)
        try:
            subprocess.run(
                [str(rustup_path), "-y", "--no-modify-path", "--profile", "minimal", "--default-toolchain", rust_version, "--component", "rustfmt", "--component", "clippy"],
                cwd=ROOT,
                env=env,
                stdin=subprocess.DEVNULL,
                check=True,
                timeout=900,
            )
        except BaseException:
            # These homes were absent before this invocation created them.
            # Roll back only this incomplete install, never an existing tools tree.
            shutil.rmtree(rustup_home, ignore_errors=True)
            shutil.rmtree(cargo_home, ignore_errors=True)
            raise

    # `rustup default` can point at an existing toolchain without installing
    # the repository-required components. Ensure both branches of setup have
    # the same formatter/linter before the read-only version check runs.
    subprocess.run(
        [str(rustup), "component", "add", "--toolchain", rust_version, "rustfmt", "clippy"],
        cwd=ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=180,
    )

    corepack = TOOLS / "node" / "bin" / "corepack"
    subprocess.run([str(corepack), "enable", "--install-directory", str(TOOLS / "node" / "bin")], cwd=ROOT, env=env, stdin=subprocess.DEVNULL, check=True, timeout=60)
    pnpm = next(item for item in manifest["tools"] if item["id"] == "pnpm")
    pnpm_spec = f"pnpm@{pnpm['version']}+sha512.{pnpm['integrity_sha512']}"
    package = json.loads((ROOT / "apps" / "web" / "package.json").read_text(encoding="utf-8"))
    if package.get("packageManager") != pnpm_spec:
        raise devcheck.SetupError("apps/web packageManager integrity does not match the verified pnpm pin")
    subprocess.run([str(corepack), "prepare", pnpm_spec, "--activate"], cwd=ROOT, env=env, stdin=subprocess.DEVNULL, check=True, timeout=180)

    report = devcheck.verify(path=env["PATH"], manifest_path=devcheck.MANIFEST, environment=env)
    if report.get("status") != "PASS":
        raise devcheck.SetupError("installed tools failed exact-version verification: " + json.dumps(report, sort_keys=True))
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args(argv)
    try:
        report = bootstrap()
    except (devcheck.SetupError, OSError, subprocess.SubprocessError, StopIteration) as exc:
        print(f"bootstrap blocked: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
