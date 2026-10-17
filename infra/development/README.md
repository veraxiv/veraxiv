# T00 development prerequisites

`toolchain.json` currently qualifies Darwin arm64 only. Node, Go and the
versioned rustup-init archive are SHA-256 pinned. Rustup itself is pinned at
1.29.1 and installs the exact Rust 1.98.1 channel, using upstream channel and
component checksums over HTTPS. The pnpm 11.25.0 tarball is pinned by its
registry SHA-512 integrity in `apps/web/package.json`. This distinguishes
repository-recorded archive hashes from upstream Rust component checksums;
Linux x86_64 remains unqualified until clean-copy execution and review pass.
The checker also verifies the installed rustfmt and clippy executables, so a
compiler-only Rust installation is incomplete.
Bootstrap rejects any presence (including an empty value) of
`RUSTUP_DIST_SERVER`, `RUSTUP_DIST_ROOT`, `RUSTUP_UPDATE_ROOT`,
`COREPACK_NPM_REGISTRY`, `COREPACK_NPM_URL`, or `COREPACK_INTEGRITY_KEYS`
before creating tool directories, downloading, or running tools. Unset these
variables before setup; alternative registries/distributions are not a qualified
profile. Errors name variables without exposing their values.
`check.py` is read-only and fails
closed when an executable is missing, its version differs, the host is
unsupported, or the optional container profile cannot reach its daemon.

Run from the repository root:

```sh
python3.12 infra/development/bootstrap.py
export PATH="$PWD/.tools/node/bin:$PWD/.tools/go/bin:$PWD/.tools/cargo/bin:$PATH"
export RUSTUP_HOME="$PWD/.tools/rustup" CARGO_HOME="$PWD/.tools/cargo" COREPACK_HOME="$PWD/.tools/corepack"
python3.12 infra/development/check.py --json
python3.12 infra/development/check.py --containers --json
```

Bootstrap must run under Python 3.12.13; the checker verifies that exact
interpreter rather than resolving a potentially different `python3` from PATH.
Bootstrap downloads only manifest-listed HTTPS artifacts, verifies SHA-256
before extraction, installs under `.tools/`, and never changes profiles or
system toolchains. It rejects symlinks in managed storage/cache directories
before network activity. Rustup is invoked with explicit workspace `RUSTUP_HOME` and
`CARGO_HOME`, `--no-modify-path`, the pinned Rust version and required
components. Corepack activates the exact pnpm version and SHA-512 integrity
pinned by `apps/web` inside workspace `COREPACK_HOME`. The read-only checker
rejects missing/incompatible lockfiles and records their SHA-256 digests.
Malformed UTF-8 in lock/package files and non-object `package.json` values
return `INVALID` checks without changing either input file.
Python 3.12.13 must already be available on PATH.
The first check verifies Python, Node, pnpm, Rust/Cargo and Go. The optional
container check also checks exact Docker CLI/Compose versions and asks the
already-running daemon for its server version.

No product service is part of the T00 setup profile. The Docker check is a
separate opt-in prerequisite for later container-backed work; a CLI version
alone does not establish daemon readiness. Bootstrap refuses incompatible
existing `.tools` installations rather than overwriting them; remove only the
explicitly task-owned `.tools` directory to reinstall.

The host-side `verify_clean_copy.py` gate excludes `.pnpm-store` directories,
along with tool caches and dependency trees, from its source scan and Git
snapshot. pnpm's cached project symlinks are not source artifacts. Symlinks
in included source remain rejected. Implementer sessions check installed tools
and local acceptance; the orchestrator runs cold clean-copy acquisition after
the tester role.

Official distribution and toolchain references:

- [Node.js official releases](https://nodejs.org/download/release/)
- [pnpm installation and version requirements](https://pnpm.io/installation/)
- [Rust release announcements](https://blog.rust-lang.org/releases/)
- [Go official downloads and checksums](https://go.dev/dl/?mode=json)
- [Python 3.12.13 release files](https://www.python.org/downloads/release/python-31213/)
- [Docker Engine release notes](https://docs.docker.com/engine/release-notes/)
- [Docker Compose release notes](https://docs.docker.com/compose/release-notes/)
