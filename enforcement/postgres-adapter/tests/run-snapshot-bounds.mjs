// Task-scoped PostgreSQL snapshot checks, with an owned disposable database.
import { spawn, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import pg from "../../../services/control/node_modules/pg/lib/index.js";
const root = fileURLToPath(new URL("../../../", import.meta.url));
if (process.argv.slice(2).some((arg) => arg !== "--include-existing"))
  throw Error("Unsupported snapshot test option");
const includeExisting = process.argv.includes("--include-existing");
const name = `veraxiv-s35-snapshot-${randomUUID()}`;
let pool, child;
function docker(args) {
  const result = spawnSync("docker", args, {
    encoding: "utf8",
    timeout: 30000,
  });
  if (result.status !== 0)
    throw Error(
      `Owned snapshot database operation failed: ${result.stderr.slice(0, 300)}`,
    );
  return result.stdout.trim();
}
function remove() {
  spawnSync("docker", ["rm", "-f", "-v", name], {
    stdio: "ignore",
    timeout: 30000,
  });
}
for (const signal of ["SIGINT", "SIGTERM"])
  process.once(signal, () => {
    child?.kill(signal);
    remove();
    process.exit(signal === "SIGINT" ? 130 : 143);
  });
try {
  docker([
    "run",
    "-d",
    "--rm",
    "--name",
    name,
    "--label",
    "veraxiv.task=S35-snapshot-bounds",
    "-p",
    "127.0.0.1::5432",
    "-e",
    "POSTGRES_PASSWORD=synthetic-snapshot-only",
    "-e",
    "POSTGRES_DB=snapshot_task",
    "veraxiv-postgres:17.6-local",
    "postgres",
  ]);
  const port = Number(docker(["port", name, "5432/tcp"]).split(":").at(-1));
  pool = new pg.Pool({
    host: "127.0.0.1",
    port,
    database: "snapshot_task",
    user: "postgres",
    password: "synthetic-snapshot-only",
    connectionTimeoutMillis: 1000,
  });
  let ready = false;
  for (let i = 0; i < 40; i++) {
    try {
      await pool.query("SELECT 1");
      ready = true;
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  if (!ready) throw Error("Owned snapshot database did not become ready");
  if (includeExisting) await pool.query("CREATE DATABASE veraxiv_s18_test");
  const env = {
    ...process.env,
    PATH: `${resolve(root, ".tools/cargo/bin")}:${process.env.PATH}`,
    CARGO_HOME: resolve(root, ".tools/cargo"),
    RUSTUP_HOME: resolve(root, ".tools/rustup"),
    S35_POSTGRES_DSN: `postgresql://postgres:synthetic-snapshot-only@127.0.0.1:${port}/snapshot_task`,
    S18_POSTGRES_DSN: `postgresql://postgres:synthetic-snapshot-only@127.0.0.1:${port}/veraxiv_s18_test`,
  };
  child = spawn(
    resolve(root, ".tools/cargo/bin/cargo"),
    [
      "test",
      "--offline",
      "--locked",
      "--manifest-path",
      resolve(root, "enforcement/postgres-adapter/Cargo.toml"),
      ...(includeExisting ? [] : ["snapshot_bounds_tests"]),
      "--",
      "--nocapture",
    ],
    { cwd: root, env, stdio: "inherit" },
  );
  const result = await new Promise((yes, no) => {
    child.once("error", no);
    child.once("exit", (code, signal) => yes(code ?? (signal ? 1 : 0)));
  });
  if (result !== 0) process.exitCode = result;
} finally {
  await pool?.end();
  remove();
}
