import { lstat, readFile } from "node:fs/promises";
import { isAbsolute, join } from "node:path";
import { spawn } from "node:child_process";
const identityPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const MAX_ENVELOPE_BYTES = 1_048_576;

export type VerifiedDecisionEvaluation = Readonly<{
  payload: Readonly<Record<string, unknown>>;
  facts: Readonly<Record<string, unknown>>;
}>;

export interface DecisionEvaluationVerifier {
  verify(tenantId: string, envelope: unknown): Promise<VerifiedDecisionEvaluation>;
}

/**
 * Rust catalog verifier with deployment-owned per-tenant public-key trust files.
 * Request data can select an evaluation envelope, never a key, verifier config,
 * or trust root. Trust files must be regular, process-owned, and not writable
 * by group/other; the Rust verifier enforces key validity and signed schema.
 */
export class RustDecisionEvaluationVerifier implements DecisionEvaluationVerifier {
  constructor(private readonly executable: string, private readonly trustDirectory: string) {
    if (!isAbsolute(executable) || !isAbsolute(trustDirectory)) throw new Error("EVALUATION_VERIFIER_CONFIGURATION_INVALID");
  }

  async verify(tenantId: string, envelope: unknown): Promise<VerifiedDecisionEvaluation> {
    if (!identityPattern.test(tenantId) || !envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
      throw new Error("EVALUATION_ENVELOPE_INVALID");
    }
    const value = envelope as Record<string, unknown>;
    if (Object.keys(value).sort().join(",") !== "payload,signature" || typeof value.signature !== "string"
      || !value.payload || typeof value.payload !== "object" || Array.isArray(value.payload)) throw new Error("EVALUATION_ENVELOPE_INVALID");
    const encoded = Buffer.from(JSON.stringify(value), "utf8");
    if (encoded.length === 0 || encoded.length > MAX_ENVELOPE_BYTES) throw new Error("EVALUATION_ENVELOPE_INVALID");

    const root = await lstat(this.trustDirectory).catch(() => undefined);
    const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
    if (!root?.isDirectory() || root.isSymbolicLink() || root.mode & 0o022 || uid !== undefined && root.uid !== uid) {
      throw new Error("EVALUATION_TRUST_UNAVAILABLE");
    }
    const configPath = join(this.trustDirectory, `${tenantId}.json`);
    const configStat = await lstat(configPath).catch(() => undefined);
    if (!configStat?.isFile() || configStat.isSymbolicLink() || configStat.size > 65_536
      || configStat.mode & 0o022 || uid !== undefined && configStat.uid !== uid) throw new Error("EVALUATION_TRUST_UNAVAILABLE");
    const rawConfig = await readFile(configPath);
    let config: unknown;
    try { config = JSON.parse(rawConfig.toString("utf8")); } catch { throw new Error("EVALUATION_TRUST_UNAVAILABLE"); }
    if (!config || typeof config !== "object" || Array.isArray(config)) throw new Error("EVALUATION_TRUST_UNAVAILABLE");
    const trust = config as Record<string, unknown>;
    if (trust.expected_kind !== "decision-evaluation" || trust.trusted_tenant !== tenantId || trust.p256_enabled !== false
      || !Array.isArray(trust.keys) || trust.keys.length < 1 || trust.keys.length > 256
      || trust.keys.some((key) => !key || typeof key !== "object" || Array.isArray(key)
        || (key as Record<string, unknown>).tenant_id !== tenantId
        || (key as Record<string, unknown>).kind !== "decision-evaluation")) throw new Error("EVALUATION_TRUST_UNAVAILABLE");

    try {
      const output = await new Promise<string>((resolve, reject) => {
        const child = spawn(this.executable, [configPath], {
          stdio: ["pipe", "pipe", "ignore"], windowsHide: true,
          env: { PATH: process.env.PATH ?? "/usr/bin:/bin", LANG: "C", LC_ALL: "C" },
        });
        const chunks: Buffer[] = [];
        let size = 0;
        const timer = setTimeout(() => { child.kill("SIGKILL"); reject(new Error("EVALUATION_VERIFIER_TIMEOUT")); }, 5_000);
        child.stdout.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > 16_384) { child.kill("SIGKILL"); reject(new Error("EVALUATION_VERIFIER_OUTPUT_INVALID")); }
          else chunks.push(chunk);
        });
        child.once("error", () => { clearTimeout(timer); reject(new Error("EVALUATION_VERIFIER_UNAVAILABLE")); });
        child.once("close", (code) => {
          clearTimeout(timer);
          if (code !== 0) reject(new Error("EVALUATION_SIGNATURE_INVALID"));
          else resolve(Buffer.concat(chunks).toString("utf8"));
        });
        child.stdin.end(encoded);
      });
      const facts: unknown = JSON.parse(output);
      if (!facts || typeof facts !== "object" || Array.isArray(facts)) throw new Error("EVALUATION_SIGNATURE_INVALID");
      const payload = value.payload as Record<string, unknown>;
      const verified = facts as Record<string, unknown>;
      if (verified.kind !== "decision-evaluation" || verified.tenant_id !== tenantId
        || verified.issuer !== payload.issuer || verified.key_id !== payload.key_id) throw new Error("EVALUATION_SIGNATURE_INVALID");
      return Object.freeze({ payload: Object.freeze({ ...payload }), facts: Object.freeze(verified) });
    } catch {
      throw new Error("EVALUATION_SIGNATURE_INVALID");
    }
  }
}
