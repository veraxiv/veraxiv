import { spawn } from "node:child_process";
import { lstatSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { createHash } from "node:crypto";
import type { PolicySigner, SignedEnvelope } from "./policy-lifecycle.js";

const identifier = /^[A-Za-z0-9._:-]{1,128}$/;
/** Only explicit workload federation crosses the hosted child-process boundary. */
const credentialEnvironment = ["AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_SESSION_NAME", "AWS_EC2_METADATA_DISABLED"] as const;
const forbiddenCredentialEnvironment = ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
  "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
  "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
  "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "AWS_CONTAINER_AUTHORIZATION_TOKEN"] as const;


export class RustManagedPolicySigner implements PolicySigner {
  private readonly environment: NodeJS.ProcessEnv;
  constructor(private readonly executable: string, private readonly configurationDirectory: string, env: NodeJS.ProcessEnv = process.env) {
    if (!isAbsolute(executable) || !isAbsolute(configurationDirectory) || executable.split("/").at(-1) !== "veraxiv-kms-policy-signer") throw new Error("MANAGED_SIGNER_CONFIGURATION_INVALID");
    const directory = lstatSync(configurationDirectory);
    if (!directory.isDirectory() || directory.isSymbolicLink() || !process.geteuid || directory.uid !== process.geteuid()
      || (directory.mode & 0o777) !== 0o700) throw new Error("PRIVATE_MANAGED_SIGNER_DIRECTORY_REQUIRED");
    this.environment = { PATH: "/usr/bin:/bin", LANG: "C", LC_ALL: "C", HOME: "/nonexistent", VERAXIV_RUNTIME_MODE: "HOSTED_MANAGED" };
    for (const name of credentialEnvironment) if (env[name]) this.environment[name] = env[name];
    // Static access keys are intentionally unsupported by the hosted signer.
    if (forbiddenCredentialEnvironment.some((name) => env[name] !== undefined) || Object.keys(env).some((key) => key.startsWith("AWS_ENDPOINT_URL"))) throw new Error("MANAGED_WORKLOAD_CREDENTIALS_REQUIRED");
  }

  private configuration(tenantId: string) {
    if (!identifier.test(tenantId)) throw new Error("SIGNER_SCOPE_INVALID");
    return join(this.configurationDirectory, `${tenantId}.json`);
  }

  private execute(configuration: string, payload?: Readonly<Record<string,unknown>>): Promise<Buffer> {
    return new Promise((resolve,reject) => {
      const child = spawn(this.executable, payload ? [configuration] : [configuration,"--public-metadata"], {
        env:this.environment, stdio:["pipe","pipe","pipe"], shell:false,
      });
      let settled = false;
      let size = 0;
      const chunks: Buffer[] = [];
      const fail = () => { if (!settled) { settled=true; clearTimeout(timer); child.kill("SIGKILL"); reject(new Error("MANAGED_SIGNER_UNAVAILABLE")); } };
      const timer = setTimeout(fail,15_000);
      child.on("error",fail);
      child.stdin.on("error",fail);
      child.stdout.on("error",fail);
      child.stderr.on("error",fail);
      child.stdout.on("data",(chunk: Buffer) => {
        size += chunk.length;
        if (size > (payload ? 1_048_576 : 16_384)) return fail();
        chunks.push(chunk);
      });
      // Drain diagnostics without returning/logging credentials or provider text.
      child.stderr.on("data",() => {});
      child.on("close",(code) => {
        if (settled) return;
        if (code !== 0 || !size) return fail();
        settled=true; clearTimeout(timer); resolve(Buffer.concat(chunks));
      });
      const input = payload ? Buffer.from(JSON.stringify(payload)) : Buffer.alloc(0);
      if (input.length > 1_047_552) return fail();
      child.stdin.end(input);
    });
  }

  async publicMetadata(tenantId?: string) {
    if (!tenantId) throw new Error("SIGNER_SCOPE_REQUIRED");
    const bytes = await this.execute(this.configuration(tenantId));
    let value: Record<string,unknown>;
    try { value=JSON.parse(bytes.toString("utf8")) as Record<string,unknown>; } catch { throw new Error("SIGNER_METADATA_INVALID"); }
    if (!value || value.tenant_id !== tenantId || value.algorithm !== "P256"
      || ["issuer","bundle_key_id","activation_key_id"].some((key) => typeof value[key] !== "string" || !identifier.test(value[key] as string))
      || value.bundle_key_id === value.activation_key_id) throw new Error("SIGNER_METADATA_INVALID");
    return Object.freeze({tenant_id:tenantId,issuer:value.issuer as string,bundle_key_id:value.bundle_key_id as string,
      activation_key_id:value.activation_key_id as string,algorithm:"P256" as const});
  }

  async sign(kind: "policy-bundle" | "policy-activation", payload: Readonly<Record<string,unknown>>): Promise<SignedEnvelope> {
    if (payload.kind !== kind || typeof payload.tenant_id !== "string" || payload.algorithm !== "P256") throw new Error("SIGNER_SCOPE_INVALID");
    const bytes = await this.execute(this.configuration(payload.tenant_id),payload);
    return Object.freeze({bytes:Uint8Array.from(bytes),digest:`sha256:${createHash("sha256").update(bytes).digest("hex")}`});
  }
}
