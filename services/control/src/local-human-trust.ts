/** Local product trust refresh, not an agent harness or a token issuer. */
import { randomBytes } from "node:crypto";
import { closeSync, constants, fstatSync, fsyncSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import {rejectDuplicateJsonKeys} from "./strict-json.js";

const identityMode=process.argv.includes("--identity");
const delegationMode=process.argv.includes("--delegation");
const owner=delegationMode?21002:identityMode?21001:21003;
const configPath = delegationMode?"/run/delegation-human-trust/config.json":identityMode?"/run/identity-config/service.json":"/run/gateway-config/service.json";
const trustPath = delegationMode?"/run/delegation-human-trust/human-trust.json":identityMode?"/run/identity-config/human-trust.json":"/run/gateway-config/human-trust.json";
function configuration() {
  if (process.env.VERAXIV_LOCAL_BOOTSTRAP !== "development-only" || !process.geteuid || process.geteuid() !== owner) throw new Error("LOCAL_TRUST_UID_REQUIRED");
  const file = openSync(configPath,constants.O_RDONLY|constants.O_NOFOLLOW);
  try {
    const metadata = fstatSync(file);
    if (!metadata.isFile() || metadata.uid!==owner || (metadata.mode&0o777)!==0o600 || metadata.size>65536) throw new Error("PRIVATE_TRUST_CONFIG_REQUIRED");
    const bytes = readFileSync(file,"utf8");
    rejectDuplicateJsonKeys(bytes);
    const config = JSON.parse(bytes) as {tenant_id?:string;development_only?:boolean;development_local?:boolean;admin_tenants?:string[];human_admin?:{profile?:{issuer?:string;audience?:string};jwks_path?:string};approval?:{issuer?:string;audience?:string;jwks_path?:string}};
    const scope=identityMode||delegationMode?{...config.human_admin?.profile,jwks_path:config.human_admin?.jwks_path}:config.approval;
    if ((delegationMode?(config.development_only!==true||config.tenant_id!=="tenant-local"):identityMode?(config.development_local!==true || config.admin_tenants?.length!==1 || config.admin_tenants[0]!=="tenant-local"):config.tenant_id!=="tenant-local")
      || scope?.jwks_path!==trustPath || scope.audience!=="veraxiv-console" || scope.issuer!==process.env.VERAXIV_OIDC_ISSUER) throw new Error("LOCAL_TRUST_SCOPE_MISMATCH");
    const issuer = new URL(scope.issuer!);
    if (issuer.protocol!=="https:" || issuer.username || issuer.password || issuer.search || issuer.hash) throw new Error("HTTPS_ISSUER_REQUIRED");
    return {issuer:scope.issuer!,audience:scope.audience};
  } finally { closeSync(file); }
}

async function refresh() {
  const scope = configuration();
  const ttl = Number(process.env.VERAXIV_LOCAL_HUMAN_TRUST_TTL_SECONDS);
  if (!Number.isSafeInteger(ttl) || ttl<60 || ttl>900) throw new Error("LOCAL_TRUST_TTL_REQUIRED");
  const response = await fetch(`${scope.issuer}/protocol/openid-connect/certs`,{redirect:"error",signal:AbortSignal.timeout(5000),headers:{accept:"application/json"}});
  if (!response.ok || !response.headers.get("content-type")?.startsWith("application/json")) throw new Error("ISSUER_TRUST_UNAVAILABLE");
  const reader = response.body?.getReader();
  if (!reader) throw new Error("ISSUER_TRUST_UNAVAILABLE");
  let size = 0;
  const chunks: Buffer[] = [];
  for (;;) {
    const {done,value} = await reader.read();
    if (done) break;
    size+=value.length;
    if (size>65536) { await reader.cancel(); throw new Error("ISSUER_KEYS_TOO_LARGE"); }
    chunks.push(Buffer.from(value));
  }
  const source = Buffer.concat(chunks).toString("utf8");
  rejectDuplicateJsonKeys(source);
  const jwks = JSON.parse(source) as { keys?: unknown[] };
  if (!Array.isArray(jwks.keys) || jwks.keys.length>64) throw new Error("ISSUER_KEYS_INVALID");
  const seen = new Set<string>();
  const keys = jwks.keys.filter((value) => {
    if (!value || typeof value!=="object" || Array.isArray(value)) throw new Error("ISSUER_KEYS_INVALID");
    const key = value as Record<string,unknown>;
    return key.use==="sig" && key.kty==="RSA" && key.alg==="RS256";
  }).map((value) => {
    const key = value as Record<string,unknown>;
    if (typeof key.kid!=="string" || !key.kid || key.kid.length>128 || seen.has(key.kid)
      || typeof key.n!=="string" || !/^[A-Za-z0-9_-]+$/.test(key.n) || Buffer.from(key.n,"base64url").length<256 || Buffer.from(key.n,"base64url").length>1024
      || typeof key.e!=="string" || key.e!=="AQAB") throw new Error("ISSUER_KEYS_INVALID");
    seen.add(key.kid);
    return {kty:"RSA",alg:"RS256",use:"sig",kid:key.kid,n:key.n,e:key.e};
  });
  if (!keys.length || keys.length>16) throw new Error("ISSUER_KEYS_UNAVAILABLE");
  const bytes = JSON.stringify({...scope,fresh_until:Math.floor(Date.now()/1000)+ttl,jwks:{keys}});
  if (Buffer.byteLength(bytes,"utf8")>65536) throw new Error("ISSUER_KEYS_TOO_LARGE");
  const temporary = `${trustPath}.${randomBytes(16).toString("hex")}.new`;
  const file = openSync(temporary,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
  try { writeFileSync(file,bytes,"utf8"); fsyncSync(file); }
  catch (error) { try { unlinkSync(temporary); } catch {} throw error; }
  finally { closeSync(file); }
  renameSync(temporary,trustPath);
  const directory = openSync(dirname(trustPath),constants.O_RDONLY|constants.O_DIRECTORY);
  try { fsyncSync(directory); } finally { closeSync(directory); }
  return ttl;
}

async function main() {
  const args=process.argv.slice(2),watch=args.includes("--watch");
  if(args.some(arg=>!["--watch","--identity","--delegation"].includes(arg)) || new Set(args).size!==args.length||identityMode&&delegationMode)throw new Error("LOCAL_TRUST_ARGUMENT_INVALID");
  do {
    const ttl = await refresh();
    if (!watch) break;
    await new Promise((resolve) => setTimeout(resolve,Math.floor(ttl/3)*1000));
  } while (watch);
}
main().catch(() => { console.error("Local human trust refresh failed; human operations fail when the previous snapshot expires."); process.exitCode=1; });
