import {rejectDuplicateJsonKeys} from './strict-json.js';
export type ScimConnectorConfig = Readonly<{
  publicOrigin: string;
  groupsEnabled?:boolean;
  connectors: readonly Readonly<{ id: string; tenantId: string; organizationId: string; issuer: string; token?: string; credentials?: readonly Readonly<{token:string;notBefore:number;expiresAt:number}>[] }>[];
}>;

const identifier = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export function scimConnectorConfigFromEnvironment(env: NodeJS.ProcessEnv = process.env): ScimConnectorConfig | undefined {
  const flag=env.VERAXIV_SCIM_GROUPS_ENABLED;if(flag!==undefined&&flag!=="true"&&flag!=="false")throw Error("SCIM_CONFIGURATION_INVALID");
  const raw = env.VERAXIV_SCIM_CONNECTORS;
  if (raw === undefined){if(flag==='true')throw Error("SCIM_CONFIGURATION_INVALID");return undefined;}
  let parsed: unknown;
  try { if(Buffer.byteLength(raw)>1048576)throw Error(); rejectDuplicateJsonKeys(raw); parsed = JSON.parse(raw); } catch { throw new Error("SCIM_CONFIGURATION_INVALID"); }
  if (!Array.isArray(parsed) || parsed.length < 1 || parsed.length > 100) throw new Error("SCIM_CONFIGURATION_INVALID");
  const connectors: ScimConnectorConfig["connectors"][number][] = [];
  const ids = new Set<string>();
  const tokens = new Set<string>();
  const tenants = new Map<string, string>();
  for (const item of parsed) {
    if (!item || typeof item !== "object" || Array.isArray(item)) throw new Error("SCIM_CONFIGURATION_INVALID");
    const entry = item as Record<string, unknown>;
    if (Object.keys(entry).some((key) => !["id", "tenant_id", "organization_id", "issuer", "token", "credentials"].includes(key))
      || typeof entry.id !== "string" || !identifier.test(entry.id)
      || typeof entry.tenant_id !== "string" || !identifier.test(entry.tenant_id)
      || typeof entry.organization_id !== "string" || !identifier.test(entry.organization_id)
      || typeof entry.issuer !== "string" || ids.has(entry.id)) throw new Error("SCIM_CONFIGURATION_INVALID");
    const credentials: {token:string;notBefore:number;expiresAt:number}[]=[];
    const validToken=(token:unknown):token is string=>typeof token==='string'&&/^[A-Za-z0-9._~-]{32,256}$/.test(token);
    if(entry.token!==undefined){
      if(entry.credentials!==undefined||!validToken(entry.token)||tokens.has(entry.token))throw Error('SCIM_CONFIGURATION_INVALID');
      tokens.add(entry.token);
    }else{
      if(!Array.isArray(entry.credentials)||entry.credentials.length<1||entry.credentials.length>2)throw Error('SCIM_CONFIGURATION_INVALID');
      for(const value of entry.credentials){
        if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).length!==3||!validToken(value.token)||tokens.has(value.token)||typeof value.not_before!=='string'||typeof value.expires_at!=='string')throw Error('SCIM_CONFIGURATION_INVALID');
        const notBefore=Date.parse(value.not_before),expiresAt=Date.parse(value.expires_at);
        if(!Number.isFinite(notBefore)||!Number.isFinite(expiresAt)||new Date(notBefore).toISOString()!==value.not_before||new Date(expiresAt).toISOString()!==value.expires_at||expiresAt<=notBefore)throw Error('SCIM_CONFIGURATION_INVALID');
        tokens.add(value.token);credentials.push(Object.freeze({token:value.token,notBefore,expiresAt}));
      }
    }
    let issuer: URL;
    try { issuer = new URL(entry.issuer); } catch { throw new Error("SCIM_CONFIGURATION_INVALID"); }
    if (issuer.protocol !== "https:" || issuer.username || issuer.password || issuer.search || issuer.hash) throw new Error("SCIM_CONFIGURATION_INVALID");
    const priorIssuer = tenants.get(entry.tenant_id);
    if (priorIssuer !== undefined && priorIssuer !== entry.issuer) throw new Error("SCIM_CONFIGURATION_INVALID");
    ids.add(entry.id); tenants.set(entry.tenant_id, entry.issuer);
    connectors.push({ id: entry.id, tenantId: entry.tenant_id, organizationId: entry.organization_id, issuer: entry.issuer, ...(entry.token!==undefined?{token:entry.token as string}:{credentials:Object.freeze(credentials)}) });
  }
  const publicOrigin = env.VERAXIV_CONTROL_PUBLIC_ORIGIN;
  if (!publicOrigin) throw new Error("SCIM_CONFIGURATION_INVALID");
  let origin: URL;
  try { origin = new URL(publicOrigin); } catch { throw new Error("SCIM_CONFIGURATION_INVALID"); }
  if (!(origin.protocol === "https:" || (origin.protocol === "http:" && ["localhost", "127.0.0.1", "::1"].includes(origin.hostname)))
    || origin.pathname !== "/" || origin.search || origin.hash || origin.username || origin.password) throw new Error("SCIM_CONFIGURATION_INVALID");
  return Object.freeze({ publicOrigin: origin.origin,...(flag!==undefined?{groupsEnabled:flag==='true'}:{}), connectors: Object.freeze(connectors) });
}
