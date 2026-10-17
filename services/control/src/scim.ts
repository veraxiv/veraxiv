import {SCIM_GROUP_SCHEMA,parseScimGroup,parseScimGroupPatch,scimGroupFilter,type ScimGroup,type ScimGroupsDirectory} from './scim-groups.js';
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { ScimConnectorConfig } from "./scim-config.js";

export const SCIM_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
export const SCIM_LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
export const SCIM_PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
export const SCIM_ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error";

export type ScimUser = Readonly<{
  id: string;
  externalId: string;
  userName: string;
  displayName?: string;
  active: boolean;
  version: number;
  createdAt: string;
  modifiedAt: string;
}>;
export type ScimUserInput = Readonly<{ externalId: string; userName: string; displayName?: string; active: boolean }>;
export type ScimConnector = Readonly<{ id: string; tenantId: string; organizationId: string; issuer: string; tokenDigest: Buffer }>;
export type ScimUserFilter = Readonly<{ attribute: "externalId" | "userName"; value: string }>;
export interface ScimDirectory {
  groups?:ScimGroupsDirectory;
  create(connector: ScimConnector, input: ScimUserInput, requestId: string): Promise<ScimUser>;
  get(connector: ScimConnector, id: string): Promise<ScimUser | undefined>;
  list(connector: ScimConnector, filter: ScimUserFilter | undefined, startIndex: number, count: number): Promise<{ totalResults: number; users: ScimUser[] }>;
  setActive(connector: ScimConnector, id: string, active: boolean, requestId: string): Promise<ScimUser | undefined>;
  revoke(connector: ScimConnector, id: string, requestId: string): Promise<boolean>;
}

const TOKEN_PATTERN = /^[A-Za-z0-9._~-]{32,256}$/;
const MAX_BODY = 65_536;
const MAX_PAGE_SIZE = 100;
const USER_FILTER = /^\s*(externalId|userName)\s+eq\s+"((?:[^"\\]|\\["\\]){1,512})"\s*$/;

function scimJson(response: ServerResponse, status: number, value: unknown, requestId: string, location?: string) {
  response.writeHead(status, {
    "content-type": "application/scim+json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-request-id": requestId,
    ...(location ? { location } : {}),
  });
  response.end(JSON.stringify(value));
}
function errorBody(status: number, detail: string, scimType?: string) {
  return { schemas: [SCIM_ERROR_SCHEMA], status: String(status), detail, ...(scimType ? { scimType } : {}) };
}
function digestToken(token: string) { return createHash("sha256").update(token, "utf8").digest(); }
function constantEqual(left: Buffer, right: Buffer) { return left.length === right.length && timingSafeEqual(left, right); }
function parseJsonWithoutDuplicateKeys(raw: string): unknown {
  let index = 0;
  const ws = () => { while (/[\u0009\u000a\u000d\u0020]/.test(raw[index] ?? "")) index += 1; };
  const string = () => {
    const start = index;
    if (raw[index] !== '"') throw new Error("invalidSyntax");
    index += 1;
    while (index < raw.length) {
      const char = raw[index++]!;
      if (char === '"') return JSON.parse(raw.slice(start, index)) as string;
      if (char === "\\") index += 1;
      else if (char.charCodeAt(0) < 0x20) throw new Error("invalidSyntax");
    }
    throw new Error("invalidSyntax");
  };
  const value = (): void => {
    ws();
    if (raw[index] === '"') { string(); return; }
    if (raw[index] === "{") {
      index += 1; ws();
      const keys = new Set<string>();
      if (raw[index] === "}") { index += 1; return; }
      for (;;) {
        ws(); const key = string();
        if (keys.has(key)) throw new Error("invalidSyntax");
        keys.add(key); ws();
        if (raw[index++] !== ":") throw new Error("invalidSyntax");
        value(); ws();
        const delimiter = raw[index++];
        if (delimiter === "}") return;
        if (delimiter !== ",") throw new Error("invalidSyntax");
      }
    }
    if (raw[index] === "[") {
      index += 1; ws();
      if (raw[index] === "]") { index += 1; return; }
      for (;;) { value(); ws(); const delimiter = raw[index++]; if (delimiter === "]") return; if (delimiter !== ",") throw new Error("invalidSyntax"); }
    }
    const start = index;
    while (index < raw.length && !/[\u0009\u000a\u000d\u0020,\]}]/.test(raw[index]!)) index += 1;
    if (start === index) throw new Error("invalidSyntax");
  };
  value(); ws();
  if (index !== raw.length) throw new Error("invalidSyntax");
  return JSON.parse(raw) as unknown;
}
async function readScimBody(request: IncomingMessage): Promise<Record<string, unknown>> {
  const contentType = request.headers["content-type"]?.split(";", 1)[0]?.trim().toLowerCase();
  if (contentType !== "application/scim+json" && contentType !== "application/json") throw new Error("unsupportedMediaType");
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of request) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    length += bytes.length;
    if (length > MAX_BODY) throw new Error("tooLarge");
    chunks.push(bytes);
  }
  let parsed: unknown;
  try { parsed = parseJsonWithoutDuplicateKeys(Buffer.concat(chunks).toString("utf8")); }
  catch { throw new Error("invalidSyntax"); }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("invalidSyntax");
  return parsed as Record<string, unknown>;
}
function decodeFilter(value: string | null): ScimUserFilter | undefined {
  if (value === null) return undefined;
  const match = USER_FILTER.exec(value);
  if (!match) throw new Error("invalidFilter");
  const unescaped = match[2]!.replace(/\\(["\\])/g, "$1");
  return { attribute: match[1] as ScimUserFilter["attribute"], value: unescaped };
}
function userResource(user: ScimUser, base: URL) {
  return {
    schemas: [SCIM_USER_SCHEMA],
    id: user.id,
    externalId: user.externalId,
    userName: user.userName,
    ...(user.displayName === undefined ? {} : { displayName: user.displayName }),
    active: user.active,
    meta: {
      resourceType: "User",
      created: user.createdAt,
      lastModified: user.modifiedAt,
      version: `W/"${user.version}"`,
      location: new URL(`/scim/v2/Users/${encodeURIComponent(user.id)}`, base).href,
    },
  };
}
function parseUserInput(input: Record<string, unknown>): ScimUserInput {
  const allowed = new Set(["schemas", "externalId", "userName", "displayName", "active"]);
  if (Object.keys(input).some((key) => !allowed.has(key))) throw new Error("invalidValue");
  if (!Array.isArray(input.schemas) || input.schemas.length !== 1 || input.schemas[0] !== SCIM_USER_SCHEMA) throw new Error("invalidValue");
  if (typeof input.externalId !== "string" || input.externalId.length < 1 || input.externalId.length > 512
    || typeof input.userName !== "string" || input.userName.trim().length < 1 || input.userName.length > 256
    || (input.displayName !== undefined && (typeof input.displayName !== "string" || input.displayName.length > 256))
    || (input.active !== undefined && typeof input.active !== "boolean")) throw new Error("invalidValue");
  return {
    externalId: input.externalId,
    userName: input.userName.trim(),
    ...(typeof input.displayName === "string" ? { displayName: input.displayName } : {}),
    active: input.active !== false,
  };
}

/** Authenticated SCIM 2.0 User lifecycle; the connector binding is always server supplied. */
export class ScimProvisioningService {
  private readonly connectors: readonly (ScimConnector & {notBefore:number;expiresAt:number})[];
  private lastCredentialTime=-Infinity;
  private readonly groups:ScimGroupsDirectory|undefined;
  private readonly origin: URL;

  constructor(config: ScimConnectorConfig, private readonly directory: ScimDirectory,private readonly clock=Date.now) {
    this.origin = new URL(config.publicOrigin);
    if(config.groupsEnabled!==undefined&&typeof config.groupsEnabled!=="boolean"||config.groupsEnabled&&!directory.groups)throw Error("SCIM_GROUPS_CONFIGURATION_INVALID");this.groups=config.groupsEnabled?directory.groups:undefined;
    this.connectors = Object.freeze(config.connectors.flatMap((connector) => (connector.credentials??[{token:connector.token!,notBefore:-Infinity,expiresAt:Infinity}]).map(credential=>Object.freeze({
      id: connector.id,
      tenantId: connector.tenantId,
      organizationId: connector.organizationId,
      issuer: connector.issuer,
      tokenDigest: digestToken(credential.token),notBefore:credential.notBefore,expiresAt:credential.expiresAt,
    }))));
  }

  async handle(request: IncomingMessage, response: ServerResponse): Promise<boolean> {
    const url = new URL(request.url ?? "/", this.origin);
    if (!url.pathname.startsWith("/scim/v2")) return false;
    const requestId = randomUUID();
    const connector = this.authenticate(request.headers.authorization);
    if (!connector) {
      response.setHeader("www-authenticate", 'Bearer realm="veraxiv-scim"');
      scimJson(response, 401, errorBody(401, "Authentication is required"), requestId);
      return true;
    }
    try {
      if(this.groups&&await this.handleGroups(connector,request,response,url,requestId))return true;
      if (url.pathname === "/scim/v2/ServiceProviderConfig" && request.method === "GET") {
        scimJson(response, 200, {
          schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
          patch: { supported: true }, bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
          filter: { supported: true, maxResults: MAX_PAGE_SIZE }, changePassword: { supported: false },
          sort: { supported: false }, etag: { supported: false }, authenticationSchemes: [{
            type: "oauthbearertoken", name: "Bearer Token", description: "Tenant-scoped SCIM connector token",
            specUri: "https://www.rfc-editor.org/rfc/rfc6750", primary: true,
          }],
        }, requestId);
        return true;
      }
      if((url.pathname==='/scim/v2/Schemas'||url.pathname==='/scim/v2/Schemas/'+SCIM_USER_SCHEMA||this.groups&&url.pathname==='/scim/v2/Schemas/'+SCIM_GROUP_SCHEMA)&&request.method==='GET'){
        if(url.search)throw new ScimHttpError(400,'Schema selectors are not accepted');
        const attribute=(name:string,type:string,required=false,extra:Record<string,unknown>={})=>({name,type,multiValued:false,required,caseExact:true,mutability:'readWrite',returned:'default',uniqueness:'none',...extra});
        const users={schemas:['urn:ietf:params:scim:schemas:core:2.0:Schema'],id:SCIM_USER_SCHEMA,name:'User',attributes:[attribute('externalId','string',true,{mutability:'immutable'}),attribute('userName','string',true,{mutability:'immutable'}),attribute('displayName','string',false,{mutability:'immutable'}),attribute('active','boolean')]};
        const groups={schemas:['urn:ietf:params:scim:schemas:core:2.0:Schema'],id:SCIM_GROUP_SCHEMA,name:'Group',attributes:[attribute('externalId','string',true,{mutability:'immutable'}),attribute('displayName','string',true,{caseExact:false}),attribute('members','complex',false,{multiValued:true,subAttributes:[attribute('value','string',true,{mutability:'immutable'}),attribute('$ref','reference',false,{mutability:'readOnly',referenceTypes:['User']}),attribute('type','string',false,{mutability:'readOnly',canonicalValues:['User']})]})]};
        const rows=[users,...(this.groups?[groups]:[])];scimJson(response,200,url.pathname==='/scim/v2/Schemas'?{schemas:[SCIM_LIST_SCHEMA],totalResults:rows.length,startIndex:1,itemsPerPage:rows.length,Resources:rows}:rows.find(value=>url.pathname.endsWith(value.id)),requestId);return true;
      }
      if (url.pathname === "/scim/v2/ResourceTypes" && request.method === "GET") {
        scimJson(response, 200, { schemas: [SCIM_LIST_SCHEMA], totalResults: this.groups?2:1, startIndex: 1, itemsPerPage: this.groups?2:1, Resources: [{
          schemas: ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], id: "User", name: "User",
          endpoint: "/Users", schema: SCIM_USER_SCHEMA,
        },...(this.groups?[{schemas:["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],id:"Group",name:"Group",endpoint:"/Groups",schema:SCIM_GROUP_SCHEMA}]:[])] }, requestId);
        return true;
      }
      if (url.pathname === "/scim/v2/Users" && request.method === "POST") {
        const input = parseUserInput(await readScimBody(request));
        const created = await this.directory.create(connector, input, requestId);
        const location = new URL(`/scim/v2/Users/${encodeURIComponent(created.id)}`, this.origin).href;
        scimJson(response, 201, userResource(created, this.origin), requestId, location);
        return true;
      }
      if (url.pathname === "/scim/v2/Users" && request.method === "GET") {
      const allowed = new Set(["filter", "startIndex", "count"]);
        for (const key of url.searchParams.keys()) {
          if (!allowed.has(key) || url.searchParams.getAll(key).length !== 1) throw new ScimHttpError(400, "Unsupported or ambiguous query parameter");
        }
        const filter = decodeFilter(url.searchParams.get("filter"));
        const startIndex = parsePage(url.searchParams.get("startIndex"), 1, 1_000_000);
        const count = parsePage(url.searchParams.get("count"), 100, MAX_PAGE_SIZE);
        const page = await this.directory.list(connector, filter, startIndex, count);
        scimJson(response, 200, {
          schemas: [SCIM_LIST_SCHEMA], totalResults: page.totalResults, startIndex,
          itemsPerPage: page.users.length, Resources: page.users.map((user) => userResource(user, this.origin)),
        }, requestId);
        return true;
      }
      const match = /^\/scim\/v2\/Users\/([A-Za-z0-9._:-]{1,128})$/.exec(url.pathname);
      if (match && request.method === "GET") {
        const user = await this.directory.get(connector, match[1]!);
        if (!user) throw new ScimHttpError(404, "Resource was not found");
        scimJson(response, 200, userResource(user, this.origin), requestId);
        return true;
      }
      if (match && request.method === "PATCH") {
        const active = parsePatch(await readScimBody(request));
        const user = await this.directory.setActive(connector, match[1]!, active, requestId);
        if (!user) throw new ScimHttpError(404, "Resource was not found");
        scimJson(response, 200, userResource(user, this.origin), requestId);
        return true;
      }
      if (match && request.method === "DELETE") {
        if (!await this.directory.revoke(connector, match[1]!, requestId)) throw new ScimHttpError(404, "Resource was not found");
        response.writeHead(204, { "cache-control": "no-store", "x-request-id": requestId }); response.end();
        return true;
      }
      throw new ScimHttpError(404, "Resource or operation was not found");
    } catch (error) {
      const status = error instanceof ScimHttpError ? error.status : error instanceof Error && error.message === "tooLarge" ? 413
        : error instanceof Error && error.message === "unsupportedMediaType" ? 415
        : error instanceof Error && ["invalidSyntax", "invalidFilter"].includes(error.message) ? 400
          : error instanceof Error && error.message === "invalidValue" ? 400
            : error instanceof Error && error.message === "SCIM_RESOURCE_CONFLICT" ? 409 : 500;
      const detail = error instanceof ScimHttpError ? error.message : status === 413 ? "Request exceeds the SCIM body limit"
        : status === 415 ? "Content-Type must be application/scim+json or application/json"
        : status === 400 ? "SCIM request contains an invalid or unsupported value"
          : status === 409 ? "SCIM resource conflicts with an existing identity" : "SCIM operation failed";
      const scimType = error instanceof ScimHttpError ? error.scimType
        : error instanceof Error && error.message === "invalidSyntax" ? "invalidSyntax"
          : error instanceof Error && error.message === "invalidFilter" ? "invalidFilter"
            : status === 400 ? "invalidValue" : undefined;
      scimJson(response, status, errorBody(status, detail, scimType), requestId);
      return true;
    }
  }

  private async handleGroups(connector:ScimConnector,request:IncomingMessage,response:ServerResponse,url:URL,requestId:string){
    const groups=this.groups!;const match=/^\/scim\/v2\/Groups\/(scimg_[A-Za-z0-9_-]{43})$/.exec(url.pathname);if(url.pathname!=='/scim/v2/Groups'&&!match)return false;
    const resource=(value:ScimGroup)=>({schemas:[SCIM_GROUP_SCHEMA],id:value.id,externalId:value.externalId,displayName:value.displayName,members:value.members.map(value=>({value,type:"User",$ref:new URL("/scim/v2/Users/"+value,this.origin).href})),meta:{resourceType:'Group',created:value.createdAt,lastModified:value.modifiedAt,version:String(value.version),location:new URL('/scim/v2/Groups/'+value.id,this.origin).href}});
    if(url.pathname==='/scim/v2/Groups'&&request.method==='GET'){
      for(const key of url.searchParams.keys())if(!['startIndex','count','filter'].includes(key)||url.searchParams.getAll(key).length!==1)throw new ScimHttpError(400,'Unsupported or ambiguous group query');const startIndex=parsePage(url.searchParams.get('startIndex'),1,1000000),count=parsePage(url.searchParams.get('count'),10,10),page=await groups.list(connector,startIndex,count,scimGroupFilter(url.searchParams.get("filter")));scimJson(response,200,{schemas:[SCIM_LIST_SCHEMA],totalResults:page.totalResults,startIndex,itemsPerPage:page.groups.length,Resources:page.groups.map(resource)},requestId);return true;
    }
    if(url.search)throw new ScimHttpError(400,'Group selectors are not accepted');
    if(url.pathname==='/scim/v2/Groups'&&request.method==='POST'){const value=await groups.create(connector,parseScimGroup(await readScimBody(request),this.origin.href),requestId);response.setHeader('location',new URL('/scim/v2/Groups/'+value.id,this.origin).href);scimJson(response,201,resource(value),requestId);return true;}
    if(match&&request.method==='GET'){const value=await groups.get(connector,match[1]!);if(!value)throw new ScimHttpError(404,'Resource was not found');scimJson(response,200,resource(value),requestId);return true;}
    if(match&&request.method==='PUT'){const value=await groups.replace(connector,match[1]!,parseScimGroup(await readScimBody(request),this.origin.href),requestId);if(!value)throw new ScimHttpError(404,'Resource was not found');scimJson(response,200,resource(value),requestId);return true;}
    if(match&&request.method==='PATCH'){const value=await groups.patch(connector,match[1]!,parseScimGroupPatch(await readScimBody(request),this.origin.href),requestId);if(!value)throw new ScimHttpError(404,'Resource was not found');scimJson(response,200,resource(value),requestId);return true;}
    if(match&&request.method==='DELETE'){if(!await groups.revoke(connector,match[1]!,requestId))throw new ScimHttpError(404,'Resource was not found');response.writeHead(204,{'cache-control':'no-store','x-request-id':requestId});response.end();return true;}
    throw new ScimHttpError(400,'Group nesting/role mapping is not implemented','invalidValue');
  }
  private authenticate(header: string | undefined): ScimConnector | undefined {
    if (typeof header !== "string" || !/^Bearer [A-Za-z0-9._~-]{32,256}$/.test(header)) return undefined;
    const now=this.clock();if(!Number.isFinite(now)||now<this.lastCredentialTime)return undefined;this.lastCredentialTime=now;
    const digest = digestToken(header.slice(7));
    let selected: ScimConnector | undefined;
    for (const connector of this.connectors) if (constantEqual(digest, connector.tokenDigest) && now>=connector.notBefore && now<connector.expiresAt) selected = connector;
    return selected;
  }
}

class ScimHttpError extends Error { constructor(readonly status: number, message: string, readonly scimType?: string) { super(message); } }
function parsePage(raw: string | null, fallback: number, maximum: number) {
  if (raw === null) return fallback;
  if (!/^\d{1,7}$/.test(raw)) throw new ScimHttpError(400, "Invalid pagination value", "invalidValue");
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < (maximum === MAX_PAGE_SIZE ? 0 : 1) || value > maximum) throw new ScimHttpError(400, "Invalid pagination value", "invalidValue");
  return value;
}
function parsePatch(input: Record<string, unknown>): boolean {
  if (Object.keys(input).some((key) => !["schemas", "Operations"].includes(key))
    || !Array.isArray(input.schemas) || input.schemas.length !== 1 || input.schemas[0] !== SCIM_PATCH_SCHEMA
    || !Array.isArray(input.Operations) || input.Operations.length !== 1) throw new Error("invalidValue");
  const operation = input.Operations[0];
  if (!operation || typeof operation !== "object" || Array.isArray(operation)) throw new Error("invalidValue");
  const patch = operation as Record<string, unknown>;
  if (Object.keys(patch).some((key) => !["op", "path", "value"].includes(key))
    || !["add", "replace"].includes(String(patch.op).toLowerCase()) || patch.path !== "active"
    || typeof patch.value !== "boolean") throw new Error("invalidValue");
  return patch.value;
}
