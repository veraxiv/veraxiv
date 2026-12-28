import type { ScimCapture } from './postgres-scim-capture.js';
import { sessionStoreTransaction } from './session-store-transaction.js';
import {createHash} from 'node:crypto';
import type {Pool,PoolClient} from 'pg';
import type {ScimConnector} from './scim.js';
export const SCIM_GROUP_SCHEMA='urn:ietf:params:scim:schemas:core:2.0:Group';
export type ScimGroupInput=Readonly<{externalId:string;displayName:string;members:readonly string[]}>;
export type ScimGroup=ScimGroupInput&Readonly<{id:string;version:number;createdAt:string;modifiedAt:string}>;
export interface ScimGroupsDirectory{
 ready():Promise<void>;create(connector:ScimConnector,input:ScimGroupInput,requestId:string):Promise<ScimGroup>;
 get(connector:ScimConnector,id:string):Promise<ScimGroup|undefined>;
 list(connector:ScimConnector,startIndex:number,count:number,filter?:ScimGroupFilter):Promise<Readonly<{totalResults:number;groups:readonly ScimGroup[]}>>;
 replace(connector:ScimConnector,id:string,input:ScimGroupInput,requestId:string):Promise<ScimGroup|undefined>;
 patch(connector:ScimConnector,id:string,operations:readonly ScimGroupOperation[],requestId:string):Promise<ScimGroup|undefined>;
 revoke(connector:ScimConnector,id:string,requestId:string):Promise<boolean>;
}
export function parseScimGroup(value:unknown,origin?:string):ScimGroupInput{
 if(!value||typeof value!=='object'||Array.isArray(value))throw Error('invalidValue');const row=value as Record<string,unknown>;
 if(Object.keys(row).some(key=>!['schemas','externalId','displayName','members'].includes(key))||!Array.isArray(row.schemas)||row.schemas.length!==1||row.schemas[0]!==SCIM_GROUP_SCHEMA||typeof row.externalId!=='string'||row.externalId.length<1||row.externalId.length>512||/[\u0000-\u001f\u007f]/.test(row.externalId)||typeof row.displayName!=='string'||row.displayName.length<1||row.displayName.length>256||/[\u0000-\u001f\u007f]/.test(row.displayName)||row.members!==undefined&&!Array.isArray(row.members))throw Error('invalidValue');
 const members=(row.members??[]) as unknown[];if(members.length>1000||members.some(member=>!member||typeof member!=='object'||Array.isArray(member)||Object.keys(member).some(key=>!['value','display','$ref','type'].includes(key))||typeof (member as {value:unknown}).value!=='string'||!/^scim_[A-Za-z0-9_-]{43}$/.test((member as {value:string}).value)))throw Error('invalidValue');const ids=members.map(member=>(member as {value:string}).value);if(new Set(ids).size!==ids.length)throw Error('invalidValue');for(const member of members){const row=member as Record<string,unknown>;if(row.type!==undefined&&row.type!=='User'||row.display!==undefined&&(typeof row.display!=='string'||row.display.length>256||/[\u0000-\u001f\u007f]/.test(row.display))||row.$ref!==undefined&&(!origin||row.$ref!==new URL('/scim/v2/Users/'+row.value,origin).href))throw Error('invalidValue');}return Object.freeze({externalId:row.externalId,displayName:row.displayName,members:Object.freeze(ids)});
}
export type ScimGroupFilter=Readonly<{attribute:'externalId'|'displayName';value:string}>;
export function scimGroupFilter(raw:string|null):ScimGroupFilter|undefined{if(raw===null)return undefined;const match=/^(externalId|displayName) eq ("(?:[^"\\]|\\.)*")$/i.exec(raw);if(!match)throw Error('invalidFilter');let value:unknown;try{value=JSON.parse(match[2]!);}catch{throw Error('invalidFilter');}if(typeof value!=='string'||!value||value.length>512||/[\u0000-\u001f\u007f]/.test(value))throw Error('invalidFilter');return Object.freeze({attribute:match[1]!.toLowerCase()==='externalid'?'externalId':'displayName',value});}
export type ScimGroupOperation=Readonly<{kind:'members';operation:'add'|'remove'|'replace';values:readonly string[]}>|Readonly<{kind:'displayName';value:string}>;
export function parseScimGroupPatch(value:unknown,origin:string):readonly ScimGroupOperation[]{
 if(!value||typeof value!=='object'||Array.isArray(value))throw Error('invalidValue');const row=value as Record<string,unknown>;if(Object.keys(row).length!==2||!Array.isArray(row.schemas)||row.schemas.length!==1||row.schemas[0]!=='urn:ietf:params:scim:api:messages:2.0:PatchOp'||!Array.isArray(row.Operations)||row.Operations.length<1||row.Operations.length>20)throw Error('invalidValue');const result:ScimGroupOperation[]=[];
 const members=(value:unknown)=>parseScimGroup({schemas:[SCIM_GROUP_SCHEMA],externalId:'patch',displayName:'patch',members:value},origin).members;
 for(const entry of row.Operations){if(!entry||typeof entry!=='object'||Array.isArray(entry)||Object.keys(entry).some(key=>!['op','path','value'].includes(key))||typeof entry.op!=='string'||!['add','remove','replace'].includes(entry.op.toLowerCase())||entry.path!==undefined&&typeof entry.path!=='string')throw Error('invalidValue');const operation=entry.op.toLowerCase() as 'add'|'remove'|'replace';
  if(entry.path===undefined){if(operation==='remove'||!entry.value||typeof entry.value!=='object'||Array.isArray(entry.value)||Object.keys(entry.value).some(key=>!['members','displayName'].includes(key))||Object.keys(entry.value).length===0)throw Error('invalidValue');if(entry.value.members!==undefined)result.push({kind:'members',operation,values:members(entry.value.members)});if(entry.value.displayName!==undefined){const value=parseScimGroup({schemas:[SCIM_GROUP_SCHEMA],externalId:'patch',displayName:entry.value.displayName}).displayName;result.push({kind:'displayName',value});}continue;}
  const path=entry.path;if(path.toLowerCase()==='displayname'){if(operation==='remove')throw Error('invalidValue');const value=parseScimGroup({schemas:[SCIM_GROUP_SCHEMA],externalId:'patch',displayName:entry.value}).displayName;result.push({kind:'displayName',value});continue;}
  if(path.toLowerCase()==='members'){if(operation!=='remove'&&entry.value===undefined)throw Error('invalidValue');result.push({kind:'members',operation,values:operation==='remove'&&entry.value===undefined?[]:members(entry.value)});continue;}
  const selected=/^members\[value eq "(scim_[A-Za-z0-9_-]{43})"\]$/i.exec(path);if(!selected||operation!=='remove'||entry.value!==undefined)throw Error('invalidValue');result.push({kind:'members',operation:'remove',values:[selected[1]!]});
 }
 return Object.freeze(result.map(value=>Object.freeze(value)));
}
type Row={resource_id:string;external_id:string;display_name:string;members:string[];version:string;created_at:Date;modified_at:Date};
const group=(row:Row):ScimGroup=>Object.freeze({id:row.resource_id,externalId:row.external_id,displayName:row.display_name,members:Object.freeze(row.members),version:Number(row.version),createdAt:row.created_at.toISOString(),modifiedAt:row.modified_at.toISOString()});
export class PostgresScimGroups implements ScimGroupsDirectory{
 constructor(private readonly pool:Pool, private readonly capture?: ScimCapture){}
 async ready(){const role=await this.pool.query<{current_user:string;rolsuper:boolean;rolbypassrls:boolean}>("SELECT current_user,rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user");if(role.rows[0]?.current_user!=='vrx_control_scim_admin'||role.rows[0].rolsuper||role.rows[0].rolbypassrls)throw Error('SCIM_GROUPS_CONFIGURATION_INVALID');await this.pool.query('SELECT resource_id FROM vrx_control.scim_groups LIMIT 0');}
 private async transaction<T>(connector:ScimConnector,requestId:string|undefined,work:(client:PoolClient,reserve:()=>Promise<void>)=>Promise<T>){
  const capture = requestId === undefined ? undefined : this.capture?.(connector.tenantId,'GROUP');
  try {
   return await sessionStoreTransaction(this.pool, async (client,reserve) => {
    await client.query("SELECT set_config('veraxiv.tenant_id',$1,true),set_config('veraxiv.scim_connector_id',$2,true),set_config('veraxiv.scim_request_id',$3,true)",[connector.tenantId,connector.id,requestId ?? 'read']);
    return work(client,reserve);
   }, capture);
  } catch(error) {
   if(error&&typeof error==='object'&&'code'in error&&['23505','23503','23514'].includes(String(error.code)))throw Error('SCIM_RESOURCE_CONFLICT');
   throw error;
  }
 }
 private scope(connector:ScimConnector,id?:string){return [connector.tenantId,connector.organizationId,connector.issuer,...(id===undefined?[]:[id])];}
 async create(connector:ScimConnector,input:ScimGroupInput,requestId:string){return this.transaction(connector,requestId,async (client,reserve)=>{await reserve();
  const id='scimg_'+createHash('sha256').update(JSON.stringify([connector.issuer,connector.organizationId,input.externalId])).digest('base64url'),result=await client.query<Row>("INSERT INTO vrx_control.scim_groups(tenant_id,organization_id,issuer,resource_id,external_id,display_name,members,status,version) VALUES($1,$2,$3,$4,$5,$6,$7,'active',1) RETURNING *",[...this.scope(connector,id),input.externalId,input.displayName,JSON.stringify(input.members)]);return group(result.rows[0]!);});}
 async get(connector:ScimConnector,id:string){return this.transaction(connector,undefined,async client=>{const result=await client.query<Row>("SELECT * FROM vrx_control.scim_groups WHERE tenant_id=$1 AND organization_id=$2 AND issuer=$3 AND resource_id=$4 AND status='active'",this.scope(connector,id));return result.rows[0]?group(result.rows[0]):undefined;});}
 async list(connector:ScimConnector,startIndex:number,count:number,filter?:ScimGroupFilter){return this.transaction(connector,undefined,async client=>{
  if(!Number.isSafeInteger(startIndex)||startIndex<1||!Number.isSafeInteger(count)||count<0||count>10||filter&&(!['externalId','displayName'].includes(filter.attribute)||typeof filter.value!=='string'||!filter.value||filter.value.length>512))throw Error('invalidValue');
  const values:unknown[]=[...this.scope(connector)],where="tenant_id=$1 AND organization_id=$2 AND issuer=$3 AND status='active'"+(filter?(filter.attribute==='externalId'?' AND external_id=$4':' AND lower(display_name)=lower($4)'):'');if(filter)values.push(filter.value);
  const total=await client.query<{count:string}>('SELECT count(*)::text AS count FROM vrx_control.scim_groups WHERE '+where,values),rows=await client.query<Row>('SELECT * FROM vrx_control.scim_groups WHERE '+where+` ORDER BY resource_id LIMIT $${values.length+1} OFFSET $${values.length+2}`,[...values,count,startIndex-1]);return {totalResults:Number(total.rows[0]!.count),groups:rows.rows.map(group)};
 });}
 async replace(connector:ScimConnector,id:string,input:ScimGroupInput,requestId:string){return this.transaction(connector,requestId,async (client,reserve)=>{const current=await client.query<Row>("SELECT * FROM vrx_control.scim_groups WHERE tenant_id=$1 AND organization_id=$2 AND issuer=$3 AND resource_id=$4 AND status='active' FOR UPDATE",this.scope(connector,id));if(!current.rows[0])return undefined;if(current.rows[0].external_id!==input.externalId)throw Error('invalidValue');
  await reserve();
  const rows=await client.query<Row>('UPDATE vrx_control.scim_groups SET display_name=$5,members=$6,version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND issuer=$3 AND resource_id=$4 RETURNING *',[...this.scope(connector,id),input.displayName,JSON.stringify(input.members)]);return group(rows.rows[0]!);});}
 async patch(connector:ScimConnector,id:string,operations:readonly ScimGroupOperation[],requestId:string){return this.transaction(connector,requestId,async (client,reserve)=>{
  const rows=await client.query<Row>("SELECT * FROM vrx_control.scim_groups WHERE tenant_id=$1 AND organization_id=$2 AND issuer=$3 AND resource_id=$4 AND status='active' FOR UPDATE",this.scope(connector,id)),current=rows.rows[0];if(!current)return undefined;let displayName=current.display_name,members=[...current.members];
  for(const operation of operations){if(operation.kind==='displayName')displayName=operation.value;else if(operation.operation==='replace')members=[...operation.values];else if(operation.operation==='add')members=[...new Set([...members,...operation.values])];else members=operation.values.length?members.filter(value=>!operation.values.includes(value)):[];if(members.length>1000)throw Error('invalidValue');}
  if(displayName===current.display_name&&JSON.stringify(members)===JSON.stringify(current.members))return group(current);
  await reserve();
  const updated=await client.query<Row>('UPDATE vrx_control.scim_groups SET display_name=$5,members=$6,version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND issuer=$3 AND resource_id=$4 RETURNING *',[...this.scope(connector,id),displayName,JSON.stringify(members)]);return group(updated.rows[0]!);
 });}
 async revoke(connector:ScimConnector,id:string,requestId:string){return this.transaction(connector,requestId,async (client,reserve)=>{const rows=await client.query<{status:string}>('SELECT status FROM vrx_control.scim_groups WHERE tenant_id=$1 AND organization_id=$2 AND issuer=$3 AND resource_id=$4 FOR UPDATE',this.scope(connector,id));if(!rows.rows[0])return false;if(rows.rows[0].status==='revoked')return true;
  await reserve();
  await client.query("UPDATE vrx_control.scim_groups SET status='revoked',members='[]',version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND issuer=$3 AND resource_id=$4",this.scope(connector,id));return true;});}
}
