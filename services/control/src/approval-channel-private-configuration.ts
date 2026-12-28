import {readOwnerPrivateBytes} from './owner-private-configuration.js';
import {rejectDuplicateJsonKeys} from './strict-json.js';
import {channelReviewURL} from './channel-review-navigation.js';
import type {ApprovalIntegrationConfig} from './approval-integrations.js';
import {teamsReviewReference} from './teams-review-reference.js';
import type {TeamsInstallationPin} from './teams-review-configuration.js';
import {githubReviewReference,type GitHubReviewDestination} from './github-review-reference.js';
const unavailable=()=>new Error('APPROVAL_CHANNEL_PRIVATE_CONFIGURATION_UNAVAILABLE');
function object(value:unknown):value is Record<string,unknown>{return !!value&&typeof value==='object'&&!Array.isArray(value);}
function shape(value:unknown,fields:string[]):Record<string,unknown>{
  if(!object(value)||Object.keys(value).sort().join(',')!==fields.sort().join(','))throw unavailable();
  return value;
}
/** Explicit private profile, never an installation or approval permission. The
 * caller owns returned key bytes and must clear them after private snapshot. */
export function loadApprovalChannelPrivateConfiguration(path:string):ApprovalIntegrationConfig{
  const buffers:Buffer[]=[],used=new Map<string,{kind:string;bytes:Buffer}>();let accepted=false;
  try{
    const raw=readOwnerPrivateBytes(path,16384);buffers.push(raw);
    const text=new TextDecoder('utf-8',{fatal:true}).decode(raw);rejectDuplicateJsonKeys(text);
    const value:unknown=JSON.parse(text);
    if(!object(value)||!['1.0','1.1','1.2'].includes(String(value.schema_version))||typeof value.console_url!=='string'
      ||Object.keys(value).some(k=>!['schema_version','console_url','slack','teams','github'].includes(k))
      ||!['slack','teams','github'].some(k=>Object.hasOwn(value,k)))throw unavailable();
    if(value.schema_version==='1.1'&&!Object.hasOwn(value,'teams'))throw unavailable();
    if(value.schema_version==='1.2'&&!Object.hasOwn(value,'github'))throw unavailable();
    channelReviewURL(value.console_url,'configuration-check');
    function secret(file:unknown,kind:'signing'|'action'|'webhook',max:number):Buffer{
      if(typeof file!=='string'||file===path)throw unavailable();
      const prior=used.get(file);
      if(prior){if(kind!=='action'||prior.kind!=='action')throw unavailable();return prior.bytes;}
      const bytes=readOwnerPrivateBytes(file,max);used.set(file,{kind,bytes});
      if(bytes.length<32)throw unavailable();return bytes;
    }
    const config:{consoleURL:string;slack?:NonNullable<ApprovalIntegrationConfig['slack']>;teams?:NonNullable<ApprovalIntegrationConfig['teams']>;githubWebhookSecret?:Uint8Array;githubManagedDestination?:GitHubReviewDestination}={consoleURL:value.console_url};
    if(Object.hasOwn(value,'slack')){
      const v=shape(value.slack,['signing_secret_file','action_secret_file']);
      config.slack=Object.freeze({signingSecret:secret(v.signing_secret_file,'signing',4096),actionSecret:secret(v.action_secret_file,'action',128)});
    }
    if(Object.hasOwn(value,'teams')){
      const managed=value.schema_version==='1.1'||value.schema_version==='1.2';
      const v=shape(value.teams,managed?['app_id','action_secret_file','managed_destination']:['app_id','action_secret_file']);
      if(typeof v.app_id!=='string'||!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(v.app_id))throw unavailable();
      let destination:TeamsInstallationPin|undefined;
      if(managed){
        const d=shape(v.managed_destination,['schema_version','provider','tenant_id','teams_tenant_id','app_id','bot_id','conversation_id','service_url','console_url']);
        if(d.schema_version!=='1.0'||d.provider!=='teams'||d.app_id!==v.app_id||d.console_url!==value.console_url)throw unavailable();
        destination={tenantId:d.tenant_id,teamsTenantId:d.teams_tenant_id,appId:d.app_id,botId:d.bot_id,conversationId:d.conversation_id,serviceURL:d.service_url,consoleURL:d.console_url} as TeamsInstallationPin;
        teamsReviewReference(destination);destination=Object.freeze(destination);
      }
      config.teams=Object.freeze({appId:v.app_id,actionSecret:secret(v.action_secret_file,'action',128),...(destination?{managedDestination:destination}:{})});
    }
    if(Object.hasOwn(value,'github')){
      const managed=value.schema_version==='1.2',v=shape(value.github,managed?['webhook_secret_file','managed_destination']:['webhook_secret_file']);
      if(managed){
        const d=shape(v.managed_destination,['schema_version','provider','tenant_id','app_id','installation_id','repository_id','owner','repository','console_url']);
        if(d.schema_version!=='1.0'||d.provider!=='github'||d.console_url!==value.console_url)throw unavailable();
        const pin={tenantId:d.tenant_id,appId:d.app_id,installationId:d.installation_id,repositoryId:d.repository_id,owner:d.owner,repository:d.repository,consoleURL:d.console_url} as GitHubReviewDestination;
        githubReviewReference(pin);config.githubManagedDestination=Object.freeze(pin);
      }
      config.githubWebhookSecret=secret(v.webhook_secret_file,'webhook',4096);
    }
    accepted=true;return Object.freeze(config);
  }catch{throw unavailable();}
  finally{for(const b of buffers)b.fill(0);if(!accepted)for(const v of used.values())v.bytes.fill(0);}
}

export function clearApprovalChannelKeys(config:ApprovalIntegrationConfig):void{
  config.slack?.signingSecret.fill(0);config.slack?.actionSecret.fill(0);
  config.teams?.actionSecret.fill(0);config.githubWebhookSecret?.fill(0);
}
