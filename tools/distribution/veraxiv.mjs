#!/usr/bin/env node
// Local product operations. No test runner, implicit trust, migrations or volume deletion.
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import { randomBytes, randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {withInstallationLock,assertNoCertificatePending} from './operation-lock.mjs';
import {summaryOptions,validSummary,checkSummaryInputs,installSummary} from './local-summary.mjs';

export const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const format = 'veraxiv-local-installation/1';
const configFiles = ['installation.json', 'local.env', 'private.compose.json', 'identity.local.key', 'identity.local.crt'];
const secretNames = ['POSTGRES_PASSWORD','VERAXIV_CONTROL_DB_PASSWORD','VERAXIV_SESSION_DB_PASSWORD','VERAXIV_LOCAL_IDP_ADMIN_PASSWORD','VERAXIV_LOCAL_CONSOLE_PASSWORD','VERAXIV_LOCAL_REVIEWER_PASSWORD','VERAXIV_LOCAL_PUBLISHER_PASSWORD','VERAXIV_OIDC_CLIENT_SECRET'];
export const help = `Veraxiv local product launcher (Node 22+, OpenSSL, Docker Compose)
Usage: node tools/distribution/veraxiv.mjs COMMAND --state /absolute/private/directory
  init          Create a NEW local installation; never overwrites existing state
                --edition oss|cloud-local --web-port 5173 --idp-port 8443 --db-port 55432
                --agent-hosts enables local MCP issuer; requires Docker host networking
                --local-summary --model-volume EXISTING_PRELOADED_VOLUME opts into pinned offline Qwen; separate human enablement required
  build         Build selected images and record their exact local image IDs
  up            Start built images, without rebuilding or deleting volumes
  status        Show this installation's service status
  down          Stop this installation; preserve all volumes and credentials
  agent ...     Invoke the existing local workload CLI (target, task-digest, etc.)
  mcp           Run host-owned stdio MCP; no startup/build or diagnostics on stdout
  manifest-plan Inspect manifest schema/history; never activates or applies migrations
  manifest-reconcile Read schema/history after the upgrade DB lock; preserves maintenance
  upgrade-plan  Inspect additive Community migrations without changing data
  upgrade       Apply supported migrations transactionally; retain volumes/keys
  backup        Cold snapshot this installation: --state PATH --out NEW_PRIVATE_DIRECTORY
  restore       Restore into new state/volumes: --state NEW_PATH --from PRIVATE_BACKUP
  certificate-status   Inspect local TLS validity and public fingerprint
  certificate-renew    Rotate local TLS pair while the installation is stopped
  certificate-recover Recover an interrupted local rotation; keep services stopped
  host-config   Print a credential-free stdio registration entry for Codex/Claude
  info          Show URLs and private credential location, never secret values
  config-check  Parse selected Compose configuration without printing credentials
Local development only. Authenticator enrollment and certificate trust are explicit.
`;
export function parseArgs(argv) {
  const command = argv[0] ?? 'help', options = {}, rest = [];
  for (let i=1;i<argv.length;i++) {
    const a=argv[i];
    if(a==='--'){rest.push(...argv.slice(i+1));break;}
    if(a==='--agent-hosts'){if(options.agentHosts)throw Error('DUPLICATE_OPTION');options.agentHosts=true;continue;}
    if(a==='--local-summary'){if(options.localSummary)throw Error('DUPLICATE_OPTION');options.localSummary=true;continue;}
    const fields={'--state':'state','--edition':'edition','--web-port':'webPort','--idp-port':'idpPort','--db-port':'dbPort','--out':'out','--from':'from','--model-volume':'modelVolume'};
    if(Object.hasOwn(fields,a)) { const key=fields[a];if(options[key]!==undefined||!argv[i+1]||argv[i+1].startsWith('--'))throw Error('INVALID_OPTION');options[key]=argv[++i]; }
    else if(command==='agent'){rest.push(...argv.slice(i));break;}
    else throw Error('UNKNOWN_OPTION');
  }
  const permitted=command==='backup'?['state','out']:command==='restore'?['state','from']:['state'];
  if(command!=='init'&&Object.keys(options).some(k=>!permitted.includes(k)))throw Error('INSTALLATION_OPTIONS_ARE_IMMUTABLE');
  if(command==='init'&&(options.out||options.from))throw Error('INVALID_OPTION');
  return {command,options,rest};
}
function nonRootIds() {
  const uid=process.getuid?.(),gid=process.getgid?.();
  if(!Number.isInteger(uid)||uid===0||!Number.isInteger(gid)||gid===0||uid>=21000&&uid<=21100||gid>=21000&&gid<=21100)throw Error('UNSUPPORTED_OPERATOR_ID');
  return {uid,gid};
}
function statePath(state) {
  if(!state||!path.isAbsolute(state)||state.includes('\n')||state.includes('\r')||state.includes('$'))throw Error('ABSOLUTE_PRIVATE_STATE_REQUIRED');
  const absolute=path.resolve(state),relative=path.relative(root,absolute);
  if(relative===''||!relative.startsWith('..'+path.sep)&&!path.isAbsolute(relative)&&!relative.startsWith('.tools'+path.sep))throw Error('STATE_MUST_BE_OUTSIDE_PRODUCT_SOURCE');
  return absolute;
}
async function owned(file,directory=false) {
  const st=await fs.lstat(file);
  if(st.isSymbolicLink()||!(directory?st.isDirectory():st.isFile())||st.uid!==process.getuid()||(st.mode&0o077)!==0)throw Error('PRIVATE_OWNED_STATE_REQUIRED');
  return st;
}
async function readPrivate(file) {
  await owned(file);const h=await fs.open(file,constants.O_RDONLY|constants.O_NOFOLLOW);
  try {const s=await h.stat();if(!s.isFile()||s.uid!==process.getuid()||(s.mode&0o077)!==0)throw Error('PRIVATE_OWNED_STATE_REQUIRED');return await h.readFile('utf8');}finally{await h.close();}
}
async function writeNew(file,value){await fs.writeFile(file,value,{mode:0o600,flag:'wx'});}
export async function run(binary,args,{quiet=false,env=process.env,cwd=root,capture=false}={}) {
  return new Promise((resolve,reject)=>{
    const child=spawn(binary,args,{cwd,env,stdio:capture?['ignore','pipe','pipe']:quiet?['ignore','ignore','pipe']:'inherit'});
    let out='',err='';
    const interrupt=()=>child.kill('SIGINT'),terminate=()=>child.kill('SIGTERM');
    process.once('SIGINT',interrupt);process.once('SIGTERM',terminate);
    const clean=()=>{process.removeListener('SIGINT',interrupt);process.removeListener('SIGTERM',terminate);};
    child.stdout?.on('data',b=>{out+=b;if(out.length>16*1024*1024)child.kill();});
    child.stderr?.on('data',b=>{err+=b;if(err.length>1024*1024)child.kill();});
    child.on('error',()=>{clean();reject(Error('REQUIRED_COMMAND_UNAVAILABLE: '+binary));});
    child.on('close',code=>{clean();code===0?resolve(out):reject(Error('COMMAND_FAILED: '+binary+' (exit '+code+'); inspect private configuration and service logs'));});
  });
}
export async function initialize(options,{command=run}={}) {
  const state=statePath(options.state),{uid,gid}=nonRootIds();
  const edition=options.edition??'oss';if(!['oss','cloud-local'].includes(edition))throw Error('INVALID_EDITION');
  const summary=summaryOptions(options);if(summary)await checkSummaryInputs(summary,command);
  const ports=[options.webPort??'5173',options.idpPort??'8443',options.dbPort??'55432'].map(v=>{if(!/^\d{4,5}$/.test(String(v))||Number(v)<1024||Number(v)>65535)throw Error('INVALID_PORT');return Number(v);});
  if(new Set(ports).size!==3)throw Error('PORTS_MUST_DIFFER');
  // Parent must already exist. Refuse symlinked directory ancestors before writing secrets.
  if(await fs.realpath(path.dirname(state))!==path.dirname(state))throw Error('STATE_PARENT_MUST_BE_CANONICAL');
  await fs.mkdir(state,{mode:0o700});
  const descriptor={format,id:randomUUID(),project:'veraxiv-'+randomBytes(6).toString('hex'),edition,agentHosts:options.agentHosts===true,uid,gid,ports:{web:ports[0],identity:ports[1],database:ports[2]}};
  const env={...Object.fromEntries(secretNames.map(n=>[n,randomBytes(32).toString('hex')])),VERAXIV_LOCAL_UID:uid,VERAXIV_LOCAL_GID:gid,VERAXIV_WEB_HOST_PORT:ports[0],VERAXIV_IDP_HOST_PORT:ports[1],VERAXIV_DB_HOST_PORT:ports[2],VERAXIV_LOCAL_HUMAN_TRUST_TTL_SECONDS:300,VERAXIV_DEFAULT_PROCESSING_MODE:'FULL_CLOUD',VERAXIV_LOCAL_IDP_ADMIN_USERNAME:'local-admin',VERAXIV_LOCAL_CONSOLE_USERNAME:'operator',VERAXIV_LOCAL_REVIEWER_USERNAME:'reviewer',VERAXIV_LOCAL_PUBLISHER_USERNAME:'publisher',VERAXIV_SQL_REVIEW_BROWSER_ENABLED:'true'};
  await writeNew(path.join(state,'local.env'),Object.entries(env).map(([k,v])=>k+'='+v).join('\n')+'\n');
  // No certificate trust changes. OpenSSL writes only into this newly owned directory.
  await command('openssl',['req','-x509','-newkey','rsa:3072','-nodes','-sha256','-days','365','-keyout',path.join(state,'identity.local.key'),'-out',path.join(state,'identity.local.crt'),'-subj','/CN=identity.localhost','-addext','subjectAltName=DNS:identity.localhost','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign'],{quiet:true});
  await fs.chmod(path.join(state,'identity.local.key'),0o600);
  await fs.chmod(path.join(state,'identity.local.crt'),0o644);
  const bind=(name,target)=>({type:'bind',source:path.join(state,name),target,read_only:true,bind:{create_host_path:false}});
  const overlay={services:{control:{volumes:[bind('identity.local.crt','/run/secrets/local-idp-ca.crt')]},'local-identity-human-trust':{volumes:[bind('identity.local.crt','/run/secrets/local-idp-ca.crt')]},'local-delegation-human-trust':{volumes:[bind('identity.local.crt','/run/secrets/local-idp-ca.crt')]},'local-human-trust':{volumes:[bind('identity.local.crt','/run/secrets/local-idp-ca.crt')]},caddy:{volumes:[bind('identity.local.crt','/run/secrets/identity.crt'),bind('identity.local.key','/run/secrets/identity.key')]}}};
  const imageGroups={
    'veraxiv-postgres':['database','postgres-socket-init','target-socket-init','disposable-target'],
    'veraxiv-local-identity':['local-workload-init','identity','local-workload-provision','local-agent-cli','delegation','human-grants','local-delegation-provision','runner','gateway','transparency-log','receipt-worker'],
    'veraxiv-control':['control','local-human-trust','local-identity-human-trust','local-delegation-human-trust'],
    'veraxiv-web':['web'],'veraxiv-local-proxy':['caddy']
  };
  if(descriptor.agentHosts){imageGroups['veraxiv-local-identity'].push('local-mcp-issuer');imageGroups['veraxiv-mcp']=['local-mcp'];}
  for(const [image,names] of Object.entries(imageGroups))for(const name of names)overlay.services[name]={...overlay.services[name],image:image+':'+descriptor.project};
  await writeNew(path.join(state,'private.compose.json'),JSON.stringify(overlay,null,2)+'\n');
  if(summary){await installSummary(descriptor,state,overlay,summary,command);await fs.writeFile(path.join(state,'private.compose.json'),JSON.stringify(overlay,null,2)+'\n',{mode:0o600});descriptor.localSummary=summary;}
  // Written last: an interrupted initialization cannot be mistaken for a ready installation.
  await writeNew(path.join(state,'installation.json'),JSON.stringify(descriptor,null,2)+'\n');return descriptor;
}
export async function load(state) {
  state=statePath(state);await owned(state,true);if(await fs.realpath(state)!==state)throw Error('STATE_MUST_BE_CANONICAL');
  for(const name of configFiles.filter(n=>n!=='identity.local.crt'))await owned(path.join(state,name));
  const cert=await fs.lstat(path.join(state,'identity.local.crt'));if(!cert.isFile()||cert.isSymbolicLink()||cert.uid!==process.getuid()||(cert.mode&0o022)!==0)throw Error('CERTIFICATE_NOT_OWNED_READONLY');
  const d=JSON.parse(await readPrivate(path.join(state,'installation.json'))),ids=nonRootIds();
  if(d.format!==format||!/^veraxiv-[a-f0-9]{12}$/.test(d.project)||!['oss','cloud-local'].includes(d.edition)||d.uid!==ids.uid||d.gid!==ids.gid||typeof d.agentHosts!=='boolean'||!d.ports||Object.values(d.ports).length!==3||new Set(Object.values(d.ports)).size!==3||Object.values(d.ports).some(v=>!Number.isInteger(v)||v<1024||v>65535))throw Error('INSTALLATION_DESCRIPTOR_INVALID');
  if(d.localSummary!==undefined){if(d.edition!=='oss'||!validSummary(d.localSummary))throw Error('INSTALLATION_DESCRIPTOR_INVALID');await owned(path.join(state,'local-summary-catalog.json'));}
  return {...d,state};
}
export function composeArgs(d,{locked=false}={}) {
  const args=['compose','--parallel','1','--profile','tools','--project-directory',path.join(root,'deploy/local'),'--env-file',path.join(d.state,'local.env'),'-p',d.project,'-f',path.join(root,'deploy/local/compose.yaml'),'-f',path.join(root,'deploy/local/postgres-target.compose.yaml')];
  if(d.edition==='cloud-local')args.push('-f',path.join(root,'deploy/cloud-local/compose.yaml'));
  if(d.agentHosts)args.push('-f',path.join(root,'deploy/local/mcp.compose.yaml'),'--profile','agent-hosts');
  args.push('-f',path.join(d.state,'private.compose.json'));
  if(locked)args.push('-f',path.join(d.state,'images.compose.json'));
  return args;
}
export function composeEnv(input=process.env) {
  // Ambient shell configuration cannot override this installation's credentials/issuer/project.
  return Object.fromEntries(Object.entries(input).filter(([k])=>!k.startsWith('VERAXIV_')&&!k.startsWith('COMPOSE_')&&k!=='POSTGRES_PASSWORD'));
}
export function hostConfig(d) {
  if(!d.agentHosts)throw Error('AGENT_HOSTS_NOT_CONFIGURED');
  return {mcpServers:{veraxiv:{command:process.execPath,args:[path.join(root,'tools/distribution/veraxiv.mjs'),'mcp','--state',d.state]}}};
}
export function buildPlan(config) {
  const builders=new Map();for(const [name,s] of Object.entries(config.services))if(s.build&&!builders.has(s.image))builders.set(s.image,name);
  const pullers=new Map();for(const [name,s] of Object.entries(config.services))if(!builders.has(s.image)&&!pullers.has(s.image)){if(!/@sha256:[a-f0-9]{64}$/.test(s.image??''))throw Error('VENDOR_IMAGE_DIGEST_REQUIRED');pullers.set(s.image,name);}
  return {build:[...builders.values()],pull:[...pullers.values()]};
}
async function lockImages(d) {
  const config=JSON.parse(await run('docker',[...composeArgs(d),'config','--format','json'],{capture:true,env:composeEnv()}));
  const services={},seen=new Map();
  for(const [name,s] of Object.entries(config.services)) {
    if(!s.image)throw Error('IMAGE_REQUIRED');
    if(!seen.has(s.image)) {const image=JSON.parse(await run('docker',['image','inspect',s.image],{capture:true}))[0];if(!/^sha256:[a-f0-9]{64}$/.test(image?.Id))throw Error('IMAGE_ID_REQUIRED');seen.set(s.image,image.Id);}
    services[name]={image:seen.get(s.image)};
  }
  const temp=path.join(d.state,'images.compose.'+randomBytes(6).toString('hex')+'.json');await writeNew(temp,JSON.stringify({services},null,2)+'\n');await fs.rename(temp,path.join(d.state,'images.compose.json'));
}
export async function main(argv=process.argv.slice(2)) {
  const {command,options,rest}=parseArgs(argv);if(['help','--help','-h'].includes(command)){console.log(help);return;}
  if(command==='init'){const d=await initialize(options);console.log('Created '+d.edition+' installation '+d.project+'.\nPrivate state: '+options.state+'\nNext: build, up, then info. Enroll authenticator and trust the local certificate explicitly.');return;}
  if(command==='restore'){const {restore}=await import('./recovery.mjs');console.log(JSON.stringify(await restore(options.from,options.state),null,2));return;}
  const d=await load(options.state),env=composeEnv();
  if(['certificate-status','certificate-renew','certificate-recover'].includes(command)){
    const certificate=await import('./certificate.mjs');console.log(JSON.stringify(await certificate[command.slice('certificate-'.length)==='status'?'status':command.endsWith('renew')?'renew':'recover'](options.state),null,2));return;
  }
  if(command==='manifest-plan'){const manifest=await import('./manifest-plan.mjs');console.log(JSON.stringify(await manifest.plan(options.state),null,2));return;}
  if(command==='manifest-reconcile'){const manifest=await import('./manifest-plan.mjs');console.log(JSON.stringify(await manifest.reconcile(options.state),null,2));return;}
  if(['upgrade-plan','upgrade'].includes(command)){const u=await import('./upgrade.mjs');console.log(JSON.stringify(await u[command==='upgrade'?'upgrade':'plan'](options.state),null,2));return;}
  if(command==='backup'){const {backup}=await import('./recovery.mjs');console.log(JSON.stringify(await backup(options.state,options.out),null,2));return;}
  if(['build','up','down'].includes(command))return withInstallationLock(d.state,'launcher-'+command,async()=>{
    if(command!=='down')await assertNoCertificatePending(d.state);return dispatch(d,command,options,rest);
  });
  if(['build','up','down','agent','mcp'].includes(command)){try{await fs.lstat(path.join(d.state,'maintenance.lock'));throw Error('INSTALLATION_MAINTENANCE_IN_PROGRESS');}catch(e){if(e.code!=='ENOENT')throw e;}}
  if(['agent','mcp'].includes(command))await assertNoCertificatePending(d.state);
  return dispatch(d,command,options,rest);
}
async function dispatch(d,command,options,rest){
  const env=composeEnv();
  if(command==='info'){console.log('Edition: '+d.edition+' (local development)\nProject: '+d.project+'\nWebsite/dashboard: http://localhost:'+d.ports.web+'\nIdentity: https://identity.localhost:'+d.ports.identity+'\nCredentials: '+path.join(d.state,'local.env')+' (private; never paste into chat)\nCertificate: '+path.join(d.state,'identity.local.crt')+'\nHuman accounts: operator, reviewer, publisher; enroll an authenticator on first login.\n'+(d.localSummary?'Local Qwen advisory profile installed; human signed configuration must enable it. Cloud providers remain unconfigured.':'Models and paid providers remain unconfigured.'));return;}
  if(command==='host-config'){console.log(JSON.stringify(hostConfig(d),null,2));return;}
  if(command==='config-check'){await run('docker',[...composeArgs(d),'config','--quiet'],{env,quiet:true});console.log('Selected Compose configuration parsed. No services started.');return;}
  if(command==='build'){if(d.localSummary)await checkSummaryInputs(d.localSummary,run);const c=JSON.parse(await run('docker',[...composeArgs(d),'config','--format','json'],{env,capture:true})),plan=buildPlan(c);const pull=plan.pull.filter(name=>!d.localSummary||name!=='advisory-model');if(pull.length)await run('docker',[...composeArgs(d),'pull',...pull],{env});await run('docker',[...composeArgs(d),'build',...plan.build],{env});await lockImages(d);console.log('Built images recorded for this installation.');return;}
  if(!['up','down','status','agent','mcp'].includes(command))throw Error('UNKNOWN_COMMAND');
  const locked=['up','agent','mcp'].includes(command);
  if(locked)await readPrivate(path.join(d.state,'images.compose.json'));
  let action;
  if(command==='up'){const c=JSON.parse(await run('docker',[...composeArgs(d,{locked:true}),'config','--format','json'],{env,capture:true}));action=['up','-d','--no-build',...Object.keys(c.services).filter(n=>!['local-mcp','local-agent-cli'].includes(n))];}
  if(command==='down')action=['down'];
  if(command==='status')action=['ps','--all'];
  if(command==='agent'){if(!rest.length)throw Error('AGENT_OPERATION_REQUIRED');action=['run','--rm','--no-deps','-T','local-agent-cli',...rest];}
  if(command==='mcp'){if(!d.agentHosts)throw Error('AGENT_HOSTS_NOT_CONFIGURED');action=['run','--rm','--no-deps','-T','local-mcp'];}
  await run('docker',[...composeArgs(d,{locked}),...action],{env});
}
if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href)main().catch(e=>{console.error('veraxiv: '+e.message);process.exitCode=2;});
