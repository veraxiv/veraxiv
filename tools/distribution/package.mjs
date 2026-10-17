#!/usr/bin/env node
// Explicit local source distribution. Never publishes, signs, deploys or runs tests.
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

// The public edition is self-hosted and local-first. Hosted deployment roots
// and customer action-target adapters are not part of this source set.
export const sourceRoots=['enforcement','services/control','services/local-bootstrap','integrations/assertions','integrations/decision','integrations/mcp','integrations/runtimeconfig','integrations/telemetry','packages','apps/web','deploy/local','tools/distribution','tools/local','infra/development','docs/tutorials','docs/runbooks','tests/product/fixtures'];
const sourceFiles=['LICENSE','README.md','INSTALL.md','.dockerignore','.gitignore','CONTRIBUTING.md','SECURITY.md','adr/resolved/ADR-OSS-LOCAL-EDITION.md','tools/package-source-sdks.mjs','tools/release/manifest.mjs','tests/product/local-postgres-workflow.mjs','tests/product/local-docker-workflow.mjs','tests/product/local-sdk-mcp-workflow.mjs','tests/product/local-oidc-browser.mjs','tests/product/S12/fixtures/action-state-proposed.json'];
const documents=['docs/README.md','docs/01-system-contracts.md','docs/02-sdk-and-agent-integration.md','docs/03-managed-execution.md','docs/05-security-and-conformance.md','docs/ARCHITECTURE.md','docs/CAPABILITIES.md','docs/DEPLOYMENT-OPTIONS.md','docs/FAQ.md','docs/examples/README.md','docs/examples/scenario-cookbook.md','docs/runbooks/application-secret-read.md','docs/runbooks/local-product-installation.md','docs/runbooks/model-profiles.md','docs/templates/README.md','docs/templates/action-control-profile.template.yml','docs/templates/action-scenario.template.md','docs/templates/mcp-host.example.jsonc','docs/templates/postgres-normalization.request.example.jsonc','docs/templates/task-reference.example.json','docs/tutorials/README.md','docs/tutorials/coding-agent-local.md','docs/tutorials/local-managed-database.md','docs/tutorials/sdk-event-traversal.md','docs/tutorials/sdk-human-approval.md','docs/tutorials/sdk-postgres-normalization.md','docs/tutorials/sdk-task-references.md'];
const skipDirs=new Set(['node_modules','target','dist','build','artifacts','__pycache__','.venv','venv','.next','.wrangler','.vinext','.sites-runtime','.pnpm-store','.pytest_cache','graphify-out','test-results','playwright-report','backups','private','secrets','credentials','billing']);
const publicDotfiles=new Set(['.env.example','.dockerignore','.gitignore']);
const secretName=/(?:^|[._-])(?:credential|credentials|secret|secrets|token|tokens|signer\.local)(?:[._-]|$)/i;
export function excluded(relative) {
 const parts=relative.split('/'),name=parts.at(-1);
 // The Cloud Run rollback test belongs to an external action-target adapter.
 if(relative==='packages/sdk-typescript/test/rollback-contract.test.cjs')return true;
 if(parts.some(p=>p.endsWith('.egg-info')))return true;
 if(parts.some(p=>skipDirs.has(p)))return true;
 if(/(?:^|\/)(?:azure|cloudrun|cloud-run|kubernetes|k8s|hosted-deploy|cloud-deploy)(?:[-_./]|$)/i.test(relative))return true;
 if(/(?:^|[-_.])(?:billing|stripe|lemonsqueezy|github.*(?:merge|release|collector|state)|azure.*publication|cloud[-_.]?run|kubernetes|k8s)(?:[-_.]|$)/i.test(name))return true;
 if(relative.startsWith('apps/web/')) {
  const webRoot=new Set(['apps/web/.gitignore','apps/web/Dockerfile.node','apps/web/next.config.ts','apps/web/package.json','apps/web/pnpm-lock.yaml','apps/web/pnpm-workspace.yaml','apps/web/postcss.config.mjs','apps/web/tsconfig.json']);
  const webApp=new Set(['apps/web/app/page.tsx','apps/web/app/console/page.tsx','apps/web/app/docs/page.tsx','apps/web/app/layout.tsx','apps/web/app/globals.css','apps/web/app/oss-site.tsx','apps/web/app/oss-console.tsx']);
  const webPublic=new Set(['apps/web/public/favicon.svg','apps/web/public/veraxiv-oss-banner.svg']);
  const webDirs=new Set(['apps/web','apps/web/app','apps/web/app/console','apps/web/app/docs','apps/web/public']);
  if(!webRoot.has(relative)&&!webApp.has(relative)&&!webPublic.has(relative)&&!webDirs.has(relative))return true;
 }
 if(relative.startsWith('docs/'))return !documents.includes(relative);
 if(relative.startsWith('apps/web/docs/'))return true;
 if(['local.env','installation.json','private.compose.json','images.compose.json'].includes(name))return true;
 if(parts.some(p=>p.startsWith('.')&&!publicDotfiles.has(p)))return true;
 if(/\.(?:pem|key|crt|p12|pfx|log|dump|tgz|tar|gz|whl|pyc|tsbuildinfo)$/i.test(name))return true;
 // Source names such as application-secret.ts are real product modules. Only reject credential data files.
 if(secretName.test(name)&&/\.(?:txt|json|yaml|yml)$/i.test(name)&&!relative.includes('/json-schema/')&&!relative.includes('/fixtures/')&&!relative.includes('/testdata/'))return true;
 return false;
}
const sha=b=>createHash('sha256').update(b).digest('hex');
export async function stageBundle(sourceRoot,bundle) {
 const inventory=[];let total=0;
 async function visit(relative) {
  if(excluded(relative))return;
  let st;try{st=await fs.lstat(path.join(sourceRoot,relative));}catch(e){if(e.code==='ENOENT')return;throw e;}
  if(st.isSymbolicLink())throw Error('SOURCE_SYMLINK_REFUSED: '+relative);
  if(st.isDirectory()){for(const n of (await fs.readdir(path.join(sourceRoot,relative))).sort())await visit(relative+'/'+n);return;}
  if(st.isFile()&&(st.mode&0o077)===0&&/\.(?:json|txt|env)$/i.test(relative))return;
  if(!st.isFile()||st.nlink!==1)throw Error('SOURCE_SPECIAL_OR_LINKED_FILE_REFUSED: '+relative);
  if(st.size>32*1024*1024||(total+=st.size)>256*1024*1024)throw Error('SOURCE_SIZE_LIMIT');
  const bytes=await fs.readFile(path.join(sourceRoot,relative));
  if(/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(bytes.toString('utf8'))||/\b(?:ghp_[A-Za-z0-9]{36}|sk_live_[A-Za-z0-9]{20,})\b/.test(bytes.toString('utf8')))throw Error('POSSIBLE_PRIVATE_CREDENTIAL_REFUSED: '+relative);
  const target=path.join(bundle,relative);await fs.mkdir(path.dirname(target),{recursive:true});await fs.writeFile(target,bytes,{flag:'wx',mode:st.mode&0o111?0o755:0o644});inventory.push({path:relative,bytes:bytes.length,sha256:sha(bytes),mode:st.mode&0o111?'0755':'0644'});
 }
 for(const r of [...sourceFiles,...sourceRoots,...documents])await visit(r);
 inventory.sort((a,b)=>a.path.localeCompare(b.path,'en'));
 const manifest={format:'veraxiv-source-distribution/1',version:'0.1.0-dev',status:'UNPUBLISHED_DEVELOPMENT',editions:['oss'],files:inventory};
 await fs.writeFile(path.join(bundle,'SOURCE-INVENTORY.json'),JSON.stringify(manifest,null,2)+'\n',{flag:'wx'});
 return manifest;
}
export async function packageBundle({sourceRoot,output}) {
 sourceRoot=await fs.realpath(sourceRoot);output=path.resolve(output);
 const stage=await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()),'veraxiv-product-package-'));
 const name='veraxiv-0.1.0-dev',bundle=path.join(stage,name);
 try {
  await fs.mkdir(bundle);const manifest=await stageBundle(sourceRoot,bundle);
  await fs.mkdir(output,{recursive:true});const filename=name+'-'+randomBytes(4).toString('hex')+'.tar.gz',archive=path.join(output,filename);
  execFileSync('tar',['-czf',archive,'-C',stage,name],{env:{...process.env,COPYFILE_DISABLE:'1'},stdio:['ignore','pipe','pipe']});
  const digest=sha(await fs.readFile(archive));await fs.writeFile(archive+'.sha256',digest+'  '+filename+'\n',{flag:'wx'});
  return {archive,sha256:digest,files:manifest.files.length};
 }finally {await fs.rm(stage,{recursive:true});}
}
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..');
if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href) {
 const args=process.argv.slice(2);if(args.length>1)throw Error('Usage: package.mjs [output-directory]');
 packageBundle({sourceRoot:root,output:args[0]??path.join(root,'.tools/distributions')}).then(r=>console.log('Local unpublished source archive: '+r.archive+'\nSHA256: '+r.sha256+'\nInventoried files: '+r.files)).catch(e=>{console.error('veraxiv-package: '+e.message);process.exitCode=2;});
}
