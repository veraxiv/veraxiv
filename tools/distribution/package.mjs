#!/usr/bin/env node
// Explicit local source distribution. Never publishes, signs, deploys or runs tests.
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const sourceRoots=['enforcement','services/control','services/local-bootstrap','integrations','packages','policies','schemas','api','apps/web','deploy/local','deploy/cloud-local','deploy/cloud','tools/distribution','tools/community','tools/local','infra/development','docs/tutorials','docs/runbooks','docs/community','tests/product/fixtures'];
const sourceFiles=['LICENSE','README.md','INSTALL.md','.dockerignore','tools/package-source-sdks.mjs','tools/release/manifest.mjs'];
const documents=[];
const skipDirs=new Set(['node_modules','target','dist','__pycache__','.venv','venv','.next','.wrangler','.vinext','.sites-runtime','.pnpm-store','graphify-out','test-results','playwright-report','backups','private','secrets','credentials']);
const publicDotfiles=new Set(['.npmrc','.env.example','.dockerignore']);
const secretName=/(?:^|[._-])(?:credential|credentials|secret|secrets|token|tokens|signer\.local)(?:[._-]|$)/i;
export function excluded(relative) {
 const parts=relative.split('/'),name=parts.at(-1);
 // Local compiler outputs are not source, even when a tool writes beside it.
 if(relative==='integrations/kubernetes/veraxiv-kubernetes-admission'||relative==='packages/sdk-python/build'||relative.startsWith('packages/sdk-python/build/'))return true;
 if(parts.some(p=>skipDirs.has(p)))return true;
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
 const manifest={format:'veraxiv-source-distribution/1',version:'0.1.0-dev',status:'UNPUBLISHED_DEVELOPMENT',editions:['oss','cloud-local'],files:inventory};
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
