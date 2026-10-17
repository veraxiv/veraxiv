// Owned temporary Vite cache/root; SIGTERM cleans only this process's files.
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {resolve,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';
import {createServer} from '../../../apps/web/node_modules/vite/dist/node/index.js';
import react from '../../../apps/web/node_modules/@vitejs/plugin-react/dist/index.js';
const repository=fileURLToPath(new URL('../../../',import.meta.url)),root=mkdtempSync(join(tmpdir(),'veraxiv-notification-history-ui-'));
const require=createRequire(resolve(repository,'apps/web/package.json'));
writeFileSync(join(root,'index.html'),`<!doctype html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Veraxiv notification-history panel module check</title></head><body><main id="root"></main><script type="module" src="/@fs/${resolve(repository,'tests/product/fixtures/notification-history-ui.tsx')}"></script></body></html>`);
let server;
async function cleanup(){await server?.close();rmSync(root,{recursive:true});}
for(const signal of ['SIGINT','SIGTERM'])process.once(signal,()=>void cleanup().finally(()=>process.exit(0)));
try{server=await createServer({configFile:false,root,cacheDir:join(root,'cache'),plugins:[react()],resolve:{alias:[{find:/^react$/,replacement:require.resolve('react')},{find:/^react\/jsx-runtime$/,replacement:require.resolve('react/jsx-runtime')},{find:/^react\/jsx-dev-runtime$/,replacement:require.resolve('react/jsx-dev-runtime')},{find:/^react-dom$/,replacement:require.resolve('react-dom')},{find:/^react-dom\/client$/,replacement:require.resolve('react-dom/client')}]},css:{postcss:resolve(repository,'apps/web')},server:{host:'127.0.0.1',port:0,fs:{allow:[root,repository]}}});await server.listen();console.log('Owned notification-history UI fixture:',server.resolvedUrls.local[0]);}catch(error){await cleanup();throw error;}
