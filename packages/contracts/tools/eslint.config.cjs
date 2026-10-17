const path=require('node:path');
const fs=require('node:fs');
const root=path.resolve(__dirname,'../../..');
const pnpm=path.join(root,'apps/web/node_modules/.pnpm');
const parserDir=fs.readdirSync(pnpm).find(p=>p.startsWith('@typescript-eslint+parser@8.59.3_'));
const parser=require(path.join(pnpm,parserDir,'node_modules/@typescript-eslint/parser/dist/index.js'));
module.exports=[{files:['**/*.ts','**/*.cjs'],languageOptions:{parser,ecmaVersion:2022,sourceType:'module'},rules:{'no-unreachable':'error','no-dupe-args':'error','no-dupe-else-if':'error','no-dupe-keys':'error','no-unsafe-finally':'error','no-async-promise-executor':'error','valid-typeof':'error','no-loss-of-precision':'error'}}];
