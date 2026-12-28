// Explicit fixture generator only. Public test seeds; never used by runtime.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const root = path.resolve(__dirname,'..');
function j(v) {
 if(Array.isArray(v))return '['+v.map(j).join(',')+']';
 if(v!==null&&typeof v==='object')return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+j(v[k])).join(',')+'}';
 return JSON.stringify(v);
}
const order = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const vectors=[];
for (const algorithm of ['Ed25519','P256']) {
 const seed = algorithm==='Ed25519' ? Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60','hex') : Buffer.alloc(32,9);
 let privateKey, publicBytes;
 if (algorithm==='Ed25519') {
  privateKey=crypto.createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed]),format:'der',type:'pkcs8'});
  publicBytes=Buffer.from(crypto.createPublicKey(privateKey).export({format:'jwk'}).x,'base64url');
 } else {
  const ecdh=crypto.createECDH('prime256v1'); ecdh.setPrivateKey(seed); publicBytes=ecdh.getPublicKey(null,'uncompressed');
  privateKey=crypto.createPrivateKey({format:'jwk',key:{kty:'EC',crv:'P-256',x:publicBytes.subarray(1,33).toString('base64url'),y:publicBytes.subarray(33).toString('base64url'),d:seed.toString('base64url')}});
 }
 const payload={schema_version:'1.0',tenant_id:'fixture-tenant',kind:'log-checkpoint',issuer:'fixture-log',algorithm,key_id:'public-test-'+algorithm,issued_at:'2026-10-06T00:00:00.000Z',timestamp:'2026-10-06T00:00:00.000Z',log_id:'fixture-log',tree_size:0,root_hash:'sha256:'+crypto.createHash('sha256').update('').digest('hex')};
 const canonical=j(payload), message=Buffer.concat([Buffer.from('veraxiv:log-checkpoint:v1\0'),Buffer.from(canonical)]);
 const signature=crypto.sign(algorithm==='Ed25519'?null:'sha256',message,{key:privateKey,dsaEncoding:'ieee-p1363'});
 if (algorithm==='P256') { const s=BigInt('0x'+signature.subarray(32).toString('hex')); if(s>order/2n)Buffer.from((order-s).toString(16).padStart(64,'0'),'hex').copy(signature,32); }
 if(!crypto.verify(algorithm==='Ed25519'?null:'sha256',message,{key:crypto.createPublicKey(privateKey),dsaEncoding:'ieee-p1363'},signature))throw new Error('oracle failure');
 vectors.push({algorithm,public_test_seed:seed.toString('hex'),public_key:publicBytes.toString('base64url'),canonical,message_hex:message.toString('hex'),object_digest:'sha256:'+crypto.createHash('sha256').update(message).digest('hex'),envelope:{payload,signature:signature.toString('base64url')}});
}
fs.writeFileSync(path.join(root,'fixtures/signatures/vectors.json'),JSON.stringify({provenance:'Node crypto/OpenSSL independently generated signatures. Public test seeds only; no execution authority. P256 signature is frozen, regeneration is intentionally nondeterministic.',vectors},null,2)+'\n');
