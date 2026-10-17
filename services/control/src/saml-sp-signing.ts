import {closeSync,constants,fstatSync,openSync,readFileSync,realpathSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {createPrivateKey,createPublicKey,X509Certificate} from 'node:crypto';
export type SamlSpSigning=Readonly<{privateKey:string;certificate:string}>;
function readOwned(path:string,secret:boolean){
 if(!isAbsolute(path)||realpathSync(path)!==path)throw Error();
 const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 try{const stat=fstatSync(fd),uid=process.geteuid?.();if(uid===undefined||!stat.isFile()||stat.nlink!==1||stat.uid!==uid&&stat.uid!==0||stat.size<128||stat.size>16384||(stat.mode&(secret?0o077:0o022))!==0)throw Error();const bytes=readFileSync(fd);if(bytes.length!==stat.size)throw Error();const text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);return text;}finally{closeSync(fd);}
}
export function validateSamlSpSigning(value:SamlSpSigning){
 try{if(!value||Object.keys(value).length!==2||typeof value.privateKey!=='string'||typeof value.certificate!=='string'||value.privateKey.length>16384||value.certificate.length>16384)throw Error();const privateKey=createPrivateKey(value.privateKey),certificate=new X509Certificate(value.certificate),now=Date.now();if(privateKey.asymmetricKeyType!=='rsa'||(privateKey.asymmetricKeyDetails?.modulusLength??0)<2048||Date.parse(certificate.validFrom)>now||Date.parse(certificate.validTo)<=now)throw Error();const expected=createPublicKey(privateKey).export({format:'der',type:'spki'}),actual=certificate.publicKey.export({format:'der',type:'spki'});if(!expected.equals(actual))throw Error();}catch{throw Error('SAML_SP_SIGNING_INVALID');}
}
export function samlSpSigningFromEnvironment(env:NodeJS.ProcessEnv):SamlSpSigning|undefined{
 const key=env.VERAXIV_SAML_SP_KEY_FILE,cert=env.VERAXIV_SAML_SP_CERT_FILE,required=env.VERAXIV_SAML_SP_SIGNING_REQUIRED;
 if(required!==undefined&&required!=='true'&&required!=='false')throw Error('SAML_SP_SIGNING_CONFIGURATION_INVALID');
 if(!key&&!cert){if(required==='true')throw Error('SAML_SP_SIGNING_REQUIRED');return undefined;}
 if(!key||!cert)throw Error('SAML_SP_SIGNING_CONFIGURATION_INVALID');
 try{const value=Object.freeze({privateKey:readOwned(key,true),certificate:readOwned(cert,false)});validateSamlSpSigning(value);return value;}catch{throw Error('SAML_SP_SIGNING_CONFIGURATION_INVALID');}
}
