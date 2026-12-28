import {createHash} from 'node:crypto';
import type {Profile} from '@node-saml/node-saml';
import type {SamlConsoleConfig} from './saml-console-auth.js';
export type SamlSessionBinding=Readonly<{providerDigest:string;nameIdFormat:string|null;sessionIndex:string|null}>;
const digest=(value:string)=>createHash('sha256').update(value).digest('hex');
export function samlProviderDigest(config:SamlConsoleConfig){return 'sha256:'+digest(JSON.stringify([config.idpIssuer,config.entryPoint,config.spIssuer,config.callbackUrl,digest(config.idpCertificate),config.signing?digest(config.signing.certificate):null,config.idpLogoutUrl??null]));}
export function validateSamlSessionBinding(value:SamlSessionBinding){
 if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).length!==3||typeof value.providerDigest!=='string'||!/^sha256:[a-f0-9]{64}$/.test(value.providerDigest)||[value.nameIdFormat,value.sessionIndex].some(field=>field!==null&&(typeof field!=='string'||field.length<1||field.length>256||/[\u0000-\u001f\u007f]/.test(field))))throw Error('SAML_SESSION_BINDING_INVALID');
}
/** Called only after native SAML protocol validation; no tenant or role claims. */
export function samlSessionBinding(config:SamlConsoleConfig,profile:Profile):SamlSessionBinding{
 const value=Object.freeze({providerDigest:samlProviderDigest(config),nameIdFormat:profile.nameIDFormat??null,sessionIndex:profile.sessionIndex??null});validateSamlSessionBinding(value);return value;
}
