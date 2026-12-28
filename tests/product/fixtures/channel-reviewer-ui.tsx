// Render the actual panel with controlled API data. No login, signing, network
// provider or permission is substituted into the product application.
import React from 'react';
import {createRoot} from 'react-dom/client';
import {ChannelReviewerPanel} from '../../../apps/web/app/channel-reviewer-panel';
import '../../../apps/web/app/globals.css';
import '../../../apps/web/app/live-console.css';
const mode=new URL(location.href).searchParams.get('fixture')??'current';
const canonical=(value:Record<string,unknown>)=>JSON.stringify(Object.fromEntries(Object.keys(value).sort().map(key=>[key,value[key]])));
const api=async<T,>(path:string,init?:RequestInit):Promise<T>=>{
 if(init?.signal?.aborted)throw new DOMException('Aborted','AbortError');
 if(path==='/auth/session')return {tenant_id:'tenant-ui',principal_id:'admin-ui'} as T;
 if(path==='/auth/methods')return {registry_step_up:mode!=='no-mfa'} as T;
 if(path.startsWith('/v1/workspace/channel-reviewers?')){
  const query=new URL(path,location.origin).searchParams;
  return {tenantId:mode==='foreign'?'other-tenant':'tenant-ui',provider:query.get('provider'),installationId:query.get('installation'),revision:1,mappings:[{externalUserId:'U123',principalId:'reviewer-ui',status:'active',revision:1,eventId:'11111111-1111-4111-8111-111111111111'}],hasMore:false,legacyPresent:true,approvalAuthority:'NONE'} as T;
 }
 if(path==='/v1/workspace/channel-reviewer-draft'){
  const input=JSON.parse(String(init?.body)),draft=canonical({schema_version:'1.0',tenant_id:'tenant-ui',...input,expected_revision:1,idempotency_key:'owned-ui-request'});
  const digest='sha256:'+Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(draft))),b=>b.toString(16).padStart(2,'0')).join('');
  return {tenantId:'tenant-ui',actorPrincipalId:'admin-ui',operation:'change-channel-reviewer',authorization:'NONE',draft,digest:mode==='tampered'?'sha256:'+'0'.repeat(64):digest} as T;
 }
 // A UI fixture must never initiate a real identity redirect or mutation.
 throw Error('CONTROLLED_UI_MFA_NOT_CONNECTED');
};
createRoot(document.getElementById('root')!).render(<div className="live-console"><aside className="live-rail"><p role="note">Controlled UI module fixture · synthetic routing metadata · no authority</p></aside><div className="live-content"><ChannelReviewerPanel api={api} tenantId="tenant-ui" reload={0}/></div></div>);
