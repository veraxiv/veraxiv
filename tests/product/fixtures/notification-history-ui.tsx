// Actual notification panel; controlled public metadata, no authenticated backend.
import React from 'react';
import {createRoot} from 'react-dom/client';
import {NotificationHistoryPanel} from '../../../apps/web/app/notification-history-panel';
import '../../../apps/web/app/globals.css';
import '../../../apps/web/app/live-console.css';
const mode=new URL(location.href).searchParams.get('fixture')??'current';
const stamp='2026-10-16T01:00:00.000000Z';
const row=(provider:'slack'|'teams'|'github',state:'SENT'|'OUTCOME_UNKNOWN')=>({provider,tenantId:'tenant-ui',actionId:'action-ui',jobId:'11111111-1111-4111-8111-111111111111',installationId:provider+'-review',installationGeneration:2,actionDigest:'sha256:'+'a'.repeat(64),decisionContextDigest:'sha256:'+'b'.repeat(64),state,createdAt:stamp,updatedAt:stamp,expiresAt:'2026-10-16T01:00:30.000000Z'});
const api=async<T,>(path:string,init?:RequestInit):Promise<T>=>{
 if(path!=='/v1/actions/action-ui/channel-notification-history?schema=1.2')throw Error('UNEXPECTED_MODULE_REQUEST');
 if(init?.signal?.aborted)throw new DOMException('Aborted','AbortError');
 return {schemaVersion:'1.2',tenantId:mode==='foreign'?'foreign':'tenant-ui',actionId:'action-ui',records:mode==='empty'?[]:[row('teams','OUTCOME_UNKNOWN'),row('slack','SENT'),row('github','SENT')],limit:25,hasMore:false,source:'RECORDED_NOTIFICATION_ATTEMPTS',authorization:mode==='tampered'?'ALLOW':'NONE'} as T;
};
createRoot(document.getElementById('root')!).render(<div className="live-console"><aside className="live-rail"><p role="note">Controlled UI module fixture · synthetic transport history · no authority</p></aside><div className="live-content"><NotificationHistoryPanel api={api} tenantId="tenant-ui" actionId="action-ui"/></div></div>);
