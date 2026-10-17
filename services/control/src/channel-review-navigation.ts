/** A navigation hint only. Original server membership and native review/MFA
 * still establish authority; no permission or signed token is placed in URLs. */
export function channelReviewURL(consoleURL:string,actionId:string,tenantId?:string):string{
  const invalid=()=>new Error('APPROVAL_NOTIFICATION_INVALID');
  const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
  if(typeof consoleURL!=='string'||consoleURL.length>2048||typeof actionId!=='string'||!id.test(actionId)
    ||tenantId!==undefined&&(typeof tenantId!=='string'||!id.test(tenantId)))throw invalid();
  let url:URL;try{url=new URL(consoleURL);}catch{throw invalid();}
  if(url.href!==consoleURL||url.protocol!=='https:'||url.username||url.password||url.href.includes('?')||url.href.includes('#'))throw invalid();
  url.searchParams.set('mode','live');url.searchParams.set('action',actionId);
  if(tenantId!==undefined)url.searchParams.set('workspace',tenantId);
  return url.href;
}
