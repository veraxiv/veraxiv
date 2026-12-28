import {createHash} from 'node:crypto';
import {canonicalJson} from './decision-inventory.js';

export type GitHubReviewDestination=Readonly<{
 tenantId:string;appId:string;installationId:string;repositoryId:string;
 owner:string;repository:string;consoleURL:string;
}>;
const invalid=()=>Error('GITHUB_REVIEW_DESTINATION_INVALID');
function providerId(value:string):boolean{
 return /^[1-9][0-9]{0,15}$/.test(value)&&BigInt(value)<=9007199254740991n;
}
/** Public routing identity only. This grants no installation, credential,
 * permission, current repository relationship or check creation authority. */
export function githubReviewReference(pin:GitHubReviewDestination):string{
 if(!pin||typeof pin!=='object'||Array.isArray(pin)
  ||Object.keys(pin).sort().join(',')!=='appId,consoleURL,installationId,owner,repository,repositoryId,tenantId'
  ||Object.values(pin).some(v=>typeof v!=='string'))throw invalid();
 let consoleURL:URL;try{consoleURL=new URL(pin.consoleURL);}catch{throw invalid();}
 if(!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(pin.tenantId)
  ||![pin.appId,pin.installationId,pin.repositoryId].every(providerId)
  ||!/^[a-z0-9][a-z0-9-]{0,38}$/.test(pin.owner)
  ||!/^[a-z0-9_.-]{1,100}$/.test(pin.repository)||['.','..'].includes(pin.repository)
  ||pin.consoleURL.length>2048||consoleURL.href!==pin.consoleURL||consoleURL.protocol!=='https:'
  ||consoleURL.username||consoleURL.password||consoleURL.search||consoleURL.hash
  ||!/^https:\/\/[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?(?:\/[-A-Za-z0-9._~:@%/]*)?$/.test(pin.consoleURL))throw invalid();
 const metadata={schema_version:'1.0',provider:'github',tenant_id:pin.tenantId,app_id:pin.appId,
  installation_id:pin.installationId,repository_id:pin.repositoryId,owner:pin.owner,repository:pin.repository,console_url:pin.consoleURL};
 return 'github-review-'+createHash('sha256').update(canonicalJson(metadata)).digest('hex');
}
