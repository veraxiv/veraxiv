import { closeSync,constants,fstatSync,lstatSync,openSync,readFileSync } from "node:fs";
import { isAbsolute,join } from "node:path";
import {TextDecoder} from "node:util";
import {rejectDuplicateJsonKeys} from "./strict-json.js";

/** Public verification roots come from operator files, never proof payloads.
 * Tenant directories support hosted replicas without a request-selected path. */
export function readTenantTrust(tenantId: string,fileVariable: string,directoryVariable: string) {
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) throw new Error("TRUST_SCOPE_INVALID");
  const file=process.env[fileVariable];
  const directory=process.env[directoryVariable];
  if (!file && !directory) return undefined;
  if (file && directory) throw new Error("TRUST_CONFIGURATION_AMBIGUOUS");
  const owner=process.geteuid?.();
  if (owner===undefined) throw new Error("TRUST_OWNER_UNAVAILABLE");
  const trustedOwner=(uid: number) => uid===owner || uid===0;
  let path=file;
  if (directory) {
    if (!isAbsolute(directory)) throw new Error("TRUST_PATH_INVALID");
    const metadata=lstatSync(directory);
    if (!metadata.isDirectory() || metadata.isSymbolicLink() || !trustedOwner(metadata.uid) || (metadata.mode&0o022)!==0) throw new Error("TRUST_DIRECTORY_INVALID");
    path=join(directory,`${tenantId}.json`);
  }
  if (!path || !isAbsolute(path)) throw new Error("TRUST_PATH_INVALID");
  const descriptor=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW);
  try {
    const metadata=fstatSync(descriptor);
    if (!metadata.isFile() || !trustedOwner(metadata.uid) || (metadata.mode&0o022)!==0 || metadata.size<2 || metadata.size>1_048_576) throw new Error("TRUST_FILE_INVALID");
    const bytes=readFileSync(descriptor);
    if (bytes.length<2 || bytes.length>1_048_576) throw new Error("TRUST_FILE_INVALID");
    const source=new TextDecoder("utf-8",{fatal:true}).decode(bytes);
    rejectDuplicateJsonKeys(source);
    const value: unknown=JSON.parse(source);
    if (!value || typeof value!=="object" || Array.isArray(value)) throw new Error("TRUST_FILE_INVALID");
    return Object.freeze({bytes,value:value as Record<string,unknown>});
  } finally { closeSync(descriptor); }
}
