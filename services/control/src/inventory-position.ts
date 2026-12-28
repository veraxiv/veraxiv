import { rejectDuplicateJsonKeys } from "./strict-json.js";
export type InventoryPosition = Readonly<{schema_version:"1.0";tenantId:string;kind:"actions"|"incidents";after:string|null;expiresAt:string}>;
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const invalid=()=>new Error("INVALID_INVENTORY_CURSOR");
export function inventoryPosition(tenantId:string,kind:InventoryPosition["kind"],now:string,cursor?:string):InventoryPosition {
  if(!id.test(tenantId)||!["actions","incidents"].includes(kind)||!Number.isFinite(Date.parse(now)))throw invalid();
  if(cursor===undefined)return Object.freeze({schema_version:"1.0",tenantId,kind,after:null,expiresAt:new Date(Date.parse(now)+300000).toISOString()});
  try {
    if(!cursor.length||cursor.length>2048||!/^[A-Za-z0-9_-]+$/.test(cursor))throw invalid();
    const bytes=Buffer.from(cursor,"base64url");
    if(bytes.toString("base64url")!==cursor)throw invalid();
    const text=new TextDecoder("utf-8",{fatal:true}).decode(bytes);rejectDuplicateJsonKeys(text);
    const p=JSON.parse(text);
    if(!p||Array.isArray(p)||Object.keys(p).sort().join(",")!=="after,expiresAt,kind,schema_version,tenantId"||p.schema_version!=="1.0"||p.tenantId!==tenantId||p.kind!==kind||typeof p.after!=="string"||!id.test(p.after)||typeof p.expiresAt!=="string"||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(p.expiresAt)||!Number.isFinite(Date.parse(p.expiresAt))||Date.parse(p.expiresAt)<=Date.parse(now)||Date.parse(p.expiresAt)>Date.parse(now)+300000)throw invalid();
    return Object.freeze({...p});
  }catch{throw invalid();}
}
export function inventoryPage<T>(position:InventoryPosition,sources:readonly (readonly T[])[],key:(row:T)=>string) {
  const merged=new Map<string,T>();
  for(const source of sources){
    if(source.length>26)throw new Error("INVENTORY_UNAVAILABLE");
    let previous=position.after;
    for(const row of source){
      const current=key(row);
      if(!id.test(current)||previous!==null&&current<=previous)throw new Error("INVENTORY_UNAVAILABLE");
      previous=current;if(!merged.has(current))merged.set(current,row);
    }
  }
  const rows=[...merged].sort(([a],[b])=>a<b?-1:a>b?1:0);
  const records=rows.slice(0,25).map(([,value])=>value);
  return Object.freeze({tenantId:position.tenantId,consistency:"CURRENT_PAGE" as const,order:"ASCII_ID_ASC" as const,limit:25,records,nextCursor:rows.length>25?Buffer.from(JSON.stringify({...position,after:rows[24]![0]})).toString("base64url"):null});
}
