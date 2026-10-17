import test from "node:test";
import assert from "node:assert/strict";
import {inventoryPosition,inventoryPage} from "../dist/inventory-position.js";
import {OperationalConsoleService,InMemoryOperationalStore} from "../dist/operations.js";
import {createControlServer} from "../dist/server.js";
const now="2026-10-12T00:00:00.000Z";
const actor={tenantId:"tenant-a",principalId:"reader-a",roles:new Set(["console_reader"])};
const snapshot=(actionId,version=1,tenantId="tenant-a")=>({tenantId,actionId,version,principalId:"principal-a",actionDigest:`sha256:${"a".repeat(64)}`,riskTier:"R3",decision:"ALLOW",reasonCodes:["POLICY_MATCH"],execution:"EXECUTED",reconciliation:"VERIFIED",assurance:"MANAGED_EXECUTION",receiptStatus:"ISSUED",logStatus:"COMMITTED",observedAt:now});
test("merged sources preserve recorded precedence and traverse all unique IDs",()=>{
  const recorded=Array.from({length:55},(_,i)=>({actionId:`action-${String(i).padStart(3,"0")}`,source:"recorded"}));
  const proposals=Array.from({length:55},(_,i)=>({actionId:`action-${String(i+10).padStart(3,"0")}`,source:"proposal"}));
  let position=inventoryPosition("tenant-a","actions",now);const all=[];
  do{
    const page=inventoryPage(position,[recorded,proposals].map(rows=>rows.filter(row=>position.after===null||row.actionId>position.after).slice(0,26)),row=>row.actionId);
    all.push(...page.records);if(!page.nextCursor)break;position=inventoryPosition("tenant-a","actions",now,page.nextCursor);
  }while(true);
  assert.equal(all.length,65);assert.equal(new Set(all.map(row=>row.actionId)).size,65);
  assert.equal(all[10].source,"recorded");assert.equal(all[60].source,"proposal");
});
test("cursor is kind tenant and expiry bound with canonical closed strict JSON",()=>{
  const position=inventoryPosition("tenant-a","actions",now);
  const cursor=inventoryPage(position,[Array.from({length:26},(_,i)=>({id:`a-${String(i).padStart(2,"0")}`}))],row=>row.id).nextCursor;
  for(const [tenant,kind,time] of [["tenant-b","actions",now],["tenant-a","incidents",now],["tenant-a","actions","2026-10-12T00:05:00.000Z"]])assert.throws(()=>inventoryPosition(tenant,kind,time,cursor));
  const valid=JSON.parse(Buffer.from(cursor,"base64url").toString());
  for(const text of [JSON.stringify({...valid,extra:1}),JSON.stringify({...valid,after:"../other"}),JSON.stringify(valid).replace('"kind":"actions"','"kind":"actions","kind":"actions"')])assert.throws(()=>inventoryPosition("tenant-a","actions",now,Buffer.from(text).toString("base64url")));
  for(const value of [cursor+"=",Buffer.from([0xff]).toString("base64url"),"x".repeat(2049),""])assert.throws(()=>inventoryPosition("tenant-a","actions",now,value));
});
test("unordered duplicate oversized and out-of-position sources fail instead of skipping records",()=>{
  const position={...inventoryPosition("tenant-a","actions",now),after:"action-a"};
  for(const rows of [[{id:"action-a"}],[{id:"action-z"},{id:"action-b"}],[{id:"action-b"},{id:"action-b"}],Array.from({length:27},(_,i)=>({id:`action-z${i}`})),[{id:"../x"}]])assert.throws(()=>inventoryPage(position,[rows],row=>row.id),/INVENTORY_UNAVAILABLE/);
});
test("latest recorded version pagination stays tenant isolated and uses ASCII IDs",async()=>{
  const store=new InMemoryOperationalStore();
  for(const id of ["action-z","action-Z","action-0"]){await store.appendAction(snapshot(id));await store.appendAction(snapshot(id,2));await store.appendAction(snapshot(id,1,"tenant-b"));}
  const service=new OperationalConsoleService(store);
  assert.deepEqual((await service.actionInventoryRows(actor,null)).map(row=>[row.actionId,row.version]),[["action-0",2],["action-Z",2],["action-z",2]]);
  assert.deepEqual((await service.actionInventoryRows(actor,"action-Z")).map(row=>row.actionId),["action-z"]);
  await assert.rejects(service.actionInventoryRows({...actor,roles:new Set()},null),/FORBIDDEN/);
});
test("cross-tenant and malformed snapshots or incident projections are unavailable",async()=>{
  for(const row of [snapshot("action-a",1,"tenant-b"),{...snapshot("action-a"),execution:"SAFE"}]){
    const service=new OperationalConsoleService({listActionsById:async()=>[row]});
    await assert.rejects(service.actionInventoryRows(actor,null));
  }
  const service=new OperationalConsoleService({listIncidentsById:async()=>[{tenantId:"tenant-a",id:"inc-invalid"}]});
  await assert.rejects(service.incidentInventoryRows(actor,null),/INVENTORY_UNAVAILABLE/);
});
test("live HTTP inventory endpoints reject extra or duplicate selectors and recheck authority",async(t)=>{
  let current=actor;
  const store=new InMemoryOperationalStore();for(let i=0;i<55;i++)await store.appendAction(snapshot(`action-${String(i).padStart(3,"0")}`));
  const server=createControlServer({}, {authenticate:async()=>current},new OperationalConsoleService(store));
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
  t.after(()=>new Promise(resolve=>server.close(resolve)));const endpoint=`http://127.0.0.1:${server.address().port}`;
  const first=await(await fetch(`${endpoint}/v1/console/action-inventory`)).json();
  assert.equal(first.records.length,25);assert.equal(first.consistency,"CURRENT_PAGE");assert.equal(first.source,"RECORDED_SNAPSHOTS");
  const next=await(await fetch(`${endpoint}/v1/console/action-inventory?cursor=${first.nextCursor}`)).json();assert.equal(next.records[0].actionId,"action-025");
  for(const path of ["?tenant=tenant-b",`?cursor=${first.nextCursor}&cursor=${first.nextCursor}`])assert.equal((await fetch(`${endpoint}/v1/console/action-inventory${path}`)).status,400);
  assert.equal((await fetch(`${endpoint}/v1/console/incident-inventory?cursor=${first.nextCursor}`)).status,400);
  current={...actor,roles:new Set()};assert.equal((await fetch(`${endpoint}/v1/console/action-inventory?cursor=${first.nextCursor}`)).status,403);
});
