import {spawn} from "node:child_process";

export class IdentityTransportError extends Error {
  constructor(readonly status: 401 | 503) {super(status === 401 ? "IDENTITY_UNVERIFIED" : "IDENTITY_SERVICE_UNAVAILABLE");}
}

/** Sends assertions only through the native client's checked, connected peer.
 * All configuration is process/operator-owned, never supplied by HTTP input. */
export function queryIdentity(socketPath: string, frame: Buffer): Promise<Buffer> {
  return queryNative("IDENTITY", socketPath, frame, 98_304, 12_000);
}
export function queryRegistry(socketPath: string, frame: Buffer): Promise<Buffer> {
  return queryNative("REGISTRY", socketPath, frame, 98_304, 12_000);
}
export function queryProvisioning(socketPath:string,frame:Buffer):Promise<Buffer>{
  return queryNative("PROVISIONING",socketPath,frame,16384,32000);
}
export function queryFleetPolicyContext(socketPath:string,frame:Buffer):Promise<Buffer>{return queryNative("FLEET_POLICY",socketPath,frame,8192,12000);}
export function queryFleetInstallation(socketPath:string,frame:Buffer):Promise<Buffer>{return queryNative("FLEET_INSTALLATION",socketPath,frame,8192,12000);}
export function queryHumanGrant(socketPath:string,frame:Buffer):Promise<Buffer>{return queryNative("HUMAN_GRANT",socketPath,frame,1048576,17000);}

/** Same peer boundary for existing closed gateway operations; never retries. */
export function queryGateway(socketPath: string, frame: Buffer, seconds: 30 | 120): Promise<Buffer> {
  return queryNative("GATEWAY", socketPath, frame, 1_048_576, (seconds+2)*1000, [String(seconds)]);
}

function queryNative(service: "IDENTITY" | "GATEWAY" | "REGISTRY" | "PROVISIONING" | "FLEET_POLICY" | "FLEET_INSTALLATION" | "HUMAN_GRANT", socketPath: string, frame: Buffer, limit: number, timeoutMs: number, extra: string[] = []): Promise<Buffer> {
  const binary = process.env[`VERAXIV_${service}_QUERY_BIN`];
  const owner = process.env[`VERAXIV_${service}_PEER_UID`];
  const group = process.env[`VERAXIV_${service}_SOCKET_GID`];
  if (!binary?.startsWith("/") || !owner || !/^[1-9][0-9]{0,9}$/.test(owner) || !group
    || (group !== "private" && !/^[1-9][0-9]{0,9}$/.test(group))) {frame.fill(0); return Promise.reject(new IdentityTransportError(503));}
  return new Promise((resolve, reject) => {
    let settled = false;
    const child = spawn(binary, [socketPath, owner, group, ...extra], {stdio:["pipe","pipe","pipe"], windowsHide:true});
    const chunks: Buffer[] = []; let size = 0;
    const timer = setTimeout(() => fail(503), timeoutMs);
    const finish = () => {settled = true; clearTimeout(timer); frame.fill(0);};
    const fail = (status: 401 | 503) => {if (settled) return; finish(); child.kill("SIGKILL"); reject(new IdentityTransportError(status));};
    child.once("error", () => fail(503));
    child.stdin.once("error", () => fail(503));
    child.stderr.resume();
    child.stdout.on("data", (chunk: Buffer) => {if (settled) return; size += chunk.length; if (size > limit) return fail(503); chunks.push(Buffer.from(chunk));});
    child.once("close", (code) => {
      if (settled) return;
      if (code !== 0 || size === 0) return fail(code === 2 ? 401 : 503);
      finish(); resolve(Buffer.concat(chunks));
    });
    child.stdin.end(frame);
  });
}
