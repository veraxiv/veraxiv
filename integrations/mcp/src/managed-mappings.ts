import {
  constants,
  openSync,
  fstatSync,
  readSync,
  closeSync,
  realpathSync,
  statSync,
} from "node:fs";
import { dirname, isAbsolute } from "node:path";
import { createRequire } from "node:module";
import type { ToolProfile, ToolContract } from "./tool-contracts.js";
const require = createRequire(import.meta.url);
// Use the SDK's strict canonical parser already packaged in the MCP image.
const { parse } =
  require("@veraxiv/sdk/dist/contracts/runtime/typescript/canonical.js") as {
    parse: (raw: Uint8Array) => unknown;
  };
export type ManagedMapping = Readonly<{
  name: string;
  version: "1.0";
  operation: "postgres-sql-proposal";
}>;
export function loadManagedMappings(
  path: string,
  profile: ToolProfile,
): readonly ManagedMapping[] {
  const uid = process.getuid?.();
  if (
    uid === undefined ||
    uid === 0 ||
    !isAbsolute(path) ||
    realpathSync(path) !== path
  )
    throw new Error("Private tool mapping required");
  const parent = statSync(dirname(path));
  if (
    !parent.isDirectory() ||
    parent.uid !== uid ||
    (parent.mode & 0o077) !== 0
  )
    throw new Error("Private tool mapping required");
  const fd = openSync(
    path,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const info = fstatSync(fd);
    if (
      !info.isFile() ||
      info.uid !== uid ||
      info.nlink !== 1 ||
      (info.mode & 0o077) !== 0 ||
      info.size > 16384
    )
      throw new Error("Private tool mapping required");
    const bytes = Buffer.alloc(16385);
    let size = 0;
    while (size < bytes.length) {
      const count = readSync(fd, bytes, size, bytes.length - size, null);
      if (!count) break;
      size += count;
    }
    const after = fstatSync(fd);
    if (
      size !== info.size ||
      after.size !== info.size ||
      after.mtimeMs !== info.mtimeMs ||
      after.ctimeMs !== info.ctimeMs
    )
      throw new Error("Tool mapping changed while reading");
    const value = parse(bytes.subarray(0, size)) as Record<string, unknown>;
    if (
      !value ||
      typeof value !== "object" ||
      Array.isArray(value) ||
      Object.keys(value).sort().join(",") !== "profile,schema_version,tools" ||
      value.schema_version !== "1.0" ||
      value.profile !== profile ||
      profile !== "postgres" ||
      !Array.isArray(value.tools) ||
      value.tools.length > 16
    )
      throw new Error("Unsupported managed tool mapping");
    const names = new Set<string>();
    const mappings: ManagedMapping[] = [];
    for (const item of value.tools) {
      if (
        !item ||
        typeof item !== "object" ||
        Array.isArray(item) ||
        Object.keys(item).sort().join(",") !== "name,operation,version" ||
        typeof item.name !== "string" ||
        !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(item.name) ||
        item.name.startsWith("veraxiv_") ||
        names.has(item.name) ||
        item.version !== "1.0" ||
        item.operation !== "postgres-sql-proposal"
      )
        throw new Error("Unsupported managed tool mapping");
      names.add(item.name);
      mappings.push(
        Object.freeze({
          name: item.name,
          version: "1.0",
          operation: "postgres-sql-proposal",
        }),
      );
    }
    return Object.freeze(mappings);
  } finally {
    closeSync(fd);
  }
}
export function mappingContracts(
  mappings: readonly ManagedMapping[],
): readonly ToolContract[] {
  return Object.freeze(
    mappings.map((item) =>
      Object.freeze({
        name: item.name,
        version: item.version,
        effect: "stage-proposal" as const,
        action_types: Object.freeze([
          "database.write" as const,
          "database.delete" as const,
        ]),
        normalizer: "postgres-destructive-sql/1.0" as const,
      }),
    ),
  );
}
