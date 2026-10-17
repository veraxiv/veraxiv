/** Reject ambiguous object semantics before JSON.parse's last-key-wins behavior. */
export function rejectDuplicateJsonKeys(source: string) {
  let offset = 0;
  const whitespace = () => { while (/[\u0009\u000a\u000d\u0020]/.test(source[offset] ?? "")) offset += 1; };
  const string = () => {
    const start = offset;
    if (source[offset] !== '"') throw new Error("INVALID_BODY");
    offset += 1;
    while (offset < source.length) {
      const char = source[offset++]!;
      if (char === '"') return JSON.parse(source.slice(start, offset)) as string;
      if (char === "\\") offset += 1;
      else if (char.charCodeAt(0) < 0x20) throw new Error("INVALID_BODY");
    }
    throw new Error("INVALID_BODY");
  };
  const value = (depth = 0): void => {
    if (depth > 32) throw new Error("INVALID_BODY");
    whitespace();
    if (source[offset] === '"') { string(); return; }
    if (source[offset] === "{") {
      offset += 1; whitespace();
      const keys = new Set<string>();
      if (source[offset] === "}") { offset += 1; return; }
      for (;;) {
        whitespace();
        const key = string();
        if (keys.has(key)) throw new Error("INVALID_BODY");
        keys.add(key); whitespace();
        if (source[offset++] !== ":") throw new Error("INVALID_BODY");
        value(depth + 1); whitespace();
        const separator = source[offset++];
        if (separator === "}") return;
        if (separator !== ",") throw new Error("INVALID_BODY");
      }
    }
    if (source[offset] === "[") {
      offset += 1; whitespace();
      if (source[offset] === "]") { offset += 1; return; }
      for (;;) {
        value(depth + 1); whitespace();
        const separator = source[offset++];
        if (separator === "]") return;
        if (separator !== ",") throw new Error("INVALID_BODY");
      }
    }
    const start = offset;
    while (offset < source.length && !/[\u0009\u000a\u000d\u0020,\]}]/.test(source[offset]!)) offset += 1;
    if (offset === start) throw new Error("INVALID_BODY");
  };
  value(); whitespace();
  if (offset !== source.length) throw new Error("INVALID_BODY");
}
