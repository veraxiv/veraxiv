// One disposable SDK/MCP database journey; no full regression harness.
process.env.VERAXIV_LOCAL_TEST_CLIENT='sdk-mcp';
await import('./local-postgres-workflow.mjs');
