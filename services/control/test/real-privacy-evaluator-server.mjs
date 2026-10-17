import { Pool } from "pg";
import { FleetPolicyDistributionService } from "../dist/fleet-policy.js";
import { PostgresPrivacySettingsStore } from "../dist/privacy-postgres-store.js";
import { PrivacySettingsService } from "../dist/privacy-settings.js";
import { createControlServer } from "../dist/server.js";

const databaseUrl = process.env.T25_DATABASE_URL;
const identitySocket = process.env.T25_IDENTITY_SOCKET;
const validator = process.env.T25_VALIDATOR;
if (!databaseUrl || !identitySocket || !validator) throw new Error("T25_REAL_PRIVACY_CONFIGURATION_REQUIRED");

const pool = new Pool({ connectionString: databaseUrl, max: 2, connectionTimeoutMillis: 3_000 });
await pool.query("SELECT 1");
const privacy = new PrivacySettingsService(new PostgresPrivacySettingsStore(pool));
const fleetPolicy = new FleetPolicyDistributionService(
  undefined,
  identitySocket,
  validator,
  (tenantId) => privacy.getForTenant(tenantId),
);
const auth = { authenticate: async () => { throw new Error("CONSOLE_AUTH_MUST_NOT_RUN_FOR_WORKLOAD_ROUTE"); } };
const server = createControlServer(undefined, auth, undefined, undefined, undefined, undefined, fleetPolicy);
await new Promise((resolve, reject) => {
  server.once("error", reject);
  server.listen(0, "127.0.0.1", resolve);
});
process.stdout.write(`READY ${server.address().port}\n`);

async function shutdown() {
  await new Promise((resolve) => server.close(resolve));
  await pool.end();
  process.exit(0);
}
process.once("SIGINT", () => { void shutdown(); });
process.once("SIGTERM", () => { void shutdown(); });
