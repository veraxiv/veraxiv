import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { createLocalJWKSet, SignJWT } from "jose";
import { OidcControlAuthenticator, PostgresConsoleMembershipResolver, oidcControlConfigFromEnvironment } from "../dist/oidc-authenticator.js";
import { localControlRuntimeConfig } from "../dist/main.js";

const issuer = "https://identity.example.test/tenant";
const audience = "veraxiv-console";
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = publicKey.export({ format: "jwk" });
jwk.kid = "test-key";
jwk.alg = "RS256";
jwk.use = "sig";
const keySet = createLocalJWKSet({ keys: [jwk] });
const config = { issuer, audience, jwksUri: "https://identity.example.test/keys", maxTokenAgeSeconds: 300 };

async function token(claims = {}) {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ tenant_id: "token-tenant", roles: ["policy_publisher"], ...claims })
    .setProtectedHeader({ alg: "RS256", kid: "test-key" })
    .setIssuer(issuer).setAudience(audience).setSubject("oidc-subject")
    .setIssuedAt(now).setExpirationTime(now + 120).sign(privateKey);
}
function request(jwt, selectedTenant) {
  return { headers: { authorization: `Bearer ${jwt}`, ...(selectedTenant ? { "x-veraxiv-tenant": selectedTenant } : {}) } };
}

test("valid OIDC token resolves tenant and roles only from active server membership", async () => {
  let args;
  const pool = { query: async (_sql, values) => { args = values; return { rows: [{ tenant_id: "tenant-db", principal_id: "person-db", roles: ["console_reader", "incident_responder"] }] }; } };
  const auth = new OidcControlAuthenticator(config, new PostgresConsoleMembershipResolver(pool), keySet);
  const context = await auth.authenticate(request(await token()));
  assert.deepEqual(args, [issuer, "oidc-subject", null]);
  assert.equal(context.tenantId, "tenant-db");
  assert.equal(context.principalId, "person-db");
  assert.deepEqual([...context.roles].sort(), ["console_reader", "incident_responder"]);
  assert.equal(context.roles.has("policy_publisher"), false);
});

test("tenant header is only a selector and is checked against membership lookup", async () => {
  let args;
  const pool = { query: async (_sql, values) => { args = values; return { rows: [{ tenant_id: "tenant-b", principal_id: "person-b", roles: ["console_reader"] }] }; } };
  const auth = new OidcControlAuthenticator(config, new PostgresConsoleMembershipResolver(pool), keySet);
  const context = await auth.authenticate(request(await token({ tenant_id: "tenant-a", roles: ["policy_publisher"] }), "tenant-b"));
  assert.deepEqual(args, [issuer, "oidc-subject", "tenant-b"]);
  assert.equal(context.tenantId, "tenant-b");
  assert.deepEqual([...context.roles], ["console_reader"]);
});

test("ambiguous tenant membership requires explicit server-validated tenant selection", async () => {
  const pool = { query: async () => ({ rows: [
    { tenant_id: "tenant-a", principal_id: "person-a", roles: ["console_reader"] },
    { tenant_id: "tenant-b", principal_id: "person-b", roles: ["console_reader"] },
  ] }) };
  const auth = new OidcControlAuthenticator(config, new PostgresConsoleMembershipResolver(pool), keySet);
  await assert.rejects(auth.authenticate(request(await token())), { message: "TENANT_SELECTION_REQUIRED" });
});

test("missing membership and membership without roles fail closed", async () => {
  const noMembership = new OidcControlAuthenticator(config, new PostgresConsoleMembershipResolver({ query: async () => ({ rows: [] }) }), keySet);
  await assert.rejects(noMembership.authenticate(request(await token())), { message: "AUTHENTICATION_FAILED" });
  const noRole = new OidcControlAuthenticator(config, new PostgresConsoleMembershipResolver({ query: async () => ({ rows: [{ tenant_id: "tenant-a", principal_id: "person-a", roles: [] }] }) }), keySet);
  await assert.rejects(noRole.authenticate(request(await token())), { message: "AUTHENTICATION_FAILED" });
});

test("expired, stale and incorrectly signed tokens never reach membership resolution", async () => {
  let lookups = 0;
  const auth = new OidcControlAuthenticator(config, new PostgresConsoleMembershipResolver({ query: async () => { lookups++; return { rows: [] }; } }), keySet);
  const expired = await new SignJWT({}).setProtectedHeader({ alg: "RS256", kid: "test-key" }).setIssuer(issuer).setAudience(audience).setSubject("oidc-subject").setIssuedAt(Math.floor(Date.now() / 1000) - 1800).setExpirationTime(Math.floor(Date.now() / 1000) - 60).sign(privateKey);
  await assert.rejects(auth.authenticate(request(expired)), { message: "AUTHENTICATION_FAILED" });
  await assert.rejects(auth.authenticate(request(await token(), "bad tenant selector!")), { message: "AUTHENTICATION_FAILED" });
  const other = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const forged = await new SignJWT({}).setProtectedHeader({ alg: "RS256", kid: "test-key" }).setIssuer(issuer).setAudience(audience).setSubject("oidc-subject").setIssuedAt().setExpirationTime("2m").sign(other.privateKey);
  await assert.rejects(auth.authenticate(request(forged)), { message: "AUTHENTICATION_FAILED" });
  await assert.rejects(auth.authenticate({ headers: {} }), { message: "AUTHENTICATION_FAILED" });
  assert.equal(lookups, 0);
});

test("OIDC configuration rejects non-HTTPS and token age outside the bounded policy", () => {
  const pool = new PostgresConsoleMembershipResolver({ query: async () => ({ rows: [] }) });
  assert.throws(() => new OidcControlAuthenticator({ ...config, issuer: "http://identity.example.test" }, pool, keySet), { message: "OIDC_CONFIGURATION_INVALID" });
  assert.throws(() => new OidcControlAuthenticator({ ...config, jwksUri: "http://identity.example.test/keys" }, pool, keySet), { message: "OIDC_CONFIGURATION_INVALID" });
  assert.throws(() => new OidcControlAuthenticator({ ...config, maxTokenAgeSeconds: 30 }, pool, keySet), { message: "OIDC_CONFIGURATION_INVALID" });
  assert.throws(() => oidcControlConfigFromEnvironment({}), { message: "OIDC_CONFIGURATION_REQUIRED" });
});

test("runtime composition requires explicit sandbox configuration and a loopback-only bind", () => {
  const env = {
    VERAXIV_CONTROL_RUNTIME_MODE: "LOCAL_SANDBOX",
    NODE_ENV: "development",
    VERAXIV_CONTROL_DATABASE_URL: "postgresql://control@127.0.0.1/veraxiv",
    VERAXIV_CONTROL_OPA_BINARY: "/opt/veraxiv/opa",
    VERAXIV_CONTROL_OPA_VERSION: "1.12.2",
    VERAXIV_CONTROL_SIGNER_BINARY: "/opt/veraxiv/local-signer",
    VERAXIV_CONTROL_SIGNER_CONFIG: "/etc/veraxiv/sandbox-signer.json",
  };
  assert.equal(localControlRuntimeConfig(env).bindHost, "127.0.0.1");
  assert.throws(() => localControlRuntimeConfig({ ...env, NODE_ENV: "production" }), { message: "LOCAL_SANDBOX_MODE_REQUIRED" });
  assert.throws(() => localControlRuntimeConfig({ ...env, VERAXIV_CONTROL_BIND_HOST: "0.0.0.0" }), { message: "LOCAL_BIND_ADDRESS_REQUIRED" });
  assert.throws(() => localControlRuntimeConfig({ ...env, VERAXIV_CONTROL_BIND_HOST: "0.0.0.0", VERAXIV_CONTROL_CONTAINER_NETWORK_MODE: "isolated-bridge" }), { message: "LOCAL_BIND_ADDRESS_REQUIRED" });
  assert.equal(localControlRuntimeConfig({ ...env, VERAXIV_CONTROL_BIND_HOST: "0.0.0.0", VERAXIV_CONTROL_CONTAINER_NETWORK_MODE: "isolated-bridge", VERAXIV_CONTROL_HOST_PUBLISHED_LOOPBACK: "true" }).bindHost, "0.0.0.0");
  assert.throws(() => localControlRuntimeConfig({ ...env, VERAXIV_CONTROL_DATABASE_URL: "https://db.example.test" }), { message: "CONTROL_DATABASE_URL_INVALID" });
  assert.throws(() => localControlRuntimeConfig({ ...env, VERAXIV_CONTROL_DATABASE_URL: "postgresql://control@database:5432/veraxiv", VERAXIV_CONTROL_DATABASE_TLS: "disable" }), { message: "DATABASE_TLS_REQUIRED" });
  assert.doesNotThrow(() => localControlRuntimeConfig({ ...env, VERAXIV_CONTROL_DATABASE_URL: "postgresql://control@database:5432/veraxiv", VERAXIV_CONTROL_DATABASE_TLS: "disable", VERAXIV_CONTROL_BIND_HOST: "0.0.0.0", VERAXIV_CONTROL_CONTAINER_NETWORK_MODE: "isolated-bridge", VERAXIV_CONTROL_HOST_PUBLISHED_LOOPBACK: "true" }));
});
