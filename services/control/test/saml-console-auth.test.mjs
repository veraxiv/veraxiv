import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { SamlConsoleAuthenticator } from "../dist/saml-console-auth.js";

const config = Object.freeze({
  idpIssuer: "https://idp.example.test/entity",
  entryPoint: "https://idp.example.test/sso",
  idpCertificate: "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----",
  spIssuer: "https://console.example.test/saml/metadata",
  callbackUrl: "https://login.example.test/auth/saml/acs",
  publicOrigin: "https://login.example.test",
  webOrigin: "https://console.example.test",
});

function fixture(overrides = {}) {
  const calls = [];
  const protocol = {
    async getAuthorizeUrlAsync(relayState) {
      calls.push(["start", relayState]);
      return `https://idp.example.test/sso?RelayState=${encodeURIComponent(relayState)}`;
    },
    async validatePostResponseAsync(fields) {
      calls.push(["validate", fields]);
      if (overrides.validationError) throw new Error("signature validation failed");
      return { profile: overrides.profile ?? { issuer: config.idpIssuer, nameID: "scim-sub-123" }, loggedOut: false };
    },
  };
  const sessionCalls = [];
  const sessions = {
    async establishFederatedSession(response, issuer, subject) {
      sessionCalls.push([issuer, subject]);
      if (overrides.membershipError) throw new Error("AUTHENTICATION_FAILED");
      response.writeHead(303, { location: "https://console.example.test/console", "set-cookie": "vrx_console_session=opaque" });
      response.end();
    },
  };
  const handler = new SamlConsoleAuthenticator(config, sessions, protocol);
  const server = createServer(async (request, response) => {
    request.headers.host = "login.example.test";
    if (!await handler.handlePublic(request, response)) {
      response.writeHead(404);
      response.end();
    }
  });
  return { handler, calls, sessionCalls, server };
}

async function withServer(f, fn) {
  const address = await new Promise((resolve) => f.server.listen(0, "127.0.0.1", () => resolve(f.server.address())));
  try { await fn(`http://127.0.0.1:${address.port}`); }
  finally { await new Promise((resolve, reject) => f.server.close((error) => error ? reject(error) : resolve())); }
}

test("SAML requires HTTPS fixed issuer, endpoint and callback configuration", () => {
  assert.throws(() => new SamlConsoleAuthenticator({ ...config, entryPoint: "http://idp.example.test/sso" }, {}, {}), /SAML_CONFIGURATION_INVALID/);
  assert.throws(() => new SamlConsoleAuthenticator({ ...config, callbackUrl: "https://attacker.test/auth/saml/acs" }, {}, {}), /SAML_CONFIGURATION_INVALID/);
  assert.throws(() => new SamlConsoleAuthenticator({ ...config, idpCertificate: "untrusted" }, {}, {}), /SAML_CONFIGURATION_INVALID/);
});

test("start creates fixed IdP redirect and browser-bound short-lived RelayState", async () => {
  const f = fixture();
  await withServer(f, async (base) => {
    const response = await fetch(`${base}/auth/saml/start`, { headers: { host: "login.example.test" }, redirect: "manual" });
    assert.equal(response.status, 302);
    assert.match(response.headers.get("location"), /^https:\/\/idp\.example\.test\/sso\?RelayState=/);
    assert.match(response.headers.get("set-cookie"), /HttpOnly; Secure; SameSite=None; Path=\/auth\/saml\/acs; Max-Age=300/);
    assert.equal(f.calls[0][0], "start");
    assert.equal(f.sessionCalls.length, 0);
  });
});

test("SP metadata is generated from pinned issuer and callback configuration", async () => {
  const f = fixture();
  await withServer(f, async (base) => {
    const response = await fetch(`${base}/auth/saml/metadata`, { headers: { host: "login.example.test" } });
    assert.equal(response.status, 200);
    assert.match(response.headers.get("content-type"), /^application\/samlmetadata\+xml/);
    const xml = await response.text();
    assert.match(xml, /entityID="https:\/\/console\.example\.test\/saml\/metadata"/);
    assert.match(xml, /Location="https:\/\/login\.example\.test\/auth\/saml\/acs"/);
  });
});

test("ACS accepts only a correlated browser transaction and establishes a shared opaque session", async () => {
  const f = fixture();
  await withServer(f, async (base) => {
    const start = await fetch(`${base}/auth/saml/start`, { headers: { host: "login.example.test" }, redirect: "manual" });
    const cookie = start.headers.get("set-cookie").split(";", 1)[0];
    const relayState = new URL(start.headers.get("location")).searchParams.get("RelayState");
    const body = new URLSearchParams({ SAMLResponse: "base64-response", RelayState: relayState });
    const result = await fetch(`${base}/auth/saml/acs`, { method: "POST", headers: { host: "login.example.test", cookie, "content-type": "application/x-www-form-urlencoded" }, body, redirect: "manual" });
    assert.equal(result.status, 303);
    assert.equal(result.headers.get("location"), "https://console.example.test/console");
    assert.deepEqual(f.sessionCalls, [[config.idpIssuer, "scim-sub-123"]]);
    assert.equal(f.calls.at(-1)[1].RelayState, relayState);
  });
});

test("ACS refuses unsolicited responses, wrong browser binding and replay", async () => {
  const f = fixture();
  await withServer(f, async (base) => {
    const start = await fetch(`${base}/auth/saml/start`, { headers: { host: "login.example.test" }, redirect: "manual" });
    const cookie = start.headers.get("set-cookie").split(";", 1)[0];
    const relayState = new URL(start.headers.get("location")).searchParams.get("RelayState");
    const send = (relay, cookieHeader) => fetch(`${base}/auth/saml/acs`, { method: "POST", headers: { host: "login.example.test", ...(cookieHeader ? { cookie: cookieHeader } : {}), "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ SAMLResponse: "response", RelayState: relay }), redirect: "manual" });
    assert.equal((await send("unsolicited-state", cookie)).status, 401);
    assert.equal((await send(relayState, undefined)).status, 401);
    assert.equal((await send(relayState, cookie)).status, 303);
    assert.equal((await send(relayState, cookie)).status, 401);
    assert.equal(f.sessionCalls.length, 1);
  });
});

test("ACS rejects duplicated form fields, unsupported fields and non-POST requests", async () => {
  const f = fixture();
  await withServer(f, async (base) => {
    assert.equal((await fetch(`${base}/auth/saml/acs`, { headers: { host: "login.example.test" } })).status, 405);
    const start = await fetch(`${base}/auth/saml/start`, { headers: { host: "login.example.test" }, redirect: "manual" });
    const cookie = start.headers.get("set-cookie").split(";", 1)[0];
    const relayState = new URL(start.headers.get("location")).searchParams.get("RelayState");
    const response = await fetch(`${base}/auth/saml/acs`, { method: "POST", headers: { host: "login.example.test", cookie, "content-type": "application/x-www-form-urlencoded" }, body: `SAMLResponse=a&SAMLResponse=b&RelayState=${relayState}` });
    assert.equal(response.status, 401);
    assert.equal(f.calls.some(([kind]) => kind === "validate"), false);
  });
});

test("verified assertions still require exact configured IdP issuer and a stable subject", async () => {
  for (const profile of [{ issuer: "https://other-idp.example/entity", nameID: "somebody" }, { issuer: config.idpIssuer, nameID: "" }]) {
    const f = fixture({ profile });
    await withServer(f, async (base) => {
      const start = await fetch(`${base}/auth/saml/start`, { headers: { host: "login.example.test" }, redirect: "manual" });
      const cookie = start.headers.get("set-cookie").split(";", 1)[0];
      const relayState = new URL(start.headers.get("location")).searchParams.get("RelayState");
      const response = await fetch(`${base}/auth/saml/acs`, { method: "POST", headers: { host: "login.example.test", cookie, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ SAMLResponse: "response", RelayState: relayState }) });
      assert.equal(response.status, 401);
      assert.equal(f.sessionCalls.length, 0);
    });
  }
});

test("assertion verification and database membership failures fail closed", async () => {
  for (const overrides of [{ validationError: true }, { membershipError: true }]) {
    const f = fixture(overrides);
    await withServer(f, async (base) => {
      const start = await fetch(`${base}/auth/saml/start`, { headers: { host: "login.example.test" }, redirect: "manual" });
      const cookie = start.headers.get("set-cookie").split(";", 1)[0];
      const relayState = new URL(start.headers.get("location")).searchParams.get("RelayState");
      const response = await fetch(`${base}/auth/saml/acs`, { method: "POST", headers: { host: "login.example.test", cookie, "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ SAMLResponse: "response", RelayState: relayState }) });
      assert.equal(response.status, 401);
      assert.equal(response.headers.get("cache-control"), "no-store");
    });
  }
});
