import { strict as assert } from "node:assert";
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { test } from "node:test";
import { createEvenRel, EvenRelError } from "@plystra/auth-sdk";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

const apiKey = randomUUID();
const clientId = "test-app";
const read = { action: "self:read", subject: { token: randomUUID() }, resource: { type: "member", id: "mem_1" } };
const allow = { decision: "allow", decision_id: "dec_1", policy_version: "4" };
const deny = { decision: "deny", decision_id: "dec_2", policy_version: "4", deny_code: "UNKNOWN_PERMISSION" };
const failure = (code, status) => err => err instanceof EvenRelError && err.code === code && err.status === status &&
  !String(err).includes(apiKey) && !String(err).includes(read.subject.token);

async function fixture(t) {
  const state = { requests: [], jwks: [], reply: { data: allow }, status: 200, type: "application/json" };
  const server = createServer(async (req, res) => {
    const path = req.url;
    const key = req.headers.authorization;
    let body = "";
    for await (const chunk of req) body += chunk;
    state.requests.push({ path, method: req.method, body, keyed: key === "Bearer " + apiKey, anonymous: !key });
    if (path === "/.well-known/jwks.json") {
      res.writeHead(200, { "content-type": "application/jwk-set+json" });
      res.end(JSON.stringify({ keys: state.jwks }));
      return;
    }
    res.writeHead(state.status, { "content-type": state.type, location: "/unexpected" });
    res.end(typeof state.reply === "string" ? state.reply : JSON.stringify(state.reply));
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const issuer = "http://127.0.0.1:" + server.address().port;
  const config = { issuer, clientId, apiKey, serverURL: issuer };
  return { state, config, client: createEvenRel(config) };
}

async function signingKey(kid, issuer) {
  const pair = await generateKeyPair("ES256");
  const jwk = { ...await exportJWK(pair.publicKey), kid, alg: "ES256", use: "sig" };
  const sign = async (claims = {}, header = {}) => {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({
      sub: "mem_1", mid: "mem_1", typ: "agent", jti: randomUUID(), iat: now, exp: now + 60,
      iss: issuer, aud: [clientId], ...claims,
    }).setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid, ...header }).sign(pair.privateKey);
  };
  return { jwk, sign };
}

test("single and batch preserve order and request fresh decisions", async t => {
  const { state, client } = await fixture(t);
  assert.deepEqual(await client.check(read), allow);
  state.reply = { data: deny };
  assert.deepEqual(await client.check(read), deny);
  state.reply = { data: [deny, allow] };
  const missing = { ...read, action: "missing:read" };
  assert.deepEqual(await client.batchCheck([missing, read]), [deny, allow]);
  assert.equal(state.requests.length, 3);
  assert.ok(state.requests.every(req => req.keyed && req.method === "POST"));
  assert.equal(state.requests[0].path, "/server/v1/authz/check");
  assert.equal(state.requests[2].path, "/server/v1/authz/batch-check");
  assert.ok(JSON.parse(state.requests[2].body).requests[0].action === missing.action);
  assert.equal(JSON.stringify(client).includes(apiKey), false);
});

test("a malformed success, ambiguous denial or partial batch cannot allow", async t => {
  const { state, client } = await fixture(t);
  for (const value of [
    { data: { ...allow, deny_code: "DENIED" } }, { data: { ...allow, decision_id: "" } },
    { data: { ...allow, policy_version: 4 } }, { data: { ...deny, deny_code: "" } },
    { data: allow, error: {} }, { data: { ...allow, extra: true } },
    '{"data":{"decision":"deny","decisi\\u006fn":"allow","decision_id":"dec","policy_version":"1"}}',
    '{"data":null,"DATA":{},"data":' + JSON.stringify(allow) + '}',
    "{", "[]", " ".repeat(1 << 20) + JSON.stringify({ data: allow }),
  ]) {
    state.reply = value;
    await assert.rejects(client.check(read), failure("UNAVAILABLE"));
  }
  for (const data of [[allow], null, [allow, {}], [deny, allow, allow]]) {
    state.reply = { data };
    await assert.rejects(client.batchCheck([read, read]), failure("UNAVAILABLE"));
  }
  state.reply = { data: allow };
  state.type = "text/html";
  await assert.rejects(client.check(read), failure("UNAVAILABLE"));
});

test("HTTP errors stop the operation without redirecting or retrying", async t => {
  const { state, client } = await fixture(t);
  state.reply = { detail: read.subject.token };
  for (const status of [401, 403, 429, 503]) {
    state.status = status;
    await assert.rejects(client.check(read), failure("HTTP_ERROR", status));
  }
  state.status = 307;
  await assert.rejects(client.check(read), failure("UNAVAILABLE"));
  assert.equal(state.requests.length, 5);
  assert.ok(state.requests.every(req => req.path === "/server/v1/authz/check"));
});

test("invalid targets and ambiguous requests fail before sending", async t => {
  const { state, client, config } = await fixture(t);
  for (const invalid of [
    { issuer: "http://example.test" }, { serverURL: "https://person@example.test" },
    { jwksURL: "https://issuer.example.test/jwks?client=1" }, { apiKey: "invalid\n" }, { clientId: " " },
  ]) {
    assert.throws(() => createEvenRel({ ...config, ...invalid }), failure("INVALID_REQUEST"));
  }
  for (const input of [
    null, { ...read, action: "" }, { ...read, grants: [] }, { ...read, subject: {} },
    { ...read, subject: { ...read.subject, member_id: "mem_1" } },
    { ...read, subject: { user_id: "usr_1" } }, { ...read, action: "z".repeat(65536) },
  ]) await assert.rejects(client.check(input), failure("INVALID_REQUEST"));
  for (const inputs of [[], Array(101).fill(read), [read, null], Array(2)]) {
    await assert.rejects(client.batchCheck(inputs), failure("INVALID_REQUEST"));
  }
  assert.equal(state.requests.length, 0);
});

test("verifies the trusted issuer and refreshes once during concurrent rotation", async t => {
  const { state, client, config } = await fixture(t);
  const initial = await signingKey("first", config.issuer);
  const next = await signingKey("second", config.issuer);
  state.jwks = [initial.jwk];
  const agent = await initial.sign();
  const identity = await client.verifyAccessToken(agent);
  assert.equal(identity.memberId, "mem_1");
  assert.equal(identity.type, "agent");
  const user = await initial.sign({ typ: "user", sub: "usr_1", mid: undefined });
  assert.equal((await client.verifyAccessToken(user)).memberId, undefined);
  state.jwks = [next.jwk];
  const token = await next.sign();
  const values = await Promise.all(Array.from({ length: 12 }, () => client.verifyAccessToken(token)));
  assert.equal(values.length, 12);
  await assert.rejects(client.verifyAccessToken(agent), failure("INVALID_TOKEN"));
  assert.equal(state.requests.length, 2);
  assert.ok(state.requests.every(req => req.anonymous && req.path === "/.well-known/jwks.json"));
});

test("rejects incorrect signatures, token profiles, identity and time claims", async t => {
  const { state, config, client } = await fixture(t);
  const issuerKey = await signingKey("issuer", config.issuer);
  const otherKey = await signingKey("issuer", config.issuer);
  state.jwks = [issuerKey.jwk];
  for (const value of ["invalid", "a.b.c", await issuerKey.sign({}, { typ: "JWT" })]) {
    await assert.rejects(client.verifyAccessToken(value), failure("INVALID_TOKEN"));
  }
  assert.equal(state.requests.length, 0);
  for (const claims of [
    { iss: "https://other.example.test" }, { aud: "other" }, { aud: [clientId, "second"] },
    { exp: 1 }, { iat: 9_000_000_000 }, { nbf: 9_000_000_000 }, { exp: undefined }, { iat: undefined },
    { jti: undefined }, { sub: "" }, { mid: "mem_2" }, { mid: undefined }, { typ: "application" },
  ]) await assert.rejects(client.verifyAccessToken(await issuerKey.sign(claims)), failure("INVALID_TOKEN"));
  await assert.rejects(client.verifyAccessToken(await otherKey.sign()), failure("INVALID_TOKEN"));
  assert.equal(state.requests.length, 1);
});

test("rejects empty, private, duplicate and unusable key sets", async t => {
  const { state, config, client } = await fixture(t);
  const { jwk, sign } = await signingKey("issuer", config.issuer);
  const token = await sign();
  for (const keys of [
    [], [jwk, jwk], [{ ...jwk, d: "invalid" }], [{ ...jwk, use: "enc" }], [{ ...jwk, alg: "ES384" }],
    [{ ...jwk, x: "invalid" }], [{ ...jwk, key_ops: ["deriveKey"] }], Array(33).fill(jwk),
  ]) {
    state.jwks = keys;
    await assert.rejects(client.verifyAccessToken(token), failure("UNAVAILABLE"));
  }
});
