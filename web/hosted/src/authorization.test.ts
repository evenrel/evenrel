import { expect, test } from "vitest";
import { authorizationParameters, passkeyRequest, providerResponse, upstreamAuthorization } from "./authorization";

test("forwards a single provider issuer and rejects ambiguous callbacks", () => {
  const query = "?code=one&state=two&iss=https%3A%2F%2Fissuer.example";
  expect(providerResponse(query)).toEqual({ code: "one", state: "two", iss: "https://issuer.example" });
  for (const extra of ["&code=other", "&state=other", "&iss=other", "&error=denied"]) {
    expect(() => providerResponse(query + extra)).toThrow();
  }
});

const passkey = { challenge: "cHVibGlj", rpId: "auth.example.test", userVerification: "required", timeout: 60000 };

test("keeps the issuer's discoverable passkey challenge and verification requirement", () => {
  expect(passkeyRequest({ publicKey: passkey }, passkey.rpId)).toEqual(passkey);
});

test.each([
  undefined,
  { publicKey: { ...passkey, challenge: "" } },
  { publicKey: { ...passkey, rpId: "example.test" } },
  { publicKey: { ...passkey, userVerification: "preferred" } },
  { publicKey: { ...passkey, allowCredentials: [{ id: "foreign", type: "public-key" }] } },
])("rejects missing, misdirected or non-discoverable passkey options (%#)", (options) => {
  expect(() => passkeyRequest(options, passkey.rpId)).toThrow("passkey request is invalid");
});

test("forwards the original authorization parameters without importing request handles", () => {
  const query = new URLSearchParams({
    client_id: "application",
    redirect_uri: "https://client.example.test/callback?version=2",
    scope: "openid email",
    state: "application-state",
    nonce: "application-nonce",
    code_challenge: "the-original-pkce-challenge",
    max_age: "0",
    request_id: "untrusted-handle",
  });
  expect(authorizationParameters(query)).toEqual({
    response_type: "code",
    client_id: "application",
    redirect_uri: "https://client.example.test/callback?version=2",
    scope: "openid email",
    state: "application-state",
    nonce: "application-nonce",
    code_challenge: "the-original-pkce-challenge",
    code_challenge_method: "S256",
    max_age: 0,
  });
  query.delete("max_age");
  expect(authorizationParameters(query)).not.toHaveProperty("max_age");
});

test("extracts a single upstream code and state", () => {
  expect(upstreamAuthorization("?code=code%2Bvalue&state=state%20value&session_state=provider-optional")).toEqual({
    code: "code+value",
    state: "state value",
  });
});

test.each([
  "?code=code",
  "?state=state&code=",
  "?code=code&code=another&state=state",
  "?code=code&state=state&state=another",
  "?code=code&state=state&error=access_denied",
])("rejects incomplete, ambiguous or denied upstream responses (%s)", (query) => {
  expect(() => upstreamAuthorization(query)).toThrow("could not be completed");
});
