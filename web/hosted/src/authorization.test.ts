import { expect, test } from "vitest";
import { authorizationParameters } from "./authorization";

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
