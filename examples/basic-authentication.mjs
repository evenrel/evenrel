// Run on a trusted host with a disposable account. See examples/README.md.
import { readFileSync } from "node:fs";

async function main() {
  if (process.stdin.isTTY) throw Error();
  const { origin, email, password, mfaCode, spaceId } = JSON.parse(readFileSync(0, "utf8"));
  const url = new URL(origin);
  const local = url.protocol === "http:" && ["127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.origin !== origin || (!local && url.protocol !== "https:")) throw Error();

  async function request(path, body, token) {
    const headers = { "Content-Type": "application/json" };
    if (token) headers.Authorization = "Bearer " + token;
    const reply = await fetch(origin + path, {
      method: body ? "POST" : "GET", headers, body: JSON.stringify(body),
      signal: AbortSignal.timeout(5000), redirect: "error",
    });
    if (!reply.ok) throw Error();
    return (await reply.json()).data;
  }

  const start = await request("/v1/auth/sign-in", { email, space_id: spaceId });
  if (start.next_step !== "password" || !/^sia_[a-z0-9]+$/i.test(start.attempt_id)) throw Error();
  const path = "/v1/auth/sign-in/" + start.attempt_id;
  let result = await request(path, { password });
  if (result.next_step === "totp") {
    if (!mfaCode || result.attempt_id !== start.attempt_id) throw Error();
    result = await request(path, { mfa_code: mfaCode });
  }
  const token = result.tokens?.access_token;
  if (!token || result.next_step) throw Error();
  try {
    const user = await request("/v1/me", undefined, token);
    if (!user.id || user.id !== result.user.id) throw Error();
  } finally {
    const logout = await request("/v1/auth/sign-out", { all: false }, token);
    if (!logout.revoked) throw Error();
  }
  console.log(JSON.stringify({ userId: result.user.id, signedOut: true }));
}

main().catch(() => {
  console.error("Check the origin, local account, MFA code and session status before retrying.");
  process.exitCode = 1;
});
