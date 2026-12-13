import { createEvenRel, EvenRelError } from "@plystra/auth-sdk";

async function exercise() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  const { Issuer, Endpoint, ClientID, MemberID, SpaceID, APIKey, Token } = JSON.parse(raw);
  const client = createEvenRel({
    issuer: Issuer, serverURL: Endpoint, clientId: ClientID, apiKey: APIKey,
    jwksURL: Endpoint + "/.well-known/jwks.json",
  });
  const identity = await client.verifyAccessToken(Token);
  if (identity.type !== "user" || identity.memberId !== MemberID) throw Error("Unexpected user");
  const read = {
    subject: { token: Token }, action: "self:read", resource: { id: MemberID, type: "member", space_id: SpaceID },
  };
  const first = await client.check(read);
  const [allowed, denied] = await client.batchCheck([read, { ...read, action: "missing:read" }]);
  if (first.decision !== "allow" || allowed.decision !== "allow" || first.decision_id === allowed.decision_id ||
      denied.decision !== "deny" || denied.deny_code !== "UNKNOWN_PERMISSION") throw Error("Unexpected decisions");
  for (const status of [503, 401]) {
    try {
      await client.check(read);
      throw Error("Unexpected success");
    } catch (error) {
      if (!(error instanceof EvenRelError) || error.status !== status) throw Error("Unexpected failure");
    }
  }
  process.stdout.write(denied.decision_id);
}

exercise().catch(() => {
  process.stderr.write("The JavaScript SDK did not observe the expected live decisions.\n");
  process.exitCode = 1;
});
