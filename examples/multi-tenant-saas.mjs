// Never accept trusted Space mappings or server credentials from a browser.
import { readFileSync } from "node:fs";
import { createEvenRel } from "../sdk/js/dist/index.js";

async function main() {
  if (process.stdin.isTTY) throw Error();
  const { config, token, spaceIds } = JSON.parse(readFileSync(0, "utf8"));
  if (!Array.isArray(spaceIds) || spaceIds.length !== 2 || spaceIds[0] === spaceIds[1] ||
      !spaceIds.every(id => typeof id === "string" && /^spc_[a-z0-9_]+$/i.test(id))) throw Error();
  const client = createEvenRel(config);
  const user = await client.verifyAccessToken(token);
  if (user.type !== "user" || !user.memberId) throw Error();
  const decisions = await client.batchCheck(spaceIds.map(space_id => ({
    action: "self:read", subject: { token },
    resource: { type: "member", id: user.memberId, space_id },
  })));
  // Each result applies only to its own tenant. Never share a positive decision.
  console.log(JSON.stringify(decisions.map((result, i) => ({ spaceId: spaceIds[i], ...result }))));
  if (decisions.some(result => result.decision !== "allow")) process.exitCode = 2;
}

main().catch(() => {
  console.error("No tenant access granted. Check the application, token, Space IDs and server.");
  process.exitCode = 1;
});
