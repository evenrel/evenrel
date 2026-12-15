// Read the invoice and its Space from a trusted application record.
import { readFileSync } from "node:fs";
import { createEvenRel } from "../sdk/js/dist/index.js";

async function main() {
  if (process.stdin.isTTY) throw Error();
  const { config, token, spaceId, invoiceId } = JSON.parse(readFileSync(0, "utf8"));
  const client = createEvenRel(config);
  const agent = await client.verifyAccessToken(token);
  if (agent.type !== "agent" || !spaceId || !invoiceId) throw Error();
  const result = await client.check({
    subject: { token }, action: "invoice:approve",
    resource: { type: "invoice", id: invoiceId, space_id: spaceId },
  });
  // A human approval may be required. Only an explicit allow permits work.
  console.log(JSON.stringify(result));
  if (result.decision !== "allow") process.exitCode = 2;
}

main().catch(() => {
  console.error("No authorization. Reconcile the decision and approval before retrying.");
  process.exitCode = 1;
});
