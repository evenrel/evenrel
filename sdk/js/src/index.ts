import createClient from "openapi-fetch";
import type { components, paths } from "./generated/server.js";
import { endpoint, EvenRelError, object, requestJSON, text } from "./http.js";
import { tokenVerifier } from "./token.js";

export { EvenRelError };
export type { Identity } from "./token.js";

export interface Config {
  issuer: string;
  clientId: string;
  serverURL: string;
  apiKey: string;
  jwksURL?: string;
}

type Schema = components["schemas"];
export type CheckRequest = Pick<Schema["CheckBody"], "action" | "resource"> & {
  subject: Pick<Schema["CheckSubject"], "token" | "member_id" | "user_id">;
};
export type Decision = Schema["CheckDecision"] & (
  { decision: "allow"; deny_code?: never } | { decision: "deny"; deny_code: string }
);

function checkBody(value: CheckRequest): CheckRequest {
  if (!object(value) || !text(value.action) || !object(value.resource) || !object(value.subject)) {
    throw new EvenRelError("INVALID_REQUEST");
  }
  const { action, subject, resource } = value;
  const { token, member_id, user_id } = subject;
  const { id, type, space_id, group_id, owner_member_id } = resource;
  if (!text(id) || !text(type) ||
      [token, member_id, user_id, space_id, group_id, owner_member_id].some(v => v !== undefined && !text(v)) ||
      (token ? member_id || user_id : !member_id && !(user_id && space_id)) ||
      Object.keys(value).some(k => !["action", "resource", "subject"].includes(k)) ||
      Object.keys(subject).some(k => !["token", "member_id", "user_id"].includes(k)) ||
      Object.keys(resource).some(k => !["id", "type", "space_id", "group_id", "owner_member_id"].includes(k))) {
    throw new EvenRelError("INVALID_REQUEST");
  }
  return { action, subject: { token, member_id, user_id }, resource: { id, type, space_id, group_id, owner_member_id } };
}

function decision(value: unknown): Decision {
  if (object(value) && text(value.decision_id) && text(value.policy_version) &&
      Object.keys(value).every(k => ["decision", "decision_id", "policy_version", "deny_code"].includes(k))) {
    const facts = { decision_id: value.decision_id, policy_version: value.policy_version };
    if (value.decision === "allow" && value.deny_code === undefined) return { ...facts, decision: "allow" };
    if (value.decision === "deny" && text(value.deny_code)) return { ...facts, decision: "deny", deny_code: value.deny_code };
  }
  throw new EvenRelError("UNAVAILABLE");
}

// Create one client per application and key on the trusted backend. Reuse its
// public key cache, but obtain a new authorization decision for every operation.
export function createEvenRel(config: Config) {
  if (typeof window !== "undefined" || !object(config) || !text(config.apiKey) ||
      /[^\x21-\x7e]/u.test(config.apiKey) || !text(config.clientId) || !text(config.issuer) ||
      !text(config.serverURL) || (config.jwksURL !== undefined && !text(config.jwksURL))) {
    throw new EvenRelError("INVALID_REQUEST");
  }
  const issuer = endpoint(config.issuer);
  const jwksURL = endpoint(config.jwksURL ?? issuer.replace(/\/+$/u, "") + "/.well-known/jwks.json");
  const client = createClient<paths>({
    baseUrl: endpoint(config.serverURL),
    headers: { Authorization: "Bearer " + config.apiKey, Accept: "application/json" },
    bodySerializer(body) {
      const encoded = JSON.stringify(body);
      const limit = object(body) && "requests" in body ? 256 << 10 : 64 << 10;
      if (new TextEncoder().encode(encoded).length > limit) throw new EvenRelError("INVALID_REQUEST");
      return encoded;
    },
    async fetch(request) {
      const payload = await requestJSON(request);
      if (!object(payload) || Object.keys(payload).length !== 1 || !("data" in payload)) {
        throw new EvenRelError("UNAVAILABLE");
      }
      return Response.json(payload);
    },
  });
  return {
    verifyAccessToken: tokenVerifier(issuer, config.clientId, jwksURL),
    async check(input: CheckRequest): Promise<Decision> {
      const { data } = await client.POST("/server/v1/authz/check", { body: checkBody(input) });
      return decision(data?.data);
    },
    async batchCheck(inputs: readonly CheckRequest[]): Promise<Decision[]> {
      if (!Array.isArray(inputs) || inputs.length < 1 || inputs.length > 100) {
        throw new EvenRelError("INVALID_REQUEST");
      }
      const requests = Array.from(inputs, checkBody);
      const { data } = await client.POST("/server/v1/authz/batch-check", { body: { requests } });
      if (!Array.isArray(data?.data) || data.data.length !== requests.length) throw new EvenRelError("UNAVAILABLE");
      return data.data.map(decision);
    },
  };
}
