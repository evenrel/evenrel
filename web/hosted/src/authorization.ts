import createClient from "openapi-fetch";
import type { components, paths } from "./generated/principal";

export type Interaction = components["schemas"]["OidcBrowserState"];
export type Decision = components["schemas"]["OidcBrowserDecisionInputBody"]["decision"];
export type Authentication = components["schemas"]["OidcBrowserAuthenticateInputBody"];

const api = createClient<paths>({ credentials: "same-origin", redirect: "error" });
api.use({ onError: () => new Error("Auth could not be reached. Check your connection and try again.") });

export function authorizationParameters(search: URLSearchParams): components["schemas"]["OidcBrowserStartInputBody"] {
  const maxAge = search.get("max_age");
  return {
    response_type: "code",
    client_id: search.get("client_id") ?? "",
    redirect_uri: search.get("redirect_uri") ?? "",
    scope: search.get("scope") ?? "",
    state: search.get("state") ?? "",
    nonce: search.get("nonce") ?? "",
    code_challenge: search.get("code_challenge") ?? "",
    code_challenge_method: "S256",
    ...(maxAge !== null && { max_age: Number(maxAge) }),
  };
}

export async function startInteraction(search: URLSearchParams): Promise<Interaction> {
  const { data } = await api.POST("/v1/auth/oidc-interactions", { body: authorizationParameters(search) });
  if (!data) {
    throw new Error("Sign-in could not start. Return to your application and try again.");
  }
  return data.data;
}

export async function identify(id: string, email: string): Promise<Interaction> {
  const { data, response } = await api.POST("/v1/auth/oidc-interactions/{id}/identify", {
    params: { path: { id } },
    body: { email, method: "password" },
  });
  if (!data) {
    throw new Error(response.status === 429
      ? "Too many attempts. Wait a moment and try again."
      : "This sign-in could not continue. Check your email address or restart from your application.");
  }
  return data.data;
}

export async function authenticate(id: string, body: Authentication): Promise<Interaction> {
  const { data, response } = await api.POST("/v1/auth/oidc-interactions/{id}/authenticate", {
    params: { path: { id } },
    body,
  });
  if (!data) {
    if (response.status === 401) {
      throw new Error(body.mfa_code ? "Check the code and try again." : "Check your password and try again.");
    }
    if (response.status === 429) {
      throw new Error("Too many attempts. Wait a moment and try again.");
    }
    throw new Error("This sign-in could not continue. Return to your application and try again.");
  }
  return data.data;
}

export async function decide(id: string, decision: Decision): Promise<void> {
  const { data } = await api.POST("/v1/auth/oidc-interactions/{id}/decision", {
    params: { path: { id } },
    body: { decision },
  });
  if (!data) {
    throw new Error("We could not record your decision. Return to your application and try again.");
  }
  // The server revalidates the relying party's registered callback before returning it.
  window.location.assign(data.data.redirect_to);
}
