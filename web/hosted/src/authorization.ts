import createClient from "openapi-fetch";
import type { components, paths } from "./generated/principal";

export type Interaction = components["schemas"]["OidcBrowserState"];
export type Decision = components["schemas"]["OidcBrowserDecisionInputBody"]["decision"];
export type Authentication = components["schemas"]["OidcBrowserAuthenticateInputBody"];
export type SignInMethod = components["schemas"]["OidcBrowserIdentifyInputBody"]["method"];
type UpstreamAuthorization = components["schemas"]["OidcBrowserSSOInputBody"];

const api = createClient<paths>({ credentials: "same-origin", redirect: "error" });
api.use({ onError: () => new Error("Auth could not be reached. Check your connection and try again.") });
const upstreamInteractionKey = "evenrel:upstream-interaction";
const providerInteractionKey = "evenrel:provider-interaction";

export async function providers() {
  const { data } = await api.GET("/v1/auth/providers", {
    params: { query: { callback_base: window.location.origin + "/oidc/providers" } },
  });
  return data?.data.providers ?? [];
}

export async function startProvider(id: string, provider: string) {
  const { data } = await api.POST("/v1/auth/oidc-interactions/{id}/providers/{provider}/start", {
    params: { path: { id, provider } },
  });
  if (!data) throw new Error("This sign-in method is unavailable. Try another method.");
  const target = new URL(data.data.authorization_url);
  if (target.protocol !== "https:" || target.username || target.password) {
    throw new Error("This sign-in address is unavailable.");
  }
  sessionStorage.setItem(providerInteractionKey, id);
  window.location.assign(target);
}

export function providerResponse(search: string) {
  const query = new URLSearchParams(search);
  const code = query.get("code");
  const state = query.get("state");
  const iss = query.get("iss");
  if (query.has("error") || !code || !state || iss === "" ||
      ["code", "state", "iss"].some((key) => query.getAll(key).length > 1)) {
    throw new Error("Sign-in was canceled or expired. Return to your application and try again.");
  }
  return { code, state, ...(iss ? { iss } : {}) };
}

export async function finishProvider(provider: string): Promise<Interaction> {
  const { search, hash, pathname } = window.location;
  window.history.replaceState(window.history.state, "", pathname);
  const id = sessionStorage.getItem(providerInteractionKey);
  if (!id || hash) throw new Error("Return to your application to restart sign-in.");
  const params = { path: { id, provider } };
  const { data } = search
    ? await api.POST("/v1/auth/oidc-interactions/{id}/providers/{provider}/complete", { params, body: providerResponse(search) })
    : await api.GET("/v1/auth/oidc-interactions/{id}", { params: { path: { id } } });
  if (!data || !["totp", "consent"].includes(data.data.next_step)) {
    throw new Error("Sign-in could not continue. Return to your application and try another method.");
  }
  return data.data;
}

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

export async function register(email: string, password: string): Promise<void> {
  const { data, response } = await api.POST("/v1/auth/sign-up", {
    body: { email, password, require_email_verification: true },
  });
  if (data?.data.user.status === "pending" && !data.data.tokens) return;
  switch (response.status) {
    case 400:
    case 422:
      throw new Error("Check your email address and try a longer password.");
    case 403:
    case 503:
      throw new Error("Account registration with email verification is currently unavailable.");
    case 409:
      throw new Error("We could not create an account. If you already registered, verify your email or sign in.");
    case 429:
      throw new Error("Too many attempts. Wait a moment and try again.");
    default:
      throw new Error("We could not create your account. Try again.");
  }
}

export async function verifyEmail(token: string): Promise<void> {
  const { data, response } = await api.POST("/v1/auth/email/verify", { body: { token } });
  if (data?.data.accepted) return;
  if (response.status === 429) {
    throw new Error("Too many attempts. Wait a moment and try again.");
  }
  if (response.status === 400) {
    throw new Error("This verification code is invalid, expired, or already used. Check your email and try again.");
  }
  throw new Error("We could not verify your email. Try again.");
}

export async function identify(id: string, email: string, method: SignInMethod): Promise<Interaction> {
  const { data, error, response } = await api.POST("/v1/auth/oidc-interactions/{id}/identify", {
    params: { path: { id } },
    body: { email, method },
  });
  if (!data) {
    if (response.status === 429) {
      throw new Error("Too many attempts. Wait a moment and try again.");
    }
    if (method === "sso") {
      const problem = error && "error" in error ? error.error : error;
      if (problem && typeof problem === "object" && "code" in problem && problem.code === "login_required") {
        throw new Error("Organization sign-in is unavailable for this email address. Check the address or choose Continue.");
      }
      if (response.status === 503) {
        throw new Error("Organization sign-in is temporarily unavailable. Try again or contact your IT administrator.");
      }
    }
    throw new Error("This sign-in could not continue. Check your email address or restart from your application.");
  }
  return data.data;
}

export function supportsPasskeys(): boolean {
  return window.isSecureContext && typeof PublicKeyCredential !== "undefined" &&
    typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function" &&
    typeof PublicKeyCredential.prototype.toJSON === "function" && typeof navigator.credentials?.get === "function";
}

export function passkeyRequest(options: Interaction["passkey_options"], hostname: string): PublicKeyCredentialRequestOptionsJSON {
  const key = options?.publicKey;
  if (!key?.challenge || key.rpId !== hostname || key.userVerification !== "required" || key.allowCredentials?.length) {
    throw new Error("This passkey request is invalid. Restart sign-in from your application.");
  }
  // EvenRel issues discoverable challenges for this exact issuer, without account identifiers.
  return { challenge: key.challenge, rpId: key.rpId, userVerification: key.userVerification, timeout: key.timeout };
}

export async function requestPasskey(interaction: Interaction, signal: AbortSignal): Promise<Authentication> {
  const request = passkeyRequest(interaction.passkey_options, window.location.hostname);
  try {
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(request);
    const credential = await navigator.credentials.get({ publicKey, signal });
    signal.throwIfAborted();
    if (!(credential instanceof PublicKeyCredential)) throw new Error();
    return { credential: credential.toJSON() };
  } catch (error) {
    if (signal.aborted) throw new Error("Passkey sign-in canceled.");
    if (error instanceof DOMException && error.name === "NotAllowedError") {
      throw new Error("Passkey sign-in was canceled or timed out. Try again or use your password.");
    }
    throw new Error("Your device could not use a passkey. Try again or use your password.");
  }
}

export async function authenticate(id: string, body: Authentication): Promise<Interaction> {
  const { data, response } = await api.POST("/v1/auth/oidc-interactions/{id}/authenticate", {
    params: { path: { id } },
    body,
  });
  if (!data) {
    if (body.credential && response.status === 400) {
      throw new Error("This passkey request has expired or is no longer valid. Try again.");
    }
    if (body.credential && response.status === 401) {
      throw new Error("This passkey could not be verified for this account. Try again or use your password.");
    }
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

export function startUpstream(interaction: Interaction): boolean {
  if (interaction.next_step !== "sso" || !interaction.authorization_url) {
    return false;
  }
  const destination = new URL(interaction.authorization_url);
  if (destination.protocol !== "https:" || destination.username || destination.password) {
    throw new Error("Your organization’s sign-in address is unavailable.");
  }
  // The interaction ID locates the request. Its HttpOnly cookie proves browser ownership.
  const method = interaction.authorization_method ?? "GET";
  if (method === "GET") {
    sessionStorage.setItem(upstreamInteractionKey, interaction.id);
    window.location.assign(destination);
    return true;
  }
  if (method !== "POST" || !interaction.saml_request || !interaction.relay_state) {
    throw new Error("Your organization’s sign-in could not be started. Return to your application and try again.");
  }

  const form = document.createElement("form");
  form.action = destination.href;
  form.method = "post";
  form.hidden = true;
  for (const [name, value] of [["SAMLRequest", interaction.saml_request], ["RelayState", interaction.relay_state]]) {
    const input = document.createElement("input");
    input.type = "hidden";
    input.name = name;
    input.value = value;
    form.append(input);
  }
  sessionStorage.setItem(upstreamInteractionKey, interaction.id);
  document.body.append(form);
  form.submit();
  return true;
}

export function upstreamAuthorization(search: string): UpstreamAuthorization {
  const query = new URLSearchParams(search);
  const [code, ...extraCodes] = query.getAll("code");
  const [state, ...extraStates] = query.getAll("state");
  if (query.has("error") || !code || !state || extraCodes.length || extraStates.length) {
    throw new Error("Your organization’s sign-in could not be completed. Return to your application and try again.");
  }
  return { code, state };
}

export async function continueUpstream(): Promise<Interaction> {
  const search = window.location.search;
  const fragment = window.location.hash;
  if (search || fragment) {
    window.history.replaceState(window.history.state, "", window.location.pathname);
  }
  const id = sessionStorage.getItem(upstreamInteractionKey);
  if (!id) {
    throw new Error("This sign-in link has expired. Return to your application and try again.");
  }
  const params = { path: { id } };
  let response;
  if (fragment) {
    const callback = new URLSearchParams(fragment.slice(1));
    if (search || callback.size !== 1 || callback.get("interaction") !== id) {
      throw new Error("This sign-in link does not match the original request. Return to your application and try again.");
    }
    response = await api.POST("/v1/auth/oidc-interactions/{id}/sso/saml/complete", { params });
  } else if (search) {
    response = await api.POST("/v1/auth/oidc-interactions/{id}/sso/complete", { params, body: upstreamAuthorization(search) });
  } else {
    response = await api.GET("/v1/auth/oidc-interactions/{id}", { params });
  }
  if (response.data?.data.next_step !== "consent") {
    throw new Error("Your organization’s sign-in could not be completed. Return to your application and try again.");
  }
  return response.data.data;
}

export async function decide(id: string, decision: Decision): Promise<void> {
  const { data } = await api.POST("/v1/auth/oidc-interactions/{id}/decision", {
    params: { path: { id } },
    body: { decision },
  });
  if (!data) {
    throw new Error("We could not record your decision. Return to your application and try again.");
  }
  if (window.location.pathname === "/oidc/upstream") {
    sessionStorage.removeItem(upstreamInteractionKey);
  }
  // The server revalidates the relying party's registered callback before returning it.
  window.location.assign(data.data.redirect_to);
}
