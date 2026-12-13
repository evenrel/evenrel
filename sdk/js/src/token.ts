import { base64url, importJWK, jwtVerify, type CryptoKey } from "jose";
import { EvenRelError, object, parseJSON, requestJSON, text } from "./http.js";

export interface Identity {
  subject: string;
  memberId?: string;
  type: "user" | "agent";
  expiresAt: number;
}

async function fetchKeys(url: string) {
  try {
    const data = await requestJSON(new Request(url, { headers: { Accept: "application/json" } }), true);
    if (!object(data) || !Array.isArray(data.keys) || !data.keys.length || data.keys.length > 32) {
      throw new EvenRelError("UNAVAILABLE");
    }
    const keys = new Map<string, CryptoKey>();
    for (const jwk of data.keys) {
      if (!object(jwk) || !text(jwk.kid) || jwk.kid.length > 128 || keys.has(jwk.kid) ||
          jwk.use !== "sig" || jwk.alg !== "ES256" || jwk.kty !== "EC" || jwk.crv !== "P-256" || "d" in jwk) {
        throw new EvenRelError("UNAVAILABLE");
      }
      const key = await importJWK(jwk, "ES256");
      if (key instanceof Uint8Array || key.type !== "public" || !key.usages.includes("verify")) {
        throw new EvenRelError("UNAVAILABLE");
      }
      keys.set(jwk.kid, key);
    }
    return keys;
  } catch {
    throw new EvenRelError("UNAVAILABLE");
  }
}

export function tokenVerifier(issuer: string, audience: string, jwksURL: string) {
  let keys = new Map<string, CryptoKey>();
  let expires = 0;
  let lastMiss = 0;
  let pending: Promise<void> | undefined;

  async function signingKey(kid: string) {
    const now = Date.now();
    const cached = keys.get(kid);
    if (cached && now < expires) return cached;
    if (!pending) {
      if (now - lastMiss < 1000) throw new EvenRelError("INVALID_TOKEN");
      if (now < expires) lastMiss = now;
      pending = fetchKeys(jwksURL).then((next) => {
        keys = next;
        expires = Date.now() + 300_000;
      }).finally(() => { pending = undefined; });
    }
    await pending;
    const key = keys.get(kid);
    if (!key) {
      lastMiss = Date.now();
      throw new EvenRelError("INVALID_TOKEN");
    }
    return key;
  }

  return async function verifyAccessToken(token: string): Promise<Identity> {
    let kid: string;
    try {
      if (!text(token) || token.length > 16_384 || !/^[\w-]+\.[\w-]+\.[\w-]+$/u.test(token)) {
        throw new EvenRelError("INVALID_TOKEN");
      }
      const [header, payload] = token.split(".");
      const fields = parseJSON(base64url.decode(header!));
      if (!object(fields) || fields.alg !== "ES256" || fields.typ !== "at+jwt" ||
          !text(fields.kid) || fields.kid.length > 128 || "crit" in fields || "b64" in fields ||
          !object(parseJSON(base64url.decode(payload!)))) {
        throw new EvenRelError("INVALID_TOKEN");
      }
      kid = fields.kid;
    } catch {
      throw new EvenRelError("INVALID_TOKEN");
    }
    const key = await signingKey(kid);
    try {
      const { payload } = await jwtVerify(token, key, {
        issuer, audience, algorithms: ["ES256"], typ: "at+jwt",
        requiredClaims: ["sub", "exp", "iat", "jti"],
      });
      const { sub, exp, iat, typ, mid, aud, jti } = payload;
      if (!text(sub) || !text(jti) || !Number.isSafeInteger(exp) || !Number.isSafeInteger(iat) ||
          iat! > Math.floor(Date.now() / 1000) || (Array.isArray(aud) && aud.length !== 1) ||
          (typ !== "agent" && typ !== "user") || (mid !== undefined && !text(mid)) ||
          (typ === "agent" && mid !== sub)) {
        throw new EvenRelError("INVALID_TOKEN");
      }
      return { subject: sub, memberId: mid, type: typ, expiresAt: exp! };
    } catch {
      throw new EvenRelError("INVALID_TOKEN");
    }
  };
}
