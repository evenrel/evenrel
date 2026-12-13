export class EvenRelError extends Error {
  constructor(
    readonly code: "INVALID_REQUEST" | "INVALID_TOKEN" | "UNAVAILABLE" | "HTTP_ERROR",
    readonly status?: number,
  ) {
    super("EvenRel " + code + (status === undefined ? "" : " (" + status + ")"));
    this.name = "EvenRelError";
  }
}

export function endpoint(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new EvenRelError("INVALID_REQUEST");
  }
  const local = url.protocol === "http:" && ["127.0.0.1", "[::1]"].includes(url.hostname);
  if ((!local && url.protocol !== "https:") || url.username || url.password || /[?#\\\s]/u.test(raw)) {
    throw new EvenRelError("INVALID_REQUEST");
  }
  return raw;
}

export function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function text(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

// JSON.parse accepts duplicate names, allowing a later decision to overwrite
// an earlier denial. Check decoded property names in each valid JSON object.
export function parseJSON(data: Uint8Array): unknown {
  const source = new TextDecoder("utf-8", { fatal: true }).decode(data);
  const result: unknown = JSON.parse(source);
  const levels: Set<string>[] = [];
  for (const token of source.matchAll(/"(?:[^"\\]|\\.)*"|[{}[\]]/gu)) {
    if (token[0] === "{" || token[0] === "[") {
      if (levels.length >= 32) throw new EvenRelError("UNAVAILABLE");
      levels.push(new Set());
    } else if (token[0] === "}" || token[0] === "]") {
      levels.pop();
    } else {
      let end = token.index + token[0].length;
      while (end < source.length && /\s/u.test(source.charAt(end))) end++;
      if (source.charAt(end) !== ":") continue;
      const seen = levels.at(-1)!;
      const name = (JSON.parse(token[0]) as string).toLowerCase();
      if (seen.has(name)) throw new EvenRelError("UNAVAILABLE");
      seen.add(name);
    }
  }
  return result;
}

export async function requestJSON(request: Request, jwks = false): Promise<unknown> {
  try {
    const response = await fetch(request, {
      signal: AbortSignal.timeout(5000),
      redirect: "error",
      credentials: "omit",
      cache: "no-store",
    });
    const type = response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new EvenRelError("HTTP_ERROR", response.status);
    }
    if (!response.body || (type !== "application/json" && !(jwks && type === "application/jwk-set+json"))) {
      await response.body?.cancel();
      throw new EvenRelError("UNAVAILABLE");
    }
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > 1 << 20) {
        await reader.cancel();
        throw new EvenRelError("UNAVAILABLE");
      }
      chunks.push(value);
    }
    const body = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      body.set(chunk, offset);
      offset += chunk.length;
    }
    return parseJSON(body);
  } catch (err) {
    if (err instanceof EvenRelError) throw err;
    throw new EvenRelError("UNAVAILABLE");
  }
}
