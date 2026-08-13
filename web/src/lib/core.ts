import "server-only";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { isIP } from "node:net";
import { isInternalServiceSecret } from "@/lib/protocol";

function configuredCoreUrl() {
  const configured = process.env.AUTH_CORE_URL?.trim() || "http://localhost:8080";
  const parsed = new URL(configured);
  const loopback = parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1" || parsed.hostname === "::1";
  if (process.env.NODE_ENV === "production" && !loopback && parsed.protocol !== "https:") {
    throw new Error("AUTH_CORE_URL must use HTTPS outside local development");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash || (parsed.pathname !== "/" && parsed.pathname !== "")) {
    throw new Error("AUTH_CORE_URL must be a bare origin without credentials, path, query, or fragment");
  }
  return parsed.origin;
}

export const CORE_URL = configuredCoreUrl();

function configuredAppUrl() {
  const configured = process.env.NEXT_PUBLIC_APP_URL?.trim();
  const vercelHost = process.env.VERCEL_PROJECT_PRODUCTION_URL?.trim() || process.env.VERCEL_URL?.trim();
  const parsed = new URL(configured || (vercelHost ? `https://${vercelHost}` : "http://localhost:3000"));
  const loopback = parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1" || parsed.hostname === "::1";
  if (process.env.NODE_ENV === "production" && (!loopback || process.env.VERCEL) && parsed.protocol !== "https:") {
    throw new Error("NEXT_PUBLIC_APP_URL must use HTTPS in production");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash || (parsed.pathname !== "/" && parsed.pathname !== "")) {
    throw new Error("NEXT_PUBLIC_APP_URL must be a bare origin without credentials, path, query, or fragment");
  }
  return parsed.origin;
}

export const APP_URL = configuredAppUrl();

export async function coreFetch(path: string, init: RequestInit = {}) {
  const internalSecret = process.env.AUTH_INTERNAL_API_SECRET;
  if (!isInternalServiceSecret(internalSecret)) {
    throw new Error("AUTH_INTERNAL_API_SECRET does not satisfy the service-secret policy");
  }
  if (!/^\/v1(?:\/[A-Za-z0-9_-]+)+$/.test(path)) throw new Error("coreFetch requires a canonical /v1 path");
  if (init.body !== undefined && typeof init.body !== "string") {
    throw new Error("coreFetch accepts only UTF-8 string request bodies");
  }
  const method = (init.method ?? "GET").toUpperCase();
  const body = typeof init.body === "string" ? init.body : "";
  const headers = new Headers(init.headers);
  const authorization = headers.get("authorization") ?? "";
  const clientAddress = headers.get("x-auth-client-ip") ?? "";
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const nonce = randomBytes(32).toString("base64url");
  const contentDigest = createHash("sha256").update(body, "utf8").digest("hex");
  const authorizationDigest = createHash("sha256").update(authorization, "utf8").digest("hex");
  const clientAddressDigest = createHash("sha256").update(clientAddress, "utf8").digest("hex");
  const signingKey = createHmac("sha256", internalSecret)
    .update("AUTH_INTERNAL_REQUEST_SIGNING_KEY/v1", "utf8")
    .digest();
  const canonical = `AUTH-INTERNAL/v2\n${timestamp}\n${nonce}\n${method}\n${path}\n${contentDigest}\n${authorizationDigest}\n${clientAddressDigest}`;
  const signature = createHmac("sha256", signingKey).update(canonical, "utf8").digest("hex");
  headers.set("content-type", "application/json");
  headers.delete("x-auth-internal-secret");
  headers.set("x-auth-timestamp", timestamp);
  headers.set("x-auth-nonce", nonce);
  headers.set("x-auth-content-sha256", contentDigest);
  headers.set("x-auth-signature", signature);
  try {
    return await fetch(`${CORE_URL}${path}`, {
      ...init,
      body: body || undefined,
      method,
      cache: "no-store",
      redirect: "error",
      headers,
      signal: init.signal ?? AbortSignal.timeout(15_000),
    });
  } catch {
    return new Response(JSON.stringify({ error: "security_core_unavailable" }), {
      status: 503,
      headers: { "content-type": "application/json" },
    });
  }
}

export function publicError(status: number, code?: string) {
  if (status === 401) return "The credentials could not be verified.";
  if (status === 429) return "Too many attempts. Wait a moment and try again.";
  if (status === 400 && code === "security_code_must_change") return "Choose a different Security Code.";
  if (status === 400 && code === "security_code_must_be_nine_digits") return "The Security Code must contain exactly nine digits.";
  if (status === 400 && code === "active_security_key_limit_reached") return "Ban an unused Security Key before creating another.";
  if (status === 400 && code === "cannot_ban_current_security_key") return "Sign in with another Security Key before banning this one.";
  if (status === 400 && code === "cannot_ban_last_security_key") return "The last active Security Key cannot be banned.";
  return "AUTH could not complete the request. Please try again.";
}

export async function publicCoreError(response: Response) {
  let code: string | undefined;
  try {
    const payload = await readBoundedJson(response, 4096);
    if (typeof payload === "object" && payload !== null && "error" in payload && typeof payload.error === "string") {
      code = payload.error;
    }
  } catch {
    // A malformed upstream error body remains a generic public error.
  }
  return publicError(response.status, code);
}

type BoundedBodySource = Pick<Request, "headers" | "body">;

export async function readBoundedBytes(source: BoundedBodySource, maximum: number) {
  const contentLength = source.headers.get("content-length");
  if (contentLength !== null) {
    const declared = Number(contentLength);
    if (!Number.isSafeInteger(declared) || declared < 0 || declared > maximum) return null;
  }
  if (!source.body) return new Uint8Array();
  const reader = source.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maximum) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return body;
}

export async function readBoundedBody(request: Request, maximum = 4096) {
  const body = await readBoundedBytes(request, maximum);
  if (body === null) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    return null;
  }
}

export async function readBoundedJson(source: BoundedBodySource, maximum = 16_384): Promise<unknown> {
  const body = await readBoundedBytes(source, maximum);
  if (body === null) throw new Error("bounded JSON body exceeded its limit");
  const text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  return JSON.parse(text) as unknown;
}

export function trustedBrowserRequest(request: Request) {
  const fetchSite = request.headers.get("sec-fetch-site");
  return request.headers.get("origin") === APP_URL && (fetchSite === null || fetchSite === "same-origin");
}

export function clientAddress(request: Request) {
  const header = process.env.VERCEL
    ? request.headers.get("x-vercel-forwarded-for")
    : process.env.NODE_ENV === "development"
      ? request.headers.get("x-forwarded-for")
      : null;
  const candidate = header?.split(",")[0]?.trim() ?? "127.0.0.1";
  // Invalid or unavailable edge metadata shares one fail-closed rate-limit bucket.
  return candidate.length <= 64 && isIP(candidate) !== 0 ? candidate : "0.0.0.0";
}

export function authenticatedCoreHeaders(request: Request, token: string) {
  return {
    authorization: `Bearer ${token}`,
    "x-auth-client-ip": clientAddress(request),
  };
}
