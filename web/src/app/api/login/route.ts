import { NextResponse } from "next/server";
import { cookies } from "next/headers";
import { clientAddress, coreFetch, publicCoreError, readBoundedBody, readBoundedJson, trustedBrowserRequest } from "@/lib/core";
import { isSessionToken, sessionCookie, sessionCookieName } from "@/lib/session";
import { isAccountPayload } from "@/lib/protocol";

export async function POST(request: Request) {
  if (!trustedBrowserRequest(request)) return NextResponse.json({ error: "Untrusted request origin." }, { status: 403 });
  const body = await readBoundedBody(request);
  if (body === null) return NextResponse.json({ error: "Request is too large." }, { status: 413 });
  const response = await coreFetch("/v1/sessions", { method: "POST", headers: { "x-oath-client-ip": clientAddress(request) }, body });
  if (!response.ok) return NextResponse.json({ error: await publicCoreError(response) }, { status: response.status });
  let result: unknown;
  try {
    result = await readBoundedJson(response, 4096);
  } catch {
    return NextResponse.json({ error: "OATH could not complete the request. Please try again." }, { status: 502 });
  }
  if (
    typeof result !== "object" || result === null ||
    !("session_token" in result) || !isSessionToken(result.session_token) ||
    !("expires_at" in result) || typeof result.expires_at !== "number" || !Number.isSafeInteger(result.expires_at) ||
    !("account" in result) || !isAccountPayload(result.account) ||
    Object.keys(result).length !== 3 ||
    result.expires_at <= Math.floor(Date.now() / 1000) - 5 ||
    result.expires_at > Math.floor(Date.now() / 1000) + 16 * 60
  ) {
    return NextResponse.json({ error: "OATH could not complete the request. Please try again." }, { status: 502 });
  }
  (await cookies()).set(sessionCookieName(), result.session_token, sessionCookie);
  return NextResponse.json({ account: result.account, expires_at: result.expires_at });
}
