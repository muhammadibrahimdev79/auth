import { NextResponse } from "next/server";
import { cookies } from "next/headers";
import { clientAddress, coreFetch, publicCoreError, readBoundedBody, readBoundedJson, trustedBrowserRequest } from "@/lib/core";
import { sessionCookie, sessionCookieName } from "@/lib/session";
import { isGeneratedCredential } from "@/lib/protocol";

export async function POST(request: Request) {
  if (!trustedBrowserRequest(request)) return NextResponse.json({ error: "Untrusted request origin." }, { status: 403 });
  const body = await readBoundedBody(request);
  if (body === null) return NextResponse.json({ error: "Request is too large." }, { status: 413 });
  const response = await coreFetch("/v1/recovery", { method: "POST", headers: { "x-oath-client-ip": clientAddress(request) }, body });
  if (!response.ok) return NextResponse.json({ error: await publicCoreError(response) }, { status: response.status });
  let result: unknown;
  try { result = await readBoundedJson(response, 2048); }
  catch { return NextResponse.json({ error: "OATH could not complete the request. Please try again." }, { status: 502 }); }
  if (typeof result !== "object" || result === null || Array.isArray(result) || Object.keys(result).length !== 2 ||
      !("security_key" in result) || !isGeneratedCredential(result.security_key, 999) ||
      !("recovery_key" in result) || !isGeneratedCredential(result.recovery_key, 77)) {
    return NextResponse.json({ error: "OATH could not complete the request. Please try again." }, { status: 502 });
  }
  (await cookies()).set(sessionCookieName(), "", { ...sessionCookie, maxAge: 0 });
  return NextResponse.json({ security_key: result.security_key, recovery_key: result.recovery_key }, { headers: { "Clear-Site-Data": '"cache", "cookies", "storage"' } });
}
