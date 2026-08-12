import { NextResponse } from "next/server";
import { authenticatedCoreHeaders, coreFetch, publicCoreError, readBoundedJson, trustedBrowserRequest } from "@/lib/core";
import { readSession } from "@/lib/session";
import { isGeneratedCredential, isSecurityKeyPayload, isUuidV4 } from "@/lib/protocol";

export async function GET(request: Request) {
  const token = await readSession();
  if (!token) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const response = await coreFetch("/v1/security-keys", { headers: authenticatedCoreHeaders(request, token) });
  if (!response.ok) return NextResponse.json({ error: "unauthorized" }, { status: response.status });
  let result: unknown;
  try { result = await readBoundedJson(response, 16_384); }
  catch { return NextResponse.json({ error: "security_core_invalid_response" }, { status: 502 }); }
  if (!Array.isArray(result) || result.length > 10 || !result.every(isSecurityKeyPayload)) {
    return NextResponse.json({ error: "security_core_invalid_response" }, { status: 502 });
  }
  return NextResponse.json(result);
}

export async function POST(request: Request) {
  if (!trustedBrowserRequest(request)) return NextResponse.json({ error: "Untrusted request origin." }, { status: 403 });
  const token = await readSession();
  if (!token) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const response = await coreFetch("/v1/security-keys", { method: "POST", headers: authenticatedCoreHeaders(request, token) });
  if (!response.ok) return NextResponse.json({ error: await publicCoreError(response) }, { status: response.status });
  let result: unknown;
  try { result = await readBoundedJson(response, 2048); }
  catch { return NextResponse.json({ error: "OATH could not complete the request. Please try again." }, { status: 502 }); }
  if (typeof result !== "object" || result === null || Array.isArray(result) || Object.keys(result).length !== 2 ||
      !("key_id" in result) || !isUuidV4(result.key_id) ||
      !("security_key" in result) || !isGeneratedCredential(result.security_key, 999)) {
    return NextResponse.json({ error: "OATH could not complete the request. Please try again." }, { status: 502 });
  }
  return NextResponse.json({ key_id: result.key_id, security_key: result.security_key }, { status: 201 });
}
