import { NextResponse } from "next/server";
import { clientAddress, coreFetch, publicCoreError, readBoundedBody, readBoundedJson, trustedBrowserRequest } from "@/lib/core";
import { isGeneratedCredential, isUuidV4 } from "@/lib/protocol";

export async function POST(request: Request) {
  if (!trustedBrowserRequest(request)) return NextResponse.json({ error: "Untrusted request origin." }, { status: 403 });
  const body = await readBoundedBody(request);
  if (body === null) return NextResponse.json({ error: "Request is too large." }, { status: 413 });
  const response = await coreFetch("/v1/accounts", { method: "POST", headers: { "x-auth-client-ip": clientAddress(request) }, body });
  if (!response.ok) return NextResponse.json({ error: await publicCoreError(response) }, { status: response.status });
  let result: unknown;
  try { result = await readBoundedJson(response, 4096); }
  catch { return NextResponse.json({ error: "AUTH could not complete the request. Please try again." }, { status: 502 }); }
  if (typeof result !== "object" || result === null || Array.isArray(result) || Object.keys(result).length !== 5 ||
      !("account_id" in result) || !isUuidV4(result.account_id) ||
      !("id" in result) || !isGeneratedCredential(result.id, 99) ||
      !("security_key" in result) || !isGeneratedCredential(result.security_key, 999) ||
      !("recovery_key" in result) || !isGeneratedCredential(result.recovery_key, 77) ||
      !("billing_status" in result) || result.billing_status !== "unpaid") {
    return NextResponse.json({ error: "AUTH could not complete the request. Please try again." }, { status: 502 });
  }
  return NextResponse.json({ account_id: result.account_id, id: result.id, security_key: result.security_key, recovery_key: result.recovery_key, billing_status: "unpaid" }, { status: 201 });
}
