import { NextResponse } from "next/server";
import { authenticatedCoreHeaders, coreFetch, readBoundedJson } from "@/lib/core";
import { clearSession, readSession } from "@/lib/session";
import { isAccountPayload } from "@/lib/protocol";

export async function GET(request: Request) {
  const token = await readSession();
  if (!token) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const response = await coreFetch("/v1/account", { headers: authenticatedCoreHeaders(request, token) });
  if (response.status === 401) {
    await clearSession();
    return NextResponse.json(
      { error: "unauthorized" },
      { status: 401, headers: { "Clear-Site-Data": '"cache", "cookies", "storage"' } },
    );
  }
  if (!response.ok) return NextResponse.json({ error: "unauthorized" }, { status: response.status });
  let result: unknown;
  try { result = await readBoundedJson(response, 2048); }
  catch { return NextResponse.json({ error: "security_core_invalid_response" }, { status: 502 }); }
  if (!isAccountPayload(result)) return NextResponse.json({ error: "security_core_invalid_response" }, { status: 502 });
  return NextResponse.json(result);
}
