import { NextResponse } from "next/server";
import { authenticatedCoreHeaders, coreFetch, publicCoreError, trustedBrowserRequest } from "@/lib/core";
import { clearSession, readSession } from "@/lib/session";

export async function POST(request: Request) {
  if (!trustedBrowserRequest(request)) return NextResponse.json({ error: "Untrusted request origin." }, { status: 403 });
  const token = await readSession();
  if (token) {
    const response = await coreFetch("/v1/sessions/current", { method: "DELETE", headers: authenticatedCoreHeaders(request, token) });
    if (response.status !== 204 && response.status !== 401) {
      return NextResponse.json({ error: await publicCoreError(response) }, { status: response.status });
    }
  }
  await clearSession();
  return new NextResponse(null, { status: 204, headers: { "Clear-Site-Data": '"cache", "cookies", "storage"' } });
}
