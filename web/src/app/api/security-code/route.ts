import { NextResponse } from "next/server";
import { cookies } from "next/headers";
import { authenticatedCoreHeaders, coreFetch, publicCoreError, readBoundedBody, trustedBrowserRequest } from "@/lib/core";
import { readSession, sessionCookie, sessionCookieName } from "@/lib/session";

export async function PUT(request: Request) {
  if (!trustedBrowserRequest(request)) return NextResponse.json({ error: "Untrusted request origin." }, { status: 403 });
  const token = await readSession();
  if (!token) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const body = await readBoundedBody(request);
  if (body === null) return NextResponse.json({ error: "Request is too large." }, { status: 413 });
  const response = await coreFetch("/v1/security-code", { method: "PUT", headers: authenticatedCoreHeaders(request, token), body });
  if (response.status === 204) {
    (await cookies()).set(sessionCookieName(), "", { ...sessionCookie, maxAge: 0 });
    return new NextResponse(null, { status: 204, headers: { "Clear-Site-Data": '"cache", "cookies", "storage"' } });
  }
  return NextResponse.json({ error: await publicCoreError(response) }, { status: response.status });
}
