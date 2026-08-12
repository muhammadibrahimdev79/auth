import { NextResponse } from "next/server";
import { cookies } from "next/headers";
import { coreFetch, publicCoreError, trustedBrowserRequest } from "@/lib/core";
import { readSession, sessionCookie, sessionCookieName } from "@/lib/session";

export async function POST(request: Request) {
  if (!trustedBrowserRequest(request)) return NextResponse.json({ error: "Untrusted request origin." }, { status: 403 });
  const token = await readSession();
  if (token) {
    const response = await coreFetch("/v1/sessions/current", { method: "DELETE", headers: { authorization: `Bearer ${token}` } });
    if (response.status !== 204) {
      return NextResponse.json({ error: await publicCoreError(response) }, { status: response.status });
    }
  }
  (await cookies()).set(sessionCookieName(), "", { ...sessionCookie, maxAge: 0 });
  return new NextResponse(null, { status: 204, headers: { "Clear-Site-Data": '"cache", "cookies", "storage"' } });
}
