import { NextResponse } from "next/server";
import { authenticatedCoreHeaders, coreFetch, publicCoreError, trustedBrowserRequest } from "@/lib/core";
import { readSession } from "@/lib/session";
import { isUuidV4 } from "@/lib/protocol";

export async function DELETE(request: Request, { params }: { params: Promise<{ keyId: string }> }) {
  if (!trustedBrowserRequest(request)) return NextResponse.json({ error: "Untrusted request origin." }, { status: 403 });
  const token = await readSession();
  if (!token) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const { keyId } = await params;
  if (!isUuidV4(keyId)) return NextResponse.json({ error: "Invalid Security Key record." }, { status: 400 });
  const response = await coreFetch(`/v1/security-keys/${keyId}`, { method: "DELETE", headers: authenticatedCoreHeaders(request, token) });
  if (response.status === 204) return new NextResponse(null, { status: 204 });
  return NextResponse.json({ error: await publicCoreError(response) }, { status: response.status });
}
