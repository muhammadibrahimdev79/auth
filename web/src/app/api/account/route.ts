import { NextResponse } from "next/server";
import { coreFetch, readBoundedJson } from "@/lib/core";
import { readSession } from "@/lib/session";
import { isAccountPayload } from "@/lib/protocol";

export async function GET() {
  const token = await readSession();
  if (!token) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const response = await coreFetch("/v1/account", { headers: { authorization: `Bearer ${token}` } });
  if (!response.ok) return NextResponse.json({ error: "unauthorized" }, { status: response.status });
  let result: unknown;
  try { result = await readBoundedJson(response, 2048); }
  catch { return NextResponse.json({ error: "security_core_invalid_response" }, { status: 502 }); }
  if (!isAccountPayload(result)) return NextResponse.json({ error: "security_core_invalid_response" }, { status: 502 });
  return NextResponse.json(result);
}
