import { cookies } from "next/headers";

export function sessionCookieName() {
  return process.env.NODE_ENV === "production" ? "__Host-auth_session" : "auth_session";
}

export function isSessionToken(value: unknown): value is string {
  return typeof value === "string" && value.length === 96 && /^[A-Za-z0-9_-]{96}$/.test(value);
}

export async function readSession() {
  const store = await cookies();
  const value = store.get(sessionCookieName())?.value;
  if (value === undefined || isSessionToken(value)) return value;
  store.set(sessionCookieName(), "", { ...sessionCookie, maxAge: 0 });
  return undefined;
}

export async function clearSession() {
  (await cookies()).set(sessionCookieName(), "", { ...sessionCookie, maxAge: 0 });
}

export const sessionCookie = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "strict" as const,
  path: "/",
  maxAge: 15 * 60,
  priority: "high" as const,
};
