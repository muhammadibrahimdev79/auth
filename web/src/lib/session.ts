import { cookies } from "next/headers";

export function sessionCookieName() {
  return process.env.NODE_ENV === "production" ? "__Host-oath_session" : "oath_session";
}

export function isSessionToken(value: unknown): value is string {
  return typeof value === "string" && value.length === 96 && /^[A-Za-z0-9_-]{96}$/.test(value);
}

export async function readSession() {
  const value = (await cookies()).get(sessionCookieName())?.value;
  return isSessionToken(value) ? value : undefined;
}

export const sessionCookie = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "strict" as const,
  path: "/",
  maxAge: 15 * 60,
  priority: "high" as const,
};
