import { NextResponse } from "next/server";
import { APP_URL, authenticatedCoreHeaders, coreFetch, readBoundedJson, trustedBrowserRequest } from "@/lib/core";
import { readSession } from "@/lib/session";
import { configuredStripe } from "@/lib/stripe";
import { isHostedStripePortalUrl } from "@/lib/protocol";

export async function POST(request: Request) {
  if (!trustedBrowserRequest(request)) return NextResponse.json({ error: "Untrusted request origin." }, { status: 403 });
  const token = await readSession();
  if (!token) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const stripeConfiguration = configuredStripe();
  if (!stripeConfiguration) return NextResponse.json({ error: "Billing is not configured." }, { status: 503 });
  const billingResponse = await coreFetch("/v1/billing/portal", { headers: authenticatedCoreHeaders(request, token) });
  if (!billingResponse.ok) return NextResponse.json({ error: "No active billing profile." }, { status: billingResponse.status });
  let billing: unknown;
  try { billing = await readBoundedJson(billingResponse, 1024); }
  catch { return NextResponse.json({ error: "Billing could not be opened." }, { status: 502 }); }
  if (typeof billing !== "object" || billing === null || Array.isArray(billing) ||
      Object.keys(billing).length !== 1 || !("stripe_customer_id" in billing) ||
      typeof billing.stripe_customer_id !== "string" || !/^cus_[A-Za-z0-9_]+$/.test(billing.stripe_customer_id)) {
    return NextResponse.json({ error: "Billing could not be opened." }, { status: 502 });
  }
  const stripe = stripeConfiguration.client;
  const portal = await stripe.billingPortal.sessions.create(
    { customer: billing.stripe_customer_id, return_url: `${APP_URL}/dashboard` },
    { idempotencyKey: `auth-portal-${crypto.randomUUID()}` },
  );
  if (!isHostedStripePortalUrl(portal.url)) return NextResponse.json({ error: "Billing could not be opened." }, { status: 502 });
  return NextResponse.json({ url: portal.url });
}
