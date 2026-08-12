import { NextResponse } from "next/server";
import Stripe from "stripe";
import { APP_URL, authenticatedCoreHeaders, coreFetch, readBoundedJson, trustedBrowserRequest } from "@/lib/core";
import { readSession } from "@/lib/session";
import { configuredStripe } from "@/lib/stripe";
import { isHostedStripeCheckoutUrl, isHostedStripePortalUrl, isUuidV4 } from "@/lib/protocol";

type CheckoutReservation = {
  account_id: string;
  action: "create" | "checkout" | "pending" | "portal";
  stripe_customer_id: string | null;
  checkout_generation: string | null;
  stripe_checkout_session_id: string | null;
};

function isReservation(value: unknown): value is CheckoutReservation {
  if (typeof value !== "object" || value === null) return false;
  const item = value as Record<string, unknown>;
  const expected = ["account_id", "action", "stripe_customer_id", "checkout_generation", "stripe_checkout_session_id"].sort();
  const actual = Object.keys(item).sort();
  const valid = actual.length === expected.length && actual.every((key, index) => key === expected[index]) &&
    isUuidV4(item.account_id) &&
    typeof item.action === "string" && ["create", "checkout", "pending", "portal"].includes(item.action) &&
    (item.stripe_customer_id === null || (typeof item.stripe_customer_id === "string" && /^cus_[A-Za-z0-9_]+$/.test(item.stripe_customer_id))) &&
    (item.checkout_generation === null || isUuidV4(item.checkout_generation)) &&
    (item.stripe_checkout_session_id === null || (typeof item.stripe_checkout_session_id === "string" && /^cs_(?:test|live)_[A-Za-z0-9_]+$/.test(item.stripe_checkout_session_id)));
  if (!valid) return false;
  if (item.action === "portal") return item.stripe_customer_id !== null && item.checkout_generation === null && item.stripe_checkout_session_id === null;
  if (item.action === "checkout") return item.checkout_generation !== null && item.stripe_checkout_session_id !== null;
  return item.checkout_generation !== null && item.stripe_checkout_session_id === null;
}

function matchesReservation(session: Stripe.Checkout.Session, reservation: CheckoutReservation) {
  const customer = typeof session.customer === "string" ? session.customer : session.customer?.id;
  return session.mode === "subscription" && session.status === "open" &&
    session.client_reference_id === reservation.account_id &&
    session.metadata?.oath_account_id === reservation.account_id &&
    session.metadata?.oath_checkout_generation === reservation.checkout_generation &&
    (!reservation.stripe_customer_id || customer === reservation.stripe_customer_id) &&
    isHostedStripeCheckoutUrl(session.url);
}

export async function POST(request: Request) {
  if (!trustedBrowserRequest(request)) return NextResponse.json({ error: "Untrusted request origin." }, { status: 403 });
  const token = await readSession();
  if (!token) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const coreHeaders = authenticatedCoreHeaders(request, token);
  const stripeConfiguration = configuredStripe();
  if (!stripeConfiguration) return NextResponse.json({ error: "Billing is not configured." }, { status: 503 });
  const { client: stripe, live, price } = stripeConfiguration;
  const reservationResponse = await coreFetch("/v1/billing/checkout", { method: "POST", headers: coreHeaders });
  if (!reservationResponse.ok) return NextResponse.json({ error: "Billing could not be opened." }, { status: reservationResponse.status });
  let reservation: unknown;
  try { reservation = await readBoundedJson(reservationResponse, 2048); }
  catch { return NextResponse.json({ error: "Billing could not be opened." }, { status: 502 }); }
  if (!isReservation(reservation)) return NextResponse.json({ error: "Billing could not be opened." }, { status: 502 });
  if (reservation.action === "pending") return NextResponse.json({ error: "Checkout is being prepared. Please retry shortly." }, { status: 409 });
  if (reservation.action === "portal") {
    if (!reservation.stripe_customer_id) return NextResponse.json({ error: "Billing could not be opened." }, { status: 502 });
    const portal = await stripe.billingPortal.sessions.create(
      { customer: reservation.stripe_customer_id, return_url: `${APP_URL}/dashboard` },
      { idempotencyKey: `oath-portal-${crypto.randomUUID()}` },
    );
    if (!isHostedStripePortalUrl(portal.url)) return NextResponse.json({ error: "Billing could not be opened." }, { status: 502 });
    return NextResponse.json({ url: portal.url });
  }
  if (!reservation.checkout_generation) return NextResponse.json({ error: "Billing could not be opened." }, { status: 502 });
  if (reservation.action === "checkout") {
    if (!reservation.stripe_checkout_session_id) return NextResponse.json({ error: "Billing could not be opened." }, { status: 502 });
    const existing = await stripe.checkout.sessions.retrieve(reservation.stripe_checkout_session_id);
    if (existing.livemode !== live || !matchesReservation(existing, reservation)) return NextResponse.json({ error: "Checkout is no longer available. Please retry shortly." }, { status: 409 });
    return NextResponse.json({ url: existing.url });
  }
  const checkout = await stripe.checkout.sessions.create(
    {
      mode: "subscription",
      line_items: [{ price, quantity: 1 }],
      ...(reservation.stripe_customer_id ? { customer: reservation.stripe_customer_id } : {}),
      client_reference_id: reservation.account_id,
      metadata: { oath_account_id: reservation.account_id, oath_checkout_generation: reservation.checkout_generation },
      subscription_data: { metadata: { oath_account_id: reservation.account_id, oath_checkout_generation: reservation.checkout_generation } },
      success_url: `${APP_URL}/dashboard?checkout=success`,
      cancel_url: `${APP_URL}/dashboard?checkout=canceled`,
      expires_at: Math.floor(Date.now() / 1000) + 31 * 60,
    },
    { idempotencyKey: `oath-checkout-${reservation.account_id}-${reservation.checkout_generation}` },
  );
  if (checkout.livemode !== live || !matchesReservation(checkout, reservation)) {
    if (checkout.status === "open") await stripe.checkout.sessions.expire(checkout.id).catch(() => undefined);
    return NextResponse.json({ error: "Billing could not be opened." }, { status: 502 });
  }
  const finalized = await coreFetch("/v1/billing/checkout", {
    method: "PUT",
    headers: coreHeaders,
    body: JSON.stringify({ checkout_generation: reservation.checkout_generation, stripe_checkout_session_id: checkout.id }),
  });
  if (finalized.status !== 204) {
    await stripe.checkout.sessions.expire(checkout.id).catch(() => undefined);
    return NextResponse.json({ error: "Billing could not be opened." }, { status: 502 });
  }
  return NextResponse.json({ url: checkout.url });
}
