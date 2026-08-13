import { NextResponse } from "next/server";
import Stripe from "stripe";
import { coreFetch, readBoundedBytes } from "@/lib/core";
import { isBillingStatus, isUuidV4 } from "@/lib/protocol";
import { configuredStripe } from "@/lib/stripe";

export async function POST(request: Request) {
  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
  const signature = request.headers.get("stripe-signature");
  const stripeConfiguration = configuredStripe();
  if (!stripeConfiguration || !webhookSecret || !/^whsec_[A-Za-z0-9_]+$/.test(webhookSecret)) return NextResponse.json({ error: "Webhook not configured" }, { status: 503 });
  if (!signature || signature.length > 4096) return NextResponse.json({ error: "Invalid signature" }, { status: 400 });
  const { client: stripe, live, price } = stripeConfiguration;
  let event: Stripe.Event;
  const body = await readBoundedBytes(request, 1_000_000);
  if (body === null) return NextResponse.json({ error: "Webhook is too large" }, { status: 413 });
  let rawBody: string;
  try { rawBody = new TextDecoder("utf-8", { fatal: true }).decode(body); }
  catch { return NextResponse.json({ error: "Invalid body" }, { status: 400 }); }
  try { event = stripe.webhooks.constructEvent(rawBody, signature, webhookSecret); }
  catch { return NextResponse.json({ error: "Invalid signature" }, { status: 400 }); }
  if (event.livemode !== live) return NextResponse.json({ error: "Invalid Stripe mode" }, { status: 400 });
  if (["customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted"].includes(event.type)) {
    const received = event.data.object as Stripe.Subscription;
    const subscription = await stripe.subscriptions.retrieve(received.id);
    const accountId = subscription.metadata.auth_account_id;
    const checkoutGeneration = subscription.metadata.auth_checkout_generation;
    const status: unknown = subscription.status;
    const validPlan = !subscription.items.has_more && subscription.items.data.length === 1 &&
      subscription.items.data[0]?.price.id === price && subscription.items.data[0]?.quantity === 1;
    if (subscription.livemode === live && isUuidV4(accountId) &&
        (!checkoutGeneration || isUuidV4(checkoutGeneration)) && isBillingStatus(status) && validPlan) {
      const customerId = typeof subscription.customer === "string" ? subscription.customer : subscription.customer.id;
      const response = await coreFetch("/v1/internal/billing", { method: "PUT", body: JSON.stringify({ account_id: accountId, billing_status: status, stripe_customer_id: customerId, stripe_subscription_id: subscription.id, checkout_generation: checkoutGeneration || null, stripe_event_id: event.id, stripe_event_created_at: event.created }) });
      if (!response.ok) return NextResponse.json({ error: "Core update failed" }, { status: 502 });
    } else {
      console.warn("ignored Stripe subscription event that failed account, generation, or Price policy", {
        eventId: event.id,
        eventType: event.type,
        subscriptionId: subscription.id,
      });
    }
  }
  return NextResponse.json({ received: true });
}
