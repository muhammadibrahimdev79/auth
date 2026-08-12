import "server-only";
import Stripe from "stripe";

export function configuredStripe() {
  const secret = process.env.STRIPE_SECRET_KEY;
  const price = process.env.STRIPE_PRICE_ID;
  if (!secret || !/^(?:sk|rk)_(?:test|live)_[A-Za-z0-9_]+$/.test(secret) ||
      !price || !/^price_[A-Za-z0-9_]+$/.test(price)) return null;
  const live = /^(?:sk|rk)_live_/.test(secret);
  if (process.env.NODE_ENV === "production" && !live) return null;
  return {
    client: new Stripe(secret, { maxNetworkRetries: 2, timeout: 10_000 }),
    live,
    price,
  };
}
