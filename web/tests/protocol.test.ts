import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import {
  isAccountPayload,
  isBillingStatus,
  isGeneratedCredential,
  isHostedStripeCheckoutUrl,
  isHostedStripePortalUrl,
  isInternalServiceSecret,
  isSecurityKeyPayload,
  isUuidV4,
} from "../src/lib/protocol.ts";

const accountId = "123e4567-e89b-42d3-a456-426614174000";

test("credential protocol accepts only the exact generated alphabet and length", () => {
  assert.equal(isGeneratedCredential("A!0_~", 5), true);
  assert.equal(isGeneratedCredential("A!0_~", 4), false);
  assert.equal(isGeneratedCredential("A!0_\n", 5), false);
  assert.equal(isGeneratedCredential("A!0_\u00e9", 5), false);
});

test("billing redirects allow only exact HTTPS Stripe hosts without credentials or ports", () => {
  assert.equal(isHostedStripeCheckoutUrl("https://checkout.stripe.com/c/pay_test"), true);
  assert.equal(isHostedStripePortalUrl("https://billing.stripe.com/p/session/test"), true);
  assert.equal(isHostedStripeCheckoutUrl("https://checkout.stripe.com.evil.test/c/pay"), false);
  assert.equal(isHostedStripeCheckoutUrl("https://checkout.stripe.com:444/c/pay"), false);
  assert.equal(isHostedStripePortalUrl("https://user@billing.stripe.com/p/session"), false);
  assert.equal(isHostedStripePortalUrl("http://billing.stripe.com/p/session"), false);
});

test("internal service secrets reject short, repetitive, non-ASCII, and oversized material", () => {
  const generatedShape = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg";
  assert.equal(isInternalServiceSecret(generatedShape), true);
  assert.equal(isInternalServiceSecret("ab".repeat(22)), false);
  assert.equal(isInternalServiceSecret(generatedShape.slice(0, 42)), false);
  assert.equal(isInternalServiceSecret(`${generatedShape}\u00e9`), false);
  assert.equal(isInternalServiceSecret(generatedShape.repeat(7)), false);
});

test("account protocol rejects extra fields, malformed UUIDs, dates, and billing states", () => {
  const valid = { account_id: accountId, billing_status: "active", created_at: "2026-08-12T12:00:00Z" };
  assert.equal(isAccountPayload(valid), true);
  assert.equal(isAccountPayload({ ...valid, email: "not-a-credential@example.test" }), false);
  assert.equal(isAccountPayload({ ...valid, account_id: "not-a-uuid" }), false);
  assert.equal(isAccountPayload({ ...valid, billing_status: "free" }), false);
  assert.equal(isAccountPayload({ ...valid, created_at: "not-a-date" }), false);
  assert.equal(isBillingStatus("incomplete_expired"), true);
  assert.equal(isBillingStatus("unknown"), false);
  assert.equal(isUuidV4(accountId), true);
});

test("Security Key records require exact fields and an owned v4 record identifier", () => {
  const valid = { key_id: accountId, status: "active", created_at: "2026-08-12T12:00:00Z", current: true };
  assert.equal(isSecurityKeyPayload(valid), true);
  assert.equal(isSecurityKeyPayload({ ...valid, status: "revoked" }), false);
  assert.equal(isSecurityKeyPayload({ ...valid, current: "true" }), false);
  assert.equal(isSecurityKeyPayload({ ...valid, security_key: "secret" }), false);
});

test("core transport rejects redirects before credential bodies can be forwarded", async () => {
  const source = await readFile(new URL("../src/lib/core.ts", import.meta.url), "utf8");
  assert.match(source, /redirect:\s*["']error["']/);
  assert.doesNotMatch(source, /redirect:\s*["']follow["']/);
});

test("invalid core sessions are erased while transient revocation failures remain retryable", async () => {
  const accountRoute = await readFile(new URL("../src/app/api/account/route.ts", import.meta.url), "utf8");
  const logoutRoute = await readFile(new URL("../src/app/api/logout/route.ts", import.meta.url), "utf8");
  assert.match(accountRoute, /response\.status === 401[\s\S]*await clearSession\(\)/);
  assert.match(logoutRoute, /response\.status !== 204 && response\.status !== 401/);
  assert.match(logoutRoute, /await clearSession\(\)/);
});
