const CREDENTIAL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,-./:;<=>?@[]^_{|}~";
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const BILLING_STATUSES = new Set(["trialing", "active", "past_due", "paused", "canceled", "unpaid", "incomplete", "incomplete_expired"]);

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, keys: string[]) {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length && actual.every((key, index) => key === expected[index]);
}

export function isUuidV4(value: unknown): value is string {
  return typeof value === "string" && UUID_V4.test(value);
}

export function isGeneratedCredential(value: unknown, length: number): value is string {
  return typeof value === "string" && value.length === length &&
    [...value].every((character) => CREDENTIAL_ALPHABET.includes(character));
}

export function isBillingStatus(value: unknown): value is string {
  return typeof value === "string" && BILLING_STATUSES.has(value);
}

export function isInternalServiceSecret(value: unknown): value is string {
  return typeof value === "string" && value.length >= 43 && value.length <= 256 &&
    /^[\x21-\x7e]+$/.test(value) && new Set(value).size >= 12;
}

export function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 64 && Number.isFinite(Date.parse(value));
}

function isHostedStripeUrl(value: unknown, hostname: string): value is string {
  if (typeof value !== "string") return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" && parsed.hostname === hostname && parsed.port === "" &&
      !parsed.username && !parsed.password;
  } catch {
    return false;
  }
}

export function isHostedStripeCheckoutUrl(value: unknown): value is string {
  return isHostedStripeUrl(value, "checkout.stripe.com");
}

export function isHostedStripePortalUrl(value: unknown): value is string {
  return isHostedStripeUrl(value, "billing.stripe.com");
}

export type AccountPayload = { account_id: string; billing_status: string; created_at: string };

export function isAccountPayload(value: unknown): value is AccountPayload {
  return record(value) && exactKeys(value, ["account_id", "billing_status", "created_at"]) &&
    isUuidV4(value.account_id) && isBillingStatus(value.billing_status) && isTimestamp(value.created_at);
}

export type SecurityKeyPayload = { key_id: string; status: "active" | "banned"; created_at: string; current: boolean };

export function isSecurityKeyPayload(value: unknown): value is SecurityKeyPayload {
  return record(value) && exactKeys(value, ["key_id", "status", "created_at", "current"]) &&
    isUuidV4(value.key_id) && (value.status === "active" || value.status === "banned") &&
    isTimestamp(value.created_at) && typeof value.current === "boolean";
}
