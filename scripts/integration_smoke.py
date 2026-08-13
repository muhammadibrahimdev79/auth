#!/usr/bin/env python3
"""End-to-end PostgreSQL smoke test using only Python's standard library."""

from __future__ import annotations

import json
import hashlib
import hmac
import re
import secrets
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8080"
SERVICE_SECRET = "integration-service-secret-2026-ABCD-efgh-0123456789"
CLIENT_HEADERS = {"content-type": "application/json", "x-auth-client-ip": "203.0.113.42"}


health_response = urllib.request.urlopen(
    urllib.request.Request(
        BASE + "/healthz", headers={"x-request-id": "attacker-controlled"}
    ),
    timeout=30,
)
assert health_response.status == 200
assert health_response.headers.get("cache-control") == "no-store"
assert health_response.headers.get("pragma") == "no-cache"
assert health_response.headers.get("x-content-type-options") == "nosniff"
assert health_response.headers.get("referrer-policy") == "no-referrer"
request_id = health_response.headers.get("x-request-id")
assert request_id != "attacker-controlled"
assert request_id is not None and re.fullmatch(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
    request_id,
)
health_response.read()

try:
    urllib.request.urlopen(BASE + "/healthz?probe=1", timeout=30)
except urllib.error.HTTPError as error:
    assert error.code == 401, (error.code, error.read())
else:
    raise AssertionError("non-canonical health target bypassed internal authentication")


def signed_headers(
    path: str,
    method: str,
    body: bytes,
    *,
    authorization: str = "",
    client_address: str = CLIENT_HEADERS["x-auth-client-ip"],
    timestamp_value: int | None = None,
    nonce_value: str | None = None,
) -> dict[str, str]:
    timestamp = str(int(time.time()) if timestamp_value is None else timestamp_value)
    nonce = nonce_value or secrets.token_urlsafe(32)
    assert len(nonce) == 43
    content_digest = hashlib.sha256(body).hexdigest()
    authorization_digest = hashlib.sha256(authorization.encode()).hexdigest()
    client_address_digest = hashlib.sha256(client_address.encode()).hexdigest()
    signing_key = hmac.new(
        SERVICE_SECRET.encode(),
        b"AUTH_INTERNAL_REQUEST_SIGNING_KEY/v1",
        hashlib.sha256,
    ).digest()
    canonical = (
        f"AUTH-INTERNAL/v2\n{timestamp}\n{nonce}\n{method}\n{path}\n{content_digest}"
        f"\n{authorization_digest}\n{client_address_digest}"
    ).encode()
    signature = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
    return {
        "x-auth-timestamp": timestamp,
        "x-auth-nonce": nonce,
        "x-auth-content-sha256": content_digest,
        "x-auth-signature": signature,
    }


def request(
    path: str,
    method: str = "GET",
    body=None,
    token: str | None = None,
    client_address: str = CLIENT_HEADERS["x-auth-client-ip"],
):
    headers = {"content-type": "application/json", "x-auth-client-ip": client_address}
    if token:
        headers["authorization"] = f"Bearer {token}"
    encoded = None if body is None else json.dumps(body).encode()
    headers.update(
        signed_headers(
            path,
            method,
            encoded or b"",
            authorization=headers.get("authorization", ""),
            client_address=client_address,
        )
    )
    response = urllib.request.urlopen(
        urllib.request.Request(BASE + path, data=encoded, headers=headers, method=method),
        timeout=30,
    )
    payload = response.read()
    return response.status, json.loads(payload) if payload else None


def expect_status(
    path: str,
    expected: int,
    method="GET",
    body=None,
    token=None,
    client_address: str = CLIENT_HEADERS["x-auth-client-ip"],
):
    try:
        request(path, method, body, token, client_address)
    except urllib.error.HTTPError as error:
        assert error.code == expected, (path, error.code, error.read())
    else:
        raise AssertionError(f"{path} unexpectedly succeeded")


query_path = "/v1/account?expanded=true"
query_headers = dict(CLIENT_HEADERS)
query_headers.update(signed_headers(query_path, "GET", b""))
try:
    urllib.request.urlopen(
        urllib.request.Request(BASE + query_path, headers=query_headers), timeout=30
    )
except urllib.error.HTTPError as error:
    assert error.code == 401, (error.code, error.read())
else:
    raise AssertionError("signed non-canonical query target was accepted")

for path, method, body, content_type in [
    ("/v1/not-implemented", "GET", b"", "application/json"),
    ("/v1/account", "GET", b"", None),
    ("/v1/account", "GET", b"", "text/plain"),
    ("/v1/account", "GET", b"{}", "application/json"),
    ("/v1/accounts", "POST", b"", "application/json"),
]:
    headers = signed_headers(path, method, body)
    headers["x-auth-client-ip"] = CLIENT_HEADERS["x-auth-client-ip"]
    if content_type is not None:
        headers["content-type"] = content_type
    try:
        urllib.request.urlopen(
            urllib.request.Request(
                BASE + path,
                data=body or None,
                headers=headers,
                method=method,
            ),
            timeout=30,
        )
    except urllib.error.HTTPError as error:
        assert error.code == 401, (path, error.code, error.read())
    else:
        raise AssertionError(f"non-canonical signed request shape was accepted: {method} {path}")


status, registration = request(
    "/v1/accounts", "POST", {"security_code": "123456789"}
)
assert status == 201
assert len(registration["id"]) == 99
assert len(registration["security_key"]) == 999
assert len(registration["recovery_key"]) == 77
assert registration["billing_status"] == "unpaid"

# A second account gives CI an authoritative cross-account session-ownership probe.
status, second_registration = request(
    "/v1/accounts", "POST", {"security_code": "314159265"}
)
assert status == 201
assert second_registration["account_id"] != registration["account_id"]
assert second_registration["security_key"] != registration["security_key"]

login = {
    "id": registration["id"],
    "security_code": "123456789",
    "security_key": registration["security_key"],
}
status, session = request("/v1/sessions", "POST", login)
assert status == 200 and re.fullmatch(r"[A-Za-z0-9_-]{96}", session["session_token"])
old_session = session["session_token"]
status, account = request("/v1/account", token=old_session)
assert status == 200 and account["account_id"] == registration["account_id"]

replay_headers = dict(CLIENT_HEADERS)
replay_headers["authorization"] = f"Bearer {old_session}"
replay_headers.update(
    signed_headers(
        "/v1/account",
        "GET",
        b"",
        authorization=replay_headers["authorization"],
    )
)
for expected in (200, 401):
    try:
        replay_response = urllib.request.urlopen(
            urllib.request.Request(BASE + "/v1/account", headers=replay_headers),
            timeout=30,
        )
        assert replay_response.status == expected
        replay_response.read()
    except urllib.error.HTTPError as error:
        assert error.code == expected, (error.code, error.read())

# The service signature independently binds both security-relevant forwarded headers.
unbound_authorization_headers = dict(CLIENT_HEADERS)
unbound_authorization_headers["authorization"] = f"Bearer {old_session}"
unbound_authorization_headers.update(signed_headers("/v1/account", "GET", b""))
try:
    urllib.request.urlopen(
        urllib.request.Request(
            BASE + "/v1/account", headers=unbound_authorization_headers
        ),
        timeout=30,
    )
except urllib.error.HTTPError as error:
    assert error.code == 401, (error.code, error.read())
else:
    raise AssertionError("authorization header was not bound to the service signature")

altered_address_headers = dict(CLIENT_HEADERS)
altered_address_headers["authorization"] = f"Bearer {old_session}"
altered_address_headers.update(
    signed_headers(
        "/v1/account",
        "GET",
        b"",
        authorization=altered_address_headers["authorization"],
    )
)
altered_address_headers["x-auth-client-ip"] = "203.0.113.43"
try:
    urllib.request.urlopen(
        urllib.request.Request(BASE + "/v1/account", headers=altered_address_headers),
        timeout=30,
    )
except urllib.error.HTTPError as error:
    assert error.code == 401, (error.code, error.read())
else:
    raise AssertionError("client address was not bound to the service signature")

# Even a correctly signed authenticated request must carry the source identity used by the
# customer-API abuse ceiling; an empty signed address fails before the session lookup.
missing_address_headers = {
    "content-type": "application/json",
    "authorization": f"Bearer {old_session}",
}
missing_address_headers.update(
    signed_headers(
        "/v1/account",
        "GET",
        b"",
        authorization=missing_address_headers["authorization"],
        client_address="",
    )
)
try:
    urllib.request.urlopen(
        urllib.request.Request(BASE + "/v1/account", headers=missing_address_headers),
        timeout=30,
    )
except urllib.error.HTTPError as error:
    assert error.code == 401, (error.code, error.read())
else:
    raise AssertionError("authenticated customer API request omitted its signed source address")

legacy_headers = dict(CLIENT_HEADERS)
legacy_headers["authorization"] = f"Bearer {old_session}"
legacy_headers["x-auth-internal-secret"] = SERVICE_SECRET
try:
    urllib.request.urlopen(
        urllib.request.Request(BASE + "/v1/account", headers=legacy_headers), timeout=30
    )
except urllib.error.HTTPError as error:
    assert error.code == 401
else:
    raise AssertionError("legacy replayable service-secret header was accepted")

stale_headers = dict(CLIENT_HEADERS)
stale_headers["authorization"] = f"Bearer {old_session}"
stale_headers.update(
    signed_headers(
        "/v1/account",
        "GET",
        b"",
        authorization=stale_headers["authorization"],
        timestamp_value=int(time.time()) - 120,
    )
)
try:
    urllib.request.urlopen(
        urllib.request.Request(BASE + "/v1/account", headers=stale_headers), timeout=30
    )
except urllib.error.HTTPError as error:
    assert error.code == 401
else:
    raise AssertionError("stale internal request signature was accepted")

expect_status(
    "/v1/sessions",
    401,
    "POST",
    {**login, "security_key": "X" * 999},
)
expect_status(
    "/v1/sessions",
    422,
    "POST",
    {**login, "recovery_key": registration["recovery_key"]},
)

status, checkout_reservation = request(
    "/v1/billing/checkout", "POST", token=old_session
)
assert status == 200 and checkout_reservation["action"] == "create"
checkout_generation = checkout_reservation["checkout_generation"]
assert checkout_reservation["account_id"] == registration["account_id"]
status, concurrent_checkout = request(
    "/v1/billing/checkout", "POST", token=old_session
)
assert concurrent_checkout["action"] == "pending"
assert concurrent_checkout["checkout_generation"] == checkout_generation
status, _ = request(
    "/v1/billing/checkout",
    "PUT",
    {
        "checkout_generation": checkout_generation,
        "stripe_checkout_session_id": "cs_test_integration",
    },
    old_session,
)
assert status == 204
status, resumable_checkout = request(
    "/v1/billing/checkout", "POST", token=old_session
)
assert resumable_checkout["action"] == "checkout"
assert resumable_checkout["stripe_checkout_session_id"] == "cs_test_integration"

billing = {
    "account_id": registration["account_id"],
    "billing_status": "active",
    "stripe_customer_id": "cus_integration",
    "stripe_subscription_id": "sub_integration",
    "checkout_generation": checkout_generation,
    "stripe_event_id": "evt_integration_1",
    "stripe_event_created_at": 1_800_000_000,
}
status, _ = request("/v1/internal/billing", "PUT", billing)
assert status == 204
status, active_account = request("/v1/account", token=old_session)
assert active_account["billing_status"] == "active"
status, active_billing = request("/v1/billing/checkout", "POST", token=old_session)
assert active_billing["action"] == "portal"
assert active_billing["stripe_customer_id"] == "cus_integration"

# A terminal event clears the current subscription. A late event carrying the old checkout
# generation can no longer re-bind it, while a fresh checkout keeps the same Stripe Customer.
status, _ = request(
    "/v1/internal/billing",
    "PUT",
    {
        **billing,
        "billing_status": "canceled",
        "stripe_event_id": "evt_integration_2",
        "stripe_event_created_at": 1_800_000_001,
    },
)
assert status == 204
status, _ = request(
    "/v1/internal/billing",
    "PUT",
    {
        **billing,
        "stripe_event_id": "evt_integration_3",
        "stripe_event_created_at": 1_800_000_002,
    },
)
assert status == 204
status, canceled_account = request("/v1/account", token=old_session)
assert canceled_account["billing_status"] == "canceled"
status, replacement_checkout = request(
    "/v1/billing/checkout", "POST", token=old_session
)
assert replacement_checkout["action"] == "create"
assert replacement_checkout["stripe_customer_id"] == "cus_integration"
assert replacement_checkout["checkout_generation"] != checkout_generation

expect_status(
    "/v1/recovery",
    400,
    "POST",
    {
        "id": registration["id"],
        "recovery_key": registration["recovery_key"],
        "new_security_code": "123456789",
    },
)

status, recovered = request(
    "/v1/recovery",
    "POST",
    {
        "id": registration["id"],
        "recovery_key": registration["recovery_key"],
        "new_security_code": "987654321",
    },
)
assert status == 200
assert len(recovered["security_key"]) == 999
assert len(recovered["recovery_key"]) == 77
expect_status("/v1/account", 401, token=old_session)

status, rotated_session = request(
    "/v1/sessions",
    "POST",
    {
        "id": registration["id"],
        "security_code": "987654321",
        "security_key": recovered["security_key"],
    },
)
assert status == 200
rotated_token = rotated_session["session_token"]

status, keys = request("/v1/security-keys", token=rotated_token)
assert status == 200 and len(keys) == 2 and sum(key["current"] for key in keys) == 1
status, created_key = request("/v1/security-keys", "POST", token=rotated_token)
assert status == 201 and len(created_key["security_key"]) == 999
status, _ = request(
    f"/v1/security-keys/{created_key['key_id']}", "DELETE", token=rotated_token
)
assert status == 204
for _ in range(9):
    status, bounded_key = request("/v1/security-keys", "POST", token=rotated_token)
    assert status == 201 and len(bounded_key["security_key"]) == 999
expect_status("/v1/security-keys", 400, "POST", token=rotated_token)
status, bounded_keys = request("/v1/security-keys", token=rotated_token)
assert status == 200 and sum(key["status"] == "active" for key in bounded_keys) == 10

expect_status("/v1/sessions", 401, "POST", login)
status, _ = request(
    "/v1/security-code",
    "PUT",
    {"new_security_code": "111222333"},
    token=rotated_token,
)
assert status == 204
expect_status("/v1/account", 401, token=rotated_token)

status, final_session = request(
    "/v1/sessions",
    "POST",
    {
        "id": registration["id"],
        "security_code": "111222333",
        "security_key": recovered["security_key"],
    },
)
assert status == 200
status, _ = request("/v1/sessions/current", "DELETE", token=final_session["session_token"])
assert status == 204
status, _ = request("/v1/sessions/current", "DELETE", token=final_session["session_token"])
assert status == 204
expect_status("/v1/account", 401, token=final_session["session_token"])

# The signed-source ceiling executes in middleware before nonce insertion and session lookup.
# Use an isolated documentation address so this probe cannot consume the functional test budget.
abuse_source = "198.51.100.77"
random_session_shape = "A" * 96
for _ in range(600):
    expect_status(
        "/v1/account",
        401,
        token=random_session_shape,
        client_address=abuse_source,
    )
expect_status(
    "/v1/account",
    429,
    token=random_session_shape,
    client_address=abuse_source,
)

print("PostgreSQL integration journey passed")
