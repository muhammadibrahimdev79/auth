"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { FormEvent, useEffect, useState } from "react";

type Account = { account_id: string; billing_status: string; created_at: string };
type SecurityKey = { key_id: string; status: string; created_at: string; current: boolean };

export default function DashboardPage() {
  const router = useRouter();
  const [account, setAccount] = useState<Account | null>(null);
  const [keys, setKeys] = useState<SecurityKey[]>([]);
  const [billing, setBilling] = useState(false);
  const [billingError, setBillingError] = useState("");
  const [credentialError, setCredentialError] = useState("");
  const [newKey, setNewKey] = useState("");
  const [working, setWorking] = useState(false);
  const [endingSession, setEndingSession] = useState(false);
  const [sessionError, setSessionError] = useState("");

  useEffect(() => {
    let active = true;
    void Promise.all([
      fetch("/api/account"),
      fetch("/api/security-keys"),
    ]).then(async ([accountResponse, keysResponse]) => {
      if (!accountResponse.ok || !keysResponse.ok) {
        router.replace("/access?mode=login");
        return;
      }
      const [accountResult, keysResult] = await Promise.all([accountResponse.json(), keysResponse.json()]);
      if (active) { setAccount(accountResult); setKeys(keysResult); }
    });
    return () => { active = false; };
  }, [router]);

  async function refreshKeys() {
    const response = await fetch("/api/security-keys");
    if (response.ok) setKeys(await response.json());
  }

  async function logout() {
    setEndingSession(true); setSessionError("");
    try {
      const response = await fetch("/api/logout", { method: "POST" });
      if (response.ok) router.replace("/");
      else {
        const result = await response.json();
        setSessionError(result.error ?? "The session could not be securely ended. Please retry.");
      }
    } catch {
      setSessionError("The session could not be securely ended. Please retry.");
    } finally {
      setEndingSession(false);
    }
  }

  async function billingAction() {
    setBilling(true);
    setBillingError("");
    const active = account?.billing_status === "active" || account?.billing_status === "trialing";
    try {
      const response = await fetch(active ? "/api/billing/portal" : "/api/billing/checkout", { method: "POST" });
      const result = await response.json();
      if (result.url) window.location.href = result.url;
      else setBillingError(result.error ?? "Billing could not be opened.");
    } catch { setBillingError("Billing could not be opened."); }
    finally { setBilling(false); }
  }

  async function createKey() {
    setWorking(true); setCredentialError(""); setNewKey("");
    const response = await fetch("/api/security-keys", { method: "POST" });
    const result = await response.json();
    if (response.ok) { setNewKey(result.security_key); await refreshKeys(); }
    else setCredentialError(result.error ?? "A Security Key could not be created.");
    setWorking(false);
  }

  async function banKey(keyId: string) {
    if (!window.confirm("Permanently ban this Security Key? It cannot be reactivated.")) return;
    setWorking(true); setCredentialError("");
    const response = await fetch(`/api/security-keys/${keyId}`, { method: "DELETE" });
    if (response.ok) await refreshKeys();
    else { const result = await response.json(); setCredentialError(result.error ?? "The Security Key could not be banned."); }
    setWorking(false);
  }

  async function changeCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setWorking(true); setCredentialError("");
    const data = new FormData(event.currentTarget);
    const first = String(data.get("new_security_code") ?? "");
    const confirmation = String(data.get("confirm_security_code") ?? "");
    if (first !== confirmation) { setCredentialError("The Security Code confirmation does not match."); setWorking(false); return; }
    const response = await fetch("/api/security-code", { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify({ new_security_code: first }) });
    if (response.ok) router.replace("/access?mode=login&changed=1");
    else { const result = await response.json(); setCredentialError(result.error ?? "The Security Code could not be changed."); setWorking(false); }
  }

  if (!account) return <main className="dashboard"><div className="shell dashMain"><p>Verifying your session...</p></div></main>;
  const activeBilling = account.billing_status === "active" || account.billing_status === "trialing";

  return <main className="dashboard">
    <nav className="dashNav"><div className="shell dashNavInner"><Link className="brand" href="/"><span>A</span>AUTH</Link><button disabled={endingSession} onClick={logout}>{endingSession ? "Ending session..." : "End session"}</button></div></nav>
    <div className="shell dashMain">
      <header className="dashWelcome"><div><p className="kicker">Authenticated account</p><h1>Your AUTH</h1></div><span className="statusPill">{account.billing_status}</span></header>
      {sessionError && <p className="formError" role="alert">{sessionError}</p>}
      <div className="dashGrid">
        <section className="dashCard"><h2>Account identity</h2><p>This internal identifier is used for billing and service records. It is not a login credential and cannot replace your AUTH ID.</p><div className="accountId">{account.account_id}</div><p>Created {new Date(account.created_at).toLocaleDateString()}</p></section>
        <section className="dashCard billingCard"><h2>AUTH membership</h2><p>{activeBilling ? "Your membership is active. Access remains tied only to your AUTH credentials." : "Activate the monthly membership through our secure Stripe checkout."}</p>{billingError && <p className="billingError" role="alert">{billingError}</p>}<button className="button buttonLight buttonFull" disabled={billing} onClick={billingAction}>{billing ? "Opening billing..." : activeBilling ? "Manage membership" : "Activate membership"}</button></section>

        <section className="dashCard dashCardWide">
          <div className="cardTitleRow"><div><h2>Security Keys</h2><p>Create separate keys for trusted devices. The Key used for this session is protected from self-revocation.</p></div><button className="button buttonGhost" disabled={working} onClick={createKey}>Create new key</button></div>
          {credentialError && <p className="formError" role="alert">{credentialError}</p>}
          {newKey && <div className="newKeyPanel"><strong>New Security Key — displayed once</strong><div className="credentialValue">{newKey}<button className="copyButton" onClick={() => navigator.clipboard.writeText(newKey)}>COPY</button></div><p>Save it before leaving this page.</p></div>}
          <div className="keyList">{keys.map((key, index) => <div className="keyRow" key={key.key_id}><div><strong>Security Key {index + 1}</strong><span>{key.status} · created {new Date(key.created_at).toLocaleDateString()}{key.current ? " · current session" : ""}</span></div>{key.status === "active" && !key.current && <button disabled={working} onClick={() => banKey(key.key_id)}>Ban key</button>}</div>)}</div>
        </section>

        <section className="dashCard"><h2>Change Security Code</h2><p>Changing the nine-digit Code revokes every session. Sign in again with the new Code and an active Security Key.</p><form onSubmit={changeCode}><label className="field"><span className="fieldLabel">New Security Code</span><input className="input" name="new_security_code" type="password" inputMode="numeric" pattern="[0-9]{9}" minLength={9} maxLength={9} required /></label><label className="field"><span className="fieldLabel">Confirm Security Code</span><input className="input" name="confirm_security_code" type="password" inputMode="numeric" pattern="[0-9]{9}" minLength={9} maxLength={9} required /></label><button className="button buttonPrimary buttonFull" disabled={working}>Change Code and end sessions</button></form></section>
        <section className="dashCard"><h2>Recovery boundary</h2><p>Your Recovery Key is never accepted for normal access. A valid recovery rotates the Security Code, all Security Keys, and the Recovery Key, then revokes every session.</p><Link className="textLink" href="/access?mode=recover">Open account recovery →</Link></section>
      </div>
    </div>
  </main>;
}
