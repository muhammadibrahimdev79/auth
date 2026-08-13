"use client";

import Link from "next/link";
import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";

type Mode = "login" | "register" | "recover";
type Credentials = { id: string; security_key: string; recovery_key: string; recovered: boolean };

function CopyValue({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);
  return <div className="credentialResult"><label>{label}</label><div className="credentialValue">{value}<button className="copyButton" type="button" onClick={async () => { await navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1200); }}>{copied ? "COPIED" : "COPY"}</button></div></div>;
}

export default function AccessClient({ initialMode }: { initialMode: Mode }) {
  const router = useRouter();
  const [mode, setMode] = useState<Mode>(initialMode);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [credentials, setCredentials] = useState<Credentials | null>(null);
  useEffect(() => {
    const clearOneTimeCredentials = () => setCredentials(null);
    window.addEventListener("pagehide", clearOneTimeCredentials);
    window.addEventListener("pageshow", clearOneTimeCredentials);
    return () => {
      window.removeEventListener("pagehide", clearOneTimeCredentials);
      window.removeEventListener("pageshow", clearOneTimeCredentials);
    };
  }, []);
  function switchMode(next: Mode) { setMode(next); setError(""); setCredentials(null); router.replace(`/access?mode=${next}`, { scroll: false }); }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setLoading(true); setError("");
    const data = new FormData(event.currentTarget);
    if (mode !== "login") {
      const code = String(data.get(mode === "register" ? "security_code" : "new_security_code") ?? "");
      const confirmation = String(data.get("confirm_security_code") ?? "");
      if (code !== confirmation) {
        setError("The Security Code confirmation does not match.");
        setLoading(false);
        return;
      }
    }
    const endpoint = mode === "login" ? "/api/login" : mode === "register" ? "/api/register" : "/api/recover";
    const payload = mode === "register"
      ? { security_code: data.get("security_code") }
      : mode === "login"
        ? { id: data.get("id"), security_code: data.get("security_code"), security_key: data.get("security_key") }
        : { id: data.get("id"), recovery_key: data.get("recovery_key"), new_security_code: data.get("new_security_code") };
    try {
      const response = await fetch(endpoint, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error ?? "The request could not be completed.");
      if (mode === "login") router.push("/dashboard");
      else if (mode === "register") setCredentials({ id: result.id, security_key: result.security_key, recovery_key: result.recovery_key, recovered: false });
      else setCredentials({ id: String(data.get("id") ?? ""), security_key: result.security_key, recovery_key: result.recovery_key, recovered: true });
    } catch (cause) { setError(cause instanceof Error ? cause.message : "The request could not be completed."); }
    finally { setLoading(false); }
  }

  function downloadCredential(kind: "login" | "recovery") {
    if (!credentials) return;
    const lines = kind === "login"
      ? ["AUTH LOGIN CREDENTIALS", "", credentials.id && `ID:\n${credentials.id}\n`, `Security Key:\n${credentials.security_key}\n`, "Your nine-digit Security Code is not included. Keep it separately."].filter(Boolean)
      : ["AUTH RECOVERY KEY", "", credentials.id && `AUTH ID:\n${credentials.id}\n`, `Recovery Key:\n${credentials.recovery_key}\n`, "Keep this file offline and separate from your login credentials."];
    const link = document.createElement("a"); link.href = URL.createObjectURL(new Blob([lines.join("\n")], { type: "text/plain" })); link.download = kind === "login" ? "auth-login-credentials.txt" : "auth-recovery-key.txt"; link.click(); URL.revokeObjectURL(link.href);
  }

  return <main className="accessPage">
    <aside className="accessAside"><Link className="brand" href="/"><span>A</span>AUTH</Link><div className="asideCopy"><p className="kicker">Private by construction</p><h1>Four secrets.<br /><em>One system.</em></h1><p>AUTH does not ask who you are elsewhere. Access is proven only with the credentials issued here.</p></div><p className="asideNote">NO EMAIL · NO PASSWORD · NO SOCIAL LOGIN<br />ARGON2ID · HMAC · REVOCABLE SESSIONS</p></aside>
    <section className="accessMain"><div className="authPanel">
      <div className="tabs" role="tablist" aria-label="Account access mode">{(["login", "register", "recover"] as Mode[]).map(item => <button key={item} type="button" role="tab" aria-selected={mode === item} className={`tab ${mode === item ? "tabActive" : ""}`} onClick={() => switchMode(item)}>{item === "login" ? "Sign in" : item === "register" ? "Create" : "Recover"}</button>)}</div>
      {credentials ? <div className="resultPanel"><h2>{credentials.recovered ? "Credentials rotated" : "Your AUTH is ready"}</h2><p>This is the only time these plaintext credentials will be displayed. Save them before leaving this screen.</p><div className="warning"><strong>Do not store the Recovery Key with your login credentials.</strong> Keep a separate offline copy.</div><CopyValue label="ID · 99 characters" value={credentials.id} /><CopyValue label="Security Key · 999 characters" value={credentials.security_key} /><CopyValue label="Recovery Key · 77 characters" value={credentials.recovery_key} /><div className="resultActions"><button className="button buttonGhost" type="button" onClick={() => downloadCredential("login")}>Download login</button><button className="button buttonGhost" type="button" onClick={() => downloadCredential("recovery")}>Download recovery</button><button className="button buttonPrimary" type="button" onClick={() => switchMode("login")}>Continue</button></div></div>
      : <form onSubmit={submit}>
        <div className="formHead"><h2>{mode === "login" ? "Welcome back." : mode === "register" ? "Create your AUTH." : "Recover access."}</h2><p>{mode === "login" ? "Enter all three login credentials." : mode === "register" ? "Choose one nine-digit code. We generate everything else." : "Your Recovery Key rotates every account credential."}</p></div>
        {error && <p className="formError" role="alert">{error}</p>}
        {mode !== "register" && <label className="field"><span className="fieldLabel">ID <span className="fieldHint">99 CHARACTERS</span></span><textarea className="input" name="id" required minLength={99} maxLength={99} autoComplete="off" autoCapitalize="none" spellCheck={false} /></label>}
        {mode === "login" && <label className="field"><span className="fieldLabel">Security Code <span className="fieldHint">9 DIGITS</span></span><input className="input" name="security_code" type="password" required inputMode="numeric" pattern="[0-9]{9}" minLength={9} maxLength={9} autoComplete="off" /></label>}
        {mode === "login" && <label className="field"><span className="fieldLabel">Security Key <span className="fieldHint">999 CHARACTERS</span></span><textarea className="input" name="security_key" required minLength={999} maxLength={999} autoComplete="off" autoCapitalize="none" spellCheck={false} /></label>}
        {mode === "register" && <><label className="field"><span className="fieldLabel">Choose Security Code <span className="fieldHint">EXACTLY 9 DIGITS</span></span><input className="input" name="security_code" type="password" required inputMode="numeric" pattern="[0-9]{9}" minLength={9} maxLength={9} autoComplete="off" /></label><label className="field"><span className="fieldLabel">Confirm Security Code</span><input className="input" name="confirm_security_code" type="password" required inputMode="numeric" pattern="[0-9]{9}" minLength={9} maxLength={9} autoComplete="off" /></label></>}
        {mode === "recover" && <><label className="field"><span className="fieldLabel">Recovery Key <span className="fieldHint">77 CHARACTERS</span></span><textarea className="input" name="recovery_key" required minLength={77} maxLength={77} autoComplete="off" autoCapitalize="none" spellCheck={false} /></label><label className="field"><span className="fieldLabel">New Security Code <span className="fieldHint">EXACTLY 9 DIGITS</span></span><input className="input" name="new_security_code" type="password" required inputMode="numeric" pattern="[0-9]{9}" minLength={9} maxLength={9} autoComplete="off" /></label><label className="field"><span className="fieldLabel">Confirm Security Code</span><input className="input" name="confirm_security_code" type="password" required inputMode="numeric" pattern="[0-9]{9}" minLength={9} maxLength={9} autoComplete="off" /></label></>}
        <button className="button buttonPrimary buttonFull" disabled={loading}>{loading ? "Securing request…" : mode === "login" ? "Verify and sign in" : mode === "register" ? "Generate credentials" : "Rotate credentials"}</button>
        <p className="formFoot">Credentials are sent over an encrypted connection to the AUTH security core. Plaintext is never written to the database.</p>
      </form>}
    </div></section>
  </main>;
}
