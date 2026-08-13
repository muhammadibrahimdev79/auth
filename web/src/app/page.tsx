import Link from "next/link";

const features = [
  ["Four credentials. Clear roles.", "Your ID identifies the account. Your Security Code and Security Key prove access. Your Recovery Key is held offline for recovery only."],
  ["Plaintext never stored.", "Credentials are transformed with memory-hard Argon2id and domain-separated keyed fingerprints before reaching persistent storage."],
  ["Every sensitive event chained.", "Registrations, failed access, successful sessions, and recovery rotations enter a tamper-evident audit chain."],
];

export default function Home() {
  return (
    <main>
      <nav className="nav shell" aria-label="Primary navigation">
        <Link className="brand" href="/" aria-label="AUTH home"><span>A</span>AUTH</Link>
        <div className="navLinks">
          <a href="#security">Security</a>
          <a href="#how">How it works</a>
          <Link className="button buttonSmall buttonGhost" href="/access">Access AUTH</Link>
        </div>
      </nav>

      <section className="hero shell">
        <div className="eyebrow"><span className="liveDot" /> Private authentication infrastructure</div>
        <h1>Identity without the<br /><em>usual identity.</em></h1>
        <p className="heroCopy">No email. No password. No social profile. AUTH gives every account a private, cryptographically protected access set.</p>
        <div className="heroActions">
          <Link className="button buttonPrimary" href="/access?mode=register">Create your AUTH</Link>
          <Link className="textLink" href="/access?mode=login">I already have credentials <span>→</span></Link>
        </div>
        <div className="credentialMap" aria-label="AUTH credential model">
          <div><small>01 / IDENTIFY</small><strong>ID</strong><p>99 characters</p></div>
          <div><small>02 / CONFIRM</small><strong>Security Code</strong><p>9 digits</p></div>
          <div><small>03 / PROVE</small><strong>Security Key</strong><p>999 characters</p></div>
          <div><small>04 / RECOVER</small><strong>Recovery Key</strong><p>77 characters · offline</p></div>
        </div>
      </section>

      <section className="trustBand" id="security">
        <div className="shell trustGrid">
          <div><span>ARGON2id</span><p>Memory-hard credential protection</p></div>
          <div><span>15 MIN</span><p>Short-lived revocable sessions</p></div>
          <div><span>0</span><p>Alternate login identifiers</p></div>
          <div><span>HMAC</span><p>Tamper-evident audit chain</p></div>
        </div>
      </section>

      <section className="section shell" id="how">
        <div className="sectionHead">
          <div><p className="kicker">A deliberately narrow system</p><h2>Less identity surface.<br />More control.</h2></div>
          <p>AUTH does one thing: verifies possession of the exact credentials issued to an account. Billing attaches to an opaque account record and never becomes another way to sign in.</p>
        </div>
        <div className="featureGrid">
          {features.map(([title, body], index) => (
            <article key={title} className="featureCard">
              <span>0{index + 1}</span><h3>{title}</h3><p>{body}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="cta shell">
        <div><p className="kicker">Ready when you are</p><h2>Your credentials.<br />Your access.</h2></div>
        <Link className="button buttonLight" href="/access?mode=register">Create an account</Link>
      </section>

      <footer className="footer shell"><Link className="brand brandFooter" href="/"><span>A</span>AUTH</Link><p>Private authentication infrastructure.</p><p>© 2026 AUTH</p></footer>
    </main>
  );
}
