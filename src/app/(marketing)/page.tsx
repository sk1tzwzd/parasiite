import Link from "next/link";
import {
  ArrowRight,
  BookOpen,
  Bot,
  CheckCircle2,
  Cpu,
  Crosshair,
  Database,
  FileText,
  Fingerprint,
  Star,
  Globe,
  Hash,
  KeyRound,
  Layers,
  Lock,
  ScanSearch,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Target,
  Terminal,
  Wallet,
  Zap,
} from "lucide-react";
import { MarketingNav } from "@/components/MarketingNav";
import { JsonLd } from "@/components/JsonLd";
import { AI_NAME, SITE_URL } from "@/lib/site";

const INSTALL = "curl -fsSL https://github.com/sk1tzwzd/parasiite/releases/latest/download/install.sh | sudo bash";
const GITHUB = "https://github.com/sk1tzwzd/parasiite";

const CAPABILITIES = [
  {
    icon: Globe,
    title: "Attack-surface discovery",
    body: "Web apps, stores, APIs, admin panels and exposed services. Every candidate is verified live before it is scanned — no blind internet spraying.",
  },
  {
    icon: ShieldAlert,
    title: "Eight scanner types",
    body: "Code, Website, Dependencies, Passwords, Network, Secrets, AI infrastructure and Cloud storage. SQL injection, XSS, LFI, SSRF, TLS, header and CVE checks with source evidence.",
  },
  {
    icon: Crosshair,
    title: "Proof-of-exploit campaigns",
    body: "Certified connectors execute an approved plan: one command, one row, one file. A typed access proof records what was proven — not just a DONE status.",
  },
  {
    icon: Database,
    title: "Database exposure & dumps",
    body: "Exposed MongoDB, Redis, Elasticsearch, PostgreSQL and MySQL. Bounded, SELECT-only dumps with schema, manifest and credential collection.",
  },
  {
    icon: KeyRound,
    title: "Secrets and .git recovery",
    body: "API keys, private keys and connection strings from published files, source maps, pastes, onion-index listings and packed .git objects.",
  },
  {
    icon: Wallet,
    title: "Loot vault and credentials",
    body: "One encrypted, deduplicated inventory for logins, API keys, wallets and SSH keys — with provenance, read-only validation and signed bundle exports.",
  },
  {
    icon: Hash,
    title: "Hash cracking and wallets",
    body: "Bundled hashcat sidecar for phpass, bcrypt, MySQL, md5crypt, sha-crypt, Django, Drupal and JWT secrets. BIP39, xprv and private-key derivation with read-only balances.",
  },
  {
    icon: Cpu,
    title: "AI and GPU infrastructure",
    body: "Ray, Jupyter, Docker, Ollama and RunPod takeovers, plus prompt-injection probing of exposed LLM endpoints.",
  },
  {
    icon: FileText,
    title: "Reports, digests and auto-hunts",
    body: "Shared and Markdown assessments that separate evidence-backed findings from hardening notes. Daily digests to email, Slack or Telegram. Scheduled hunts that know when to stop.",
  },
];

const WHY = [
  {
    icon: ShieldCheck,
    title: "Proof, not guesses",
    body: "A connector that cannot prove its declared operation fails instead of escalating quietly. Attempts never inflate severity; only data access, code execution or persistence crosses the boundary.",
  },
  {
    icon: Lock,
    title: "Bounded by design",
    body: "Every campaign carries an operation budget, response-byte cap, wall clock, lease and expiry. Cancellation is cooperative and nothing is replayed blindly after a restart.",
  },
  {
    icon: Server,
    title: "Self-hosted and yours",
    body: "One Docker Compose stack on your own server. SQLite and dumps stay on your disk, your domain gets automatic TLS, and nothing is metered per seat.",
  },
  {
    icon: Layers,
    title: "One place for the whole job",
    body: "Discovery, scanning, exploitation, loot, cracking, wallets, reporting and re-scans in a single console — no tab-hopping between five tools and a spreadsheet.",
  },
];

const CONNECTOR_NAMES = [
  "SQLI_RCE", "SQLI_DATA", "WORDPRESS_ADMIN", "MYSQL_READ", "POSTGRES_READ", "MONGO_READ", "REDIS_READ", "ELASTIC_READ",
  "LFI_READ", "RAY_EXEC", "JUPYTER_EXEC", "DOCKER_EXEC", "OLLAMA_HOST", "SSH_EXEC", "PANEL_ADMIN", "G4F_EXEC",
  "MCP_PY_EXEC", "ROLLER_OGNL_RCE", "WEBMIN_PAM_RCE", "DAPTIN_OLRIC_CACHE", "NEMESIIS_RCE", "REACT2SHELL_RCE",
  "WSUS_RCE", "GRAV_SSTI", "WPMCP",
];

const MODULE_NAMES = [
  "SQLI", "XSS", "SHELLSHOCK", "LOG4SHELL", "HEARTBLEED", "ETERNALBLUE", "LFI", "SSTI", "XXE", "SSRF", "CRLF", "OPENREDIRECT",
  "HOSTHEADER", "SMUGGLE", "JWTFORGE", "SUBDOMTAKEOVER", "WSUS", "REACT2SHELL", "NEMESIIS", "ROLLER", "WEBMIN", "GRAV", "WPMCP",
  "RUNPOD", "LLM", "G4F", "MCPPY", "OLLAMA", "JUPYTER", "DOCKER", "RAY", "DBTAKEOVER", "ADMINPANEL", "DAPTIN", "LEAKEDSECRETS",
];

const STEPS = [
  { icon: Terminal, title: "Install", body: "One command on a fresh Linux box. Docker, secrets, TLS and the admin account are handled for you." },
  { icon: Target, title: "Point at a scope", body: "A domain, host, code, manifest, password list or share link. Only what you own or have written permission to test." },
  { icon: ScanSearch, title: "Scan and prove", body: "Scanners gather evidence. Approved campaigns run bounded exploits and return typed access proof for every boundary crossed." },
  { icon: Sparkles, title: "Harvest and report", body: "Credentials are sealed, deduplicated and ranked. Dumps are zipped. Reports and digests are ready to share." },
];

const FAQ = [
  {
    q: "Is PARASIITE free?",
    a: "Yes. It is a standalone self-hosted tool: install it from GitHub on your own server and use every scanner, connector and exploit module.",
  },
  {
    q: "What do I need to run it?",
    a: "A Linux server with Docker (the installer adds it if missing) and about 4 GB of RAM. A domain is optional — give one and Caddy issues the HTTPS certificate automatically.",
  },
  {
    q: "Do I need an AI key?",
    a: "No. Scanning, exploits, proof, loot, cracking and reports all work without one. An Anthropic, DeepSeek or Kimi key switches on AI triage, reporting and hunt planning.",
  },
  {
    q: "What does it actually exploit?",
    a: "25 certified connectors and 34 exploit modules — SQL injection to host command execution, WordPress admin, MySQL/PostgreSQL/Mongo/Redis/Elasticsearch reads, Ray, Jupyter, Docker, Ollama, SSH, Webmin, Apache Roller, React2Shell, WSUS and more. The full list lives in the docs.",
  },
  {
    q: "Is my data kept on my server?",
    a: "Yes. The database, dumps and the encrypted vault live in a Docker volume on your host. Nothing is sent anywhere unless you enable an optional integration such as an AI key, email or Slack.",
  },
  {
    q: "Does it only scan?",
    a: "No. It hunts and exploits: dork presets, a passive asset index, .git recovery, exposed backup grabs, credential validation, hash cracking, wallet derivation, follow-up commands on proven hosts and opt-in persistence.",
  },
];

export default function HomePage() {
  const faqLd = {
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: FAQ.map((f) => ({
      "@type": "Question",
      name: f.q,
      acceptedAnswer: { "@type": "Answer", text: f.a },
    })),
  };
  const appLd = {
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: "PARASIITE",
    applicationCategory: "SecurityApplication",
    operatingSystem: "Linux (Docker)",
    url: SITE_URL,
    description:
      "Self-hosted offensive security console: scan, prove exploits with typed access proof, harvest loot, crack hashes and track wallets.",
    offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
  };

  return (
    <div className="min-h-screen">
      <JsonLd data={faqLd} />
      <JsonLd data={appLd} />
      <MarketingNav />

      {/* Hero */}
      <section className="px-5 pb-16 pt-16 md:pb-24 md:pt-24">
        <div className="mx-auto grid max-w-6xl gap-12 lg:grid-cols-[1.15fr_1fr] lg:items-center">
          <div>
            <span className="badge badge-accent mb-6">
              <Zap size={12} /> Self-hosted · Free · One command
            </span>
            <h1 className="max-w-3xl text-4xl font-semibold leading-tight tracking-tight md:text-6xl">
              Find what&apos;s exposed.
              <br />
              <span className="text-[var(--muted)]">Prove it&apos;s exploitable.</span>
            </h1>
            <p className="mt-6 max-w-2xl text-base leading-relaxed text-[var(--foreground-2)] md:text-lg">
              PARASIITE is a self-hosted offensive security console. It maps the attack surface, scans it, proves exploits with typed
              access proof, then harvests and normalises everything it finds — from one server you control.
            </p>

            <div className="mt-8 overflow-x-auto rounded-xl border bg-[var(--surface-2)] p-1">
              <code className="block whitespace-nowrap px-3 py-2.5 font-mono text-xs text-[var(--foreground)] md:text-sm">
                <span className="mr-2 select-none text-[var(--accent)]">$</span>
                {INSTALL}
              </code>
            </div>

            <div className="mt-6 flex flex-wrap items-center gap-3">
              <Link href="/docs" className="btn-primary px-6 py-3">
                Read the docs <ArrowRight size={16} />
              </Link>
              <a href={GITHUB} target="_blank" rel="noopener" className="btn-secondary px-6 py-3">
                <Star size={16} /> GitHub
              </a>
              <Link href="/login" className="btn-ghost px-4 py-3">
                Sign in
              </Link>
            </div>

            <div className="mt-8 flex flex-wrap gap-x-6 gap-y-2 text-sm text-[var(--muted)]">
              <span className="flex items-center gap-2"><CheckCircle2 size={14} className="text-[var(--accent)]" /> 25 certified connectors</span>
              <span className="flex items-center gap-2"><CheckCircle2 size={14} className="text-[var(--accent)]" /> 34 exploit modules</span>
              <span className="flex items-center gap-2"><CheckCircle2 size={14} className="text-[var(--accent)]" /> 8 scan types</span>
              <span className="flex items-center gap-2"><CheckCircle2 size={14} className="text-[var(--accent)]" /> Encrypted loot vault</span>
            </div>
          </div>

          {/* Terminal mock */}
          <div className="card overflow-hidden p-0 font-mono text-[11.5px] leading-relaxed md:text-xs">
            <div className="flex items-center gap-1.5 border-b bg-[var(--surface-2)] px-4 py-2.5">
              <span className="h-2.5 w-2.5 rounded-full bg-[#ff5f57]" />
              <span className="h-2.5 w-2.5 rounded-full bg-[#febc2e]" />
              <span className="h-2.5 w-2.5 rounded-full bg-[#28c840]" />
              <span className="ml-2 text-[var(--muted)]">parasiite — campaign</span>
            </div>
            <pre className="overflow-x-auto p-4 text-[var(--foreground-2)]">
{`$ sudo bash install.sh
`}<span className="text-[var(--accent)]">{`==> PARASIITE is starting`}</span>{`
  Console : https://hack.example.com
  Admin   : admin@parasiite.local

`}<span className="text-[var(--muted)]">{`# Hacking → Exploit runs`}</span>{`
PREPARE  SQLI_RCE   shop.example.com/product?id=1
APPROVE  plan 7f3a…  budget 1 op · 32 KB capture
RUN      re-check admin, scope, plan hash
PROOF    `}<span className="text-[var(--accent)]">{`HOST_EXECUTION ✓`}</span>{`
         fresh nonce returned with identity output
LOOT     3 credentials sealed · dump 112 KB
`}<span className="text-[var(--muted)]">{`REPORT   checksums.sha256 signed ✓`}</span>
            </pre>
          </div>
        </div>
      </section>

      {/* Screens */}
      <section id="screens" className="px-5 pb-20">
        <div className="mx-auto max-w-6xl">
          <p className="eyebrow">Inside the console</p>
          <h2 className="mt-1 text-2xl font-semibold tracking-tight md:text-3xl">Every screen, real data</h2>
          <p className="mt-3 max-w-2xl text-sm text-[var(--muted)]">
            Dashboard, scan evidence, the exploit reference and the encrypted credential inventory — exactly what you get after the
            installer finishes.
          </p>
          <div className="mt-8 grid gap-4 md:grid-cols-2">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src="/shots/dashboard.png" alt="PARASIITE dashboard" loading="lazy" className="rounded-xl border" />
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src="/shots/scan-detail.png" alt="Scan detail with evidence-backed findings" loading="lazy" className="rounded-xl border" />
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src="/shots/exploits.png" alt="Exploits and connectors reference" loading="lazy" className="rounded-xl border" />
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src="/shots/credentials.png" alt="Encrypted credential inventory" loading="lazy" className="rounded-xl border" />
          </div>
        </div>
      </section>

      {/* Why */}
      <section id="why" className="px-5 pb-20">
        <div className="mx-auto max-w-6xl">
          <p className="eyebrow">Why PARASIITE</p>
          <h2 className="mt-1 max-w-3xl text-2xl font-semibold tracking-tight md:text-3xl">
            Most breaches start with something the owner already exposed.
          </h2>
          <p className="mt-3 max-w-2xl text-sm text-[var(--muted)]">
            An open database, an unescaped form, an exposed key, a backup nobody deleted. PARASIITE finds those gaps, proves which are
            actually reachable, and keeps the evidence in one place.
          </p>
          <div className="mt-8 grid gap-4 md:grid-cols-2 lg:grid-cols-4">
            {WHY.map((w) => {
              const Icon = w.icon;
              return (
                <div key={w.title} className="card p-5">
                  <div className="mb-3 grid h-10 w-10 place-items-center rounded-lg bg-[var(--accent-soft)] text-[var(--accent)]">
                    <Icon size={18} />
                  </div>
                  <h3 className="text-sm font-semibold">{w.title}</h3>
                  <p className="mt-2 text-sm leading-relaxed text-[var(--muted)]">{w.body}</p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Capabilities */}
      <section id="capabilities" className="px-5 pb-20">
        <div className="mx-auto max-w-6xl">
          <p className="eyebrow">What it does</p>
          <h2 className="mt-1 text-2xl font-semibold tracking-tight md:text-3xl">From first signal to proof, loot and report</h2>
          <p className="mt-3 max-w-2xl text-sm text-[var(--muted)]">
            Point PARASIITE at a domain, host or scope. It discovers and verifies what is there, scans the vulnerability classes that
            matter, and only claims access when a bounded campaign proves it.
          </p>
          <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {CAPABILITIES.map((c) => {
              const Icon = c.icon;
              return (
                <div key={c.title} className="card card-interactive p-5">
                  <div className="mb-3 grid h-10 w-10 place-items-center rounded-lg bg-[var(--accent-soft)] text-[var(--accent)]">
                    <Icon size={18} />
                  </div>
                  <h3 className="text-sm font-semibold">{c.title}</h3>
                  <p className="mt-2 text-sm leading-relaxed text-[var(--muted)]">{c.body}</p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Exploits */}
      <section id="exploits" className="px-5 pb-20">
        <div className="mx-auto max-w-6xl">
          <p className="eyebrow">Offensive tooling</p>
          <h2 className="mt-1 text-2xl font-semibold tracking-tight md:text-3xl">25 certified connectors. 34 exploit modules.</h2>
          <p className="mt-3 max-w-2xl text-sm text-[var(--muted)]">
            Certified connectors return a typed access proof bound to the exact approved plan. Exploit modules verify a specific weakness
            with a fresh nonce. Every run is bounded by an operation budget, a lease and an expiry.
          </p>

          <div className="mt-8 grid gap-4 lg:grid-cols-2">
            <div className="card p-5">
              <h3 className="flex items-center gap-2 text-sm font-semibold">
                <Terminal size={16} className="text-[var(--accent)]" /> Certified connectors
              </h3>
              <p className="mt-2 text-sm text-[var(--muted)]">
                HOST_EXECUTION · APP_ADMIN · DATA_READ · SERVICE_ACCESS
              </p>
              <div className="mt-4 flex flex-wrap gap-1.5">
                {CONNECTOR_NAMES.map((n) => (
                  <span key={n} className="rounded-md border bg-[var(--surface-2)] px-2 py-1 font-mono text-[11px] text-[var(--foreground-2)]">
                    {n}
                  </span>
                ))}
              </div>
            </div>
            <div className="card p-5">
              <h3 className="flex items-center gap-2 text-sm font-semibold">
                <Crosshair size={16} className="text-[var(--accent)]" /> Exploit modules
              </h3>
              <p className="mt-2 text-sm text-[var(--muted)]">
                Nonce-verified modules across web apps, services, data stores, AI infrastructure and secrets.
              </p>
              <div className="mt-4 flex flex-wrap gap-1.5">
                {MODULE_NAMES.map((n) => (
                  <span key={n} className="rounded-md border bg-[var(--surface-2)] px-2 py-1 font-mono text-[11px] text-[var(--foreground-2)]">
                    {n}
                  </span>
                ))}
              </div>
            </div>
          </div>

          <div className="mt-6 flex flex-wrap gap-4 text-sm">
            <Link href="/docs/exploits" className="inline-flex items-center gap-1.5 font-medium text-[var(--accent)] hover:underline">
              Every connector, proof and limit <ArrowRight size={14} />
            </Link>
            <Link href="/docs" className="inline-flex items-center gap-1.5 font-medium text-[var(--foreground-2)] hover:underline">
              <BookOpen size={14} /> Full product guide
            </Link>
          </div>
        </div>
      </section>

      {/* How it works */}
      <section id="how-it-works" className="px-5 pb-20">
        <div className="mx-auto max-w-6xl">
          <p className="eyebrow">How it works</p>
          <h2 className="mt-1 max-w-3xl text-2xl font-semibold tracking-tight md:text-3xl">Install. Scan. Prove. Keep the evidence.</h2>
          <div className="mt-8 grid gap-4 md:grid-cols-2 lg:grid-cols-4">
            {STEPS.map((s, i) => {
              const Icon = s.icon;
              return (
                <div key={s.title} className="card p-5">
                  <div className="flex items-center justify-between">
                    <div className="grid h-10 w-10 place-items-center rounded-lg bg-[var(--accent-soft)] text-[var(--accent)]">
                      <Icon size={18} />
                    </div>
                    <span className="font-mono text-xs text-[var(--muted)]">0{i + 1}</span>
                  </div>
                  <h3 className="mt-4 text-sm font-semibold">{s.title}</h3>
                  <p className="mt-2 text-sm leading-relaxed text-[var(--muted)]">{s.body}</p>
                </div>
              );
            })}
          </div>

          <div className="mt-8 card flex flex-col gap-4 p-6 md:flex-row md:items-center md:justify-between">
            <div>
              <h3 className="text-base font-semibold">Ready on your server in about three minutes.</h3>
              <p className="mt-1 text-sm text-[var(--muted)]">
                Linux with Docker (the installer adds it if missing). Optional domain for automatic HTTPS.
              </p>
            </div>
            <div className="flex flex-wrap gap-3">
              <Link href="/docs#getting-started" className="btn-primary px-5 py-2.5">
                Install guide <ArrowRight size={15} />
              </Link>
              <a href={GITHUB} target="_blank" rel="noopener" className="btn-secondary px-5 py-2.5">
                <Star size={15} /> Source
              </a>
            </div>
          </div>
        </div>
      </section>

      {/* AI */}
      <section className="px-5 pb-20">
        <div className="mx-auto max-w-6xl">
          <div className="card p-6 md:p-8">
            <div className="flex items-start gap-4">
              <div className="grid h-11 w-11 shrink-0 place-items-center rounded-lg bg-[var(--accent-soft)] text-[var(--accent)]">
                <Bot size={20} />
              </div>
              <div>
                <p className="eyebrow">Optional</p>
                <h2 className="mt-1 text-xl font-semibold tracking-tight md:text-2xl">{AI_NAME} — bring your own key</h2>
                <p className="mt-3 max-w-3xl text-sm leading-relaxed text-[var(--muted)]">
                  Add an Anthropic, DeepSeek or Kimi key to turn scan evidence into severity-scored findings with copy-paste remediation,
                  draft reports, plan hunts and analyse approved-run evidence. Leave the key empty and everything deterministic keeps
                  working.
                </p>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* FAQ */}
      <section id="faq" className="px-5 pb-20">
        <div className="mx-auto max-w-3xl">
          <p className="eyebrow">FAQ</p>
          <h2 className="mt-1 text-2xl font-semibold tracking-tight">Straight answers</h2>
          <div className="mt-6 space-y-3">
            {FAQ.map((f) => (
              <details key={f.q} className="card p-4">
                <summary className="cursor-pointer text-sm font-medium">{f.q}</summary>
                <p className="mt-2 text-sm leading-relaxed text-[var(--muted)]">{f.a}</p>
              </details>
            ))}
          </div>
        </div>
      </section>

      {/* CTA */}
      <section className="border-t px-5 py-16">
        <div className="mx-auto max-w-6xl">
          <h2 className="max-w-2xl text-2xl font-semibold tracking-tight md:text-3xl">Find what&apos;s exposed — inside your scope.</h2>
          <p className="mt-3 max-w-xl text-sm text-[var(--muted)]">
            Free, self-hosted and yours. Install it, point it at your scope and keep the evidence.
          </p>
          <div className="mt-6 max-w-2xl overflow-x-auto rounded-xl border bg-[var(--surface-2)] p-1">
            <code className="block whitespace-nowrap px-3 py-2.5 font-mono text-xs text-[var(--foreground)] md:text-sm">
              <span className="mr-2 select-none text-[var(--accent)]">$</span>
              {INSTALL}
            </code>
          </div>
          <div className="mt-6 flex flex-wrap gap-3">
            <Link href="/docs" className="btn-primary px-5 py-2.5">
              Documentation <ArrowRight size={15} />
            </Link>
            <Link href="/docs/exploits" className="btn-secondary px-5 py-2.5">
              <Terminal size={15} /> Exploits
            </Link>
            <a href={GITHUB} target="_blank" rel="noopener" className="btn-secondary px-5 py-2.5">
              <Star size={15} /> Star on GitHub
            </a>
          </div>

          <div className="mt-12 flex flex-col gap-4 border-t pt-8 text-sm text-[var(--muted)] md:flex-row md:items-center md:justify-between">
            <span>PARASIITE — self-hosted offensive security console. Authorized use only.</span>
            <nav className="flex flex-wrap gap-5">
              <Link href="/docs" className="hover:text-[var(--foreground)]">Docs</Link>
              <Link href="/docs/exploits" className="hover:text-[var(--foreground)]">Exploits</Link>
              <Link href="/blog" className="hover:text-[var(--foreground)]">Blog</Link>
              <a href={GITHUB} target="_blank" rel="noopener" className="hover:text-[var(--foreground)]">GitHub</a>
              <Link href="/login" className="hover:text-[var(--foreground)]">Sign in</Link>
            </nav>
          </div>
        </div>
      </section>
    </div>
  );
}
