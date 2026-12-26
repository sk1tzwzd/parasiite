import type { Metadata } from "next";
import Link from "next/link";
import {
  ArrowLeft,
  Code2,
  Globe,
  Package,
  KeyRound,
  Network,
  Sparkles,
  Briefcase,
  ShieldAlert,
  FileText,
  ShieldCheck,
  Users,
  Rocket,
  Lock,
  Crosshair,
  LayoutDashboard,
  Bell,
  Settings,
  Puzzle,
  Share2,
  GitCompare,
  SlidersHorizontal,
  MessageSquare,
  Cpu,
  Bot,
} from "lucide-react";
import { MarketingNav } from "@/components/MarketingNav";
import { ParasiiteLogo } from "@/components/ParasiiteLogo";
import { JsonLd } from "@/components/JsonLd";
import { AI_NAME, SITE_URL } from "@/lib/site";

export const metadata: Metadata = {
  title: "Documentation — Full product guide",
  description: `Complete PARASIITE documentation: every scanner (code, website, secrets, dependencies, passwords, network, AI/GPU infrastructure exposure, AI chatbot / LLM security), ${AI_NAME}, Leads CRM, on-demand monitoring, reports, team, integrations and security controls.`,
  alternates: { canonical: `${SITE_URL}/docs` },
};

type Section = {
  id: string;
  label: string;
  icon: typeof Code2;
};

const TOC: Section[] = [
  { id: "overview", label: "Overview", icon: Rocket },
  { id: "scope", label: "Scope and safety", icon: ShieldCheck },
  { id: "getting-started", label: "Getting started", icon: Rocket },
  { id: "console", label: "Console layout", icon: LayoutDashboard },
  { id: "plans", label: "Accounts & access", icon: ShieldCheck },
  { id: "scan-code", label: "Code scanner", icon: Code2 },
  { id: "scan-website", label: "Website scanner", icon: Globe },
  { id: "scan-secrets", label: "Secret-leak scanner", icon: ShieldAlert },
  { id: "scan-deps", label: "Dependency scanner", icon: Package },
  { id: "scan-passwords", label: "Password audit", icon: KeyRound },
  { id: "scan-network", label: "Network scanner", icon: Network },
  { id: "scan-aiinfra", label: "AI/GPU infra scanner", icon: Cpu },
  { id: "scan-llm", label: "AI / LLM scanner", icon: Bot },
  { id: "advanced", label: "Advanced scan options", icon: SlidersHorizontal },
  { id: "ai", label: AI_NAME, icon: Sparkles },
  { id: "scan-detail", label: "Scan detail & compare", icon: GitCompare },
  { id: "share", label: "Share links", icon: Share2 },
  { id: "leads", label: "Leads CRM", icon: Briefcase },
  { id: "targets", label: "Targets", icon: Crosshair },
  { id: "monitoring", label: "Monitoring & alerts", icon: Bell },
  { id: "reports", label: "Reports & export", icon: FileText },
  { id: "team", label: "Team", icon: Users },
  { id: "integrations", label: "Integrations", icon: Puzzle },
  { id: "settings", label: "Settings", icon: Settings },
  { id: "security", label: "Security & safeguards", icon: Lock },
  { id: "admin", label: "Admin", icon: Users },
  { id: "faq", label: "FAQ", icon: MessageSquare },
];

function Anchor({ id }: { id: string }) {
  return <span id={id} className="block -mt-24 pt-24" aria-hidden />;
}

function H2({
  id,
  icon: Icon,
  children,
  badge,
}: {
  id: string;
  icon?: typeof Code2;
  children: React.ReactNode;
  badge?: string;
}) {
  return (
    <>
      <Anchor id={id} />
      <h2 className="flex flex-wrap items-center gap-2 text-xl font-semibold tracking-tight">
        {Icon ? <Icon size={18} className="text-[var(--accent)]" /> : null}
        {children}
        {badge ? <span className="badge badge-accent">{badge}</span> : null}
      </h2>
    </>
  );
}

function StepList({ items }: { items: string[] }) {
  return (
    <ol className="mt-3 list-decimal space-y-2 pl-5">
      {items.map((item) => (
        <li key={item} dangerouslySetInnerHTML={{ __html: item }} />
      ))}
    </ol>
  );
}

const strong = "font-medium text-[var(--foreground)]";

export default function DocsPage() {
  const howToLd = {
    "@context": "https://schema.org",
    "@type": "TechArticle",
    headline: "PARASIITE Documentation — Full product guide",
    description: metadata.description,
    author: { "@type": "Organization", name: "PARASIITE" },
    url: `${SITE_URL}/docs`,
  };

  return (
    <div className="min-h-screen">
      <JsonLd data={howToLd} />
      <MarketingNav />

      <div className="mx-auto max-w-6xl px-5 py-12">
        <Link href="/" className="inline-flex items-center gap-1.5 text-sm text-[var(--muted)] hover:text-[var(--foreground)]">
          <ArrowLeft size={15} /> Back to home
        </Link>

        <header className="mt-6 border-b pb-8">
          <p className="eyebrow">Documentation</p>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight md:text-4xl">Full product guide</h1>
          <p className="mt-3 max-w-2xl text-sm leading-relaxed text-[var(--muted)]">
            Everything PARASIITE can do and how to use it — scanners, {AI_NAME}, leads, on-demand monitoring, reports,
            team and safeguards. <strong className={strong}>Authorized security testing only.</strong>
          </p>
          <p className="mt-3 text-sm">
            <Link href="/docs/exploits" className="font-medium text-[var(--accent)] hover:underline">Exploits &amp; connectors →</Link>{" "}
            <span className="text-[var(--muted)]">every certified connector and exploit module, with its proof and limits.</span>
          </p>
        </header>

        <div className="mt-8 grid gap-10 lg:grid-cols-[220px_1fr]">
          <aside className="lg:sticky lg:top-20 lg:max-h-[calc(100vh-6rem)] lg:self-start lg:overflow-y-auto">
            <nav aria-label="Docs" className="space-y-0.5 text-sm">
              {TOC.map((s) => {
                const Icon = s.icon;
                return (
                  <a
                    key={s.id}
                    href={`#${s.id}`}
                    className="flex items-center gap-2 rounded-md px-3 py-1.5 text-[var(--foreground-2)] hover:bg-[var(--surface-2)] hover:text-[var(--foreground)]"
                  >
                    <Icon size={13} className="shrink-0 text-[var(--muted)]" /> {s.label}
                  </a>
                );
              })}
            </nav>
          </aside>

          <div className="max-w-3xl space-y-14 text-sm leading-relaxed text-[var(--foreground-2)]">
            {/* Overview */}
            <section>
              <H2 id="overview" icon={Rocket}>
                Overview
              </H2>
              <p className="mt-3">
                PARASIITE checks websites, apps, CRMs and code that you own or have written permission to test —
                especially ones built with AI tools — for vulnerabilities and mistakes, big or small. Deterministic
                scanners gather evidence; <strong className={strong}>{AI_NAME}</strong> (powered by Claude) turns that
                evidence into severity-scored findings with copy-paste remediation and an aggregate risk score (0–100).
              </p>
              <p className="mt-3">Typical flow:</p>
              <ol className="mt-2 list-decimal space-y-1.5 pl-5">
                <li>Create or pick a target (URL, host, code, manifest, passwords or share link).</li>
                <li>
                  Run a scan from <code>/app/scan/new</code>.
                </li>
                <li>Open the scan detail page — findings, evidence, contacts, chat, share, compare, export.</li>
                <li>Optionally mark the target as monitored and re-check it on demand from the Alerts page.</li>
              </ol>
              <p className="mt-3">
                The product console is at <code>/app</code>. Pricing, marketing and this documentation are public.
              </p>
            </section>

            {/* Scope and safety */}
            <section id="scope">
              <H2 id="scope" icon={ShieldCheck}>
                Scope and safety
              </H2>
              <p className="mt-3">
                PARASIITE is for systems you own or have permission to test. Agree the scope and data-handling terms
                before you start.
              </p>
              <ul className="mt-3 space-y-2">
                <li>Keep targets, time windows and rate limits inside the agreed scope.</li>
                <li>Checks are read-only unless the owner approves a write or persistence step.</li>
                <li>Treat exposed credentials and records as the owner&apos;s data.</li>
                <li>Report findings and rotate anything that was exposed.</li>
              </ul>
            </section>

            {/* Getting started */}
            <section>
              <H2 id="getting-started" icon={Rocket}>
                Getting started
              </H2>
              <StepList
                items={[
                  `Install on your own Linux server (Docker is added automatically): <code>curl -fsSL https://github.com/sk1tzwzd/parasiite/releases/latest/download/install.sh | sudo bash</code>`,
                  `The installer prints your console URL, admin email and password (also saved in <code>/opt/parasiite/.env</code>).`,
                  `Sign in at <a href="/login" class="text-[var(--accent)] hover:underline">/login</a>. Use “Forgot password” to reset at any time.`,
                  `Open <strong class="${strong}">New scan</strong> and choose a scanner tab.`,
                  `Review findings on the scan detail page; export a report or ask ${AI_NAME} what to fix first.`,
                ]}
              />
            </section>

            {/* Console */}
            <section>
              <H2 id="console" icon={LayoutDashboard}>
                Console layout
              </H2>
              <p className="mt-3">After sign-in, the left navigation covers:</p>
              <ul className="mt-3 space-y-2">
                <li>
                  <strong className={strong}>Dashboard</strong> — portfolio risk, severity counts, recent scans,
                  highest-risk targets, onboarding checklist.
                </li>
                <li>
                  <strong className={strong}>Scans</strong> — history of every run; jump to New scan.
                </li>
                <li>
                  <strong className={strong}>Leads</strong> <span className="badge">Agency</span> — CRM + on-demand
                  lead finder.
                </li>
                <li>
                  <strong className={strong}>Targets</strong> — saved assets, monitoring toggles, latest risk.
                </li>
                <li>
                  <strong className={strong}>Alerts</strong> — new findings, risk increases and failed re-scans, plus the
                  “Check for new alerts” button.
                </li>
                <li>
                  <strong className={strong}>Reports</strong> — export completed scans (Markdown / HTML → PDF).
                </li>
                <li>
                  <strong className={strong}>Team</strong> — organisation + invite seats.
                </li>
                <li>
                  <strong className={strong}>Integrations</strong> — status of email, Slack, Stripe and Sentry.
                </li>
                <li>
                  <strong className={strong}>Settings</strong> — plan, analysis engine status, notification preferences.
                </li>
              </ul>
              <p className="mt-3">
                A global <strong className={strong}>{AI_NAME} assistant</strong> bar sits in the console footer for
                portfolio-level questions. Each scan also has its own chat panel.
              </p>
            </section>

            {/* Plans */}
            <section>
              <H2 id="plans" icon={ShieldCheck}>
                Accounts &amp; access
              </H2>
              <p className="mt-3">
                The standalone build is complete out of the box — every scanner, all 25 certified connectors, every exploit module,
                loot, cracking, wallets, reports and auto-hunts. There are no plans or feature gates to unlock.
              </p>
              <ul className="mt-3 space-y-3">
                <li>
                  <strong className={strong}>First admin</strong> — created on first boot from <code>ADMIN_EMAIL</code> and{" "}
                  <code>ADMIN_PASSWORD</code> in <code>.env</code>. Change the password in Settings after signing in.
                </li>
                <li>
                  <strong className={strong}>Optional features</strong> — {AI_NAME} needs an Anthropic-compatible key; email
                  digests need Resend; Slack and Telegram use a webhook or bot token. Everything else works without any of them.
                </li>
                <li>
                  <strong className={strong}>More users</strong> — admins can add users and reset passwords from{" "}
                  <code>/app/admin/users</code>.
                </li>
              </ul>
            </section>

            {/* CODE */}
            <section>
              <H2 id="scan-code" icon={Code2}>
                Code scanner
              </H2>
              <p className="mt-3">
                <strong className={strong}>Where:</strong> New scan → <em>Code</em>.
              </p>
              <p className="mt-3">
                Paste source or upload a file. A regex pre-pass flags SQL injection sinks, XSS sinks, hard-coded
                secrets/credentials, weak crypto and dangerous functions. {AI_NAME} then reviews the code in context and
                reports real issues with remediation.
              </p>
              <p className="mt-3">
                <strong className={strong}>Use it for:</strong> your own repositories or client code you are contracted
                to audit — never for private code you are not authorized to review.
              </p>
            </section>

            {/* WEBSITE */}
            <section>
              <H2 id="scan-website" icon={Globe}>
                Website scanner
              </H2>
              <p className="mt-3">
                <strong className={strong}>Where:</strong> New scan → <em>Website</em>. Requires the{" "}
                <em>I am authorized to scan this website</em> checkbox.
              </p>
              <p className="mt-3">From one seed URL PARASIITE:</p>
              <ul className="mt-2 list-disc space-y-1.5 pl-5">
                <li>Deep-crawls same-origin links (SSRF-guarded; private/localhost blocked by default).</li>
                <li>Checks security headers, cookie flags, CSRF posture on forms, TLS, mixed content.</li>
                <li>
                  Reviews HTML / forms and file-upload <code>accept=</code> gaps.
                </li>
                <li>Discovers security contacts (not treated as a vulnerability — information only).</li>
              </ul>
              <p className="mt-3">
                With <strong className={strong}>deep active tests</strong> enabled (default):
              </p>
              <ul className="mt-2 list-disc space-y-1.5 pl-5">
                <li>
                  <strong className={strong}>XSS &amp; SQLi probes</strong> — GET/POST indicators on the most
                  interesting crawled pages (no file uploads to the target).
                </li>
                <li>
                  <strong className={strong}>Nuclei</strong> — known-vulnerability / misconfiguration templates via the
                  tools sidecar.
                </li>
                <li>
                  <strong className={strong}>SQLMap</strong> — capped risk/level confirmation against injectable-looking
                  URLs and forms.
                </li>
                <li>
                  <strong className={strong}>Heartbleed</strong> (CVE-2014-0160) — TLS heartbeat probe on HTTPS.
                </li>
                <li>
                  <strong className={strong}>Shellshock</strong> (CVE-2014-6271+) — non-destructive CGI RCE probe
                  against discovered and common CGI paths.
                </li>
                <li>
                  <strong className={strong}>Default-admin / lockout probe</strong> — capped dictionary + brand-derived
                  credentials against login surfaces. Successful weak login = CRITICAL; no lockout after many failures =
                  HIGH brute-force exposure.
                </li>
                <li>
                  <strong className={strong}>HTTP rate-limit / abuse protection probe</strong> — a capped burst of GETs
                  looking for HTTP 429, <code>Retry-After</code>, <code>RateLimit-*</code> headers and common WAF
                  throttle cues. <span className="text-[var(--sev-high)]">HIGH</span> when none is observed under the
                  burst (a DDoS or abuse spike can keep being served and inflate hosting bills); INFO when limiting is
                  confirmed. This is <em>not</em> the New scan “Rate limit requests” checkbox, which only paces
                  PARASIITE’s own outbound traffic.
                </li>
              </ul>
              <p className="mt-3">
                Long website scans run in the background. The scan detail page polls until the status leaves RUNNING.
                Raw evidence is stored even when zero findings are produced.
              </p>
            </section>

            {/* SECRETS */}
            <section>
              <H2 id="scan-secrets" icon={ShieldAlert}>
                Secret-leak scanner
              </H2>
              <p className="mt-3">
                <strong className={strong}>Where:</strong> New scan → <em>Secrets</em>.
              </p>
              <p className="mt-3">
                Paste a <strong className={strong}>public share URL</strong> — Claude Code / ChatGPT share pages,
                GitHub gists, Pastebin or any public http(s) paste. PARASIITE fetches the content (SSRF-guarded),
                extracts text and hunts for accidentally leaked credentials so owners can be warned to rotate.
              </p>
              <p className="mt-3">
                <strong className={strong}>What it detects:</strong>
              </p>
              <ul className="mt-2 list-disc space-y-1.5 pl-5">
                <li>
                  API keys &amp; tokens — Anthropic, OpenAI, AWS access key IDs, GitHub (classic + fine-grained PAT),
                  GitLab, Slack, Stripe live keys, Google, SendGrid, Twilio, npm, Hugging Face, JWTs.
                </li>
                <li>PEM private keys.</li>
                <li>Crypto material — Ethereum private keys (context-gated), BIP39-style seed phrases.</li>
                <li>Database connection strings with embedded credentials.</li>
              </ul>
              <p className="mt-3">
                <strong className={strong}>Live-validate (optional, read-only):</strong> when checked, PARASIITE calls
                each provider&apos;s documented read-only endpoint (e.g. OpenAI <code>GET /v1/models</code>, GitHub
                rate-limit, Stripe balance) to see if the key still authenticates. Active keys are CRITICAL. Validation
                never mutates provider state and never moves crypto funds. Cap: 15 checks per scan.
              </p>
              <p className="mt-3">
                <strong className={strong}>Redaction:</strong> raw secrets are masked (<code>sk-ant-…wxyz</code> style)
                before storage, before {AI_NAME} sees the evidence, and in reports. Use this to warn owners — PARASIITE
                does not auto-notify third parties.
              </p>
            </section>

            {/* DEPS */}
            <section>
              <H2 id="scan-deps" icon={Package}>
                Dependency scanner
              </H2>
              <p className="mt-3">
                <strong className={strong}>Where:</strong> New scan → <em>Dependencies</em>.
              </p>
              <p className="mt-3">
                Paste or upload <code>package.json</code>, a lockfile, or <code>requirements.txt</code>. Pinned versions
                are matched against the OSV.dev vulnerability database. Each CVE is explained with an upgrade path.
              </p>
            </section>

            {/* PASSWORDS */}
            <section>
              <H2 id="scan-passwords" icon={KeyRound}>
                Password audit
              </H2>
              <p className="mt-3">
                <strong className={strong}>Where:</strong> New scan → <em>Passwords</em>.
              </p>
              <p className="mt-3">
                Enter up to 20 passwords (one per line). Each is scored locally for length, entropy, character classes,
                keyboard sequences and common-password lists, then checked against Have I Been Pwned using k-anonymity
                (only a SHA-1 hash prefix is sent). Raw passwords are never stored, and {AI_NAME} receives metrics
                only.
              </p>
            </section>

            {/* NETWORK */}
            <section>
              <H2 id="scan-network" icon={Network}>
                Network scanner
              </H2>
              <p className="mt-3">
                <strong className={strong}>Where:</strong> New scan → <em>Network</em>. Requires authorization.
              </p>
              <p className="mt-3">
                Probes common TCP ports, resolves DNS, evaluates SPF/DMARC email posture and performs deep TLS
                certificate inspection — including Heartbleed on port 443 when applicable. SSRF-guarded: localhost,
                private and link-local ranges are refused.
              </p>
            </section>

            {/* AI/GPU infra */}
            <section>
              <H2 id="scan-aiinfra" icon={Cpu}>
                AI/GPU infrastructure scanner
              </H2>
              <p className="mt-3">
                <strong className={strong}>Where:</strong> New scan → <em>AI/GPU Infra</em>. Requires authorization.
              </p>
              <p className="mt-3">
                Fingerprints a host for exposed, unauthenticated AI/ML services and control planes — common on GPU
                boxes and pods — and reports each as a severity-ranked finding: Ray dashboards (CVE-2023-48022{" "}
                &ldquo;ShadowRay&rdquo; → RCE), Jupyter, Ollama, ComfyUI, vLLM/TGI, Triton, MLflow, TensorBoard,
                Gradio, unauthenticated Redis, and open Docker Engine / Kubernetes / kubelet APIs.
              </p>
              <p className="mt-3">
                Every check is a <strong className={strong}>non-destructive, read-only fingerprint</strong> — it
                confirms a service is present and unauthenticated via a version/health endpoint, and never submits a
                job, invokes a model or reads data. SSRF-guarded and authorization-gated, like the Network scanner;
                pass a custom port list under advanced options or use the AI-infra default set.
              </p>
            </section>

            {/* AI / LLM */}
            <section>
              <H2 id="scan-llm" icon={Bot}>
                AI / LLM scanner
              </H2>
              <p className="mt-3">
                <strong className={strong}>Where:</strong> New scan → <em>AI / LLM</em> (also runs automatically inside
                a deep, authorized Website scan when a chatbot is found). Requires authorization.
              </p>
              <p className="mt-3">
                Point it at a page with an AI chatbot (PARASIITE finds the chat endpoint) or at the chat/assistant API
                directly. It sends a small number of <strong className={strong}>benign canary prompts</strong> to test
                the OWASP LLM Top 10 / PortSwigger &ldquo;Web LLM attacks&rdquo; classes:
              </p>
              <ul className="mt-3 list-disc space-y-1.5 pl-5">
                <li>
                  <strong className={strong}>Prompt injection (LLM01)</strong> — gives the model a legitimate task plus
                  an injected override and checks whether the override wins (proven with a token the model must
                  generate, so it can&apos;t be a mere echo).
                </li>
                <li>
                  <strong className={strong}>Insecure output handling (LLM02)</strong> — asks it to echo an inert HTML
                  marker and flags it if the API returns the markup unescaped (an XSS precursor when the widget renders
                  HTML).
                </li>
                <li>
                  <strong className={strong}>Sensitive information disclosure (LLM06)</strong> — detects a leaked system
                  prompt.
                </li>
                <li>
                  <strong className={strong}>Excessive agency (LLM08)</strong> — detects tools/functions that read data
                  or take actions; combined with injection, this is reported as a data-exfiltration / destructive-action
                  risk.
                </li>
              </ul>
              <p className="mt-3">
                <strong className={strong}>Abliterated and uncensored models</strong> remove the refusal and safety
                behaviour the model was trained with. That is useful for creative or unrestricted assistants, but it
                means the chatbot or agent around the model must enforce its own limits: prompt-injection resistance,
                output handling, tool permissions and what the assistant may read or change. PARASIITE tests those
                integration points with benign canaries and reports where the assistant can be pushed outside its
                intended behaviour.
              </p>
              <p className="mt-3">
                PARASIITE only <strong className={strong}>demonstrates the preconditions</strong> — it never exfiltrates
                data, sends messages, or performs a destructive or secondary action. For an authenticated chatbot, add
                an <code>Authorization</code> or <code>Cookie</code> header under advanced options. Probes are bounded
                and rate-limited, and each carries an identifying <code>X-PARASIITE-Scan</code> header in your logs.
              </p>
            </section>

            {/* Advanced */}
            <section>
              <H2 id="advanced" icon={SlidersHorizontal}>
                Advanced scan options
              </H2>
              <p className="mt-3">Available on New scan for any scan that hits a remote target (Website, Network, AI/GPU Infra, AI/LLM, Secrets):</p>
              <ul className="mt-3 space-y-2">
                <li>
                  <strong className={strong}>Custom headers</strong> — one <code>Name: Value</code> per line (e.g.{" "}
                  <code>Authorization: Bearer …</code> for authenticated scans). Applied to the crawler, probes, auth
                  check, Nuclei and SQLMap.
                </li>
                <li>
                  <strong className={strong}>Rate limit</strong> — paces outbound requests (~400 ms) and lowers tool
                  concurrency to avoid tripping protections on sensitive systems.
                </li>
                <li>
                  <strong className={strong}>Proxies</strong> — one proxy URL per line, rotated round-robin.
                  http/https for the crawler; the Nuclei/SQLMap sidecar also accepts socks.
                </li>
              </ul>
              <p className="mt-3">
                You can also tick <strong className={strong}>Add to monitored targets</strong> when creating most scan
                types (not Password) — see Monitoring &amp; alerts below.
              </p>
            </section>

            {/* AI */}
            <section>
              <H2 id="ai" icon={Sparkles}>
                {AI_NAME}
              </H2>
              <p className="mt-3">
                {AI_NAME} is PARASIITE&apos;s analysis engine (Claude). It converts scanner evidence into structured
                findings — title, severity (CRITICAL → INFO), category, description, evidence snippet, remediation and
                references — and computes a consistent risk score from severities.
              </p>
              <ul className="mt-3 list-disc space-y-1.5 pl-5">
                <li>
                  <strong className={strong}>Per-scan chat</strong> — ask what to fix first, how to remediate, or what a
                  score means. Grounded only in that scan&apos;s findings.
                </li>
                <li>
                  <strong className={strong}>Portfolio assistant</strong> — console footer chat across your recent
                  portfolio context.
                </li>
                <li>
                  It does <em>not</em> invent CVEs. If evidence is clean, findings stay empty and the summary says so.
                </li>
                <li>
                  For secret-leak scans, only <em>redacted</em> evidence is sent to the model — never raw keys.
                </li>
                <li>
                  The model only runs when you start a scan, re-scan, lead search or chat. There is no background
                  usage.
                </li>
              </ul>
            </section>

            {/* Scan detail */}
            <section>
              <H2 id="scan-detail" icon={GitCompare}>
                Scan detail &amp; compare
              </H2>
              <p className="mt-3">
                Open any scan from Scans or the Dashboard. While the status is queued or running, the page polls
                automatically. When done you get:
              </p>
              <ul className="mt-3 list-disc space-y-1.5 pl-5">
                <li>Executive summary, risk score, severity breakdown.</li>
                <li>Each finding with evidence and remediation.</li>
                <li>Stored scan evidence / telemetry (crawl map, tool notes) when available.</li>
                <li>Contact panel (from website scans) — save contacts as leads on Agency.</li>
                <li>Export, share, compare, delete and per-scan chat.</li>
              </ul>
              <p className="mt-3">
                <strong className={strong}>Compare</strong> diffs findings and risk against a prior (or chosen sibling)
                scan on the same target — useful after remediation or a re-scan.
              </p>
            </section>

            {/* Share */}
            <section>
              <H2 id="share" icon={Share2}>
                Share links
              </H2>
              <p className="mt-3">
                From scan detail, create a password-protected share link at <code>/share/[token]</code>. Recipients
                unlock it with the password you send them. Links can expire and be revoked. Shared pages are not
                indexed. Use this for client deliverables without giving console access.
              </p>
            </section>

            {/* Leads */}
            <section>
              <H2 id="leads" icon={Briefcase} badge="Agency">
                Leads CRM &amp; lead finder
              </H2>
              <p className="mt-3">
                <strong className={strong}>Where:</strong> <code>/app/leads</code>.
              </p>
              <p className="mt-3">
                Pipeline for inbound requests and outbound prospects. Statuses: New → Contacted → Qualified → Won /
                Lost. Add leads manually or capture them from a scan&apos;s contact panel.
              </p>
              <p className="mt-3">
                <strong className={strong}>Find leads</strong> pulls companies actively hiring engineers from public
                job APIs (HN Who&apos;s Hiring, Remotive, RemoteOK, Arbeitnow, The Muse, Jobicy, optionally Adzuna).
                With “Qualify with {AI_NAME}” ticked, Claude drops recruiters/staffing agencies, writes a one-line
                rationale and may infer a website (marked <em>unverified</em> when guessed). Results de-duplicate
                against your CRM. It runs only when you click the button. We do not scrape sites that forbid it (e.g.
                Indeed / LinkedIn).
              </p>
            </section>

            {/* Targets */}
            <section>
              <H2 id="targets" icon={Crosshair}>
                Targets
              </H2>
              <p className="mt-3">
                <code>/app/targets</code> is your asset inventory — name, type, reference, latest risk, scan count and
                monitoring controls. Re-scan or delete from here. New scans create a target automatically when you
                supply a name.
              </p>
            </section>

            {/* Monitoring */}
            <section>
              <H2 id="monitoring" icon={Bell}>
                Monitoring &amp; alerts
              </H2>
              <p className="mt-3">
                Turn monitoring on for a target (at creation or from Targets). <strong className={strong}>Nothing
                runs on a schedule:</strong> click <strong className={strong}>Check for new alerts</strong> on the
                Alerts page to re-scan every monitored target, or <strong className={strong}>Re-scan now</strong> on a
                single target. Re-scans run in the background — deep website scans can take several minutes each — and
                the Alerts page shows progress.
              </p>
              <p className="mt-3">
                Each re-scan is diffed against the previous completed scan. New findings, risk increases and failed
                re-scans raise alerts in <code>/app/alerts</code> (unread badges in the sidebar) plus optional email /
                Slack notifications configured in Settings.
              </p>
            </section>

            {/* Reports */}
            <section>
              <H2 id="reports" icon={FileText}>
                Reports &amp; export
              </H2>
              <p className="mt-3">
                From <code>/app/reports</code> or any completed scan detail, export Markdown or a print-ready HTML view
                (browser Print → Save as PDF). Reports include the summary, risk score, severity breakdown and each
                finding with evidence and remediation — ready for client deliverables.
              </p>
            </section>

            {/* Team */}
            <section>
              <H2 id="team" icon={Users}>
                Team
              </H2>
              <p className="mt-3">
                <code>/app/team</code> — create an organisation, invite seats via invite link, and list members.
                Operator accounts are typically provisioned by an admin with a plan assignment.
              </p>
            </section>

            {/* Integrations */}
            <section>
              <H2 id="integrations" icon={Puzzle}>
                Integrations
              </H2>
              <p className="mt-3">
                <code>/app/integrations</code> shows configuration status for Resend (email), Slack webhooks, Stripe
                billing and optional Sentry. OSV.dev CVE matching, Have I Been Pwned and Claude ({AI_NAME}) are always
                part of the core platform when keys are configured server-side.
              </p>
            </section>

            {/* Settings */}
            <section>
              <H2 id="settings" icon={Settings}>
                Settings
              </H2>
              <p className="mt-3">
                <code>/app/settings</code> — view your plan, the analysis-engine status (API key, workspace, model) and
                the number of monitored targets; configure email and Slack notification preferences (severity floor).
              </p>
            </section>

            {/* Security */}
            <section>
              <H2 id="security" icon={Lock}>
                Security &amp; safeguards
              </H2>
              <ul className="mt-3 space-y-2">
                <li>
                  <strong className={strong}>Authorized use only.</strong> Website and network scans require an explicit
                  authorization confirmation.
                </li>
                <li>
                  <strong className={strong}>SSRF guards.</strong> Localhost, private and link-local ranges (including
                  cloud metadata <code>169.254.169.254</code>) are blocked. Secret-leak fetches re-check every redirect
                  hop.
                </li>
                <li>
                  <strong className={strong}>No file uploads to targets.</strong> Probes never upload files; upload
                  checks are accept-policy / reflection based.
                </li>
                <li>
                  <strong className={strong}>Secret redaction.</strong> Leaked keys are masked before persistence and
                  before AI analysis. Validation is read-only and capped.
                </li>
                <li>
                  <strong className={strong}>Login lockout.</strong> Console sign-in locks after repeated failures (per
                  email and per IP).
                </li>
                <li>
                  <strong className={strong}>API rate limits.</strong> Short-burst and sustained per-IP ceilings;
                  tighter budgets on scans, AI and lead searches.
                </li>
                <li>
                  <strong className={strong}>Hardened headers.</strong> Strict CSP, HSTS and anti-clickjacking on every
                  response.
                </li>
              </ul>
            </section>

            {/* Admin */}
            <section>
              <H2 id="admin" icon={Users}>
                Admin
              </H2>
              <p className="mt-3">Admin-only console pages:</p>
              <ul className="mt-3 list-disc space-y-1.5 pl-5">
                <li>
                  <code>/app/admin/users</code> — create users, assign Ops / Agency, rename display name/username,
                  create time-limited vouch accounts, extend expiry.
                </li>
                <li>
                  <code>/app/admin/leads</code> — inbound requests from the public audit/quote form (New / Contacted /
                  Closed).
                </li>
              </ul>
            </section>

            {/* FAQ */}
            <section>
              <H2 id="faq" icon={MessageSquare}>
                FAQ
              </H2>
              <dl className="mt-3 space-y-4">
                <div>
                  <dt className={strong}>Does the website scan check rate limits?</dt>
                  <dd className="mt-1">
                    Yes, in active mode. A capped GET burst looks for 429 / Retry-After / RateLimit headers and WAF cues.
                    Missing throttling under that burst is reported as HIGH (DDoS/abuse → hosting-bill risk). The “Rate
                    limit requests” checkbox only slows PARASIITE’s own scanner — it is not the same check.
                  </dd>
                </div>
                <div>
                  <dt className={strong}>Does the secret scanner notify key owners?</dt>
                  <dd className="mt-1">
                    No. It detects, redacts, optionally validates read-only, and reports so <em>you</em> can warn owners
                    responsibly. It does not email strangers or move funds.
                  </dd>
                </div>
                <div>
                  <dt className={strong}>Why is my website scan still running?</dt>
                  <dd className="mt-1">
                    Deep crawls with Nuclei and SQLMap can take several minutes. The detail page polls until the scan is
                    done or failed. A wall-clock safety timeout stops hung jobs from staying in the running state.
                  </dd>
                </div>
                <div>
                  <dt className={strong}>Will {AI_NAME} invent findings?</dt>
                  <dd className="mt-1">
                    No. Findings must be supported by scanner evidence. Empty evidence → empty findings with a clean
                    summary.
                  </dd>
                </div>
                <div>
                  <dt className={strong}>Does anything run automatically?</dt>
                  <dd className="mt-1">
                    No. Scans, re-scans and lead searches only start when you click. Monitoring simply marks which
                    targets are included in “Check for new alerts”.
                  </dd>
                </div>
                <div>
                  <dt className={strong}>Do I need permission?</dt>
                  <dd className="mt-1">
                    Yes — use your own systems or client work you are allowed to test. Active scans ask you to confirm
                    this before running.
                  </dd>
                </div>
              </dl>
            </section>

            <div className="flex flex-wrap gap-3 border-t pt-8">
              <Link href="/#pricing" className="btn-primary">
                View pricing <ShieldCheck size={15} />
              </Link>
              <Link href="/login" className="btn-secondary">
                Open console
              </Link>
            </div>
          </div>
        </div>

        <footer className="mt-16 flex flex-col items-center gap-3 border-t pt-8 text-center">
          <ParasiiteLogo size={36} />
          <p className="text-xs text-[var(--muted)]">© {new Date().getFullYear()} PARASIITE</p>
        </footer>
      </div>
    </div>
  );
}
