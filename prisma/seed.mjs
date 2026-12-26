// Demo data seed. Upserts admin, then populates targets/scans for that admin.
// Run with: npm run seed
import { PrismaClient } from "@prisma/client";
import bcrypt from "bcryptjs";

const prisma = new PrismaClient();

const DAY = 86_400_000;
const daysAgo = (n) => new Date(Date.now() - n * DAY);
const refs = (...urls) => JSON.stringify(urls);

const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "admin@parasiite.local").trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "PARASIITEAdmin!2026";

// Each entry becomes a Target + one completed Scan + its Findings.
const TARGETS = [
  {
    name: "payment-api",
    type: "CODE",
    reference: "checkout.ts",
    riskScore: 85,
    monitoring: { enabled: true, interval: 24 },
    createdAgo: 9,
    scannedAgo: 0.2,
    summary:
      "Static analysis of the payment service found a critical SQL injection in the checkout path plus hardcoded credentials and weak hashing. Immediate remediation recommended before further release.",
    findings: [
      {
        severity: "CRITICAL",
        category: "Injection",
        title: "SQL injection in order lookup",
        description:
          "User-controlled `orderId` is concatenated directly into a SQL query, allowing an attacker to read or modify arbitrary rows.",
        evidence: "const q = `SELECT * FROM orders WHERE id = ${req.query.orderId}`;",
        remediation: "Use parameterized queries / prepared statements. Never interpolate request input into SQL strings.",
        references: refs("https://owasp.org/Top10/A03_2021-Injection/", "https://cwe.mitre.org/data/definitions/89.html"),
      },
      {
        severity: "HIGH",
        category: "Secrets",
        title: "Hardcoded Stripe secret key",
        description: "A live-looking secret key is committed in source, exposing the payment account if the repo leaks.",
        evidence: 'const STRIPE_KEY = "sk_live_51H...redacted";',
        remediation: "Move secrets to environment variables or a secrets manager and rotate the exposed key immediately.",
        references: refs("https://cwe.mitre.org/data/definitions/798.html"),
      },
      {
        severity: "MEDIUM",
        category: "Cryptography",
        title: "Weak password hashing (MD5)",
        description: "Passwords are hashed with MD5, which is fast and unsuitable for password storage.",
        evidence: "crypto.createHash('md5').update(password).digest('hex')",
        remediation: "Use a memory-hard KDF such as bcrypt, scrypt, or Argon2 with a per-user salt.",
        references: refs("https://owasp.org/www-project-cheat-sheets/cheatsheets/Password_Storage_Cheat_Sheet.html"),
      },
      {
        severity: "LOW",
        category: "Transport",
        title: "Insecure HTTP callback URL",
        description: "A webhook is registered over cleartext http, exposing callback data to interception.",
        evidence: 'registerWebhook("http://api.internal/callbacks")',
        remediation: "Use https for all callback and webhook endpoints.",
        references: refs(),
      },
    ],
  },
  {
    name: "legacy-auth",
    type: "DEPENDENCY",
    reference: "requirements.txt",
    riskScore: 78,
    monitoring: { enabled: true, interval: 24 },
    createdAgo: 8,
    scannedAgo: 1,
    summary:
      "Dependency scan matched several pinned packages against OSV.dev. Two have known high-severity vulnerabilities with fixes available.",
    findings: [
      {
        severity: "HIGH",
        category: "Vulnerable Dependency",
        title: "Jinja2 2.4.1 - sandbox escape (CVE-2019-10906)",
        description: "The pinned Jinja2 version is affected by a sandbox escape that can lead to remote code execution.",
        evidence: "PyPI:jinja2@2.4.1",
        remediation: "Upgrade Jinja2 to >= 2.10.1.",
        references: refs("https://osv.dev/vulnerability/GHSA-462w-v97r-4m45"),
      },
      {
        severity: "HIGH",
        category: "Vulnerable Dependency",
        title: "requests 2.20.0 - credential leak on redirect",
        description: "Known issue where Authorization headers may be forwarded across redirects to a different host.",
        evidence: "PyPI:requests@2.20.0",
        remediation: "Upgrade requests to a patched release (>= 2.31.0 recommended).",
        references: refs("https://osv.dev/list?q=requests"),
      },
      {
        severity: "MEDIUM",
        category: "Outdated Dependency",
        title: "Flask 0.12 is end-of-life",
        description: "The Flask version is years out of support and misses numerous security fixes.",
        evidence: "PyPI:flask@0.12",
        remediation: "Upgrade to a currently supported Flask 3.x release and re-test.",
        references: refs(),
      },
    ],
  },
  {
    name: "corporate-website.com",
    type: "WEBSITE",
    reference: "https://corporate-website.com",
    riskScore: 62,
    monitoring: { enabled: true, interval: 6 },
    createdAgo: 7,
    scannedAgo: 0.1,
    summary:
      "The site is served over HTTPS but is missing several security headers and reflects unencoded input on one endpoint, indicating a likely reflected XSS.",
    findings: [
      {
        severity: "HIGH",
        category: "Cross-Site Scripting",
        title: "Reflected XSS on search parameter",
        description: "The `q` parameter is reflected into the page without encoding, allowing script injection.",
        evidence: "GET /search?q=<svg/onload=...> returned the payload verbatim in the HTML body.",
        remediation: "Context-aware output encoding and a strict Content-Security-Policy.",
        references: refs("https://owasp.org/www-community/attacks/xss/"),
      },
      {
        severity: "MEDIUM",
        category: "Security Headers",
        title: "Missing Content-Security-Policy",
        description: "No CSP header is set, weakening defenses against XSS and data injection.",
        evidence: "content-security-policy: (absent)",
        remediation: "Define a restrictive CSP starting from default-src 'self'.",
        references: refs("https://developer.mozilla.org/docs/Web/HTTP/CSP"),
      },
      {
        severity: "MEDIUM",
        category: "Security Headers",
        title: "Missing Strict-Transport-Security",
        description: "Without HSTS, users can be downgraded to http on first contact.",
        evidence: "strict-transport-security: (absent)",
        remediation: "Send `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`.",
        references: refs(),
      },
      {
        severity: "LOW",
        category: "Cookies",
        title: "Session cookie missing SameSite",
        description: "The session cookie lacks a SameSite attribute, increasing CSRF exposure.",
        evidence: "sid -> Secure=true HttpOnly=true SameSite=none",
        remediation: "Set SameSite=Lax or Strict on session cookies.",
        references: refs(),
      },
      {
        severity: "INFO",
        category: "Information Disclosure",
        title: "Server banner reveals software version",
        description: "The Server header discloses the exact web server and version.",
        evidence: "server: nginx/1.18.0",
        remediation: "Suppress or genericize the Server header.",
        references: refs(),
      },
    ],
  },
  {
    name: "admin-portal",
    type: "WEBSITE",
    reference: "https://admin.example.com",
    riskScore: 58,
    monitoring: { enabled: false, interval: 24 },
    createdAgo: 5,
    scannedAgo: 3,
    summary: "Admin portal enforces HTTPS but exposes a verbose error page and lacks clickjacking protection.",
    findings: [
      {
        severity: "MEDIUM",
        category: "Security Headers",
        title: "Missing X-Frame-Options / frame-ancestors",
        description: "The portal can be framed, enabling clickjacking against admin actions.",
        evidence: "x-frame-options: (absent); CSP frame-ancestors not set",
        remediation: "Set `X-Frame-Options: DENY` or a CSP `frame-ancestors 'none'`.",
        references: refs(),
      },
      {
        severity: "MEDIUM",
        category: "Information Disclosure",
        title: "Verbose stack trace on error",
        description: "A 500 response returns a full stack trace exposing framework internals and paths.",
        evidence: "Traceback (most recent call last): ... /srv/app/admin/views.py",
        remediation: "Return generic error pages in production and log details server-side.",
        references: refs(),
      },
      {
        severity: "LOW",
        category: "Security Headers",
        title: "Missing X-Content-Type-Options",
        description: "MIME sniffing is not disabled.",
        evidence: "x-content-type-options: (absent)",
        remediation: "Send `X-Content-Type-Options: nosniff`.",
        references: refs(),
      },
    ],
  },
  {
    name: "data-processor",
    type: "CODE",
    reference: "worker.py",
    riskScore: 45,
    monitoring: { enabled: false, interval: 24 },
    createdAgo: 4,
    scannedAgo: 4,
    summary: "Background worker has a command-injection risk in a maintenance task and uses an insecure random source.",
    findings: [
      {
        severity: "MEDIUM",
        category: "Injection",
        title: "Possible OS command injection",
        description: "A shell command is built from a filename that may include user-influenced data.",
        evidence: "os.system(f'convert {filename} out.png')",
        remediation: "Use subprocess with an argument list and avoid shell=True; validate inputs.",
        references: refs("https://cwe.mitre.org/data/definitions/78.html"),
      },
      {
        severity: "LOW",
        category: "Cryptography",
        title: "Insecure randomness for token",
        description: "A token is generated with a non-cryptographic RNG.",
        evidence: "token = str(random.random())",
        remediation: "Use secrets.token_urlsafe() for security-sensitive tokens.",
        references: refs(),
      },
    ],
  },
  {
    name: "marketing-site",
    type: "WEBSITE",
    reference: "https://get.example.com",
    riskScore: 18,
    monitoring: { enabled: true, interval: 168 },
    createdAgo: 2,
    scannedAgo: 0.5,
    summary: "Marketing site is in good shape overall; only minor hardening opportunities remain.",
    findings: [
      {
        severity: "LOW",
        category: "Security Headers",
        title: "Referrer-Policy not set",
        description: "Default referrer behavior may leak full URLs to third parties.",
        evidence: "referrer-policy: (absent)",
        remediation: "Set `Referrer-Policy: strict-origin-when-cross-origin`.",
        references: refs(),
      },
      {
        severity: "INFO",
        category: "Best Practice",
        title: "Consider a Permissions-Policy",
        description: "No Permissions-Policy header restricting powerful browser features.",
        evidence: "permissions-policy: (absent)",
        remediation: "Add a Permissions-Policy disabling unused features (camera, geolocation, etc.).",
        references: refs(),
      },
    ],
  },
  {
    name: "vault-password-audit",
    type: "PASSWORD",
    reference: "3 password(s)",
    riskScore: 88,
    monitoring: { enabled: false, interval: 24 },
    createdAgo: 1.5,
    scannedAgo: 0.3,
    summary:
      "Password audit found a credential present in known breaches (HIBP) and another with critically low entropy. Immediate rotation and MFA recommended.",
    findings: [
      {
        severity: "CRITICAL",
        category: "Breached Password",
        title: "Password found in known data breaches",
        description: "HIBP k-anonymity check reported a high breach count for one submitted credential.",
        evidence: "HIBP breach count: 4829103; Strength score: 1/4",
        remediation: "Rotate immediately, never reuse, enable MFA, prefer a password manager + long passphrase.",
        references: refs("https://haveibeenpwned.com/Passwords"),
      },
      {
        severity: "HIGH",
        category: "Weak Password",
        title: "Common password pattern detected",
        description: "Credential matches a well-known common-password list and uses a keyboard sequence.",
        evidence: "Common password: true; Keyboard/sequence pattern: true; Entropy ~28 bits",
        remediation: "Use a unique 16+ character passphrase with mixed character classes.",
        references: refs(),
      },
      {
        severity: "MEDIUM",
        category: "Password Policy",
        title: "Missing symbol and insufficient length",
        description: "One credential lacks symbols and is under 12 characters.",
        evidence: "Length: 9; symbol=false; Strength score: 2/4",
        remediation: "Enforce minimum 12 characters with upper, lower, digit, and symbol requirements.",
        references: refs(),
      },
    ],
  },
  {
    name: "edge-gateway.example",
    type: "NETWORK",
    reference: "edge-gateway.example",
    riskScore: 72,
    monitoring: { enabled: true, interval: 12 },
    createdAgo: 3,
    scannedAgo: 0.4,
    summary:
      "Network recon found RDP and Redis exposed to the internet, missing DMARC, and a TLS certificate nearing expiry.",
    findings: [
      {
        severity: "CRITICAL",
        category: "Exposed Service",
        title: "RDP (3389) open to the internet",
        description: "Remote Desktop is reachable from the public network, a frequent ransomware entry point.",
        evidence: "3389/tcp (RDP) open",
        remediation: "Block 3389 at the edge firewall; require VPN + MFA for admin access.",
        references: refs("https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-075a"),
      },
      {
        severity: "HIGH",
        category: "Exposed Service",
        title: "Redis (6379) exposed without network restriction",
        description: "Unauthenticated Redis on the public internet can lead to remote code execution or data theft.",
        evidence: "6379/tcp (Redis) open",
        remediation: "Bind Redis to localhost/private VPC only; enable AUTH and TLS.",
        references: refs(),
      },
      {
        severity: "HIGH",
        category: "Email Security",
        title: "No DMARC record",
        description: "Domain lacks a DMARC policy, enabling email spoofing of the brand.",
        evidence: "No DMARC record found at _dmarc.edge-gateway.example",
        remediation: "Publish a DMARC TXT record starting with p=none, then move to quarantine/reject.",
        references: refs("https://dmarc.org/"),
      },
      {
        severity: "MEDIUM",
        category: "TLS",
        title: "Certificate expires within 14 days",
        description: "HTTPS certificate is nearing expiry and may cause outages or trust warnings.",
        evidence: "port 443: expiresIn=11d authorized=true protocol=TLSv1.3",
        remediation: "Renew via ACME/Let's Encrypt and automate renewal monitoring.",
        references: refs(),
      },
    ],
  },
];

function scanConfigFor(t) {
  if (t.type === "WEBSITE") return JSON.stringify({ type: "WEBSITE", url: t.reference, authorized: true, activeTests: true });
  if (t.type === "CODE") return JSON.stringify({ type: "CODE", code: "// demo source", filename: t.reference });
  if (t.type === "NETWORK") return JSON.stringify({ type: "NETWORK", host: t.reference, authorized: true });
  if (t.type === "PASSWORD") return null;
  return JSON.stringify({ type: "DEPENDENCY", manifestContent: "demo", manifest: "auto" });
}

async function ensureAdmin() {
  const passwordHash = await bcrypt.hash(ADMIN_PASSWORD, 12);
  // Do not overwrite passwordHash on every boot — only set on create.
  // Use ADMIN_PASSWORD_FORCE=1 to push env password onto the admin account.
  const forcePassword = process.env.ADMIN_PASSWORD_FORCE === "1";
  const admin = await prisma.user.upsert({
    where: { email: ADMIN_EMAIL },
    update: {
      ...(forcePassword ? { passwordHash } : {}),
      role: "ADMIN",
      plan: "AGENCY",
      status: "ACTIVE",
      name: "Admin",
    },
    create: {
      email: ADMIN_EMAIL,
      passwordHash,
      role: "ADMIN",
      plan: "AGENCY",
      status: "ACTIVE",
      name: "Admin",
    },
  });

  // Reassign any legacy-owner rows from the auth migration.
  await prisma.target.updateMany({
    where: { userId: "legacy-owner" },
    data: { userId: admin.id },
  });
  await prisma.user.deleteMany({ where: { id: "legacy-owner" } }).catch(() => null);

  return admin;
}

async function main() {
  const admin = await ensureAdmin();
  console.log(`Admin ready: ${admin.email}`);

  const seedDemo = process.env.SEED_DEMO !== "0";
  if (!seedDemo) {
    console.log("SEED_DEMO=0 — skipped demo targets.");
    return;
  }

  // Clear existing demo data for this admin only.
  await prisma.alert.deleteMany({ where: { target: { userId: admin.id } } });
  await prisma.finding.deleteMany({ where: { scan: { target: { userId: admin.id } } } });
  await prisma.scan.deleteMany({ where: { target: { userId: admin.id } } });
  await prisma.target.deleteMany({ where: { userId: admin.id } });

  for (const t of TARGETS) {
    const target = await prisma.target.create({
      data: {
        userId: admin.id,
        name: t.name,
        type: t.type,
        reference: t.reference,
        monitoringEnabled: t.monitoring.enabled,
        intervalHours: t.monitoring.interval,
        lastScannedAt: daysAgo(t.scannedAgo),
        scanConfig: scanConfigFor(t),
        createdAt: daysAgo(t.createdAgo),
      },
    });

    const scan = await prisma.scan.create({
      data: {
        targetId: target.id,
        status: "DONE",
        type: t.type,
        summary: t.summary,
        riskScore: t.riskScore,
        createdAt: daysAgo(t.scannedAgo),
      },
    });

    await prisma.finding.createMany({
      data: t.findings.map((f) => ({
        scanId: scan.id,
        title: f.title,
        severity: f.severity,
        category: f.category,
        description: f.description,
        evidence: f.evidence,
        remediation: f.remediation,
        references: f.references,
        createdAt: daysAgo(t.scannedAgo),
      })),
    });

    t._targetId = target.id;
    t._scanId = scan.id;
  }

  const byName = Object.fromEntries(TARGETS.map((t) => [t.name, t]));
  const alertData = [
    {
      name: "corporate-website.com",
      severity: "HIGH",
      kind: "NEW_FINDING",
      title: "New HIGH issue on corporate-website.com: Reflected XSS on search parameter",
      message: "A re-scan detected a newly reflected payload on /search. Apply output encoding and a CSP.",
      read: false,
      ago: 0.1,
    },
    {
      name: "payment-api",
      severity: "CRITICAL",
      kind: "RISK_INCREASE",
      title: "Risk increased for payment-api",
      message: "Risk score rose from 70 to 85/100 since the last re-scan.",
      read: false,
      ago: 0.2,
    },
    {
      name: "legacy-auth",
      severity: "HIGH",
      kind: "NEW_FINDING",
      title: "New HIGH issue on legacy-auth: requests 2.20.0 - credential leak on redirect",
      message: "A newly published advisory affects a pinned dependency. Upgrade requests to a patched release.",
      read: false,
      ago: 1,
    },
    {
      name: "edge-gateway.example",
      severity: "CRITICAL",
      kind: "NEW_FINDING",
      title: "New CRITICAL issue on edge-gateway.example: RDP (3389) open to the internet",
      message: "A network re-scan detected RDP exposed publicly. Block at the edge and require VPN.",
      read: false,
      ago: 0.4,
    },
    {
      name: "marketing-site",
      severity: "LOW",
      kind: "NEW_FINDING",
      title: "New LOW issue on marketing-site: Referrer-Policy not set",
      message: "Minor hardening opportunity found during a re-scan.",
      read: true,
      ago: 2,
    },
  ];

  for (const a of alertData) {
    const t = byName[a.name];
    await prisma.alert.create({
      data: {
        targetId: t._targetId,
        scanId: t._scanId,
        severity: a.severity,
        kind: a.kind,
        title: a.title,
        message: a.message,
        read: a.read,
        createdAt: daysAgo(a.ago),
      },
    });
  }

  const totals = await prisma.$transaction([
    prisma.target.count({ where: { userId: admin.id } }),
    prisma.scan.count({ where: { target: { userId: admin.id } } }),
    prisma.finding.count({ where: { scan: { target: { userId: admin.id } } } }),
    prisma.alert.count({ where: { target: { userId: admin.id } } }),
  ]);
  console.log(`Seeded: ${totals[0]} targets, ${totals[1]} scans, ${totals[2]} findings, ${totals[3]} alerts.`);
  console.log(`Login: ${ADMIN_EMAIL} / (ADMIN_PASSWORD)`);
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(() => prisma.$disconnect());
