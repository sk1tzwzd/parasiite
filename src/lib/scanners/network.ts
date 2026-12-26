import dns from "node:dns/promises";
import { analyze } from "../claude";
import { computeRiskScore, type AnalysisResult, type FindingInput, type Severity } from "../types";
import { checkHeartbleed, heartbleedEvidenceLine, heartbleedFinding } from "./heartbleed";
import { deepTls, probePort, resolvePublicHost } from "./net-probe";

// Common service ports — connection attempt only (no banner grabbing / exploitation).
const COMMON_PORTS = [
  21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
  1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017,
];

const PORT_LABELS: Record<number, string> = {
  21: "FTP",
  22: "SSH",
  23: "Telnet",
  25: "SMTP",
  53: "DNS",
  80: "HTTP",
  110: "POP3",
  111: "RPCbind",
  135: "MSRPC",
  139: "NetBIOS",
  143: "IMAP",
  443: "HTTPS",
  445: "SMB",
  993: "IMAPS",
  995: "POP3S",
  1433: "MSSQL",
  1521: "Oracle",
  3306: "MySQL",
  3389: "RDP",
  5432: "PostgreSQL",
  5900: "VNC",
  6379: "Redis",
  8080: "HTTP-alt",
  8443: "HTTPS-alt",
  27017: "MongoDB",
};

async function scanPorts(host: string, ports: number[]): Promise<{ port: number; service: string }[]> {
  const open: { port: number; service: string }[] = [];
  // Limit concurrency to avoid looking like a flood.
  const batch = 8;
  for (let i = 0; i < ports.length; i += batch) {
    const slice = ports.slice(i, i + batch);
    const results = await Promise.all(slice.map(async (port) => ({ port, open: await probePort(host, port) })));
    for (const r of results) {
      if (r.open) open.push({ port: r.port, service: PORT_LABELS[r.port] ?? "unknown" });
    }
  }
  return open;
}

async function collectDns(host: string): Promise<Record<string, string[]>> {
  const out: Record<string, string[]> = {};
  const tryResolve = async (type: "A" | "AAAA" | "MX" | "TXT" | "NS" | "CNAME" | "SOA") => {
    try {
      if (type === "A") out.A = (await dns.resolve4(host)).map(String);
      else if (type === "AAAA") out.AAAA = (await dns.resolve6(host)).map(String);
      else if (type === "MX") out.MX = (await dns.resolveMx(host)).map((m) => `${m.priority} ${m.exchange}`);
      else if (type === "TXT") out.TXT = (await dns.resolveTxt(host)).map((t) => t.join(""));
      else if (type === "NS") out.NS = await dns.resolveNs(host);
      else if (type === "CNAME") out.CNAME = await dns.resolveCname(host);
      else if (type === "SOA") {
        const s = await dns.resolveSoa(host);
        out.SOA = [`${s.nsname} ${s.hostmaster} serial=${s.serial}`];
      }
    } catch {
      // record type absent is fine
    }
  };
  await Promise.all(["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA"].map((t) => tryResolve(t as "A")));
  return out;
}

function analyzeEmailDns(txt: string[], mx: string[]): string[] {
  const notes: string[] = [];
  const joined = txt.join("\n");
  const hasSpf = /v=spf1/i.test(joined);
  const hasDmarc = txt.some((t) => /v=DMARC1/i.test(t)) || false;
  // DKIM is usually on selector._domainkey — we note absence of obvious DKIM TXT on apex.
  const hasDkimHint = /DKIM1|v=DKIM1/i.test(joined);

  if (!mx.length) notes.push("No MX records — domain may not receive email (or uses external routing not visible).");
  if (!hasSpf) notes.push("No SPF record (v=spf1) found in TXT — spoofing risk for this domain.");
  else {
    const spf = txt.find((t) => /v=spf1/i.test(t))!;
    if (/\+all/i.test(spf)) notes.push(`SPF uses +all (pass all) — effectively useless: ${spf.slice(0, 120)}`);
    else if (/~all/i.test(spf)) notes.push(`SPF uses ~all (softfail) — consider -all for stricter policy: ${spf.slice(0, 120)}`);
    else if (/-all/i.test(spf)) notes.push(`SPF present with -all (hardfail): ${spf.slice(0, 120)}`);
    else notes.push(`SPF present: ${spf.slice(0, 120)}`);
  }

  // Check _dmarc via separate lookup is done by caller; here we only see apex TXT.
  if (!hasDmarc) notes.push("No DMARC (v=DMARC1) in apex TXT — check _dmarc.<domain> separately if missing.");
  if (!hasDkimHint) notes.push("No DKIM (v=DKIM1) visible on apex TXT (selectors live under *._domainkey).");

  return notes;
}

async function lookupDmarc(host: string): Promise<string | null> {
  try {
    const records = await dns.resolveTxt(`_dmarc.${host}`);
    return records.map((r) => r.join("")).find((t) => /v=DMARC1/i.test(t)) ?? null;
  } catch {
    return null;
  }
}

export interface NetworkScanInput {
  host: string;
  authorized: boolean;
  ports?: number[];
}

export async function scanNetwork({ host, authorized, ports }: NetworkScanInput): Promise<AnalysisResult> {
  if (!authorized) throw new Error("You must confirm you are authorized to scan this target.");
  const { host: hostname, ips } = await resolvePublicHost(host);
  const portList = (ports?.length ? ports : COMMON_PORTS).slice(0, 40);

  const [openPorts, dnsRecords, dmarc] = await Promise.all([
    scanPorts(hostname, portList),
    collectDns(hostname),
    lookupDmarc(hostname),
  ]);

  const emailNotes = analyzeEmailDns(dnsRecords.TXT ?? [], dnsRecords.MX ?? []);
  if (dmarc) emailNotes.push(`DMARC record on _dmarc.${hostname}: ${dmarc.slice(0, 200)}`);
  else emailNotes.push(`No DMARC record found at _dmarc.${hostname}`);

  // Deep TLS on 443 and 8443 if open (or always try 443).
  const tlsPorts = [443, 8443].filter((p) => openPorts.some((o) => o.port === p) || p === 443);
  const tlsResults = await Promise.all(tlsPorts.map((p) => deepTls(hostname, p)));

  // Heartbleed (CVE-2014-0160) active probe on TLS ports that handshook.
  const heartbleedPorts = tlsResults.filter((t) => t.ok).map((t) => t.port);
  const heartbleedResults = await Promise.all(
    heartbleedPorts.map(async (p) => ({ port: p, result: await checkHeartbleed(hostname, p) }))
  );

  // Risky open services for Claude to weight.
  const risky = openPorts.filter((o) =>
    [21, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379, 27017].includes(o.port)
  );

  const evidence = `Host: ${hostname}
Resolved IPs: ${ips.join(", ")}
Authorized scan: yes
Port probe method: TCP connect only (no banners, no exploits), timeout 1.2s, max ${portList.length} ports

Open ports (${openPorts.length}):
${openPorts.map((o) => `  ${o.port}/tcp (${o.service})`).join("\n") || "  (none of the probed ports responded)"}

Potentially sensitive services open:
${risky.map((o) => `  ${o.port}/tcp (${o.service})`).join("\n") || "  (none of the high-risk set)"}

DNS records:
${Object.entries(dnsRecords)
  .map(([k, v]) => `  ${k}: ${v.join(" | ") || "(empty)"}`)
  .join("\n") || "  (none)"}

Email authentication posture:
${emailNotes.map((n) => `  - ${n}`).join("\n")}

TLS deep check:
${tlsResults
  .map(
    (t) =>
      `  port ${t.port}: ok=${t.ok} protocol=${t.protocol ?? "?"} authorized=${t.authorized ?? "?"} subject=${t.subject ?? "?"} issuer=${t.issuer ?? "?"} expiresIn=${t.daysUntilExpiry ?? "?"}d fp=${t.fingerprint ?? "?"}${t.error ? ` error=${t.error}` : ""}`
  )
  .join("\n")}

Heartbleed (CVE-2014-0160) active probe:
${heartbleedResults.map(({ port, result }) => heartbleedEvidenceLine(port, result)).join("\n") || "  (no TLS ports to probe)"}`;

  const ai = await analyze({
    task: `Assess network and DNS security for this host. Cover: exposed risky services (Telnet, SMB, RDP, databases, Redis, Mongo, FTP), missing email auth (SPF/DMARC), weak SPF (+all/~all), TLS problems (expired/soon-expiring certs, unauthorized chain, old protocol), Heartbleed (treat a confirmed CVE-2014-0160 leak as CRITICAL), and general attack surface from open ports. Do not invent ports that are not listed. Give concrete remediation (firewall, disable service, harden TLS, publish SPF/DMARC).`,
    evidence,
  });

  // Merge deterministic Heartbleed findings so a confirmed leak is always
  // reported as CRITICAL regardless of the model's output.
  const deterministic: FindingInput[] = heartbleedResults
    .filter(({ result }) => result.vulnerable)
    .map(({ port, result }) => heartbleedFinding(hostname, port, result));

  // Deterministic exposure findings so FTP / databases can be armed without
  // waiting on the model to phrase the port the right way.
  for (const o of risky) {
    const db = /mysql|mongo|postgres|mssql|redis/i.test(o.service);
    deterministic.push({
      title: `Exposed ${o.service} on ${hostname}:${o.port}`,
      severity: "HIGH",
      category: o.port === 21 ? "FTP" : db ? "Exposed Database" : "Exposed Service",
      description: `${o.service} (${o.port}/tcp) accepts connections from the scanner. Unauthenticated or weakly authenticated services on this port are commonly taken over.`,
      evidence: `Host: ${hostname}\n${o.port}/tcp (${o.service}) open\nResolved IPs: ${ips.join(", ")}`,
      remediation: "Restrict the port to a management network, require authentication, and disable the service if it is not needed.",
      references: [],
    });
  }

  // Subdomain takeover check: enumerate + resolve CNAMEs, flag dangling records.
  try {
    const { enumerateSubdomains, checkTakeover } = await import("./subdomain-takeover");
    const subs = await enumerateSubdomains(hostname);
    const hits = (await Promise.allSettled(subs.map((s) => checkTakeover(s))))
      .map((r) => (r.status === "fulfilled" ? r.value : null))
      .filter((h): h is NonNullable<typeof h> => !!h);
    for (const hit of hits) {
      deterministic.push({
        title: `Subdomain takeover: ${hit.subdomain} (${hit.service})`,
        severity: "HIGH",
        category: "Subdomain Takeover",
        description: `${hit.subdomain} has a dangling CNAME to ${hit.cname} (${hit.service}). The service was deleted but DNS still points at it — an attacker who claims the resource controls content on the victim's own subdomain.`,
        evidence: hit.evidence,
        remediation: "Remove or update the stale DNS record. Audit CI/CD for deleted resources that leave CNAMEs behind.",
        references: ["https://developer.mozilla.org/docs/Web/Security/Subdomain_takeovers"],
      });
    }
  } catch {
    /* crt.sh or DNS resolution unavailable — network scan continues */
  }

  const findings = [...deterministic, ...ai.findings];
  const seen = new Set<string>();
  const deduped = findings.filter((f) => {
    const key = `${f.category}|${f.title}`.toLowerCase();
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  const riskScore =
    deduped.length > 0 ? computeRiskScore(deduped.map((f) => ({ severity: f.severity as Severity }))) : ai.riskScore ?? 0;

  return { summary: ai.summary, riskScore, findings: deduped, evidence };
}
