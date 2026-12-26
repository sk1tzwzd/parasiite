import Link from "next/link";
import { notFound } from "next/navigation";
import { ArrowLeft, AlertTriangle, Mail, Phone, Shield } from "lucide-react";
import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/auth/guards";
import { RiskGauge } from "@/components/RiskGauge";
import { FindingsList } from "@/components/FindingsList";
import { ChatPanel } from "@/components/ChatPanel";
import { DeleteButton } from "@/components/DeleteButton";
import { SeverityBadge } from "@/components/SeverityBadge";
import { SEVERITIES, type Severity, type ScanType } from "@/lib/types";
import { SCAN_TYPE_META } from "@/lib/scan-meta";
import { formatDate } from "@/lib/utils";
import { canUseLeads } from "@/lib/auth/guards";
import { SaveAsLeadButton } from "@/components/SaveAsLeadButton";
import { ShareScanButton } from "@/components/ShareScanButton";
import { ScanRunningPoller } from "@/components/ScanRunningPoller";
import { ExploitConsole } from "@/components/ExploitConsole";
import { computeNovelFindingIds } from "@/lib/finding-novelty";

export const dynamic = "force-dynamic";

function parseContactEvidence(evidence: string | null) {
  if (!evidence) {
    return {
      emails: [] as string[],
      phones: [] as string[],
      securityUrl: null as string | null,
      pages: [] as string[],
      whoisDomain: null as string | null,
      registrar: null as string | null,
      registrantOrg: null as string | null,
      registrantName: null as string | null,
      abuseEmails: [] as string[],
    };
  }
  const emails: string[] = [];
  const phones: string[] = [];
  const pages: string[] = [];
  const abuseEmails: string[] = [];
  let securityUrl: string | null = null;
  let whoisDomain: string | null = null;
  let registrar: string | null = null;
  let registrantOrg: string | null = null;
  let registrantName: string | null = null;
  let inAbuse = false;

  for (const line of evidence.split("\n")) {
    const t = line.trim();
    if (/^Abuse emails:/i.test(t)) {
      inAbuse = true;
      continue;
    }
    if (/^Registry emails:/i.test(t) || /^Emails:/i.test(t)) {
      inAbuse = false;
      continue;
    }
    if (t.startsWith("WHOIS/RDAP domain:")) whoisDomain = t.replace(/^WHOIS\/RDAP domain:\s*/i, "").trim();
    else if (t.startsWith("Registrar:")) registrar = t.replace(/^Registrar:\s*/i, "").trim();
    else if (t.startsWith("Registrant org:")) registrantOrg = t.replace(/^Registrant org:\s*/i, "").trim();
    else if (t.startsWith("Registrant name:")) registrantName = t.replace(/^Registrant name:\s*/i, "").trim();
    else if (t.startsWith("security.txt:")) securityUrl = t.replace(/^security.txt:\s*/i, "").trim();
    else if (t.startsWith("- ") && t.includes("@")) {
      const e = t.slice(2).trim();
      if (inAbuse) abuseEmails.push(e);
      else emails.push(e);
    } else if (t.startsWith("- ") && !t.includes("http") && !t.includes("@")) {
      const rest = t.slice(2).trim();
      if (/^\+?[\d()\-\s.]{7,}$/.test(rest)) phones.push(rest);
    } else if (t.startsWith("- http")) pages.push(t.slice(2).trim());
  }
  return {
    emails: [...new Set(emails)],
    phones: [...new Set(phones)],
    securityUrl,
    pages: [...new Set(pages)],
    whoisDomain,
    registrar,
    registrantOrg,
    registrantName,
    abuseEmails: [...new Set(abuseEmails)],
  };
}

function Meta({ label, value }: { label: string; value: string }) {
  return (
    <p className="text-sm">
      <span className="text-xs font-medium text-[var(--muted)]">{label} </span>
      {value}
    </p>
  );
}

export default async function ScanDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const user = await requireUser();
  const { id } = await params;
  const scan = await prisma.scan.findFirst({
    where: { id, target: { userId: user.userId } },
    include: { target: true, findings: { orderBy: { createdAt: "asc" } } },
  });
  if (!scan) notFound();

  // Novelty: findings whose class never appeared on this target before are
  // 0day candidates and get flagged in the list.
  const novelIds = await computeNovelFindingIds(scan.id, scan.targetId);

  const meta = SCAN_TYPE_META[scan.type as ScanType] ?? SCAN_TYPE_META.CODE;
  const Icon = meta.icon;

  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of scan.findings) counts[f.severity as Severity] = (counts[f.severity as Severity] ?? 0) + 1;

  const contactFinding = scan.findings.find((f) => f.category === "Contact Information");
  const contacts = contactFinding ? parseContactEvidence(contactFinding.evidence) : null;
  const otherFindings = scan.findings.filter((f) => f.category !== "Contact Information");

  return (
    <div className="space-y-6">
      <Link href="/app/scans" className="inline-flex items-center gap-1.5 text-sm text-[var(--muted)] hover:text-[var(--foreground)]">
        <ArrowLeft size={15} /> Back to scans
      </Link>

      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex items-center gap-3">
          <span className="grid h-11 w-11 place-items-center rounded-xl bg-[var(--accent-soft)] text-[var(--accent)]">
            <Icon size={20} />
          </span>
          <div>
            <h1 className="text-xl font-semibold tracking-tight">{scan.target.name}</h1>
            <p className="text-sm text-[var(--muted)]">
              {meta.label}
              {scan.target.reference ? ` · ${scan.target.reference}` : ""} · {formatDate(scan.createdAt)}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <a href={`/api/reports/${scan.id}?format=md`} className="btn-secondary btn-sm">
            Export Markdown
          </a>
          <a href={`/api/reports/${scan.id}?format=html&print=1`} target="_blank" rel="noreferrer" className="btn-secondary btn-sm">
            Print / PDF
          </a>
          <ShareScanButton scanId={scan.id} disabled={scan.status !== "DONE"} />
          <Link href={`/app/scans/${scan.id}/compare`} className="btn-secondary btn-sm">
            Compare
          </Link>
          <DeleteButton
            url={`/api/scans/${scan.id}`}
            redirectTo="/app/scans"
            confirmMessage="Delete this scan and its findings? This cannot be undone."
            label="Delete scan"
          />
        </div>
      </div>

      <ScanRunningPoller scanId={scan.id} status={scan.status} />

      {scan.status === "ERROR" && (
        <div className="card flex items-start gap-3 border-[color-mix(in_srgb,var(--danger)_30%,transparent)] bg-[var(--danger-soft)] p-4 text-[var(--danger)]">
          <AlertTriangle size={18} className="mt-0.5 shrink-0" />
          <div>
            <p className="font-semibold">Scan failed</p>
            <p className="text-sm">{scan.error ?? "An unknown error occurred."}</p>
          </div>
        </div>
      )}

      {(scan.status === "RUNNING" || scan.status === "PENDING") && !scan.summary?.includes("Queued") && (
        <div className="card p-4 text-sm text-[var(--muted)]">
          {scan.summary || "Collecting crawl, Nuclei and SQLMap evidence…"}
        </div>
      )}

      {scan.status !== "ERROR" && scan.status !== "RUNNING" && scan.status !== "PENDING" && (
        <div className="grid gap-6 lg:grid-cols-3">
          <div className="space-y-6 lg:col-span-2">
            <div className="card flex flex-col gap-5 p-5 sm:flex-row sm:items-center">
              <RiskGauge score={scan.riskScore} />
              <div className="flex-1 space-y-3">
                <div>
                  <p className="label">Summary</p>
                  <p className="mt-1 text-sm">{scan.summary ?? "No summary available."}</p>
                </div>
                <div className="flex flex-wrap gap-2">
                  {SEVERITIES.map((s) =>
                    counts[s] > 0 ? (
                      <span key={s} className="flex items-center gap-1.5 text-xs text-[var(--muted)]">
                        <SeverityBadge severity={s} /> {counts[s]}
                      </span>
                    ) : null
                  )}
                </div>
              </div>
            </div>

            {contacts &&
              (contacts.emails.length > 0 ||
                contacts.phones.length > 0 ||
                contacts.securityUrl ||
                contacts.pages.length > 0 ||
                contacts.whoisDomain ||
                contacts.registrar ||
                contacts.abuseEmails.length > 0) && (
                <div className="card p-5">
                  <div className="flex items-center gap-2">
                    <Shield size={16} className="text-[var(--accent)]" />
                    <h2 className="text-sm font-semibold">Owner / security contacts</h2>
                  </div>
                  <p className="mt-1 text-xs text-[var(--muted)]">
                    Collected from the site and public WHOIS/RDAP records for coordinated disclosure.
                  </p>
                  {(contacts.whoisDomain || contacts.registrar || contacts.registrantOrg) && (
                    <div className="mt-3 space-y-1">
                      {contacts.whoisDomain && <Meta label="Domain" value={contacts.whoisDomain} />}
                      {contacts.registrar && <Meta label="Registrar" value={contacts.registrar} />}
                      {contacts.registrantOrg && <Meta label="Organisation" value={contacts.registrantOrg} />}
                      {contacts.registrantName && <Meta label="Registrant" value={contacts.registrantName} />}
                    </div>
                  )}
                  <div className="mt-4 grid gap-3 sm:grid-cols-2">
                    {contacts.emails.length > 0 && (
                      <div>
                        <p className="label mb-1 flex items-center gap-1.5">
                          <Mail size={12} /> Email
                        </p>
                        <ul className="space-y-1 text-sm">
                          {contacts.emails.map((e) => (
                            <li key={e}>
                              <a href={`mailto:${e}`} className="text-[var(--accent)] hover:underline">
                                {e}
                              </a>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {contacts.abuseEmails.length > 0 && (
                      <div>
                        <p className="label mb-1 flex items-center gap-1.5">
                          <Mail size={12} /> Registrar abuse
                        </p>
                        <ul className="space-y-1 text-sm">
                          {contacts.abuseEmails.map((e) => (
                            <li key={e}>
                              <a href={`mailto:${e}`} className="text-[var(--accent)] hover:underline">
                                {e}
                              </a>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {contacts.phones.length > 0 && (
                      <div>
                        <p className="label mb-1 flex items-center gap-1.5">
                          <Phone size={12} /> Phone
                        </p>
                        <ul className="space-y-1 text-sm">
                          {contacts.phones.map((p) => (
                            <li key={p}>
                              <a href={`tel:${p.replace(/\s/g, "")}`} className="text-[var(--accent)] hover:underline">
                                {p}
                              </a>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                  {(contacts.securityUrl || contacts.pages.length > 0) && (
                    <ul className="mt-3 space-y-1 text-xs text-[var(--muted)]">
                      {contacts.securityUrl && (
                        <li>
                          security.txt:{" "}
                          <a href={contacts.securityUrl} target="_blank" rel="noreferrer" className="text-[var(--accent)] hover:underline">
                            {contacts.securityUrl}
                          </a>
                        </li>
                      )}
                      {contacts.pages.slice(0, 5).map((u) => (
                        <li key={u}>
                          <a href={u} target="_blank" rel="noreferrer" className="text-[var(--accent)] hover:underline">
                            {u}
                          </a>
                        </li>
                      ))}
                    </ul>
                  )}
                  {canUseLeads(user) && (
                    <div className="mt-4">
                      <SaveAsLeadButton
                        source="SCAN"
                        company={contacts.registrantOrg || scan.target.name}
                        name={contacts.registrantName}
                        email={contacts.emails[0] || contacts.abuseEmails[0] || null}
                        phone={contacts.phones[0] || null}
                        website={scan.target.reference || (contacts.whoisDomain ? `https://${contacts.whoisDomain}` : null)}
                        notes={[
                          contacts.registrar ? `Registrar: ${contacts.registrar}` : null,
                          contacts.emails.length > 1 ? `Also: ${contacts.emails.slice(1).join(", ")}` : null,
                        ]
                          .filter(Boolean)
                          .join("\n")}
                        scanId={scan.id}
                        targetId={scan.targetId}
                      />
                    </div>
                  )}
                </div>
              )}

            <div>
              <h2 className="mb-3 text-sm font-semibold">
                Findings <span className="font-normal text-[var(--muted)]">({otherFindings.length})</span>
              </h2>
              <FindingsList findings={otherFindings} canExploit={user.role === "ADMIN" && user.exploitsEnabled} novelIds={novelIds} />
            </div>

            {user.role === "ADMIN" && user.exploitsEnabled && <ExploitConsole scanId={scan.id} />}

            {scan.evidence && (
              <details className="card overflow-hidden">
                <summary className="cursor-pointer px-4 py-3 text-sm font-semibold">
                  Scan evidence
                  <span className="ml-2 font-normal text-[var(--muted)]">crawl / probes / Nuclei / SQLMap audit trail</span>
                </summary>
                <pre className="max-h-[28rem] overflow-auto border-t bg-[var(--surface-2)] p-4 font-mono text-xs leading-relaxed text-[var(--foreground-2)] whitespace-pre-wrap break-words">
                  {scan.evidence}
                </pre>
              </details>
            )}
          </div>

          <div className="lg:sticky lg:top-20 lg:self-start">
            <ChatPanel scanId={scan.id} />
          </div>
        </div>
      )}
    </div>
  );
}
