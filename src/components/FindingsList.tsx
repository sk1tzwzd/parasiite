"use client";

import { useState } from "react";
import Link from "next/link";
import { ChevronDown, ExternalLink, Crosshair } from "lucide-react";
import { SeverityBadge } from "./SeverityBadge";
import { SEVERITIES, type Severity } from "@/lib/types";

export interface FindingView {
  id: string;
  title: string;
  severity: string;
  category: string;
  description: string;
  evidence: string | null;
  remediation: string | null;
  references: string | null;
  confidence?: "OBSERVED" | "UNCONFIRMED";
  duplicateCount?: number;
}

function parseRefs(raw: string | null): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((r) => typeof r === "string") : [];
  } catch {
    return [];
  }
}

/** Only certified proposal types are shown as actionable; the API still denies everything else. */
function isArmable(f: FindingView): boolean {
  const hay = `${f.category} ${f.title} ${f.description}`.toLowerCase();
  if (/\b(sql injection|sqli|sqlmap)\b/.test(hay)) return true;
  if (/\bwordpress\b|\bwp-login\b|\bwp-admin\b/.test(hay)) return true;
  if (/\b(?:mysql|mariadb)\b/.test(hay) || /:3306\b/.test(hay)) return true;
  return (hay.includes("exposed ai service") || hay.includes("exposed infrastructure")) && /\b(ray|jupyter|docker|ollama)\b/.test(hay);
}

export function FindingsList({
  findings,
  readOnly = false,
  canExploit = false,
  novelIds,
  emptyTitle = "No entries in this section",
  emptyDescription = "No findings were classified here. This is not proof that the target is free of security issues.",
}: {
  findings: FindingView[];
  readOnly?: boolean;
  canExploit?: boolean;
  /** IDs of findings never seen before on this target (0day candidates). */
  novelIds?: Set<string>;
  emptyTitle?: string;
  emptyDescription?: string;
}) {
  const order = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));
  const sorted = [...findings].sort(
    (a, b) => (order[a.severity as Severity] ?? 99) - (order[b.severity as Severity] ?? 99)
  );

  if (findings.length === 0) {
    return (
      <div className="card grid place-items-center gap-2 p-8 text-center">
        <p className="font-medium">{emptyTitle}</p>
        <p className="text-sm text-[var(--muted)]">{emptyDescription}</p>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {sorted.map((f) => (
        <FindingCard key={f.id} finding={f} readOnly={readOnly} canExploit={canExploit} novel={novelIds?.has(f.id) ?? false} />
      ))}
    </div>
  );
}

function FindingCard({ finding, readOnly = false, canExploit = false, novel = false }: { finding: FindingView; readOnly?: boolean; canExploit?: boolean; novel?: boolean }) {
  const [open, setOpen] = useState(false);
  const refs = parseRefs(finding.references);
  const armable = canExploit && !readOnly && isArmable(finding);

  return (
    <div className="card overflow-hidden">
      <button onClick={() => setOpen((o) => !o)} className="flex w-full items-center gap-3 p-4 text-left">
        <SeverityBadge severity={finding.severity as Severity} />
        <div className="min-w-0 flex-1">
          <p className="truncate font-medium">
            {finding.title}
            {novel && (
              <span className="badge badge-accent ml-2 align-middle" title="First time this class of issue appeared on this target — a 0day candidate">
                NEW
              </span>
            )}
          </p>
          <p className="flex flex-wrap items-center gap-2 text-xs text-[var(--muted)]">
            <span>{finding.category}</span>
            {finding.confidence && (
              <span className="badge">{finding.confidence === "OBSERVED" ? "Observed evidence" : "Unconfirmed"}</span>
            )}
            {(finding.duplicateCount ?? 1) > 1 && <span>{finding.duplicateCount} identical rows merged</span>}
          </p>
        </div>
        <ChevronDown size={18} className={`shrink-0 text-[var(--muted)] transition-transform ${open ? "rotate-180" : ""}`} />
      </button>
      {open && (
        <div className="space-y-4 border-t border-[var(--border)] p-4 text-sm">
          <Section title="Description">
            <p className="whitespace-pre-wrap text-[var(--foreground)]">{finding.description}</p>
          </Section>
          {finding.evidence && (
            <Section title="Evidence">
              <pre className="overflow-x-auto rounded-lg bg-[var(--surface-2)] p-3 font-mono text-xs text-[var(--foreground)]">
                {finding.evidence}
              </pre>
            </Section>
          )}
          {finding.remediation && (
            <Section title="Remediation">
              <p className="whitespace-pre-wrap text-[var(--foreground)]">{finding.remediation}</p>
            </Section>
          )}
          {refs.length > 0 && (
            <Section title="References">
              <ul className="space-y-1">
                {refs.map((r) => {
                  const isUrl = /^https?:\/\//.test(r);
                  return (
                    <li key={r}>
                      {isUrl ? (
                        <a href={r} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-[var(--accent)] hover:underline">
                          {r} <ExternalLink size={12} />
                        </a>
                      ) : (
                        <span className="text-[var(--muted)]">{r}</span>
                      )}
                    </li>
                  );
                })}
              </ul>
            </Section>
          )}
          {armable && (
            <Section title="Exploit">
              <div className="space-y-2">
                <Link href={`/app/admin/campaigns?findingId=${encodeURIComponent(finding.id)}`} className="btn-danger btn-sm inline-flex items-center gap-1.5">
                  <Crosshair size={14} /> Prepare campaign
                </Link>
                <p className="text-xs text-[var(--muted)]">
                  Review an exact connector, scope and access assertion. Nothing executes until a separate approval.
                </p>
              </div>
            </Section>
          )}
        </div>
      )}
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <p className="label mb-1">{title}</p>
      {children}
    </div>
  );
}
