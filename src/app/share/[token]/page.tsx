import type { Metadata } from "next";
import { AlertTriangle, Shield } from "lucide-react";
import { FindingsList } from "@/components/FindingsList";
import { SeverityBadge } from "@/components/SeverityBadge";
import { ShareUnlockForm } from "@/components/ShareUnlockForm";
import { ParasiiteLogo } from "@/components/ParasiiteLogo";
import { loadSharedScan } from "@/lib/share-load";
import { SEVERITIES, type ScanType } from "@/lib/types";
import { outcomeLabel } from "@/lib/exploits/types";
import { buildReportModel } from "@/lib/report-insights";
import { SCAN_TYPE_META } from "@/lib/scan-meta";
import { formatDate } from "@/lib/utils";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Shared scan report",
  robots: { index: false, follow: false },
};

export default async function SharedScanPage({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;
  const result = await loadSharedScan(token);

  if (!result.ok) {
    return (
      <div className="mx-auto flex min-h-screen max-w-lg flex-col items-center justify-center gap-4 px-5 text-center">
        <ParasiiteLogo size={40} />
        <AlertTriangle className="text-[var(--sev-high)]" size={28} />
        <h1 className="text-xl font-semibold">Link unavailable</h1>
        <p className="text-sm text-[var(--muted)]">
          {result.reason === "expired"
            ? "This share link has expired."
            : result.reason === "revoked"
              ? "This share link was revoked."
              : "This share link is invalid."}
        </p>
      </div>
    );
  }

  if (!result.unlocked) {
    const meta = SCAN_TYPE_META[result.meta.type as ScanType] ?? SCAN_TYPE_META.CODE;
    return (
      <div className="mx-auto flex min-h-screen max-w-lg flex-col items-center justify-center gap-6 px-5 py-12">
        <div className="flex flex-col items-center text-center">
          <ParasiiteLogo size={40} />
          <p className="eyebrow mt-3">Shared report</p>
          <p className="mt-2 text-sm text-[var(--muted)]">
            {meta.label} · {result.meta.targetName} · {formatDate(result.meta.createdAt)}
          </p>
        </div>
        <ShareUnlockForm token={token} />
      </div>
    );
  }

  const scan = result.scan;
  const meta = SCAN_TYPE_META[scan.type as ScanType] ?? SCAN_TYPE_META.CODE;
  const report = buildReportModel({
    status: scan.status,
    summary: scan.summary,
    evidence: scan.evidence,
    findings: scan.findings,
    exploitRuns: scan.exploitRuns,
  });
  const excludedChecks = report.needsReproduction.length + report.syntheticExploitFindingsExcluded;

  return (
    <div className="mx-auto min-h-screen max-w-4xl px-5 py-10">
      <header className="mb-8 flex flex-wrap items-center justify-between gap-4 border-b pb-6">
        <div className="flex items-center gap-3">
          <ParasiiteLogo size={36} />
          <div>
            <p className="eyebrow">Shared assessment report</p>
            <h1 className="text-xl font-semibold">{scan.targetName}</h1>
            <p className="text-xs text-[var(--muted)]">
              {meta.label}
              {scan.targetReference ? ` · ${scan.targetReference}` : ""} · {formatDate(scan.createdAt)}
            </p>
          </div>
        </div>
        <p className="badge">
          <Shield size={12} className="text-[var(--accent)]" /> Password-protected · read-only
        </p>
      </header>

      <div className="space-y-6">
        <section className="card space-y-4 p-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="max-w-xl">
              <p className="label">Assessment result</p>
              <h2 className="mt-1 text-2xl font-semibold tracking-tight">{report.headline}</h2>
              <p className="mt-2 text-sm text-[var(--muted)]">{report.headlineDetail}</p>
            </div>
            <span className={`badge ${report.coverage.state === "PARTIAL" ? "badge-warning" : ""}`}>
              {report.coverage.label}
            </span>
          </div>

          <div>
            <p className="label mb-2">Unique supported findings</p>
            <div className="flex flex-wrap gap-3">
              {SEVERITIES.map((severity) =>
                report.counts[severity] ? (
                  <span key={severity} className="flex items-center gap-1.5 text-xs text-[var(--muted)]">
                    <SeverityBadge severity={severity} /> {report.counts[severity]}
                  </span>
                ) : null
              )}
              {report.uniqueFindingCount === 0 && <span className="text-sm text-[var(--muted)]">None</span>}
            </div>
          </div>

          <p className="border-t pt-3 text-xs leading-relaxed text-[var(--muted)]">
            Severity and confidence are separate. Identical rows are merged. {excludedChecks} unconfirmed or legacy
            synthetic attempt row(s) are excluded from this headline. No numeric score is shown because an aggregate
            cannot describe proof, exploitability, and coverage on its own.
          </p>
        </section>

        {(report.coverage.state !== "COMPLETED" || report.coverage.notes.length > 0) && (
          <section className="card space-y-2 border-[var(--warning)] p-5">
            <h2 className="flex items-center gap-2 text-sm font-semibold">
              <AlertTriangle size={16} className="text-[var(--warning)]" /> Coverage limitations
            </h2>
            <p className="text-sm text-[var(--muted)]">
              Absence of findings in a degraded or blocked check is not evidence that the target is secure.
            </p>
            {report.coverage.notes.map((note) => (
              <p key={note} className="whitespace-pre-wrap text-xs text-[var(--muted)]">
                {note}
              </p>
            ))}
          </section>
        )}

        {scan.summary && (
          <details className="card overflow-hidden">
            <summary className="cursor-pointer p-4 text-sm font-semibold">Scanner-generated summary</summary>
            <p className="border-t p-4 text-sm whitespace-pre-wrap text-[var(--muted)]">{scan.summary}</p>
          </details>
        )}

        {report.vulnerabilities.length > 0 && (
          <section>
            <h2 className="mb-1 text-sm font-semibold">Evidence-backed vulnerabilities ({report.vulnerabilities.length})</h2>
            <p className="mb-3 text-xs text-[var(--muted)]">
              Distinct findings with recorded evidence. Severity is retained; no compromise is implied without a
              boundary-crossing exploit outcome.
            </p>
            <FindingsList findings={report.vulnerabilities} readOnly />
          </section>
        )}

        {report.hardening.length > 0 && (
          <section>
            <h2 className="mb-1 text-sm font-semibold">Security posture &amp; hardening ({report.hardening.length})</h2>
            <p className="mb-3 text-xs text-[var(--muted)]">
              Configuration, exposure and defensive-control observations. These are not presented as CVEs or breaches.
            </p>
            <FindingsList findings={report.hardening} readOnly />
          </section>
        )}

        {report.needsReproduction.length > 0 && (
          <details className="card overflow-hidden">
            <summary className="cursor-pointer p-4 text-sm font-semibold">
              Needs reproduction ({report.needsReproduction.length}) · excluded from headline severity
            </summary>
            <div className="border-t p-4">
              <p className="mb-3 text-xs text-[var(--muted)]">
                Heuristic, incomplete or unconfirmed checks. They are leads for manual verification, not High-confidence findings.
              </p>
              <FindingsList findings={report.needsReproduction} readOnly />
            </div>
          </details>
        )}

        {report.uniqueFindingCount === 0 && report.needsReproduction.length === 0 && (
          <section className="card p-5 text-sm text-[var(--muted)]">
            No reportable findings were recorded. This does not prove that the target has no vulnerabilities; review the
            coverage statement above.
          </section>
        )}

        {report.exploitRuns.length > 0 && (
          <section className="card space-y-4 p-5">
            <div>
              <h2 className="text-sm font-semibold">Exploit attempts &amp; outcomes ({report.exploitRuns.length})</h2>
              <p className="mt-1 text-xs text-[var(--muted)]">
                Identical attempts are merged. Only data access, code execution or persistence counts as a crossed
                security boundary; validation and delivery alone do not prove compromise.
              </p>
            </div>
            {report.exploitRuns.map((run, index) => (
              <div key={`${run.kind}-${index}`} className="space-y-2 border-t border-[var(--border)] pt-3 text-sm first:border-0 first:pt-0">
                <div className="flex flex-wrap items-center gap-2">
                  {run.boundaryCrossed && run.recordedTarget ? (
                    <SeverityBadge severity={run.outcome === "DATA_ACCESSED" ? "HIGH" : "CRITICAL"} />
                  ) : (
                    <span className="badge">{run.outcome === "VALIDATED" ? "Validated only" : "Attempt only"}</span>
                  )}
                  <span className="font-medium">{run.kind}</span>
                  <span className="badge">{outcomeLabel(run.outcome)}</span>
                  {run.duplicateCount > 1 && <span className="text-xs text-[var(--muted)]">{run.duplicateCount} merged</span>}
                </div>
                <p className="text-xs text-[var(--muted)]">
                  {run.recordedTarget ? (
                    <code className="break-all">{run.target}</code>
                  ) : (
                    <span className="text-[var(--warning)]">Target URL not recorded — this row cannot support a High-severity claim.</span>
                  )}
                  {" · "}
                  {run.createdAt ? formatDate(run.createdAt) : "Timestamp not recorded"}
                </p>
                <p className="text-xs text-[var(--muted)]">
                  {run.boundaryCrossed
                    ? outcomeLabel(run.outcome) + " — inspect the captured evidence below."
                    : run.outcome === "VALIDATED"
                      ? "A weakness or reachable path was validated; data access or code execution was not proven."
                      : `Attempted (${run.status.toLowerCase()}); no exploitation was proven.`}
                  {run.storeSecrets ? " Evidence may contain unredacted secrets." : ""}
                </p>
                {run.sideEffects && (
                  <p className="text-xs text-[var(--muted)]">Side effects: {run.sideEffects.replace(/\n/g, "; ")}</p>
                )}
                {run.evidence && (
                  <pre className="max-h-56 overflow-auto rounded-lg bg-[var(--surface-2)] p-3 font-mono text-xs whitespace-pre-wrap text-[var(--foreground)]">
                    {run.evidence.slice(0, 4000)}
                  </pre>
                )}
              </div>
            ))}
          </section>
        )}
      </div>

      <footer className="mt-12 border-t pt-6 text-center text-xs text-[var(--muted)]">
        Prepared with PARASIITE · Authorized security testing only · Report findings require independent reproduction before remediation decisions
      </footer>
    </div>
  );
}
