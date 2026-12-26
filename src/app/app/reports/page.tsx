"use client";

import { useCallback, useEffect, useState } from "react";
import { Loader2, FileText, Download, RefreshCw } from "lucide-react";

type Report = {
  id: string;
  title: string;
  severity: string;
  vulnClass: string;
  target: string;
  status: string;
  createdAt: string;
  reportedAt: string | null;
  findingId: string | null;
  exploitRunId: string | null;
};

type ReportDetail = Report & {
  description: string;
  reproSteps: string;
  impact: string;
  remediation: string;
  evidence: string | null;
  references: string | null;
  asset: string | null;
};

function severityBadge(sev: string) {
  const cls =
    sev === "CRITICAL"
      ? "badge badge-error"
      : sev === "HIGH"
        ? "badge badge-warning"
        : sev === "MEDIUM"
          ? "badge badge-info"
          : "badge";
  return <span className={cls}>{sev}</span>;
}

function statusBadge(status: string) {
  return status === "REPORTED" ? (
    <span className="badge badge-success">REPORTED</span>
  ) : status === "DISMISSED" ? (
    <span className="badge">DISMISSED</span>
  ) : (
    <span className="badge badge-info">DRAFT</span>
  );
}

export default function ReportsPage() {
  const [reports, setReports] = useState<Report[]>([]);
  const [counts, setCounts] = useState<{ status: string; _count: { _all: number } }[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState("");
  const [selected, setSelected] = useState<ReportDetail | null>(null);
  const [busy, setBusy] = useState(false);
  const [scanId, setScanId] = useState("");

  const load = useCallback(async () => {
    const params = new URLSearchParams();
    if (statusFilter) params.set("status", statusFilter);
    const res = await fetch(`/api/reports?${params.toString()}`, { cache: "no-store" });
    if (res.ok) {
      const data = await res.json();
      setReports(data.reports ?? []);
      setCounts(data.counts ?? []);
    }
    setLoading(false);
  }, [statusFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  async function openReport(id: string) {
    setSelected(null);
    const res = await fetch(`/api/reports/${id}`, { cache: "no-store" });
    if (res.ok) setSelected(await res.json());
  }

  async function setStatus(id: string, status: string) {
    setBusy(true);
    try {
      await fetch(`/api/reports/${id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status }),
      });
      await load();
      if (selected?.id === id) await openReport(id);
    } finally {
      setBusy(false);
    }
  }

  async function generateFromScan() {
    if (!scanId.trim()) return;
    setBusy(true);
    try {
      const res = await fetch("/api/reports", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scanId: scanId.trim() }),
      });
      if (res.ok) {
        await res.json();
        setScanId("");
        await load();
      }
    } finally {
      setBusy(false);
    }
  }

  const drafts = counts.filter((c) => c.status === "DRAFT").reduce((a, c) => a + c._count._all, 0);
  const reported = counts.filter((c) => c.status === "REPORTED").reduce((a, c) => a + c._count._all, 0);

  return (
    <div>
      <div className="mb-6 flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <FileText size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">Bug Bounty Reports</h1>
          <p className="text-sm text-[var(--muted)]">
            Disclosure-ready reports for every exploitable finding: severity, repro steps, impact, remediation, evidence. Mark as REPORTED after you submit it.
          </p>
        </div>
      </div>

      <div className="card mb-6 p-4">
        <label className="label">Generate reports from a scan</label>
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input max-w-md"
            placeholder="scan id (from the Scans page URL)"
            value={scanId}
            onChange={(e) => setScanId(e.target.value)}
          />
          <button className="btn btn-secondary" onClick={generateFromScan} disabled={busy || !scanId.trim()}>
            {busy ? <Loader2 size={16} className="animate-spin" /> : <RefreshCw size={16} />}
            Generate drafts (HIGH+ findings)
          </button>
        </div>
        <p className="mt-2 text-xs text-[var(--muted)]">
          Reports are also auto-generated for every exploit that crosses a data or code boundary.
        </p>
      </div>

      <div className="card mb-4 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <select className="input max-w-[180px]" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All statuses</option>
            <option value="DRAFT">DRAFT</option>
            <option value="REPORTED">REPORTED</option>
            <option value="DISMISSED">DISMISSED</option>
          </select>
          <p className="ml-auto text-xs text-[var(--muted)]">
            {drafts} drafts · {reported} reported
          </p>
        </div>
      </div>

      {loading ? (
        <div className="flex items-center gap-2 text-sm text-[var(--muted)]">
          <Loader2 size={16} className="animate-spin" /> Loading reports…
        </div>
      ) : reports.length === 0 ? (
        <p className="text-sm text-[var(--muted)]">No reports yet — generate from a scan above or arm an exploit.</p>
      ) : (
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-left text-xs text-[var(--muted)]">
                <th className="p-3">Title</th>
                <th className="p-3">Severity</th>
                <th className="p-3">Target</th>
                <th className="p-3">Status</th>
                <th className="p-3">Created</th>
                <th className="p-3"></th>
              </tr>
            </thead>
            <tbody>
              {reports.map((r) => (
                <tr key={r.id} className="border-b last:border-0 hover:bg-[var(--surface-2)]">
                  <td className="p-3">
                    <button className="text-left font-medium hover:underline" onClick={() => openReport(r.id)}>
                      {r.title}
                    </button>
                    <div className="text-xs text-[var(--muted)]">{r.vulnClass}</div>
                  </td>
                  <td className="p-3">{severityBadge(r.severity)}</td>
                  <td className="p-3 text-xs">{r.target}</td>
                  <td className="p-3">{statusBadge(r.status)}</td>
                  <td className="p-3 text-xs text-[var(--muted)]">{new Date(r.createdAt).toLocaleDateString()}</td>
                  <td className="p-3">
                    <div className="flex items-center gap-2">
                      <a className="btn btn-secondary btn-xs" href={`/api/reports/${r.id}?format=markdown`}>
                        <Download size={14} /> .md
                      </a>
                      {r.status === "DRAFT" && (
                        <button className="btn btn-primary btn-xs" onClick={() => setStatus(r.id, "REPORTED")} disabled={busy}>
                          Mark reported
                        </button>
                      )}
                      {r.status !== "DISMISSED" && r.status !== "REPORTED" && (
                        <button className="btn btn-xs" onClick={() => setStatus(r.id, "DISMISSED")} disabled={busy}>
                          Dismiss
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selected && (
        <div className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4" onClick={() => setSelected(null)}>
          <div
            className="card max-h-[85vh] w-full max-w-3xl overflow-y-auto p-6"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-4 flex items-start justify-between gap-4">
              <h2 className="text-lg font-semibold">{selected.title}</h2>
              <button className="btn btn-xs" onClick={() => setSelected(null)}>
                Close
              </button>
            </div>
            <div className="mb-4 flex flex-wrap gap-2">
              {severityBadge(selected.severity)}
              {statusBadge(selected.status)}
              <span className="badge">{selected.vulnClass}</span>
              <span className="badge">{selected.target}</span>
            </div>
            <section className="mb-4">
              <h3 className="label">Description</h3>
              <p className="text-sm">{selected.description}</p>
            </section>
            <section className="mb-4">
              <h3 className="label">Steps to reproduce</h3>
              <pre className="whitespace-pre-wrap rounded bg-[var(--surface-2)] p-3 text-xs">{selected.reproSteps}</pre>
            </section>
            <section className="mb-4">
              <h3 className="label">Impact</h3>
              <p className="text-sm">{selected.impact}</p>
            </section>
            <section className="mb-4">
              <h3 className="label">Remediation</h3>
              <p className="text-sm">{selected.remediation}</p>
            </section>
            {selected.evidence && (
              <section className="mb-4">
                <h3 className="label">Evidence</h3>
                <pre className="max-h-64 overflow-y-auto whitespace-pre-wrap rounded bg-[var(--surface-2)] p-3 text-xs">
                  {selected.evidence}
                </pre>
              </section>
            )}
            <div className="flex gap-2">
              <a className="btn btn-secondary" href={`/api/reports/${selected.id}?format=markdown`}>
                <Download size={16} /> Download .md
              </a>
              {selected.status === "DRAFT" && (
                <button className="btn btn-primary" onClick={() => setStatus(selected.id, "REPORTED")} disabled={busy}>
                  Mark reported
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
