"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Activity, Loader2 } from "lucide-react";

type Summary = {
  periodHours: number;
  credentials: {
    new: number; active: number; value: number; byKind: Record<string, number>;
    top: Array<{ id: string; kind: string; login: string | null; provider: string; masked: string; value: number; sourceUrl: string }>;
  };
  dumps: { count: number; bytes: number; credentialRows: number; byKind: Record<string, number>; recent: Array<{ id: string; kind: string; status: string; target: string; totalRows: number }> };
  runs: { total: number; succeeded: number; failed: number };
  campaigns: { total: number; failures: Array<{ id: string; connector: string; target: string; status: string; error: string | null }> };
  findings: { total: number; bySeverity: Record<string, number> };
  wallets: { withBalance: number; totalEth: number; top: Array<{ provider: string; address: string | null; balance: string | null; source: string }> };
  schedules: { active: number; stopped: Array<{ label: string; reason: string | null; nextRunAt: string | null }> };
  hunts: { active: number; errors: number };
  disk: { bytes: number; dumps: number };
};

function size(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export default function SummaryPage() {
  const [hours, setHours] = useState(24);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [digesting, setDigesting] = useState(false);
  const [digestNote, setDigestNote] = useState<string | null>(null);

  const load = useCallback(async (windowHours: number) => {
    setLoading(true); setError(null);
    try {
      const res = await fetch(`/api/admin/summary?hours=${windowHours}`, { cache: "no-store" });
      const data = await res.json().catch(() => ({}));
      if (res.ok) setSummary(data as Summary);
      else setError(String(data.error || "Could not load summary."));
    } catch { setError("Summary request failed."); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => { const timer = window.setTimeout(() => void load(hours), 0); return () => window.clearTimeout(timer); }, [hours, load]);

  function digest(): string {
    if (!summary) return "";
    return [
      `PARASIITE ${summary.periodHours}h digest`,
      `Credentials: ${summary.credentials.new} new (${summary.credentials.active} active), value ${summary.credentials.value}`,
      `Dumps: ${summary.dumps.count} (${size(summary.dumps.bytes)}), credential rows ${summary.dumps.credentialRows}`,
      `Runs: ${summary.runs.succeeded} succeeded / ${summary.runs.failed} failed`,
      `Findings: ${summary.findings.total} (${Object.entries(summary.findings.bySeverity).map(([k,v]) => `${k} ${v}`).join(", ") || "none"})`,
      `Wallets: ${summary.wallets.withBalance} with balance, total ${summary.wallets.totalEth} ETH`,
      `Schedules: ${summary.schedules.active} active, ${summary.schedules.stopped.length} stopped today`,
      `Disk: ${size(summary.disk.bytes)} across ${summary.disk.dumps} dumps`,
    ].join("\n");
  }

  async function sendDigestNow() {
    setDigesting(true);
    setDigestNote(null);
    try {
      const res = await fetch("/api/admin/summary/digest", { method: "POST" });
      const data = await res.json().catch(() => ({}));
      setDigestNote(String(data.reason || data.error || (res.ok ? "Digest sent." : "Digest failed.")));
    } catch {
      setDigestNote("Digest request failed.");
    } finally {
      setDigesting(false);
    }
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center gap-3">
        <Activity size={22} />
        <h1 className="text-2xl font-semibold">Today</h1>
        <select value={hours} onChange={(event) => setHours(Number(event.target.value))} className="input ml-auto w-auto">
          <option value={24}>Last 24 hours</option>
          <option value={72}>Last 3 days</option>
          <option value={168}>Last 7 days</option>
        </select>
        <button className="btn-secondary btn-sm" onClick={() => void navigator.clipboard?.writeText(digest()).then(() => setCopied(true)).catch(() => null)}>
          {copied ? "Copied" : "Copy digest"}
        </button>
        <button className="btn-secondary btn-sm" onClick={() => void sendDigestNow()} disabled={digesting}>
          {digesting ? <Loader2 size={13} className="animate-spin" /> : null} Send digest now
        </button>
      </header>

      {digestNote && <div className="card p-3 text-sm text-[var(--muted)]">{digestNote}</div>}

      {error && <div role="alert" className="card p-4 text-sm text-[var(--danger)]">{error}</div>}
      {loading && !summary ? <div className="card grid place-items-center p-10"><Loader2 className="animate-spin" /></div> : summary && (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="card p-4"><div className="text-xs text-[var(--muted)]">New credentials</div><div className="text-2xl font-semibold">{summary.credentials.new}</div><div className="text-xs text-[var(--muted)]">{summary.credentials.active} active · value {summary.credentials.value}</div></div>
            <div className="card p-4"><div className="text-xs text-[var(--muted)]">Dumps</div><div className="text-2xl font-semibold">{summary.dumps.count}</div><div className="text-xs text-[var(--muted)]">{size(summary.dumps.bytes)} · {summary.dumps.credentialRows} credential rows</div></div>
            <div className="card p-4"><div className="text-xs text-[var(--muted)]">Runs</div><div className="text-2xl font-semibold">{summary.runs.succeeded}</div><div className="text-xs text-[var(--muted)]">{summary.runs.failed} failed / {summary.runs.total} total</div></div>
            <div className="card p-4"><div className="text-xs text-[var(--muted)]">Findings</div><div className="text-2xl font-semibold">{summary.findings.total}</div><div className="text-xs text-[var(--muted)]">{Object.entries(summary.findings.bySeverity).map(([k, v]) => `${k} ${v}`).join(" · ") || "none"}</div></div>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <section className="card space-y-2 p-4">
              <div className="flex items-center justify-between"><h2 className="text-sm font-semibold">Top credentials</h2><Link href="/app/admin/credentials" className="text-xs underline">Inventory</Link></div>
              {summary.credentials.top.length === 0 ? <p className="text-sm text-[var(--muted)]">No new credentials.</p> : summary.credentials.top.map((row) => (
                <div key={row.id} className="flex items-center gap-2 text-xs">
                  <span className="badge">{row.kind}</span>
                  <span className="truncate">{row.login || row.provider}</span>
                  <span className="ml-auto font-mono">{row.masked}</span>
                  <span className="badge">{row.value}</span>
                </div>
              ))}
            </section>

            <section className="card space-y-2 p-4">
              <div className="flex items-center justify-between"><h2 className="text-sm font-semibold">Recent dumps</h2><Link href="/app/loot" className="text-xs underline">Loot</Link></div>
              {summary.dumps.recent.length === 0 ? <p className="text-sm text-[var(--muted)]">No dumps in this period.</p> : summary.dumps.recent.map((dump) => (
                <div key={dump.id} className="flex items-center gap-2 text-xs">
                  <span className="badge">{dump.kind}</span><span className="badge">{dump.status}</span>
                  <span className="truncate">{dump.target}</span><span className="ml-auto">{dump.totalRows} rows</span>
                </div>
              ))}
            </section>

            <section className="card space-y-2 p-4">
              <h2 className="text-sm font-semibold">Wallets</h2>
              <p className="text-xs text-[var(--muted)]">{summary.wallets.withBalance} with a recorded balance · {summary.wallets.totalEth} ETH total</p>
              {summary.wallets.top.map((wallet) => (
                <div key={`${wallet.address}:${wallet.balance}`} className="flex items-center gap-2 text-xs">
                  <span className="badge">{wallet.provider}</span><span className="font-mono">{wallet.address}</span><span className="ml-auto">{wallet.balance}</span>
                </div>
              ))}
            </section>

            <section className="card space-y-2 p-4">
              <h2 className="text-sm font-semibold">Schedules and failures</h2>
              <p className="text-xs text-[var(--muted)]">{summary.schedules.active} active · {summary.hunts.active} hunts running · {summary.hunts.errors} hunt errors</p>
              {summary.schedules.stopped.map((schedule) => (
                <div key={schedule.label} className="text-xs"><span className="font-medium">{schedule.label}</span> — {schedule.reason}</div>
              ))}
              {summary.campaigns.failures.map((campaign) => (
                <div key={campaign.id} className="text-xs"><span className="font-medium">{campaign.connector}</span> {campaign.target} — {campaign.status}{campaign.error ? `: ${campaign.error}` : ""}</div>
              ))}
            </section>
          </div>

          <p className="text-xs text-[var(--muted)]">Dump disk: {size(summary.disk.bytes)} across {summary.disk.dumps} dump(s). Values are heuristic, wallets are read-only.</p>
        </>
      )}
    </div>
  );
}
