"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { Bell, Check, CheckCheck, Loader2, RefreshCw, ShieldCheck } from "lucide-react";
import { SeverityBadge } from "@/components/SeverityBadge";
import type { Severity } from "@/lib/types";

interface Alert {
  id: string;
  targetId: string | null;
  scanId: string | null;
  severity: string;
  kind: string;
  title: string;
  message: string;
  read: boolean;
  createdAt: string;
  target: { name: string; type: string } | null;
}

type ManualRun = {
  startedAt: number;
  total: number;
  done: number;
  alertsCreated: number;
  finishedAt: number | null;
  lastError?: string;
};

const KIND_LABEL: Record<string, string> = {
  NEW_FINDING: "New finding",
  RISK_INCREASE: "Risk increase",
  SCAN_FAILED: "Scan failed",
};

const KIND_FILTERS = ["ALL", "NEW_FINDING", "RISK_INCREASE", "SCAN_FAILED"] as const;

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [run, setRun] = useState<ManualRun | null>(null);
  const [starting, setStarting] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [kind, setKind] = useState<(typeof KIND_FILTERS)[number]>("ALL");
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const load = useCallback(async () => {
    const res = await fetch("/api/alerts", { cache: "no-store" });
    if (res.ok) setAlerts((await res.json()).alerts ?? []);
    setLoading(false);
  }, []);

  const stopPolling = useCallback(() => {
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }, []);

  const summarize = useCallback((r: ManualRun) => {
    const err = r.lastError ? ` · last error: ${r.lastError}` : "";
    return `Checked ${r.total} target${r.total === 1 ? "" : "s"} · ${r.alertsCreated} new alert${r.alertsCreated === 1 ? "" : "s"}${err}.`;
  }, []);

  const startPolling = useCallback(() => {
    stopPolling();
    pollRef.current = setInterval(async () => {
      try {
        const res = await fetch("/api/monitor/run", { cache: "no-store" });
        if (!res.ok) return;
        const data = (await res.json()) as { run: ManualRun | null };
        setRun(data.run);
        if (!data.run || data.run.finishedAt) {
          stopPolling();
          if (data.run) setNote(summarize(data.run));
          await load();
        }
      } catch {
        /* keep polling */
      }
    }, 5000);
  }, [load, stopPolling, summarize]);

  useEffect(() => {
    load();
    // Resume progress display if a check is already in flight.
    fetch("/api/monitor/run", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d: { run: ManualRun | null } | null) => {
        if (d?.run && !d.run.finishedAt) {
          setRun(d.run);
          startPolling();
        }
      })
      .catch(() => {});
    return stopPolling;
  }, [load, startPolling, stopPolling]);

  async function markRead(id: string) {
    await fetch("/api/alerts", { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id }) });
    setAlerts((a) => a.map((x) => (x.id === id ? { ...x, read: true } : x)));
  }

  async function markAllRead() {
    await fetch("/api/alerts", { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ markAllRead: true }) });
    setAlerts((a) => a.map((x) => ({ ...x, read: true })));
  }

  async function checkNow() {
    setStarting(true);
    setNote(null);
    try {
      const res = await fetch("/api/monitor/run", { method: "POST" });
      const data = await res.json().catch(() => ({}));
      if (res.status === 409) {
        setRun(data.run ?? null);
        startPolling();
        setNote("A check is already running — showing its progress.");
        return;
      }
      if (!res.ok) throw new Error(data.error || "Could not start the check.");
      if (!data.queued) {
        setNote(data.message || "No monitored targets yet.");
        return;
      }
      setRun(data.run);
      startPolling();
    } catch (e) {
      setNote((e as Error).message);
    } finally {
      setStarting(false);
    }
  }

  const filtered = useMemo(() => (kind === "ALL" ? alerts : alerts.filter((a) => a.kind === kind)), [alerts, kind]);
  const unread = alerts.filter((a) => !a.read).length;
  const inFlight = !!run && !run.finishedAt;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Alerts</h1>
          <p className="mt-1 max-w-xl text-sm text-[var(--muted)]">
            {unread > 0 ? `${unread} unread. ` : "All caught up. "}
            Re-scan your monitored targets whenever you want — new findings, risk increases and failed scans appear
            here. Nothing runs on a schedule.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={checkNow} disabled={starting || inFlight} className="btn-primary">
            {starting || inFlight ? <Loader2 size={15} className="animate-spin" /> : <RefreshCw size={15} />}
            {inFlight ? "Checking…" : "Check for new alerts"}
          </button>
          {unread > 0 && (
            <button onClick={markAllRead} className="btn-secondary">
              <CheckCheck size={15} /> Mark all read
            </button>
          )}
        </div>
      </div>

      {inFlight && run && (
        <div className="card flex items-center gap-3 p-4 text-sm">
          <Loader2 size={16} className="shrink-0 animate-spin text-[var(--accent)]" />
          <div className="flex-1">
            <p className="font-medium">
              Re-scanning target {Math.min(run.done + 1, run.total)} of {run.total}
            </p>
            <p className="text-xs text-[var(--muted)]">
              Deep website scans can take several minutes each. You can leave this page — results land here and under
              Scans.
            </p>
          </div>
          <span className="badge">{run.alertsCreated} new</span>
        </div>
      )}

      {note && !inFlight && <div className="card px-4 py-2.5 text-sm text-[var(--foreground-2)]">{note}</div>}

      <div className="flex flex-wrap gap-2">
        {KIND_FILTERS.map((k) => (
          <button key={k} type="button" onClick={() => setKind(k)} className={`chip ${kind === k ? "chip-active" : ""}`}>
            {k === "ALL" ? "All" : KIND_LABEL[k] || k}
          </button>
        ))}
      </div>

      {loading ? (
        <div className="card grid place-items-center py-14 text-[var(--muted)]">
          <Loader2 className="animate-spin" />
        </div>
      ) : filtered.length === 0 ? (
        <div className="card grid place-items-center gap-3 py-14 text-center">
          <ShieldCheck size={38} className="text-[var(--success)]" />
          <p className="max-w-md text-sm text-[var(--muted)]">
            No alerts. Turn monitoring on for a target, then click “Check for new alerts” to re-scan it and surface new
            issues here.
          </p>
          <Link href="/app/targets" className="btn-secondary">
            Go to targets
          </Link>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((a) => (
            <div
              key={a.id}
              className={`card flex gap-3 p-4 ${a.read ? "opacity-70" : "border-l-4 border-l-[var(--accent)]"}`}
            >
              <span className="mt-0.5 grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-[var(--surface-2)]">
                <Bell size={15} className={a.read ? "text-[var(--muted)]" : "text-[var(--accent)]"} />
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={a.severity as Severity} />
                  <span className="text-xs text-[var(--muted)]">{KIND_LABEL[a.kind] ?? a.kind}</span>
                  <span className="text-xs text-[var(--muted)]">· {new Date(a.createdAt).toLocaleString()}</span>
                </div>
                <p className="mt-1 text-sm font-medium">{a.title}</p>
                <p className="mt-0.5 whitespace-pre-wrap text-sm text-[var(--muted)]">{a.message}</p>
                {a.scanId && (
                  <div className="mt-1.5">
                    <Link href={`/app/scans/${a.scanId}`} className="text-xs font-medium text-[var(--accent)] hover:underline">
                      View scan
                    </Link>
                  </div>
                )}
              </div>
              {!a.read && (
                <button onClick={() => markRead(a.id)} className="btn-ghost btn-sm h-fit" title="Mark read">
                  <Check size={15} />
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
