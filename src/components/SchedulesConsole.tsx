"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { CalendarClock, Loader2, Pause, Play, Trash2 } from "lucide-react";
import { DORK_PRESETS } from "@/lib/hunting/dork-presets";

type Schedule = {
  id: string;
  label: string;
  keywords: string | null;
  targets: string | null;
  dorkPreset: string | null;
  mode: string;
  autoHack: boolean;
  persistence: boolean;
  autoDump: boolean;
  exploitBudget: number;
  useAssetIndex: boolean;
  stopAfterFailedProofs: number;
  intervalMinutes: number;
  dailyRunCap: number;
  dailyCredentialTarget: number;
  dailyDumpTarget: number;
  stopReason: string | null;
  enabled: boolean;
  lastRunAt: string | null;
  nextRunAt: string | null;
  lastHuntId: string | null;
};

function when(value: string | null): string {
  if (!value) return "—";
  return new Date(value).toLocaleString();
}

export function SchedulesConsole() {
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [label, setLabel] = useState("");
  const [keywords, setKeywords] = useState("");
  const [targets, setTargets] = useState("");
  const [preset, setPreset] = useState("");
  const [hours, setHours] = useState(6);
  const [cap, setCap] = useState(4);
  const [credTarget, setCredTarget] = useState(0);
  const [dumpTarget, setDumpTarget] = useState(0);
  const [budget, setBudget] = useState(4);
  const [autoHack, setAutoHack] = useState(true);
  const [autoDump, setAutoDump] = useState(true);
  const [useAssetIndex, setUseAssetIndex] = useState(false);
  const [stopAfterFailedProofs, setStopAfterFailedProofs] = useState(5);
  const [persistence, setPersistence] = useState(false);

  const load = useCallback(async () => {
    const res = await fetch("/api/admin/schedules", { cache: "no-store" });
    if (res.ok) setSchedules((await res.json()).schedules ?? []);
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function create(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/admin/schedules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          label: label.trim(),
          keywords: keywords.trim() || undefined,
          targets: targets.trim() || undefined,
          dorkPreset: preset || undefined,
          intervalMinutes: Math.max(1, Math.min(24, hours)) * 60,
          dailyRunCap: cap,
          dailyCredentialTarget: credTarget,
          dailyDumpTarget: dumpTarget,
          exploitBudget: budget,
          useAssetIndex,
          stopAfterFailedProofs,
          autoHack,
          autoDump,
          persistence,
        }),
      });
      const data = await res.json();
      if (!res.ok) { setError(String(data.error || "Could not create schedule.")); return; }
      setLabel(""); setKeywords(""); setTargets(""); setPreset("");
      await load();
    } finally {
      setBusy(false);
    }
  }

  async function toggle(schedule: Schedule) {
    setBusy(true);
    try {
      await fetch("/api/admin/schedules", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: schedule.id, enabled: !schedule.enabled }),
      });
      await load();
    } finally {
      setBusy(false);
    }
  }

  async function remove(id: string) {
    setBusy(true);
    try {
      await fetch(`/api/admin/schedules?id=${encodeURIComponent(id)}`, { method: "DELETE" });
      await load();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <header className="flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <CalendarClock size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">Auto-hunts</h1>
          <p className="text-sm text-[var(--muted)]">
            Recurring hunts on an interval, hard-capped per day. Exploits and dumps run only as far as the caps allow.
            Verified hosts are skipped for 24h, so runs don&apos;t re-hit the same sites.
          </p>
        </div>
      </header>

      <form onSubmit={create} className="card space-y-4 p-5">
        <h2 className="text-sm font-semibold">New schedule</h2>
        <div className="grid gap-3 md:grid-cols-2">
          <label className="block space-y-1.5">
            <span className="label">Label</span>
            <input required minLength={2} maxLength={60} value={label} onChange={(e) => setLabel(e.target.value)} className="input" placeholder="e.g. RunPod pods" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Preset (optional)</span>
            <select value={preset} onChange={(e) => setPreset(e.target.value)} className="input">
              <option value="">No preset</option>
              {Array.from(new Set(DORK_PRESETS.map((p) => p.category))).map((category) => (
                <optgroup key={category} label={category}>
                  {DORK_PRESETS.filter((p) => p.category === category).map((p) => (
                    <option key={p.id} value={p.id}>{p.label}</option>
                  ))}
                </optgroup>
              ))}
            </select>
          </label>
          <label className="block space-y-1.5">
            <span className="label">Keywords (discovery)</span>
            <input maxLength={200} value={keywords} onChange={(e) => setKeywords(e.target.value)} className="input" placeholder="crypto casino" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Explicit targets (optional, one per line)</span>
            <textarea maxLength={2000} value={targets} onChange={(e) => setTargets(e.target.value)} className="input h-20 font-mono text-xs" placeholder={"wp.hacklab:80\nray.hacklab:8265"} />
          </label>
        </div>
        <div className="grid gap-3 sm:grid-cols-3">
          <label className="block space-y-1.5">
            <span className="label">Every (hours)</span>
            <input type="number" min={1} max={24} value={hours} onChange={(e) => setHours(Number(e.target.value) || 6)} className="input" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Max runs / day</span>
            <input type="number" min={1} max={24} value={cap} onChange={(e) => setCap(Number(e.target.value) || 4)} className="input" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Exploit budget / run</span>
            <input type="number" min={1} max={25} value={budget} onChange={(e) => setBudget(Number(e.target.value) || 4)} className="input" />
          </label>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block space-y-1.5">
            <span className="label">Daily credential target (0 = off)</span>
            <input type="number" min={0} max={1000} value={credTarget} onChange={(e) => setCredTarget(Number(e.target.value) || 0)} className="input" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Daily dump target (0 = off)</span>
            <input type="number" min={0} max={100} value={dumpTarget} onChange={(e) => setDumpTarget(Number(e.target.value) || 0)} className="input" />
          </label>
        </div>
        <div className="flex flex-wrap gap-4 text-sm">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={autoHack} onChange={(e) => setAutoHack(e.target.checked)} />
            Auto-exploit
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={persistence} onChange={(e) => setPersistence(e.target.checked)} />
            Leave access
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={autoDump} onChange={(e) => setAutoDump(e.target.checked)} />
            Dump databases
          </label>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={useAssetIndex}
              onChange={(e) => setUseAssetIndex(e.target.checked)}
            />
            Use indexed assets
          </label>
          <label className="flex items-center gap-2">
            <span>Stop after</span>
            <input
              type="number"
              min={0}
              max={25}
              value={stopAfterFailedProofs}
              onChange={(e) =>
                setStopAfterFailedProofs(Math.max(0, Math.min(25, Number(e.target.value) || 0)))
              }
              className="input w-20"
            />
            <span className="text-[var(--muted)]">failed proofs</span>
          </label>
        </div>
        {error && <p className="text-sm text-[var(--danger)]">{error}</p>}
        <button type="submit" className="btn-primary" disabled={busy}>
          {busy ? <Loader2 size={15} className="animate-spin" /> : <CalendarClock size={15} />}
          Create schedule
        </button>
      </form>

      {loading ? (
        <div className="flex items-center gap-2 text-sm text-[var(--muted)]"><Loader2 size={16} className="animate-spin" /> Loading schedules…</div>
      ) : schedules.length === 0 ? (
        <p className="text-sm text-[var(--muted)]">No schedules yet. The worker checks every minute; a new schedule starts after its first interval.</p>
      ) : (
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-left text-xs text-[var(--muted)]">
                <th className="p-3">Schedule</th>
                <th className="p-3">Every</th>
                <th className="p-3">Caps</th>
                <th className="p-3">Next run</th>
                <th className="p-3">Last run</th>
                <th className="p-3">State</th>
                <th className="p-3"></th>
              </tr>
            </thead>
            <tbody>
              {schedules.map((s) => (
                <tr key={s.id} className="border-b last:border-0 hover:bg-[var(--surface-2)]">
                  <td className="p-3">
                    <div className="font-medium">{s.label}</div>
                    <div className="max-w-[280px] truncate text-xs text-[var(--muted)]" title={s.targets ?? s.keywords ?? ""}>
                      {s.targets ? `targets: ${s.targets.replaceAll("\n", ", ")}` : s.keywords ? `keywords: ${s.keywords}` : `preset: ${s.dorkPreset}`}
                    </div>
                  </td>
                  <td className="p-3 text-xs">{Math.round(s.intervalMinutes / 60)}h</td>
                  <td className="p-3 text-xs">{s.dailyRunCap}/day · {s.exploitBudget} exploits{s.useAssetIndex ? " · asset index" : ""}{s.stopAfterFailedProofs ? ` · stop ${s.stopAfterFailedProofs} failed` : ""}{s.dailyCredentialTarget > 0 || s.dailyDumpTarget > 0 ? ` · target ${s.dailyCredentialTarget} creds / ${s.dailyDumpTarget} dumps` : ""}</td>
                  <td className="p-3 text-xs">{when(s.nextRunAt)}</td>
                  <td className="p-3 text-xs">
                    {when(s.lastRunAt)}
                    {s.lastHuntId && (
                      <Link href="/app/admin/hunts" className="ml-2 underline">hunt</Link>
                    )}
                  </td>
                  <td className="p-3">
                    {s.enabled ? <span className="badge badge-success">ACTIVE</span> : <span className="badge">PAUSED</span>}
                    <div className="mt-1 text-[10px] text-[var(--muted)]">{s.autoHack ? "exploit" : "scan"} · {s.autoDump ? "dump" : "no dump"}{s.persistence ? " · access" : ""}</div>
                    {s.stopReason && <div className="mt-1 max-w-[220px] text-[10px] text-[var(--muted)]">{s.stopReason}</div>}
                  </td>
                  <td className="p-3">
                    <div className="flex gap-2">
                      <button className="btn btn-xs" onClick={() => void toggle(s)} disabled={busy}>
                        {s.enabled ? <Pause size={14} /> : <Play size={14} />} {s.enabled ? "Pause" : "Resume"}
                      </button>
                      <button className="btn btn-xs" onClick={() => void remove(s.id)} disabled={busy}>
                        <Trash2 size={14} /> Delete
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
