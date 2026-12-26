"use client";

import { useCallback, useEffect, useState } from "react";
import { Loader2, DoorOpen, Flame, RefreshCw, Sparkles } from "lucide-react";

type Backdoor = {
  id: string;
  target: string;
  kind: string;
  path: string;
  status: string;
  lastCheckedAt: string | null;
  expiresAt: string | null;
  cleanupVerifiedAt: string | null;
  removeOperation: string | null;
  note: string | null;
  createdAt: string;
  exploitRunId: string | null;
  alive?: boolean | null;
  lastOutput?: string | null;
};

export default function BackdoorsPage() {
  const [backdoors, setBackdoors] = useState<Backdoor[]>([]);
  const [loading, setLoading] = useState(true);
  const [checking, setChecking] = useState(false);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const res = await fetch("/api/backdoors", { cache: "no-store" });
    if (res.ok) {
      const data = await res.json();
      setBackdoors(data.backdoors ?? []);
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function checkAll() {
    setChecking(true);
    try {
      const res = await fetch("/api/backdoors?check=1", { cache: "no-store" });
      if (res.ok) {
        const data = await res.json();
        setBackdoors(data.backdoors ?? []);
      }
    } finally {
      setChecking(false);
    }
  }

  async function burn(id: string, restore = false) {
    setBusy(true);
    try {
      await fetch("/api/backdoors", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id, status: restore ? "ACTIVE" : "BURNED" }),
      });
      await load();
    } finally {
      setBusy(false);
    }
  }

  async function cleanupOne(id: string) {
    setBusy(true);
    try {
      const res = await fetch("/api/backdoors", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id, action: "cleanup" }),
      });
      if (res.ok) {
        const data = await res.json();
        window.alert(data.detail || (data.removed ? "Removed and verified." : "Removal requested."));
      }
      await load();
    } finally {
      setBusy(false);
    }
  }

  const active = backdoors.filter((b) => b.status === "ACTIVE").length;

  return (
    <div>
      <div className="mb-6 flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <DoorOpen size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">Artefacts</h1>
          <p className="text-sm text-[var(--muted)]">
            Persistent access planted by exploitation campaigns run with persistence: webshells, WordPress plugins and admin accounts, reverse shells and visitor scripts.
            Test liveness, remove one (removal is verified), burn when done.
          </p>
        </div>
      </div>

      <div className="card mb-4 p-4">
        <div className="flex items-center gap-3">
          <button className="btn btn-secondary" onClick={checkAll} disabled={checking}>
            {checking ? <Loader2 size={16} className="animate-spin" /> : <RefreshCw size={16} />}
            Test all live
          </button>
          <p className="ml-auto text-xs text-[var(--muted)]">{active} active</p>
        </div>
      </div>

      {loading ? (
        <div className="flex items-center gap-2 text-sm text-[var(--muted)]">
          <Loader2 size={16} className="animate-spin" /> Loading artefacts…
        </div>
      ) : backdoors.length === 0 ? (
        <p className="text-sm text-[var(--muted)]">
          No artefacts yet — they are planted only when a successful exploit ran with persistence enabled.
        </p>
      ) : (
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-left text-xs text-[var(--muted)]">
                <th className="p-3">Target</th>
                <th className="p-3">Kind</th>
                <th className="p-3">Path</th>
                <th className="p-3">Status</th>
                <th className="p-3">Expires</th>
                <th className="p-3">Last check</th>
                <th className="p-3"></th>
              </tr>
            </thead>
            <tbody>
              {backdoors.map((b) => (
                <tr key={b.id} className="border-b last:border-0 hover:bg-[var(--surface-2)]">
                  <td className="p-3">
                    <div className="max-w-[240px] truncate font-medium" title={b.target}>
                      {b.target}
                    </div>
                    <div className="text-xs text-[var(--muted)]">{new Date(b.createdAt).toLocaleDateString()}</div>
                  </td>
                  <td className="p-3">
                    <span className="badge">{b.kind}</span>
                    {b.cleanupVerifiedAt && <div className="mt-1 text-[10px] text-[var(--muted)]">cleanup verified</div>}
                  </td>
                  <td className="p-3 font-mono text-xs">
                    <div className="max-w-[260px] truncate" title={b.path}>
                      {b.path}
                    </div>
                  </td>
                  <td className="p-3">
                    {b.status === "BURNED" ? (
                      <span className="badge">BURNED</span>
                    ) : b.alive === true ? (
                      <span className="badge badge-success">ALIVE</span>
                    ) : b.alive === false ? (
                      <span className="badge badge-error">DEAD?</span>
                    ) : (
                      <span className="badge badge-info">ACTIVE</span>
                    )}
                    {b.lastOutput && (
                      <div className="mt-1 max-w-[220px] truncate font-mono text-xs text-[var(--muted)]" title={b.lastOutput}>
                        {b.lastOutput}
                      </div>
                    )}
                  </td>
                  <td className="p-3 text-xs text-[var(--muted)]">
                    {b.expiresAt ? new Date(b.expiresAt).toLocaleDateString() : "—"}
                  </td>
                  <td className="p-3 text-xs text-[var(--muted)]">
                    {b.lastCheckedAt ? new Date(b.lastCheckedAt).toLocaleString() : "—"}
                  </td>
                  <td className="p-3">
                    <div className="flex gap-2">
                      {b.status === "ACTIVE" && (
                        <button className="btn btn-xs" onClick={() => cleanupOne(b.id)} disabled={busy} title={b.removeOperation ?? ""}>
                          <Sparkles size={14} /> Clean up
                        </button>
                      )}
                      {b.status === "ACTIVE" ? (
                        <button className="btn btn-xs" onClick={() => burn(b.id)} disabled={busy}>
                          <Flame size={14} /> Burn
                        </button>
                      ) : (
                        <button className="btn btn-xs" onClick={() => burn(b.id, true)} disabled={busy}>
                          Restore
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
    </div>
  );
}
