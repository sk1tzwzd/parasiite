"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import Link from "next/link";
import { Database, Download, FileSearch, Loader2, Trash2 } from "lucide-react";

type Dump = {
  id: string;
  target: string;
  database: string;
  kind: string;
  profile: string;
  status: string;
  truncatedReason: string | null;
  error: string | null;
  totalTables: number;
  totalRows: number;
  credentialRows: number;
  bytes: number;
  createdAt: string;
  finishedAt: string | null;
};

function size(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export function LootConsole() {
  const [dumps, setDumps] = useState<Dump[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [fileUrl, setFileUrl] = useState("");
  const [fileRunning, setFileRunning] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);
  const [usage, setUsage] = useState<{ bytes: number; dumps: number } | null>(null);

  const load = useCallback(async () => {
    const res = await fetch("/api/admin/dumps", { cache: "no-store" });
    if (res.ok) {
      const data = await res.json();
      setDumps(data.dumps ?? []);
      setUsage(data.usage ?? null);
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!dumps.some((dump) => dump.status === "RUNNING")) return;
    const timer = setInterval(load, 5_000);
    return () => clearInterval(timer);
  }, [dumps, load]);

  async function grabFiles(event: FormEvent) {
    event.preventDefault();
    if (!fileUrl.trim() || fileRunning) return;
    setFileRunning(true); setFileError(null);
    try {
      const res = await fetch("/api/admin/file-grab", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: fileUrl.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { setFileError(String(data.error || "File grab failed.")); return; }
      setFileUrl("");
      await load();
    } catch { setFileError("File grab request failed; the server may have received it."); }
    finally { setFileRunning(false); }
  }

  async function remove(id: string) {
    setBusy(true);
    try {
      await fetch(`/api/admin/dumps/${encodeURIComponent(id)}`, { method: "DELETE" });
      await load();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <Database size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">Loot</h1>
          <p className="text-sm text-[var(--muted)]">
            Extracted databases from proven SQL injections. Dumps contain per-table CSV, a credentials CSV, a manifest and a schema summary.
          </p>
        </div>
      </div>

      <div className="card flex flex-wrap items-center gap-3 p-4 text-sm">
        <Link href="/app/admin/campaigns" className="btn btn-secondary">Exploit runs</Link>
        <Link href="/app/admin/secrets" className="btn btn-secondary">Harvested secrets</Link>
        <span className="text-xs text-[var(--muted)]">
          Run a SQLi exploit with &quot;Dump credential-bearing tables&quot; enabled, or start a dump from a successful SQLi run.
          {usage && <> · Disk: <strong>{size(usage.bytes)}</strong> across {usage.dumps} dump(s).</>}
        </span>
      </div>

      <form onSubmit={grabFiles} className="card flex flex-wrap items-end gap-3 p-4">
        <label className="block min-w-[260px] flex-1 space-y-1.5">
          <span className="label">Exposed backup / config grab</span>
          <input
            value={fileUrl}
            onChange={(event) => setFileUrl(event.target.value)}
            maxLength={2000}
            className="input"
            placeholder="https://example.com — probes .env, wp-config backups, .sql, .zip, .git/config"
          />
        </label>
        <button type="submit" disabled={fileRunning || !fileUrl.trim()} className="btn-primary">
          {fileRunning ? <Loader2 size={15} className="animate-spin" /> : <FileSearch size={15} />}
          {fileRunning ? "Grabbing…" : "Grab files"}
        </button>
      </form>

      {fileError && <div role="alert" className="card p-4 text-sm text-[var(--danger)]">{fileError}</div>}

      {loading ? (
        <div className="flex items-center gap-2 text-sm text-[var(--muted)]">
          <Loader2 size={16} className="animate-spin" /> Loading dumps…
        </div>
      ) : dumps.length === 0 ? (
        <p className="text-sm text-[var(--muted)]">No dumps yet.</p>
      ) : (
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-left text-xs text-[var(--muted)]">
                <th className="p-3">Target</th>
                <th className="p-3">Kind</th>
                <th className="p-3">Database</th>
                <th className="p-3">Status</th>
                <th className="p-3">Tables</th>
                <th className="p-3">Rows</th>
                <th className="p-3">Credentials</th>
                <th className="p-3">Size</th>
                <th className="p-3"></th>
              </tr>
            </thead>
            <tbody>
              {dumps.map((dump) => (
                <tr key={dump.id} className="border-b last:border-0 hover:bg-[var(--surface-2)]">
                  <td className="p-3">
                    <div className="max-w-[260px] truncate font-medium" title={dump.target}>{dump.target}</div>
                    <div className="text-xs text-[var(--muted)]">{new Date(dump.createdAt).toLocaleString()}</div>
                  </td>
                  <td className="p-3 font-mono text-xs">{dump.database}</td>
                  <td className="p-3"><span className="badge">{dump.kind} · {dump.profile}</span></td>
                  <td className="p-3">
                    {dump.status === "DONE" ? (
                      <span className="badge badge-success">DONE</span>
                    ) : dump.status === "PARTIAL" ? (
                      <span className="badge badge-warning" title={dump.truncatedReason ?? ""}>PARTIAL</span>
                    ) : dump.status === "ERROR" ? (
                      <span className="badge badge-danger" title={dump.error ?? ""}>ERROR</span>
                    ) : (
                      <span className="badge badge-warning"><Loader2 size={12} className="animate-spin" /> RUNNING</span>
                    )}
                    {dump.truncatedReason && <div className="mt-1 max-w-[220px] truncate text-xs text-[var(--muted)]" title={dump.truncatedReason}>Stopped: {dump.truncatedReason}</div>}
                    {dump.error && <div className="mt-1 max-w-[220px] truncate text-xs text-[var(--danger)]" title={dump.error}>{dump.error}</div>}
                  </td>
                  <td className="p-3 text-xs">{dump.totalTables}</td>
                  <td className="p-3 text-xs">{dump.totalRows}</td>
                  <td className="p-3 text-xs font-medium">{dump.credentialRows}</td>
                  <td className="p-3 text-xs">{size(dump.bytes)}</td>
                  <td className="p-3">
                    <div className="flex gap-2">
                      {(dump.status === "DONE" || dump.status === "PARTIAL") && (
                        <a className="btn btn-xs" href={`/api/admin/dumps/${encodeURIComponent(dump.id)}/download`}>
                          <Download size={14} /> Zip
                        </a>
                      )}
                      <button className="btn btn-xs" onClick={() => void remove(dump.id)} disabled={busy}>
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
