"use client";

import { useState } from "react";
import { Loader2, Database, KeyRound, FileWarning, Bug, ShieldAlert } from "lucide-react";

type BackendSecret =
  | { kind: "supabase"; url: string; anonKey?: string; ref: string }
  | { kind: "firebase"; projectId?: string; apiKey?: string; databaseURL?: string; authDomain?: string }
  | { kind: "api_key"; provider: string; value: string }
  | { kind: "jwt"; role: string | null; value: string };
type BaasTableProbe = { table: string; status: number; rows: number; verdict: "READABLE" | "EMPTY_OR_RLS" | "AUTH_REQUIRED" | "NO_TABLE" | "ERROR"; sample?: string };
type ConfigFileHit = { path: string; status: number; kind: string; snippet: string };
type SqliCandidate = { param: string; payload: string; signal: string; statusDelta: number };
type DataExposureResult = {
  url: string;
  status: number;
  secrets: BackendSecret[];
  baasProbes: BaasTableProbe[];
  configHits: ConfigFileHit[];
  sqli: SqliCandidate[];
  error?: string;
};
type DataExposureOutput = {
  results: DataExposureResult[];
  readableTables: Array<{ url: string; table: string; rows: number }>;
  scannedAt: string;
  note: string;
};

function redact(v: string): string {
  if (v.length <= 14) return v;
  return `${v.slice(0, 8)}…${v.slice(-4)} (${v.length})`;
}

function secretLabel(s: BackendSecret): string {
  if (s.kind === "supabase") return `Supabase ${s.ref}${s.anonKey ? " + anon key" : ""}`;
  if (s.kind === "firebase") return `Firebase ${s.projectId ?? s.databaseURL ?? s.apiKey ?? ""}`;
  if (s.kind === "api_key") return `${s.provider} API key`;
  return `JWT (role: ${s.role ?? "unknown"})`;
}

function secretValue(s: BackendSecret): string {
  if (s.kind === "supabase") return s.url + (s.anonKey ? ` · ${redact(s.anonKey)}` : "");
  if (s.kind === "firebase") return [s.projectId, s.apiKey ? redact(s.apiKey) : "", s.databaseURL].filter(Boolean).join(" · ");
  if (s.kind === "api_key") return redact(s.value);
  return redact(s.value);
}

const VERDICT_BADGE: Record<string, string> = {
  READABLE: "badge badge-danger",
  EMPTY_OR_RLS: "badge",
  AUTH_REQUIRED: "badge",
  NO_TABLE: "badge",
  ERROR: "badge badge-warning",
};

export function DataExposureConsole() {
  const [urls, setUrls] = useState("");
  const [rateLimit, setRateLimit] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DataExposureOutput | null>(null);

  const urlList = urls.split(/\r?\n/).map((u) => u.trim()).filter(Boolean);

  async function run() {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const res = await fetch("/api/admin/data-exposure", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ urls: urlList, rateLimit }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Data-exposure scan failed.");
        return;
      }
      setResult(data);
    } finally {
      setBusy(false);
    }
  }

  const totalSecrets = result?.results.reduce((n, r) => n + r.secrets.length, 0) ?? 0;
  const totalConfig = result?.results.reduce((n, r) => n + r.configHits.length, 0) ?? 0;
  const totalSqli = result?.results.reduce((n, r) => n + r.sqli.length, 0) ?? 0;

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <Database size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">Data-exposure scanner</h1>
          <p className="text-sm text-[var(--muted)]">
            Probes for the surface that lets an outsider read a site&apos;s data: backend secrets shipped to the browser,
            open Supabase/Firebase endpoints, exposed config/backup files, and SQL injection. Read-only and bounded.
          </p>
        </div>
      </div>

      <div className="card space-y-4 p-5">
        <label className="block space-y-1.5">
          <span className="label">Target URLs (one per line, up to 30)</span>
          <textarea
            className="input min-h-[100px] font-mono text-xs"
            value={urls}
            onChange={(e) => setUrls(e.target.value)}
            placeholder={"https://example-offer.com/vsl\nhttps://another-offer.com/"}
          />
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={rateLimit} onChange={(e) => setRateLimit(e.target.checked)} />
          <span>Politely pace requests (rate-limit friendly)</span>
        </label>
        {error && <p className="text-sm text-[var(--danger)]">{error}</p>}
        <button className="btn-primary" onClick={() => void run()} disabled={busy || urlList.length === 0}>
          {busy ? <Loader2 size={15} className="animate-spin" /> : <Database size={15} />}
          Scan {urlList.length > 0 ? `${urlList.length} URL${urlList.length === 1 ? "" : "s"}` : ""}
        </button>
      </div>

      {result && (
        <div className="space-y-4">
          <div className="card flex flex-wrap items-center gap-3 p-4">
            <span className={result.readableTables.length ? "badge badge-danger" : "badge"}>{result.readableTables.length} readable table(s)</span>
            <span className="badge">{totalSecrets} secret(s)</span>
            <span className="badge">{totalConfig} config file(s)</span>
            <span className="badge">{totalSqli} SQLi candidate(s)</span>
          </div>
          <p className="text-xs text-[var(--muted)]">{result.note}</p>

          {result.readableTables.length > 0 && (
            <div className="card space-y-2 p-4">
              <p className="label flex items-center gap-1"><ShieldAlert size={14} /> Anonymous-readable tables (potential DB dump)</p>
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-xs text-[var(--muted)]">
                    <th className="p-2">Target</th><th className="p-2">Table</th><th className="p-2">Rows</th>
                  </tr>
                </thead>
                <tbody>
                  {result.readableTables.map((t, i) => (
                    <tr key={i} className="border-b last:border-0">
                      <td className="p-2 font-mono text-xs">{t.url}</td>
                      <td className="p-2 font-mono text-xs">{t.table}</td>
                      <td className="p-2">{t.rows}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {result.results.map((r, i) => (
            <div key={`${r.url}-${i}`} className="card space-y-3 p-4">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs text-[var(--muted)]">{r.url}</span>
                <span className={r.error ? "badge badge-danger" : r.status === 200 ? "badge" : "badge badge-warning"}>
                  {r.error ? "error" : `HTTP ${r.status}`}
                </span>
              </div>
              {r.error && <p className="text-sm text-[var(--danger)]">{r.error}</p>}
              {!r.error && (
                <>
                  {r.secrets.length > 0 && (
                    <div>
                      <p className="label mb-1 flex items-center gap-1"><KeyRound size={12} /> Backend secrets ({r.secrets.length})</p>
                      <ul className="space-y-1 text-xs">
                        {r.secrets.map((s, j) => (
                          <li key={j} className="flex flex-wrap items-center gap-2">
                            <span className="badge badge-warning">{secretLabel(s)}</span>
                            <span className="font-mono text-[var(--muted)]">{secretValue(s)}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {r.baasProbes.some((p) => p.verdict === "READABLE") && (
                    <div>
                      <p className="label mb-1 flex items-center gap-1"><Database size={12} /> Supabase table probes</p>
                      <div className="flex flex-wrap gap-1.5">
                        {r.baasProbes.map((p, j) => (
                          <span key={j} className={VERDICT_BADGE[p.verdict] ?? "badge"} title={p.sample}>{p.table} · {p.verdict}</span>
                        ))}
                      </div>
                    </div>
                  )}
                  {r.configHits.length > 0 && (
                    <div>
                      <p className="label mb-1 flex items-center gap-1"><FileWarning size={12} /> Exposed config/backup files ({r.configHits.length})</p>
                      <ul className="space-y-1 text-xs">
                        {r.configHits.map((c, j) => (
                          <li key={j} className="font-mono"><span className="badge">{c.kind}</span> {c.path} <span className="text-[var(--muted)]">{c.snippet.slice(0, 80)}</span></li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {r.sqli.length > 0 && (
                    <div>
                      <p className="label mb-1 flex items-center gap-1"><Bug size={12} /> SQLi candidates ({r.sqli.length})</p>
                      <ul className="space-y-1 text-xs">
                        {r.sqli.map((c, j) => (
                          <li key={j} className="font-mono">?{c.param} {c.payload} → {c.signal}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {r.secrets.length === 0 && r.baasProbes.length === 0 && r.configHits.length === 0 && r.sqli.length === 0 && (
                    <p className="text-xs text-[var(--muted)]">No data-exposure surface found on this target.</p>
                  )}
                </>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
