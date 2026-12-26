"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Download, KeyRound, Loader2, RefreshCw, Trash2 } from "lucide-react";

type Credential = {
  id: string;
  kind: string;
  login: string | null;
  label: string;
  provider: string;
  masked: string;
  sourceUrl: string;
  sourceKind: string;
  detectorId: string | null;
  validationStatus: string;
  validationDetail: string | null;
  lastCheckedAt: string | null;
  seenCount: number;
  confidence: number;
  sourceCount: number;
  valueScore: number;
  firstSeenAt: string;
  lastSeenAt: string;
};

const KINDS = ["LOGIN", "API_KEY", "WALLET", "SSH_KEY", "CONNECTION", "OTHER"];
const SOURCES = ["DUMP", "DARKWEB", "GIT", "FILE", "HARVEST"];

export function CredentialsConsole() {
  const [rows, setRows] = useState<Credential[]>([]);
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [backfilling, setBackfilling] = useState(false);
  const [validating, setValidating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [bundleKind, setBundleKind] = useState("");
  const [bundleSource, setBundleSource] = useState("");
  const [bundleValidation, setBundleValidation] = useState("");
  const [bundlePreset, setBundlePreset] = useState("");
  const [bundleMinValue, setBundleMinValue] = useState(0);
  const [bundleSince, setBundleSince] = useState("");
  const [bundleUntil, setBundleUntil] = useState("");
  const [bundleLoading, setBundleLoading] = useState(false);
  const [bundlePreview, setBundlePreview] = useState<{
    total: number; valueTotal: number; counts: Record<string, number>;
    sample: Array<{ id: string; kind: string; login: string | null; provider: string; masked: string; confidence: number; value: number }>;
  } | null>(null);

  const load = useCallback(async (nextQuery = query, nextKind = kind) => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (nextQuery.trim()) params.set("q", nextQuery.trim());
      if (nextKind) params.set("kind", nextKind);
      const res = await fetch(`/api/admin/credentials?${params.toString()}`, { cache: "no-store" });
      const data = await res.json().catch(() => ({}));
      if (res.ok) setRows(Array.isArray(data.credentials) ? data.credentials : []);
      else setError(String(data.error || "Could not load credentials."));
    } finally {
      setLoading(false);
    }
  }, [query, kind]);

  useEffect(() => {
    const timer = window.setTimeout(() => void load("", ""), 0);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function search(event: FormEvent) {
    event.preventDefault();
    setError(null);
    await load(query, kind);
  }

  async function backfill() {    if (backfilling) return;
    setBackfilling(true); setError(null); setNotice(null);
    try {
      const res = await fetch("/api/admin/credentials/backfill", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ limit: 1000 }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { setError(String(data.error || "Backfill failed.")); return; }
      setNotice(`Indexed ${Number(data.inserted || 0)} new credential(s) from ${Number(data.scanned || 0)} vault row(s).`);
      await load(query, kind);
    } catch { setError("Backfill request failed; the server may have received it."); }
    finally { setBackfilling(false); }
  }

  function bundleParams(): URLSearchParams {
    const params = new URLSearchParams();
    if (bundleKind) params.set("kind", bundleKind);
    if (bundleSource) params.set("source", bundleSource);
    if (bundleValidation) params.set("validation", bundleValidation);
    if (bundlePreset) params.set("bundle", bundlePreset);
    if (bundleMinValue > 0) params.set("minValue", String(bundleMinValue));
    if (bundleSince) params.set("since", new Date(`${bundleSince}T00:00:00Z`).toISOString());
    if (bundleUntil) params.set("until", new Date(`${bundleUntil}T23:59:59Z`).toISOString());
    return params;
  }

  async function previewBundle() {    if (bundleLoading) return;
    setBundleLoading(true); setError(null); setBundlePreview(null);
    try {
      const res = await fetch(`/api/admin/credentials/export?preview=1&${bundleParams().toString()}`, { cache: "no-store" });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { setError(String(data.error || "Bundle preview failed.")); return; }
      setBundlePreview(data as typeof bundlePreview);
    } catch { setError("Bundle preview failed; the server may have received it."); }
    finally { setBundleLoading(false); }
  }

  async function validateBatch() {
    if (validating) return;
    setValidating(true); setError(null); setNotice(null);
    try {
      const res = await fetch("/api/admin/credentials/validate", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ limit: 5 }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { setError(String(data.error || "Validation batch failed.")); return; }
      const results = Array.isArray(data.results) ? data.results : [];
      const summary = results.map((entry: { provider?: string; status?: string }) => `${entry.provider ?? "?"}:${entry.status ?? "?"}`).join(", ");
      setNotice(`Validated ${Number(data.checked || 0)} credential(s). ${summary || "Nothing was due."}`);
      await load(query, kind);
    } catch { setError("Validation batch failed; the server may have received it."); }
    finally { setValidating(false); }
  }

  async function validateRow(row: Credential) {
    setError(null); setNotice(null);
    try {
      const res = await fetch(`/api/admin/credentials/${encodeURIComponent(row.id)}/validate`, { method: "POST" });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { setError(String(data.error || "Validation failed.")); return; }
      setNotice(`${row.provider}: ${data.status}${data.sent ? "" : " (no request sent)"}${data.detail ? ` — ${data.detail}` : ""}`);
      await load(query, kind);
    } catch { setError("Validation failed; the server may have received it."); }
  }

  async function reveal(row: Credential) {
    setError(null);
    const res = await fetch(`/api/admin/credentials/${encodeURIComponent(row.id)}?reveal=1`, { cache: "no-store" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || typeof data.secret !== "string") { setError(String(data.error || "Reveal failed.")); return; }
    setRevealed((current) => ({ ...current, [row.id]: data.secret as string }));
  }

  async function remove(row: Credential) {
    setBusy(true);
    try {
      const res = await fetch(`/api/admin/credentials/${encodeURIComponent(row.id)}`, { method: "DELETE" });
      if (!res.ok) { setError("Delete failed."); return; }
      setRevealed((current) => { const next = { ...current }; delete next[row.id]; return next; });
      await load(query, kind);
    } finally { setBusy(false); }
  }

  return (
    <div className="space-y-6">
      <header className="space-y-2">
        <h1 className="flex items-center gap-2 text-2xl font-semibold"><KeyRound size={22} /> Credentials</h1>
        <p className="max-w-4xl text-sm text-[var(--muted)]">
          One deduplicated row per owner, kind and secret fingerprint. Sources: SQL/service dumps, dark-web pairs,
          `.git` recovery, file grabs and vault harvests. List responses stay masked; reveal decrypts one value at a time.
          Wallets are never signed or moved.
        </p>
      </header>

      <div className="flex flex-wrap items-end gap-3">
        <form onSubmit={search} className="flex flex-1 flex-wrap items-end gap-2">
          <label className="block min-w-[240px] flex-1 space-y-1.5">
            <span className="label">Search login, provider, label or source</span>
            <input value={query} onChange={(event) => setQuery(event.target.value)} className="input" maxLength={120} placeholder="user@example.com, Binance, dump host" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Kind</span>
            <select value={kind} onChange={(event) => setKind(event.target.value)} className="input">
              <option value="">All</option>
              {KINDS.map((entry) => <option key={entry} value={entry}>{entry}</option>)}
            </select>
          </label>
          <button type="submit" className="btn-secondary">Search</button>
        </form>
        <a href={`/api/admin/credentials/export?${bundleParams().toString()}`} className="btn-secondary btn-sm"><Download size={13} /> Download all</a>
        <button onClick={() => void backfill()} disabled={backfilling} className="btn-secondary btn-sm">
          {backfilling ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />} Index existing vault rows
        </button>
        <button onClick={() => void validateBatch()} disabled={validating} className="btn-secondary btn-sm">
          {validating ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />} Validate next 5
        </button>
      </div>

      <div className="card space-y-3 p-4">
        <div>
          <h2 className="text-sm font-semibold">Bundle builder</h2>
          <p className="mt-1 text-xs text-[var(--muted)]">
            Filter a buyer-ready bundle. Preview shows counts and masked samples; the download contains plaintext
            credentials, provenance and a heuristic value manifest. Nothing is changed in the vault.
          </p>
        </div>
        <div className="grid gap-3 sm:grid-cols-3">
          <label className="block space-y-1.5">
            <span className="label">Kind</span>
            <select value={bundleKind} onChange={(event) => setBundleKind(event.target.value)} className="input">
              <option value="">All</option>
              {KINDS.map((entry) => <option key={entry} value={entry}>{entry}</option>)}
            </select>
          </label>
          <label className="block space-y-1.5">
            <span className="label">Source</span>
            <select value={bundleSource} onChange={(event) => setBundleSource(event.target.value)} className="input">
              <option value="">All</option>
              {SOURCES.map((entry) => <option key={entry} value={entry}>{entry}</option>)}
            </select>
          </label>
          <label className="block space-y-1.5">
            <span className="label">Validation</span>
            <select value={bundleValidation} onChange={(event) => setBundleValidation(event.target.value)} className="input">
              <option value="">All</option>
              <option value="ACTIVE">ACTIVE</option>
              <option value="UNVALIDATED">UNVALIDATED</option>
              <option value="INACTIVE">INACTIVE</option>
            </select>
          </label>
          <label className="block space-y-1.5">
            <span className="label">Buyer preset</span>
            <select value={bundlePreset} onChange={(event) => setBundlePreset(event.target.value)} className="input">
              <option value="">Everything selected</option>
              <option value="wallets">Wallets</option>
              <option value="ssh">SSH access</option>
              <option value="cloud-admin">Cloud / hosting admin</option>
              <option value="exchange-api">Exchange / payment API</option>
              <option value="saas-admin">SaaS admin</option>
              <option value="game-accounts">Game / community accounts</option>
            </select>
          </label>
          <label className="block space-y-1.5">
            <span className="label">Minimum value</span>
            <input type="number" min={0} max={1000} value={bundleMinValue} onChange={(event) => setBundleMinValue(Number(event.target.value) || 0)} className="input" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Last seen from</span>
            <input type="date" value={bundleSince} onChange={(event) => setBundleSince(event.target.value)} className="input" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Last seen until</span>
            <input type="date" value={bundleUntil} onChange={(event) => setBundleUntil(event.target.value)} className="input" />
          </label>
        </div>
        <div className="flex flex-wrap gap-2">
          <button onClick={() => void previewBundle()} disabled={bundleLoading} className="btn-secondary btn-sm">
            {bundleLoading ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />} Preview bundle
          </button>
          <a href={`/api/admin/credentials/export?${bundleParams().toString()}`} className="btn-primary btn-sm">
            <Download size={13} /> Download bundle
          </a>
        </div>
        {bundlePreview && (
          <div className="rounded-md border border-[var(--border)] p-3 text-xs">
            <p><strong>{bundlePreview.total}</strong> credential(s), heuristic value <strong>{bundlePreview.valueTotal}</strong>.</p>
            <p className="mt-1 text-[var(--muted)]">
              {Object.entries(bundlePreview.counts).map(([entryKind, count]) => `${entryKind}: ${count}`).join(" · ") || "none"}
            </p>
            <ul className="mt-2 space-y-1 font-mono">
              {bundlePreview.sample.map((entry) => (
                <li key={entry.id}>{entry.kind} · {entry.login || entry.provider} · {entry.masked} · confidence {entry.confidence} · value {entry.value}</li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {error && <div role="alert" className="card p-4 text-sm text-[var(--danger)]">{error}</div>}
      {notice && <div role="status" className="card p-4 text-sm">{notice}</div>}

      <section className="space-y-3">
        <h2 className="text-sm font-semibold">Stored credentials ({rows.length})</h2>
        {loading ? <div className="card grid place-items-center p-10"><Loader2 className="animate-spin" /></div> :
          rows.length === 0 ? <div className="card p-5 text-sm text-[var(--muted)]">No credentials indexed yet. Run a dump, harvest, or index existing vault rows.</div> :
          rows.map((row) => (
            <article key={row.id} className="card space-y-2 p-4 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className="badge">{row.kind}</span>
                <span className="font-medium">{row.login || row.label}</span>
                <span className="text-xs text-[var(--muted)]">{row.provider} · {row.sourceKind}</span>
                <span className="badge" title="Heuristic value, not a price">value {row.valueScore}</span>
                <span className="badge" title="Provenance confidence, separate from value">confidence {row.confidence}</span>
                {row.validationStatus !== "UNVALIDATED" && <span className={`badge ${row.validationStatus === "ACTIVE" ? "badge-success" : ""}`}>{row.validationStatus}</span>}
              </div>
              <p className="break-all font-mono text-xs">{row.masked}</p>
              <p className="break-all text-xs text-[var(--muted)]">Source: {row.sourceUrl}</p>
              {row.validationDetail && <p className="text-xs text-[var(--muted)]">Validation: {row.validationDetail}</p>}
              <p className="text-xs text-[var(--muted)]">Seen {row.seenCount}× · last {new Date(row.lastSeenAt).toLocaleString()}{row.lastCheckedAt ? ` · checked ${new Date(row.lastCheckedAt).toLocaleString()}` : ""}</p>
              {revealed[row.id] && <textarea readOnly value={revealed[row.id]} className="input font-mono text-xs" />}
              <div className="flex gap-2">
                <button onClick={() => void reveal(row)} className="btn-secondary btn-sm">Reveal</button>
                {row.kind === "API_KEY" && <button onClick={() => void validateRow(row)} className="btn-secondary btn-sm">Validate</button>}
                {revealed[row.id] && <button onClick={() => void navigator.clipboard?.writeText(revealed[row.id] ?? "")} className="btn-secondary btn-sm">Copy</button>}
                <button onClick={() => void remove(row)} disabled={busy} className="btn-secondary btn-sm"><Trash2 size={13} /> Delete</button>
              </div>
            </article>
          ))}
      </section>
    </div>
  );
}
