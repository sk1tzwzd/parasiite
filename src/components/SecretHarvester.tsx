"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { KeyRound, Loader2, RefreshCw, ShieldCheck, Trash2 } from "lucide-react";

type SecretRow = {
  id: string;
  scanId: string | null;
  sourceUrl: string;
  detectorId: string;
  provider: string;
  label: string;
  type: string;
  masked: string;
  validationStatus: string;
  validationDetail: string | null;
  chain: string | null;
  address: string | null;
  balance: string | null;
  balanceCheckedAt: string | null;
  createdAt: string;
};

async function json(res: Response): Promise<Record<string, unknown>> {
  const value: unknown = await res.json().catch(() => ({}));
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

export function SecretHarvester() {
  const [scanId, setScanId] = useState("");
  const [pasteKeywords, setPasteKeywords] = useState("");
  const [pasteBudget, setPasteBudget] = useState(8);
  const [codeKeywords, setCodeKeywords] = useState("");
  const [codeRunning, setCodeRunning] = useState(false);
  const [darkQuery, setDarkQuery] = useState("");
  const [darkPages, setDarkPages] = useState(2);
  const [gitHost, setGitHost] = useState("");
  const [gitDeep, setGitDeep] = useState(true);
  const [gitChaining, setGitChaining] = useState(false);
  const [rows, setRows] = useState<SecretRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [running, setRunning] = useState(false);
  const [pasteRunning, setPasteRunning] = useState(false);
  const [darkRunning, setDarkRunning] = useState(false);
  const [gitRunning, setGitRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [derived, setDerived] = useState<Record<string, Array<{ chain: string; path: string; address: string; balance?: string | null }>>>({});

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/admin/secret-harvest", { cache: "no-store" });
      const data = await json(res);
      if (res.ok && Array.isArray(data.secrets)) setRows(data.secrets as SecretRow[]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const initial = window.setTimeout(() => void load(), 0);
    return () => window.clearTimeout(initial);
  }, [load]);

  async function harvest(event: FormEvent) {
    event.preventDefault();
    if (!scanId.trim() || running) return;
    setRunning(true); setError(null); setNotice(null);
    try {
      const res = await fetch("/api/admin/secret-harvest", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scanId: scanId.trim() }),
      });
      const data = await json(res);
      if (!res.ok) { setError(String(data.error || "Harvest failed.")); return; }
      setNotice(`${Number(data.inserted || 0)} new secret(s) stored from ${Number(data.sourcesTried || 0)} bounded source(s), ${Number(data.bytesRead || 0).toLocaleString()} bytes. ${data.note ?? ""}`);
      await load();
    } catch { setError("Harvest request failed; the server may have received it."); }
    finally { setRunning(false); }
  }

  async function sweepPastes(event: FormEvent) {
    event.preventDefault(); if (pasteRunning) return;
    setPasteRunning(true); setError(null); setNotice(null);
    try {
      const res = await fetch("/api/admin/paste-sweep", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ keywords: pasteKeywords.trim() || undefined, budget: pasteBudget }),
      });
      const data = await json(res);
      if (!res.ok) { setError(String(data.error || "Paste sweep failed.")); return; }
      setNotice(`${Number(data.inserted || 0)} new secret(s) from ${Number(data.pastesFetched || 0)} paste(s) across ${Number(data.queries || 0)} queries. ${data.note ?? ""}`);
      await load();
    } catch { setError("Paste sweep request failed; the server may have received it."); }
    finally { setPasteRunning(false); }
  }

  async function sweepCode(event: FormEvent) {
    event.preventDefault();
    if (!codeKeywords.trim() || codeRunning) return;
    setCodeRunning(true); setError(null); setNotice(null);
    try {
      const res = await fetch("/api/admin/code-sweep", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ keywords: codeKeywords.trim() }),
      });
      const data = await json(res);
      if (!res.ok) { setError(String(data.error || "Code-leak sweep failed.")); return; }
      const src = (data.sources ?? {}) as { github?: number; dork?: number; npm?: number };
      setNotice(`${Number(data.inserted || 0)} new secret(s) from ${Number(data.filesScanned || 0)} file(s) (GitHub ${src.github ?? 0}, dork ${src.dork ?? 0}, npm ${src.npm ?? 0}); ${Number(data.validated || 0)} validated read-only. ${data.note ?? ""}`);
      await load();
    } catch { setError("Code-leak sweep request failed; the server may have received it."); }
    finally { setCodeRunning(false); }
  }

  async function sweepDarkweb(event: FormEvent) {
    event.preventDefault();
    if (!darkQuery.trim() || darkRunning) return;
    setDarkRunning(true); setError(null); setNotice(null);
    try {
      const res = await fetch("/api/admin/darkweb-sweep", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: darkQuery.trim(), pages: darkPages }),
      });
      const data = await json(res);
      if (!res.ok) { setError(String(data.error || "Dark-web sweep failed.")); return; }
      setNotice(`${Number(data.inserted || 0)} new value(s), ${Number(data.combinations || 0)} login/password pair(s) from ${Number(data.pagesFetched || 0)} onion page(s). Tor ${data.torEnabled ? "on" : "off"}. ${data.note ?? ""}`);
      await load();
    } catch { setError("Dark-web sweep failed; the server may have received it."); }
    finally { setDarkRunning(false); }
  }

  async function chainGit() {
    if (!gitHost.trim() || gitChaining) return;
    setGitChaining(true); setError(null); setNotice(null);
    try {
      const res = await fetch("/api/admin/git-chain", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hostname: gitHost.trim() }),
      });
      const data = await json(res);
      if (!res.ok) { setError(String(data.error || data.note || "Git chain failed.")); return; }
      const run = data.run as { id?: string; outcome?: string; success?: boolean } | null;
      setNotice(`Chain ${String(data.stage)}: dump ${String(data.dumpId)}, campaign ${String(data.campaignId)}${run?.id ? `, run ${run.id} (${run.outcome ?? (run.success ? "success" : "failed")})` : ""}.`);
      await load();
    } catch { setError("Git chain request failed; the server may have received it."); }
    finally { setGitChaining(false); }
  }

  async function recoverGit(event: FormEvent) {
    event.preventDefault();
    if (!gitHost.trim() || gitRunning) return;
    setGitRunning(true); setError(null); setNotice(null);
    try {
      const res = await fetch("/api/admin/git-harvest", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hostname: gitHost.trim(), deep: gitDeep }),
      });
      const data = await json(res);
      if (!res.ok) { setError(String(data.error || "Git harvest failed.")); return; }
      const repo = data.repo as { recovered?: boolean; files?: number; dumpId?: string | null; note?: string } | null | undefined;
      setNotice(data.exposed
        ? `Exposed .git: ${Number((data.files as unknown[] | undefined)?.length || 0)} metadata file(s), ${Number(data.commits || 0)} logged commit(s), ${Number(data.authors || 0)} author email(s), ${Number(data.secrets || 0)} secret-shaped value(s).${repo?.recovered ? ` Recovered ${Number(repo.files || 0)} source file(s) into Loot dump ${repo.dumpId}.` : repo ? ` ${repo.note ?? "No source objects recovered."}` : ""} ${data.note ?? ""}`
        : String(data.note || "No readable .git metadata."));
      await load();
    } catch { setError("Git harvest request failed; the server may have received it."); }
    finally { setGitRunning(false); }
  }

  async function deriveAddresses(row: SecretRow) {
    setError(null); setNotice(null);
    try {
      const res = await fetch(`/api/admin/secret-harvest/${encodeURIComponent(row.id)}/derive`, { method: "POST" });
      const data = await json(res);
      if (!res.ok) { setError(String(data.error || "Derivation failed.")); return; }
      const addresses = Array.isArray(data.addresses) ? data.addresses as Array<{ chain: string; path: string; address: string; balance?: string | null }> : [];
      setDerived((current) => ({ ...current, [row.id]: addresses }));
      setNotice(addresses.length ? `${addresses.length} derived address(es). ${data.note ?? ""}` : String(data.note ?? "No addresses derived."));
    } catch { setError("Derivation failed; the server may have received it."); }
  }

  async function balance(row: SecretRow) {
    const res = await fetch(`/api/admin/secret-harvest/${encodeURIComponent(row.id)}/balance`, { method: "POST" });
    const data = await json(res);
    if (!res.ok) { setError(String(data.error || "Balance check failed.")); return; }
    await load();
  }

  async function reveal(row: SecretRow) {
    setError(null);
    const res = await fetch(`/api/admin/secret-harvest/${encodeURIComponent(row.id)}?reveal=1`, { cache: "no-store" });
    const data = await json(res);
    const secret = (data.secret as { secret?: unknown } | undefined)?.secret;
    if (!res.ok || typeof secret !== "string") { setError(String(data.error || "Reveal failed.")); return; }
    setRevealed((current) => ({ ...current, [row.id]: secret }));
  }

  async function remove(row: SecretRow) {
    const res = await fetch(`/api/admin/secret-harvest/${encodeURIComponent(row.id)}`, { method: "DELETE" });
    if (res.ok) {
      setRevealed((current) => { const next = { ...current }; delete next[row.id]; return next; });
      await load();
    } else setError("Delete failed.");
  }

  return (
    <div className="space-y-6">
      <header className="space-y-2">
        <h1 className="flex items-center gap-2 text-2xl font-semibold"><KeyRound size={22} /> Target secret harvesting</h1>
        <p className="max-w-4xl text-sm text-[var(--muted)]">
          Same-origin page, script, source-map and fixed config-path material only. Detection is capped at 50, only three
          credentials are live-validated, raw values stay encrypted, and no target content goes to the analysis model.
          Paste and dark-web sweeps are separate opt-ins; onion pages are read through the local Tor proxy and only
          masked values are stored.
        </p>
      </header>

      <form onSubmit={harvest} className="card space-y-3 p-5">
        <label className="block space-y-1.5">
          <span className="label">Authorized website scan ID</span>
          <input required maxLength={64} value={scanId} onChange={(event) => setScanId(event.target.value)} className="input font-mono text-xs" placeholder="Completed authorized website scan ID" />
        </label>
        <button type="submit" disabled={running || !scanId.trim()} className="btn-primary">
          {running ? <Loader2 size={15} className="animate-spin" /> : <KeyRound size={15} />}
          {running ? "Harvesting bounded sources…" : "Harvest target-derived secrets"}
        </button>
      </form>

      <form onSubmit={sweepPastes} className="card space-y-3 p-5">
        <div>
          <h2 className="text-sm font-semibold">Paste sweep</h2>
          <p className="mt-1 text-xs text-[var(--muted)]">Searches Pastebin, Rentry and Gists through the existing search engine. Keeps at most 12 fetched pastes and 50 findings.</p>
        </div>
        <div className="grid gap-3 sm:grid-cols-[1fr_auto_auto]">
          <input value={pasteKeywords} onChange={(event) => setPasteKeywords(event.target.value)} maxLength={100} className="input" placeholder="Optional niche/keyword filter" />
          <select value={pasteBudget} onChange={(event) => setPasteBudget(Number(event.target.value))} className="input">
            {[4, 8, 12, 20].map((value) => <option key={value} value={value}>{value} queries</option>)}
          </select>
          <button type="submit" disabled={pasteRunning} className="btn-primary">
            {pasteRunning ? <Loader2 size={15} className="animate-spin" /> : <KeyRound size={15} />}
            {pasteRunning ? "Sweeping…" : "Sweep pastes"}
          </button>
        </div>
      </form>

      <form onSubmit={sweepCode} className="card space-y-3 p-5">
        <div>
          <h2 className="text-sm font-semibold">Code-leak sweep</h2>
          <p className="mt-1 text-xs text-[var(--muted)]">
            Searches public code for leaked secrets: GitHub code search when <span className="font-mono">GITHUB_TOKEN</span> is configured
            (otherwise search-engine dork fallback for github.com / gist.github.com) plus npm package READMEs. At most 12 files and
            30 new findings; up to 3 credentials are live-validated read-only.
          </p>
        </div>
        <div className="grid gap-3 sm:grid-cols-[1fr_auto]">
          <input value={codeKeywords} onChange={(event) => setCodeKeywords(event.target.value)} maxLength={80} className="input" placeholder="domain, brand or package keyword" />
          <button type="submit" disabled={codeRunning || !codeKeywords.trim()} className="btn-primary">
            {codeRunning ? <Loader2 size={15} className="animate-spin" /> : <KeyRound size={15} />}
            {codeRunning ? "Sweeping code…" : "Sweep code leaks"}
          </button>
        </div>
      </form>

      <form onSubmit={sweepDarkweb} className="card space-y-3 p-5">
        <div>
          <h2 className="text-sm font-semibold">Dark-web sweep</h2>
          <p className="mt-1 text-xs text-[var(--muted)]">
            Searches Ahmia&apos;s public onion index for a domain, brand or email, then reads up to four
            results through the local Tor proxy. Extracts API keys, private keys, wallets and
            login/password pairs. Ahmia is a partial index; no result does not mean no leak.
          </p>
        </div>
        <div className="grid gap-3 sm:grid-cols-[1fr_auto_auto]">
          <input value={darkQuery} onChange={(event) => setDarkQuery(event.target.value)} maxLength={100} className="input" placeholder="crypto.com, brand name or leaked email" />
          <select value={darkPages} onChange={(event) => setDarkPages(Number(event.target.value))} className="input">
            {[0, 1, 2, 3, 4].map((value) => <option key={value} value={value}>{value} onion page(s)</option>)}
          </select>
          <button type="submit" disabled={darkRunning || !darkQuery.trim()} className="btn-primary">
            {darkRunning ? <Loader2 size={15} className="animate-spin" /> : <KeyRound size={15} />}
            {darkRunning ? "Sweeping dark web…" : "Sweep dark web"}
          </button>
        </div>
      </form>

      <form onSubmit={recoverGit} className="card space-y-3 p-5">
        <div>
          <h2 className="text-sm font-semibold">Exposed .git recovery</h2>
          <p className="mt-1 text-xs text-[var(--muted)]">
            Reads up to seven public .git files (HEAD, config, logs, packed refs, branch ref), extracts
            remotes, commit authors and credential-shaped material, and stores detected secrets in the
            vault. Metadata only; loose objects are not downloaded.
          </p>
        </div>
        <div className="grid gap-3 sm:grid-cols-[1fr_auto_auto]">
          <input value={gitHost} onChange={(event) => setGitHost(event.target.value)} maxLength={253} className="input" placeholder="example.com (HTTPS tried first, then HTTP)" />
          <button type="submit" disabled={gitRunning || !gitHost.trim()} className="btn-primary">
            {gitRunning ? <Loader2 size={15} className="animate-spin" /> : <KeyRound size={15} />}
            {gitRunning ? "Recovering…" : "Recover .git metadata"}
          </button>
          <button type="button" onClick={() => void chainGit()} disabled={gitChaining || !gitHost.trim()} className="btn-secondary">
            {gitChaining ? <Loader2 size={15} className="animate-spin" /> : <KeyRound size={15} />}
            {gitChaining ? "Chaining…" : "Recover + test Postgres"}
          </button>
        </div>
        <label className="flex items-start gap-2 text-xs text-[var(--muted)]">
          <input type="checkbox" checked={gitDeep} onChange={(event) => setGitDeep(event.target.checked)} className="mt-0.5" />
          <span>Also recover source from loose objects (bounded: 250 files / 12 MB / 150 s). Packfiles are not supported yet.</span>
        </label>
      </form>

      {error && <div role="alert" className="card p-4 text-sm text-[var(--danger)]">{error}</div>}
      {notice && <div role="status" className="card p-4 text-sm">{notice}</div>}

      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold">Stored findings ({rows.length})</h2>
          <button onClick={() => void load()} disabled={loading} className="btn-secondary btn-sm"><RefreshCw size={13} /> Refresh</button>
        </div>
        {loading && rows.length === 0 ? <div className="card grid place-items-center p-10"><Loader2 className="animate-spin" /></div> :
          rows.length === 0 ? <div className="card p-5 text-sm text-[var(--muted)]">No harvested secrets stored yet.</div> :
          rows.map((row) => (
            <article key={row.id} className="card space-y-3 p-4 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`badge ${row.validationStatus === "ACTIVE" ? "badge-success" : ""}`}>{row.validationStatus}</span>
                <span className="font-medium">{row.label}</span>
                <span className="text-xs text-[var(--muted)]">{row.provider}</span>
              </div>
              <p className="break-all font-mono text-xs">{row.masked}</p>
              <p className="break-all text-xs text-[var(--muted)]">Source: {row.sourceUrl}</p>
              {row.validationDetail && <p className="text-xs text-[var(--muted)]">Validation: {row.validationDetail}</p>}
              {row.address && <p className="break-all text-xs">EVM address: <code>{row.address}</code></p>}
              {row.balance !== null && <p className="text-xs font-medium">ETH balance: {row.balance}</p>}
              {revealed[row.id] && <textarea readOnly value={revealed[row.id]} className="input font-mono text-xs" />}
              {(derived[row.id] ?? []).length > 0 && (
                <ul className="space-y-1 text-xs font-mono">
                  {derived[row.id]!.map((entry) => (
                    <li key={`${entry.chain}:${entry.path}`}>
                      {entry.chain} {entry.path}: {entry.address}{entry.balance != null ? ` · balance ${entry.balance}` : ""}
                    </li>
                  ))}
                </ul>
              )}
              <div className="flex gap-2">
                <button onClick={() => void reveal(row)} className="btn-secondary btn-sm">Reveal</button>
                {row.type === "wallet" && <button onClick={() => void deriveAddresses(row)} className="btn-secondary btn-sm">Derive addresses</button>}
                {row.type === "wallet" && <button onClick={() => void balance(row)} className="btn-secondary btn-sm">Check EVM balance</button>}
                {revealed[row.id] && <button onClick={() => void navigator.clipboard?.writeText(revealed[row.id] ?? "")} className="btn-secondary btn-sm"><ShieldCheck size={13} /> Copy</button>}
                <button onClick={() => void remove(row)} className="btn-secondary btn-sm"><Trash2 size={13} /> Delete</button>
              </div>
            </article>
          ))}
      </section>
    </div>
  );
}
