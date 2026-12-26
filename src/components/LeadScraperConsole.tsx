"use client";

import { useState } from "react";
import { Loader2, Download, Mail, FormInput, Link2, Phone } from "lucide-react";

type LeadForm = { action: string; method: string; hasEmailField: boolean; hasNameField: boolean };
type LeadScrapeResult = {
  url: string;
  finalUrl: string;
  status: number;
  emails: string[];
  forms: LeadForm[];
  signupLinks: string[];
  phones: string[];
  error?: string;
};
type LeadScrapeOutput = {
  results: LeadScrapeResult[];
  uniqueEmails: string[];
  totalEmails: number;
  totalForms: number;
  scannedAt: string;
  note: string;
};

function csvCell(v: string): string {
  const s = (v ?? "").replace(/"/g, '""');
  return /[",\n]/.test(s) ? `"${s}"` : s;
}

export function LeadScraperConsole() {
  const [urls, setUrls] = useState("");
  const [rateLimit, setRateLimit] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<LeadScrapeOutput | null>(null);

  const urlList = urls.split(/\r?\n/).map((u) => u.trim()).filter(Boolean);

  async function run() {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const res = await fetch("/api/admin/lead-scrape", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ urls: urlList, rateLimit }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Lead scrape failed.");
        return;
      }
      setResult(data);
    } finally {
      setBusy(false);
    }
  }

  function downloadCsv() {
    if (!result) return;
    const rows: string[][] = [["url", "type", "value", "detail"]];
    for (const r of result.results) {
      for (const e of r.emails) rows.push([r.url, "email", e, ""]);
      for (const f of r.forms) {
        rows.push([r.url, "form", f.action || "(no action)", `method=${f.method} email=${f.hasEmailField ? "yes" : "no"} name=${f.hasNameField ? "yes" : "no"}`]);
      }
      for (const l of r.signupLinks) rows.push([r.url, "signup_link", l, ""]);
      for (const p of r.phones) rows.push([r.url, "phone", p, ""]);
    }
    const csv = rows.map((r) => r.map(csvCell).join(",")).join("\r\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `parasiite-leads-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <Mail size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">Lead / contact scraper</h1>
          <p className="text-sm text-[var(--muted)]">
            Harvests public emails, lead-capture forms, signup links and phone numbers from the pages you point it at.
            Read-only — it never submits a form. Confirm you are authorized to test each target.
          </p>
        </div>
      </div>

      <div className="card space-y-4 p-5">
        <label className="block space-y-1.5">
          <span className="label">Target URLs (one per line, up to 50)</span>
          <textarea
            className="input min-h-[120px] font-mono text-xs"
            value={urls}
            onChange={(e) => setUrls(e.target.value)}
            placeholder={"https://example-offer.com/vsl\nhttps://another-offer.com/lead"}
          />
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={rateLimit} onChange={(e) => setRateLimit(e.target.checked)} />
          <span>Politely pace requests (rate-limit friendly)</span>
        </label>
        {error && <p className="text-sm text-[var(--danger)]">{error}</p>}
        <button className="btn-primary" onClick={() => void run()} disabled={busy || urlList.length === 0}>
          {busy ? <Loader2 size={15} className="animate-spin" /> : <Mail size={15} />}
          Scrape {urlList.length > 0 ? `${urlList.length} URL${urlList.length === 1 ? "" : "s"}` : ""}
        </button>
      </div>

      {result && (
        <div className="space-y-4">
          <div className="card flex flex-wrap items-center gap-3 p-4">
            <span className="badge badge-accent">{result.totalEmails} unique emails</span>
            <span className="badge">{result.totalForms} forms</span>
            <span className="badge">{result.results.filter((r) => r.error).length} errors</span>
            <button className="btn-secondary btn-sm ml-auto" onClick={downloadCsv}>
              <Download size={14} /> Download CSV
            </button>
          </div>
          <p className="text-xs text-[var(--muted)]">{result.note}</p>

          {result.uniqueEmails.length > 0 && (
            <div className="card p-4">
              <p className="label mb-2">All unique emails</p>
              <div className="flex flex-wrap gap-1.5">
                {result.uniqueEmails.map((e) => (
                  <span key={e} className="rounded bg-[var(--surface-2)] px-2 py-1 font-mono text-xs">{e}</span>
                ))}
              </div>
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
                <div className="grid gap-3 md:grid-cols-2">
                  <div>
                    <p className="label mb-1 flex items-center gap-1"><Mail size={12} /> Emails ({r.emails.length})</p>
                    {r.emails.length ? (
                      <ul className="space-y-0.5 font-mono text-xs">{r.emails.map((e) => <li key={e}>{e}</li>)}</ul>
                    ) : <p className="text-xs text-[var(--muted)]">none</p>}
                  </div>
                  <div>
                    <p className="label mb-1 flex items-center gap-1"><FormInput size={12} /> Forms ({r.forms.length})</p>
                    {r.forms.length ? (
                      <ul className="space-y-0.5 text-xs">
                        {r.forms.map((f, j) => (
                          <li key={j} className="font-mono">
                            {f.action || "(no action)"} <span className="text-[var(--muted)]">[{f.method}{f.hasEmailField ? ", email" : ""}{f.hasNameField ? ", name" : ""}]</span>
                          </li>
                        ))}
                      </ul>
                    ) : <p className="text-xs text-[var(--muted)]">none</p>}
                  </div>
                  <div>
                    <p className="label mb-1 flex items-center gap-1"><Link2 size={12} /> Signup links ({r.signupLinks.length})</p>
                    {r.signupLinks.length ? (
                      <ul className="space-y-0.5 font-mono text-xs break-all">{r.signupLinks.map((l) => <li key={l}>{l}</li>)}</ul>
                    ) : <p className="text-xs text-[var(--muted)]">none</p>}
                  </div>
                  <div>
                    <p className="label mb-1 flex items-center gap-1"><Phone size={12} /> Phones ({r.phones.length})</p>
                    {r.phones.length ? (
                      <ul className="space-y-0.5 font-mono text-xs">{r.phones.map((p) => <li key={p}>{p}</li>)}</ul>
                    ) : <p className="text-xs text-[var(--muted)]">none</p>}
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
