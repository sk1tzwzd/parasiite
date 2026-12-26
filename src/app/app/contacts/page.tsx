"use client";

import { useCallback, useEffect, useState } from "react";
import { Loader2, Radar, Download, Users } from "lucide-react";

type Lead = {
  id: string;
  orgName: string;
  orgUrl: string;
  niche: string;
  contactType: string;
  value: string;
  personName: string | null;
  source: "SCRAPED" | "EXTRACTED";
  evidence: string | null;
  createdAt: string;
  hunt: { keywords: string; status: string } | null;
};

type Count = { source: string; contactType: string; _count: { _all: number } };

const PRESETS = [
  { label: "Saudi aesthetic clinics (EN)", keywords: "aesthetic clinic Riyadh Saudi Arabia" },
  { label: "عيادات تجميل الرياض", keywords: "عيادة تجميل الرياض" },
  { label: "Saudi derma / skin clinics", keywords: "dermatology skin clinic Saudi Arabia" },
  { label: "Gyms & fitness studios", keywords: "gym fitness studio" },
  { label: "Law firms", keywords: "small law firm" },
];

function sourceBadge(source: string) {
  return source === "EXTRACTED" ? (
    <span className="badge badge-warning" title="Customer data extracted via exploit — check local laws (e.g. Saudi PDPL) before marketing use.">
      EXTRACTED
    </span>
  ) : (
    <span className="badge badge-success" title="Public contact info from the org's own site — safe for outreach.">
      SCRAPED
    </span>
  );
}

export default function ContactHuntsPage() {
  const [leads, setLeads] = useState<Lead[]>([]);
  const [counts, setCounts] = useState<Count[]>([]);
  const [loading, setLoading] = useState(true);
  const [starting, setStarting] = useState(false);
  const [keywords, setKeywords] = useState("");
  const [targets, setTargets] = useState("");
  const [q, setQ] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");

  const load = useCallback(async () => {
    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (sourceFilter) params.set("source", sourceFilter);
    const res = await fetch(`/api/contacts?${params.toString()}`, { cache: "no-store" });
    if (res.ok) {
      const data = await res.json();
      setLeads(data.leads ?? []);
      setCounts(data.counts ?? []);
    }
    setLoading(false);
  }, [q, sourceFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  async function startHunt() {
    if (!keywords.trim() && !targets.trim()) return;
    setStarting(true);
    try {
      const res = await fetch("/api/contacts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          keywords: keywords.trim() || undefined,
          targets: targets.trim() || undefined,
          maxTargets: 10,
        }),
      });
      if (res.ok) {
        setKeywords("");
        setTargets("");
      }
    } finally {
      setStarting(false);
    }
  }

  const exportUrl = `/api/contacts/export?${new URLSearchParams({
    ...(q ? { q } : {}),
    ...(sourceFilter ? { source: sourceFilter } : {}),
  }).toString()}`;

  const totalScraped = counts.filter((c) => c.source === "SCRAPED").reduce((a, c) => a + c._count._all, 0);
  const totalExtracted = counts.filter((c) => c.source === "EXTRACTED").reduce((a, c) => a + c._count._all, 0);

  return (
    <div>
      <div className="mb-6 flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <Users size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">Contact Hunts</h1>
          <p className="text-sm text-[var(--muted)]">
            Discover orgs in any niche, scrape their public contacts, and (where scans find SQLi) harvest customer lists — export as CSV for cold outreach.
          </p>
        </div>
      </div>

      <div className="card mb-6 p-4">
        <label className="label">Niche / keywords</label>
        <div className="mb-3 flex flex-wrap gap-2">
          {PRESETS.map((p) => (
            <button
              key={p.label}
              className="badge cursor-pointer hover:border-[var(--accent)]"
              onClick={() => setKeywords(p.keywords)}
            >
              {p.label}
            </button>
          ))}
        </div>
        <input
          className="input mb-3"
          placeholder="any niche: dental clinic Jeddah, coffee roastery, crossfit box..."
          value={keywords}
          onChange={(e) => setKeywords(e.target.value)}
        />
        <label className="label">Targeted sites (optional — bypasses discovery)</label>
        <textarea
          className="input mb-3 min-h-[60px] font-mono text-xs"
          placeholder={"example-clinic.com\nanother-clinic.sa"}
          value={targets}
          onChange={(e) => setTargets(e.target.value)}
        />
        <button
          className="btn btn-primary"
          onClick={startHunt}
          disabled={starting || (!keywords.trim() && !targets.trim())}
        >
          {starting ? <Loader2 size={16} className="animate-spin" /> : <Radar size={16} />}
          Start Contact Hunt
        </button>
        <p className="mt-2 text-xs text-[var(--muted)]">
          Hunts run in the background — contacts appear below as they are found. EXTRACTED contacts come from exploit
          evidence; check local data-protection law (e.g. Saudi PDPL) before marketing to them.
        </p>
      </div>

      <div className="card mb-4 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <input
            className="input max-w-xs"
            placeholder="Search orgs, contacts, niches..."
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <select className="input max-w-[160px]" value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)}>
            <option value="">All sources</option>
            <option value="SCRAPED">SCRAPED (public)</option>
            <option value="EXTRACTED">EXTRACTED (customer data)</option>
          </select>
          <a className="btn btn-secondary ml-auto" href={exportUrl}>
            <Download size={16} />
            Export CSV
          </a>
        </div>
        <p className="mt-3 text-xs text-[var(--muted)]">
          {totalScraped} scraped · {totalExtracted} extracted
        </p>
      </div>

      {loading ? (
        <div className="flex items-center gap-2 text-sm text-[var(--muted)]">
          <Loader2 size={16} className="animate-spin" /> Loading contacts…
        </div>
      ) : leads.length === 0 ? (
        <p className="text-sm text-[var(--muted)]">No contacts yet — start a hunt above.</p>
      ) : (
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-left text-xs text-[var(--muted)]">
                <th className="p-3">Org</th>
                <th className="p-3">Type</th>
                <th className="p-3">Contact</th>
                <th className="p-3">Niche</th>
                <th className="p-3">Source</th>
                <th className="p-3">Found</th>
              </tr>
            </thead>
            <tbody>
              {leads.map((l) => (
                <tr key={l.id} className="border-b last:border-0 hover:bg-[var(--surface-2)]">
                  <td className="p-3">
                    <div className="font-medium">{l.orgName}</div>
                    <a className="text-xs text-[var(--muted)] hover:underline" href={l.orgUrl} target="_blank" rel="noreferrer">
                      {l.orgUrl}
                    </a>
                  </td>
                  <td className="p-3">{l.contactType}</td>
                  <td className="p-3 font-mono text-xs">
                    {l.contactType === "EMAIL" ? (
                      <a className="hover:underline" href={`mailto:${l.value}`}>{l.value}</a>
                    ) : (
                      <a className="hover:underline" href={l.contactType === "PHONE" || l.contactType === "WHATSAPP" ? `https://wa.me/${l.value.replace("+", "")}` : l.value} target="_blank" rel="noreferrer">
                        {l.value}
                      </a>
                    )}
                    {l.personName && <div className="text-xs text-[var(--muted)]">{l.personName}</div>}
                  </td>
                  <td className="p-3 text-xs">{l.niche}</td>
                  <td className="p-3">{sourceBadge(l.source)}</td>
                  <td className="p-3 text-xs text-[var(--muted)]">{new Date(l.createdAt).toLocaleDateString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
