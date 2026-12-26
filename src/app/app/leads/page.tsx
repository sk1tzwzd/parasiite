"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Briefcase, Loader2, Plus, Trash2, ExternalLink, Search, Sparkles } from "lucide-react";
import { AI_NAME } from "@/lib/site";

type Lead = {
  id: string;
  source: string;
  status: string;
  name: string | null;
  email: string | null;
  phone: string | null;
  company: string | null;
  website: string | null;
  notes: string | null;
  createdAt: string;
};

const STATUSES = ["NEW", "CONTACTED", "QUALIFIED", "WON", "LOST"] as const;
const SOURCES = ["ALL", "JOBS", "SCAN", "INBOUND", "MANUAL"] as const;

const STATUS_LABEL: Record<string, string> = {
  NEW: "New",
  CONTACTED: "Contacted",
  QUALIFIED: "Qualified",
  WON: "Won",
  LOST: "Lost",
};

const SOURCE_LABEL: Record<string, string> = {
  ALL: "All sources",
  JOBS: "Hiring signals",
  SCAN: "From scans",
  INBOUND: "Inbound",
  MANUAL: "Manual",
};

const JOB_BOARDS: { id: string; label: string }[] = [
  { id: "HN_HIRING", label: "HN Who's Hiring" },
  { id: "REMOTIVE", label: "Remotive" },
  { id: "REMOTEOK", label: "RemoteOK" },
  { id: "ARBEITNOW", label: "Arbeitnow" },
  { id: "THEMUSE", label: "The Muse" },
  { id: "JOBICY", label: "Jobicy" },
  { id: "ADZUNA", label: "Adzuna" },
];

export default function LeadsPage() {
  const [leads, setLeads] = useState<Lead[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [sourceCounts, setSourceCounts] = useState<Record<string, number>>({});
  const [status, setStatus] = useState("ALL");
  const [sourceFilter, setSourceFilter] = useState<(typeof SOURCES)[number]>("ALL");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [forbidden, setForbidden] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [busy, setBusy] = useState(false);

  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [phone, setPhone] = useState("");
  const [company, setCompany] = useState("");
  const [website, setWebsite] = useState("");
  const [notes, setNotes] = useState("");
  const [source, setSource] = useState<"INBOUND" | "MANUAL">("INBOUND");

  const [showGen, setShowGen] = useState(false);
  const [genBusy, setGenBusy] = useState(false);
  const [genQuery, setGenQuery] = useState("");
  const [genEnrich, setGenEnrich] = useState(true);
  const [genBoards, setGenBoards] = useState<string[]>(JOB_BOARDS.map((b) => b.id));
  const [genNote, setGenNote] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    const params = new URLSearchParams();
    if (status !== "ALL") params.set("status", status);
    if (sourceFilter !== "ALL") params.set("source", sourceFilter);
    if (search.trim()) params.set("q", search.trim());
    const res = await fetch(`/api/leads/business?${params}`, { cache: "no-store" });
    if (res.status === 403) {
      setForbidden(true);
      setLoading(false);
      return;
    }
    if (!res.ok) {
      setError("Failed to load leads.");
      setLoading(false);
      return;
    }
    const data = await res.json();
    setLeads(data.leads ?? []);
    setCounts(data.counts ?? {});
    setSourceCounts(data.sourceCounts ?? {});
    setForbidden(false);
    setLoading(false);
  }, [status, sourceFilter, search]);

  useEffect(() => {
    load();
  }, [load]);

  async function createLead(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/leads/business", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          source,
          name: name || null,
          email: email || null,
          phone: phone || null,
          company: company || null,
          website: website || null,
          notes: notes || null,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Create failed");
      setShowForm(false);
      setName("");
      setEmail("");
      setPhone("");
      setCompany("");
      setWebsite("");
      setNotes("");
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function setLeadStatus(id: string, next: string) {
    await fetch(`/api/leads/business/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: next }),
    });
    await load();
  }

  async function removeLead(id: string) {
    if (!confirm("Delete this lead?")) return;
    await fetch(`/api/leads/business/${id}`, { method: "DELETE" });
    await load();
  }

  function toggleBoard(id: string) {
    setGenBoards((prev) => (prev.includes(id) ? prev.filter((b) => b !== id) : [...prev, id]));
  }

  async function findLeads(e: FormEvent) {
    e.preventDefault();
    setGenBusy(true);
    setGenNote(null);
    setError(null);
    try {
      const res = await fetch("/api/leads/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          query: genQuery || undefined,
          boards: genBoards,
          enrich: genEnrich,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Search failed");
      setGenNote(
        `Searched ${data.fetched} postings across ${data.boards?.length ?? 0} board(s) · ${data.companies} companies · added ${data.created} new lead(s)${
          data.deduped ? ` · skipped ${data.deduped} duplicate(s)` : ""
        }${data.enriched ? ` · qualified by ${AI_NAME}` : ""}.`
      );
      setStatus("ALL");
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setGenBusy(false);
    }
  }

  if (forbidden) {
    return (
      <div className="mx-auto max-w-2xl space-y-4">
        <h1 className="text-2xl font-semibold tracking-tight">Leads</h1>
        <div className="card space-y-3 p-6">
          <p className="text-sm text-[var(--muted)]">
            The Leads CRM and on-demand lead finder are part of the PARASIITE Agency plan.
          </p>
          <Link href="/#pricing" className="btn-primary inline-flex">
            View Agency pricing
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Leads</h1>
          <p className="mt-1 max-w-xl text-sm text-[var(--muted)]">
            Inbound requests and outbound prospects from web scans and hiring signals. Track outreach without leaving
            the console.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={() => setShowGen((v) => !v)} className="btn-secondary">
            <Search size={16} /> Find leads
          </button>
          <button type="button" onClick={() => setShowForm((v) => !v)} className="btn-primary">
            <Plus size={16} /> Add lead
          </button>
        </div>
      </div>

      {error && <p className="text-sm text-[var(--danger)]">{error}</p>}

      {showGen && (
        <form onSubmit={findLeads} className="card space-y-4 p-5">
          <div className="flex items-center gap-2">
            <Sparkles size={16} className="text-[var(--accent)]" />
            <h2 className="text-sm font-semibold">Find prospects from hiring signals</h2>
          </div>
          <p className="text-sm text-[var(--muted)]">
            Pulls companies that are actively hiring engineers from public job APIs, then {AI_NAME} qualifies each one
            and infers its website. Runs only when you click — nothing is searched in the background.
          </p>
          <div className="grid gap-3 sm:grid-cols-[1fr_auto] sm:items-end">
            <label className="space-y-1">
              <span className="label">Keyword (optional)</span>
              <input
                value={genQuery}
                onChange={(e) => setGenQuery(e.target.value)}
                placeholder="e.g. fintech, react, saas, healthcare"
                className="input"
              />
            </label>
            <label className="flex items-center gap-2 pb-2 text-sm text-[var(--foreground-2)]">
              <input type="checkbox" checked={genEnrich} onChange={(e) => setGenEnrich(e.target.checked)} />
              Qualify with {AI_NAME}
            </label>
          </div>
          <div className="flex flex-wrap gap-2">
            {JOB_BOARDS.map((b) => (
              <button
                key={b.id}
                type="button"
                onClick={() => toggleBoard(b.id)}
                className={`chip ${genBoards.includes(b.id) ? "chip-active" : ""}`}
              >
                {b.label}
              </button>
            ))}
          </div>
          <button type="submit" disabled={genBusy || genBoards.length === 0} className="btn-primary">
            {genBusy ? <Loader2 size={14} className="animate-spin" /> : <Search size={14} />}
            {genBusy ? "Searching job boards…" : "Find leads"}
          </button>
          {genNote && <p className="text-sm text-[var(--success)]">{genNote}</p>}
        </form>
      )}

      {showForm && (
        <form onSubmit={createLead} className="card space-y-3 p-5">
          <div className="flex flex-wrap gap-2">
            {(
              [
                ["INBOUND", "Inbound"],
                ["MANUAL", "Manual / outbound"],
              ] as const
            ).map(([v, label]) => (
              <button key={v} type="button" onClick={() => setSource(v)} className={`chip ${source === v ? "chip-active" : ""}`}>
                {label}
              </button>
            ))}
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <input placeholder="Name" value={name} onChange={(e) => setName(e.target.value)} className="input" />
            <input placeholder="Email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} className="input" />
            <input placeholder="Phone" value={phone} onChange={(e) => setPhone(e.target.value)} className="input" />
            <input placeholder="Company" value={company} onChange={(e) => setCompany(e.target.value)} className="input" />
            <input placeholder="Website" value={website} onChange={(e) => setWebsite(e.target.value)} className="input sm:col-span-2" />
            <textarea placeholder="Notes" value={notes} onChange={(e) => setNotes(e.target.value)} rows={3} className="input sm:col-span-2" />
          </div>
          <button type="submit" disabled={busy} className="btn-primary">
            {busy ? <Loader2 size={14} className="animate-spin" /> : null}
            Save lead
          </button>
        </form>
      )}

      <div className="flex flex-wrap gap-2">
        {["ALL", ...STATUSES].map((s) => (
          <button key={s} type="button" onClick={() => setStatus(s)} className={`chip ${status === s ? "chip-active" : ""}`}>
            {s === "ALL" ? "All statuses" : STATUS_LABEL[s]}
            {s !== "ALL" && counts[s] != null ? ` (${counts[s]})` : ""}
          </button>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {SOURCES.map((s) => (
          <button
            key={s}
            type="button"
            onClick={() => setSourceFilter(s)}
            className={`chip ${sourceFilter === s ? "chip-active" : ""}`}
          >
            {SOURCE_LABEL[s]}
            {s !== "ALL" && sourceCounts[s] != null ? ` (${sourceCounts[s]})` : ""}
          </button>
        ))}
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search leads…"
          className="input min-w-[220px] flex-1 !py-1.5 !text-xs"
        />
        {search && (
          <button type="button" onClick={() => setSearch("")} className="btn-ghost btn-sm">
            Clear
          </button>
        )}
      </div>

      {loading ? (
        <div className="flex items-center gap-2 text-sm text-[var(--muted)]">
          <Loader2 size={16} className="animate-spin" /> Loading…
        </div>
      ) : leads.length === 0 ? (
        <div className="card space-y-3 p-8 text-center">
          <Briefcase size={28} className="mx-auto text-[var(--muted)]" />
          <p className="text-sm text-[var(--muted)]">
            No leads yet. Add a contact, save one from a scan&apos;s contact panel, or click “Find leads”.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {leads.map((l) => (
            <div key={l.id} className="card p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="badge badge-accent">{SOURCE_LABEL[l.source] ?? l.source}</span>
                    <span className="badge">{STATUS_LABEL[l.status] ?? l.status}</span>
                  </div>
                  <h2 className="text-base font-semibold">{l.company || l.name || l.website || "Untitled lead"}</h2>
                  <div className="space-y-0.5 text-sm text-[var(--muted)]">
                    {l.name && <p>{l.name}</p>}
                    {l.email && (
                      <p>
                        <a href={`mailto:${l.email}`} className="text-[var(--accent)] hover:underline">
                          {l.email}
                        </a>
                      </p>
                    )}
                    {l.phone && <p>{l.phone}</p>}
                    {l.website && (
                      <a href={l.website} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-[var(--accent)] hover:underline">
                        {l.website} <ExternalLink size={12} />
                      </a>
                    )}
                    {l.notes && <p className="mt-2 whitespace-pre-wrap text-xs">{l.notes}</p>}
                  </div>
                </div>
                <div className="flex shrink-0 flex-col gap-2">
                  <select value={l.status} onChange={(e) => setLeadStatus(l.id, e.target.value)} className="input !py-1.5 !text-xs">
                    {STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {STATUS_LABEL[s]}
                      </option>
                    ))}
                  </select>
                  <button type="button" onClick={() => removeLead(l.id)} className="btn-danger btn-sm">
                    <Trash2 size={12} /> Delete
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
