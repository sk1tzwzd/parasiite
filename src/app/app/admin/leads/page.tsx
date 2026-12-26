"use client";

import { useCallback, useEffect, useState } from "react";
import { Briefcase, Loader2 } from "lucide-react";
import { formatDate } from "@/lib/utils";

type Lead = {
  id: string;
  name: string;
  email: string;
  phone: string | null;
  company: string | null;
  kind: string;
  message: string | null;
  newsletterOptIn: boolean;
  status: string;
  createdAt: string;
};

const STATUSES = ["NEW", "CONTACTED", "CLOSED"] as const;
const STATUS_LABEL: Record<string, string> = { ALL: "All", NEW: "New", CONTACTED: "Contacted", CLOSED: "Closed" };
const KIND_LABEL: Record<string, string> = { AUDIT: "Security audit", QUOTE: "Platform quote", GENERAL: "General" };

export default function AdminLeadsPage() {
  const [leads, setLeads] = useState<Lead[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [status, setStatus] = useState("NEW");
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    const params = new URLSearchParams();
    if (status !== "ALL") params.set("status", status);
    const res = await fetch(`/api/admin/leads?${params}`, { cache: "no-store" });
    if (!res.ok) {
      setLoading(false);
      return;
    }
    const data = await res.json();
    setLeads(data.leads ?? []);
    setCounts(data.counts ?? {});
    setLoading(false);
  }, [status]);

  useEffect(() => {
    load();
  }, [load]);

  async function setLeadStatus(id: string, next: string) {
    await fetch("/api/admin/leads", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id, status: next }),
    });
    await load();
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Inbound requests</h1>
        <p className="mt-1 text-sm text-[var(--muted)]">
          Audit and quote requests from the public site. Newsletter opt-ins are flagged.
        </p>
      </div>

      <div className="flex flex-wrap gap-2">
        {["ALL", ...STATUSES].map((s) => (
          <button key={s} type="button" onClick={() => setStatus(s)} className={`chip ${status === s ? "chip-active" : ""}`}>
            {STATUS_LABEL[s]}
            {s !== "ALL" && counts[s] != null ? ` (${counts[s]})` : ""}
          </button>
        ))}
      </div>

      {loading ? (
        <div className="flex items-center gap-2 text-sm text-[var(--muted)]">
          <Loader2 size={16} className="animate-spin" /> Loading…
        </div>
      ) : leads.length === 0 ? (
        <div className="card space-y-2 p-8 text-center">
          <Briefcase size={28} className="mx-auto text-[var(--muted)]" />
          <p className="text-sm text-[var(--muted)]">No requests in this filter.</p>
        </div>
      ) : (
        <div className="space-y-3">
          {leads.map((l) => (
            <div key={l.id} className="card p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="badge badge-accent">{KIND_LABEL[l.kind] ?? l.kind}</span>
                    <span className="badge">{STATUS_LABEL[l.status] ?? l.status}</span>
                    {l.newsletterOptIn && <span className="badge badge-success">Newsletter</span>}
                    <span className="text-xs text-[var(--muted)]">{formatDate(l.createdAt)}</span>
                  </div>
                  <h2 className="text-base font-semibold">
                    {l.name}
                    {l.company ? ` · ${l.company}` : ""}
                  </h2>
                  <p className="text-sm">
                    <a href={`mailto:${l.email}`} className="text-[var(--accent)] hover:underline">
                      {l.email}
                    </a>
                    {l.phone ? ` · ${l.phone}` : ""}
                  </p>
                  {l.message && <p className="mt-2 whitespace-pre-wrap text-sm text-[var(--muted)]">{l.message}</p>}
                </div>
                <select value={l.status} onChange={(e) => setLeadStatus(l.id, e.target.value)} className="input w-auto !py-1.5 !text-xs">
                  {STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {STATUS_LABEL[s]}
                    </option>
                  ))}
                </select>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
