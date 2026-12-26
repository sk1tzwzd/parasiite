"use client";

import { useCallback, useEffect, useState } from "react";
import { Loader2, Store } from "lucide-react";
import { formatDate } from "@/lib/utils";
const GUMROAD_CATEGORIES = ["design/ui-and-web", "business-and-money", "fiction-books", "education", "audio", "films"];

type Lead = { id: string; orgName: string; orgUrl: string; personName: string | null; value: string; niche: string; createdAt: string };

export default function GumroadPage() {
  const [category, setCategory] = useState<string>(GUMROAD_CATEGORIES[0]);
  const [pages, setPages] = useState(1);
  const [hunt, setHunt] = useState(false);
  const [extractSupport, setExtractSupport] = useState(false);
  const [leads, setLeads] = useState<Lead[]>([]);
  const [loading, setLoading] = useState(true);
  const [starting, setStarting] = useState(false);

  const load = useCallback(async () => {
    const res = await fetch("/api/admin/gumroad", { cache: "no-store" });
    if (res.ok) setLeads((await res.json()).leads);
    setLoading(false);
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function harvest() {
    setStarting(true);
    try {
      await fetch("/api/admin/gumroad", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ category, pages, hunt, extractSupport }),
      });
      setTimeout(load, 7000);
    } finally {
      setStarting(false);
    }
  }

  return (
    <div>
      <div className="mb-6 flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <Store size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">Gumroad products</h1>
          <p className="text-sm text-[var(--muted)]">
            JSON-LD product listings from discover categories. No buyer data is public here either.
          </p>
        </div>
      </div>

      <div className="card mb-6 flex flex-wrap items-end gap-3 p-4">
        <div>
          <label className="label">Category</label>
          <select className="input" value={category} onChange={(e) => setCategory(e.target.value)}>
            {GUMROAD_CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className="label">Pages</label>
          <select className="input" value={pages} onChange={(e) => setPages(Number(e.target.value))}>
            <option value={1}>1</option>
            <option value={2}>2</option>
            <option value={3}>3</option>
          </select>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={extractSupport} onChange={(e) => setExtractSupport(e.target.checked)} />
          Extract support emails (cap 10)
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={hunt} onChange={(e) => setHunt(e.target.checked)} />
          Hunt vendors after harvest
        </label>
        <button className="btn btn-primary ml-auto" onClick={harvest} disabled={starting}>
          {starting ? <Loader2 size={16} className="animate-spin" /> : <Store size={16} />}
          Harvest products
        </button>
      </div>

      {loading ? (
        <p className="flex items-center gap-2 text-sm text-[var(--muted)]">
          <Loader2 size={16} className="animate-spin" /> Loading products…
        </p>
      ) : (
        <div className="card overflow-x-auto p-4">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-left text-xs text-[var(--muted)]">
                <th className="py-2 pr-3">Vendor</th>
                <th className="py-2 pr-3">Product</th>
                <th className="py-2 pr-3">Category</th>
                <th className="py-2">Added</th>
              </tr>
            </thead>
            <tbody>
              {leads.map((l) => (
                <tr key={l.id} className="border-b last:border-0">
                  <td className="py-2 pr-3">{l.orgName}</td>
                  <td className="py-2 pr-3">
                    <a className="link" href={l.orgUrl} target="_blank" rel="noreferrer">
                      {l.personName ?? l.value}
                    </a>
                  </td>
                  <td className="py-2 pr-3 text-xs text-[var(--muted)]">{l.niche}</td>
                  <td className="py-2 text-xs text-[var(--muted)]">{formatDate(l.createdAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
