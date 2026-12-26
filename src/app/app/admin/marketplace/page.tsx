"use client";

import { useCallback, useEffect, useState } from "react";
import { Loader2, ShoppingBag } from "lucide-react";
import { formatDate } from "@/lib/utils";

type Lead = {
  id: string;
  orgName: string;
  orgUrl: string;
  value: string;
  contactType: string;
  niche: string;
  createdAt: string;
};

export default function MarketplacePage() {
  const [category, setCategory] = useState(1);
  const [discoverSites, setDiscoverSites] = useState(false);
  const [hunt, setHunt] = useState(false);
  const [leads, setLeads] = useState<Lead[]>([]);
  const [loading, setLoading] = useState(true);
  const [starting, setStarting] = useState(false);

  const load = useCallback(async () => {
    const res = await fetch("/api/admin/marketplace", { cache: "no-store" });
    if (res.ok) {
      const data = (await res.json()) as { leads: Lead[] };
      setLeads(data.leads);
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function harvest() {
    setStarting(true);
    try {
      await fetch("/api/admin/marketplace", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ category, discoverSites, hunt }),
      });
      setTimeout(load, 6000);
    } finally {
      setStarting(false);
    }
  }

  return (
    <div>
      <div className="mb-6 flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <ShoppingBag size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">Marketplace vendors</h1>
          <p className="text-sm text-[var(--muted)]">
            Public seller profiles only. Buyer lists live behind each seller&apos;s dashboard — they are not public data.
          </p>
        </div>
      </div>

      <div className="card mb-6 flex flex-wrap items-end gap-3 p-4">
        <div>
          <label className="label">Category id</label>
          <input className="input w-24" type="number" min={1} value={category} onChange={(e) => setCategory(Number(e.target.value) || 1)} />
        </div>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={discoverSites} onChange={(e) => setDiscoverSites(e.target.checked)} />
          Find vendor sites (dork)
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={hunt} onChange={(e) => setHunt(e.target.checked)} />
          Start hunts on vendor sites
        </label>
        <button className="btn btn-primary ml-auto" onClick={harvest} disabled={starting}>
          {starting ? <Loader2 size={16} className="animate-spin" /> : <ShoppingBag size={16} />}
          Harvest vendors
        </button>
      </div>

      {loading ? (
        <p className="flex items-center gap-2 text-sm text-[var(--muted)]">
          <Loader2 size={16} className="animate-spin" /> Loading leads…
        </p>
      ) : (
        <div className="card overflow-x-auto p-4">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-left text-xs text-[var(--muted)]">
                <th className="py-2 pr-3">Vendor</th>
                <th className="py-2 pr-3">Profile / site</th>
                <th className="py-2 pr-3">Category</th>
                <th className="py-2">Added</th>
              </tr>
            </thead>
            <tbody>
              {leads.map((l) => (
                <tr key={l.id} className="border-b last:border-0">
                  <td className="py-2 pr-3">{l.orgName}</td>
                  <td className="py-2 pr-3">
                    {l.orgUrl ? (
                      <a className="link" href={l.orgUrl} target="_blank" rel="noreferrer">
                        {l.value}
                      </a>
                    ) : (
                      "—"
                    )}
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
