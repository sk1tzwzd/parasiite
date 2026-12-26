"use client";

import { useCallback, useEffect, useState } from "react";
import { Loader2, Network, RefreshCw, Search, ShieldAlert, History, X } from "lucide-react";
import { formatDate } from "@/lib/utils";

type Asset = {
  id: string;
  identityKey: string;
  hostname: string | null;
  ip: string | null;
  port: number;
  protocol: string | null;
  service: string | null;
  serviceLabel: string;
  product: string | null;
  sources: string[];
  sourceCount: number;
  confidence: number;
  status: string;
  evidence: string | null;
  firstSeenAt: string;
  lastSeenAt: string;
};

type Message = { kind: "ok" | "error" | "warning"; text: string } | null;

type AssetTimeline = {
  asset: { identityKey: string; serviceLabel: string; status: string; sources: string[] };
  counts: { targets: number; scans: number; findings: number; campaigns: number; runs: number; dumps: number };
  timeline: Array<{
    at: string;
    kind: string;
    title: string;
    status?: string;
    detail?: string;
  }>;
};

export default function AdminAssetsPage() {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState<"discover" | "seed">("discover");
  const [domain, setDomain] = useState("");
  const [targets, setTargets] = useState("");
  const [authorized, setAuthorized] = useState(true);
  const [message, setMessage] = useState<Message>(null);
  const [service, setService] = useState("");
  const [status, setStatus] = useState("");
  const [timeline, setTimeline] = useState<AssetTimeline | null>(null);
  const [timelineLoading, setTimelineLoading] = useState(false);

  const load = useCallback(async () => {
    const params = new URLSearchParams();
    if (service) params.set("service", service);
    if (status) params.set("status", status);
    const res = await fetch(`/api/admin/assets?${params}`, { cache: "no-store" });
    if (res.ok) {
      const data = await res.json();
      setAssets(data.assets ?? []);
      setTotal(data.total ?? 0);
    }
    setLoading(false);
  }, [service, status]);

  useEffect(() => {
    void load();
  }, [load]);

  async function submit() {
    setBusy(true);
    setMessage(null);
    try {
      const body =
        mode === "discover"
          ? { action: mode, domain: domain.trim(), authorized, maxHosts: 40 }
          : { action: mode, targets, authorized };
      const res = await fetch("/api/admin/assets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setMessage({ kind: "error", text: data.error || "Asset import failed." });
        return;
      }
      const warnings = Array.isArray(data.warnings) ? data.warnings : [];
      setMessage({
        kind: warnings.length ? "warning" : "ok",
        text: `${data.created ?? 0} created, ${data.merged ?? 0} source merge(s)${
          data.partial ? " · partial (cap reached)" : ""
        }${warnings.length ? ` · ${warnings.join("; ")}` : ""}`,
      });
      if (mode === "discover") setDomain("");
      else setTargets("");
      await load();
    } finally {
      setBusy(false);
    }
  }

  async function readFile(file: File | undefined) {
    if (!file) return;
    const text = await file.text();
    setTargets(text.slice(0, 20_000));
    setMode("seed");
  }

  async function openTimeline(id: string) {
    setTimelineLoading(true);
    try {
      const res = await fetch(`/api/admin/assets/${id}`, { cache: "no-store" });
      const data = await res.json().catch(() => null);
      if (res.ok) setTimeline(data);
      else setMessage({ kind: "error", text: data?.error || "Could not load timeline." });
    } finally {
      setTimelineLoading(false);
    }
  }

  return (
    <div>
      <div className="mb-6 flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <Network size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">Asset index</h1>
          <p className="text-sm text-[var(--muted)]">
            Passive discovery only. Certificate Transparency, DNS and InternetDB are queried; no target port is probed
            from this page.
          </p>
        </div>
      </div>

      <div className="card mb-6 p-4">
        <div className="mb-4 flex flex-wrap gap-2">
          <button
            type="button"
            className={mode === "discover" ? "btn btn-primary" : "btn"}
            onClick={() => setMode("discover")}
          >
            <Search size={15} /> Discover a domain
          </button>
          <button
            type="button"
            className={mode === "seed" ? "btn btn-primary" : "btn"}
            onClick={() => setMode("seed")}
          >
            <Network size={15} /> Import host:port list
          </button>
        </div>

        {mode === "discover" ? (
          <>
            <label className="label">Public domain</label>
            <input
              className="input mb-2"
              placeholder="example.com"
              value={domain}
              onChange={(event) => setDomain(event.target.value)}
            />
            <p className="mb-3 text-xs text-[var(--muted)]">
              One request to crt.sh, then bounded DNS resolution and one InternetDB lookup per resolved IP. Up to 40
              hostnames and 250 assets.
            </p>
          </>
        ) : (
          <>
            <label className="label">Hosts, URLs or host:port entries</label>
            <textarea
              className="input mb-2 min-h-[130px] font-mono text-xs"
              placeholder={"db.example.com:27017\nhttps://app.example.com\n203.0.113.10:6379"}
              value={targets}
              onChange={(event) => setTargets(event.target.value)}
            />
            <div className="mb-3 flex flex-wrap items-center gap-3">
              <input
                type="file"
                accept=".txt,.csv,text/plain,text/csv"
                className="text-xs"
                onChange={(event) => void readFile(event.target.files?.[0])}
              />
              <span className="text-xs text-[var(--muted)]">Imported values are canonicalized and deduplicated.</span>
            </div>
          </>
        )}

        <label className="mb-3 flex items-center gap-2 text-sm">
          <input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} />
          I am authorized to assess these assets.
        </label>

        <div className="flex flex-wrap items-center gap-3">
          <button
            className="btn btn-primary"
            onClick={() => void submit()}
            disabled={busy || !authorized || (mode === "discover" ? !domain.trim() : !targets.trim())}
          >
            {busy ? <Loader2 size={16} className="animate-spin" /> : <Network size={16} />}
            {mode === "discover" ? "Discover assets" : "Import assets"}
          </button>
          <button className="btn" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={15} /> Refresh
          </button>
        </div>

        {message && (
          <p
            className={`mt-3 text-sm ${
              message.kind === "error"
                ? "text-[var(--danger)]"
                : message.kind === "warning"
                  ? "text-[var(--warning)]"
                  : "text-[var(--accent)]"
            }`}
          >
            {message.text}
          </p>
        )}
      </div>

      <div className="mb-4 flex flex-wrap items-end gap-3">
        <div>
          <label className="label">Service</label>
          <select className="input" value={service} onChange={(event) => setService(event.target.value)}>
            <option value="">All services</option>
            {["mongo", "redis", "elastic", "postgres", "mysql", "docker", "kubernetes", "jupyter", "ray", "ollama"].map(
              (value) => (
                <option key={value} value={value}>
                  {value}
                </option>
              )
            )}
          </select>
        </div>
        <div>
          <label className="label">Status</label>
          <select className="input" value={status} onChange={(event) => setStatus(event.target.value)}>
            <option value="">All statuses</option>
            {["CANDIDATE", "VERIFIED", "ACCESS_PROVEN", "DATA_READ", "DUMPED", "PARTIAL", "STALE"].map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </div>
        <span className="ml-auto text-sm text-[var(--muted)]">
          {total.toLocaleString()} indexed asset{total === 1 ? "" : "s"}
        </span>
      </div>

      {loading ? (
        <div className="flex items-center gap-2 text-sm text-[var(--muted)]">
          <Loader2 size={16} className="animate-spin" /> Loading assets…
        </div>
      ) : assets.length === 0 ? (
        <div className="card p-6 text-sm text-[var(--muted)]">
          <ShieldAlert size={18} className="mb-2" />
          No assets yet. Discover a domain or import a host list. A preset hunt only consumes this index when
          &ldquo;Use indexed assets&rdquo; is enabled.
        </div>
      ) : (
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-left text-xs text-[var(--muted)]">
                <th className="p-3">Asset</th>
                <th className="p-3">Service</th>
                <th className="p-3">Sources</th>
                <th className="p-3">Confidence</th>
                <th className="p-3">Status</th>
                <th className="p-3">Last seen</th>
                <th className="p-3"></th>
              </tr>
            </thead>
            <tbody>
              {assets.map((asset) => (
                <tr key={asset.id} className="border-b last:border-0 align-top">
                  <td className="p-3">
                    <div className="font-mono text-xs">{asset.identityKey}</div>
                    {asset.ip && asset.hostname && (
                      <div className="font-mono text-xs text-[var(--muted)]">{asset.ip}</div>
                    )}
                    {asset.product && <div className="text-xs text-[var(--muted)]">{asset.product}</div>}
                  </td>
                  <td className="p-3">
                    <span className="badge">{asset.serviceLabel}</span>
                    <div className="mt-1 text-xs text-[var(--muted)]">{asset.evidence ?? "—"}</div>
                  </td>
                  <td className="p-3 text-xs">{asset.sources.join(", ") || "—"}</td>
                  <td className="p-3">{asset.confidence}</td>
                  <td className="p-3">
                    <span className={asset.status === "VERIFIED" ? "badge badge-warning" : "badge"}>
                      {asset.status}
                    </span>
                  </td>
                  <td className="p-3 text-xs text-[var(--muted)]">{formatDate(asset.lastSeenAt)}</td>
                  <td className="p-3 text-right">
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => void openTimeline(asset.id)}
                      disabled={timelineLoading}
                    >
                      <History size={13} /> Timeline
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {(timeline || timelineLoading) && (
        <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/50 p-4">
          <div className="card my-8 w-full max-w-3xl p-6">
            <div className="mb-4 flex items-center gap-3">
              <History size={18} />
              <div>
                <h2 className="text-lg font-semibold">Asset timeline</h2>
                <p className="text-xs text-[var(--muted)]">
                  {timeline
                    ? `${timeline.asset.identityKey} · ${timeline.asset.serviceLabel} · ${timeline.asset.status}`
                    : "Loading timeline…"}
                </p>
              </div>
              <button className="btn ml-auto" onClick={() => setTimeline(null)}>
                <X size={15} /> Close
              </button>
            </div>

            {timelineLoading && !timeline ? (
              <div className="flex items-center gap-2 text-sm text-[var(--muted)]">
                <Loader2 size={16} className="animate-spin" /> Loading…
              </div>
            ) : timeline ? (
              <>
                <div className="mb-5 grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                  {[
                    ["Targets", timeline.counts.targets],
                    ["Scans", timeline.counts.scans],
                    ["Findings", timeline.counts.findings],
                    ["Campaigns", timeline.counts.campaigns],
                    ["Runs", timeline.counts.runs],
                    ["Dumps", timeline.counts.dumps],
                  ].map(([label, value]) => (
                    <div key={String(label)} className="rounded-md bg-[var(--surface-2)] px-3 py-2">
                      <div className="text-[var(--muted)]">{label}</div>
                      <div className="text-base font-semibold">{value}</div>
                    </div>
                  ))}
                </div>
                <ol className="space-y-3">
                  {timeline.timeline.map((event, index) => (
                    <li key={`${event.kind}-${index}-${event.at}`} className="flex gap-3">
                      <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full bg-[var(--accent)]" />
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="badge">{event.kind}</span>
                          {event.status && <span className="badge">{event.status}</span>}
                          <span className="text-sm font-medium">{event.title}</span>
                          <span className="text-xs text-[var(--muted)]">{formatDate(event.at)}</span>
                        </div>
                        {event.detail && (
                          <div className="mt-0.5 break-words font-mono text-xs text-[var(--muted)]">{event.detail}</div>
                        )}
                      </div>
                    </li>
                  ))}
                </ol>
                <p className="mt-5 text-xs text-[var(--muted)]">
                  Derived from discovery, hunt, scan, finding, campaign, run and dump metadata. Raw secrets are not
                  included; open the credential or Loot record for values.
                </p>
              </>
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
}
