"use client";

import { useCallback, useEffect, useState } from "react";
import { Loader2, Radar } from "lucide-react";
import { formatDate } from "@/lib/utils";
import { DORK_PRESETS } from "@/lib/hunting/dork-presets";

type Hunt = {
  id: string;
  keywords: string;
  status: string;
  kind: string;
  mode: string;
  autoScan: boolean;
  autoHack: boolean;
  reportMode: string;
  activeInference: boolean;
  storeSecrets: boolean;
  persistence: boolean;
  exploitBudget: number;
  dorkPreset: string | null;
  dorkDiscovery: boolean;
  dorkExposure: boolean;
  dorkData: boolean;
  dorkBudget: number;
  useAssetIndex: boolean;
  stopAfterFailedProofs: number;
  summary: string | null;
  error: string | null;
  createdAt: string;
  counts: { total: number; verified: number; done: number };
};

type HuntScanView = {
  id: string;
  type: string;
  purpose: string;
  status: string;
  riskScore: number | null;
  summary: string | null;
};

type HuntDetail = {
  hunt: {
    id: string;
    keywords: string;
    status: string;
    kind: string;
    mode: string;
    autoScan: boolean;
    maxTargets: number;
    autoHack: boolean;
    reportMode: string;
    activeInference: boolean;
    storeSecrets: boolean;
    persistence: boolean;
    exploitBudget: number;
    dorkPreset: string | null;
    dorkDiscovery: boolean;
    dorkExposure: boolean;
    dorkData: boolean;
    dorkBudget: number;
    useAssetIndex: boolean;
    stopAfterFailedProofs: number;
    summary: string | null;
    error: string | null;
    cancelRequested: boolean;
    createdAt: string;
  };
  targets: Array<{
    id: string;
    url: string;
    hostname: string;
    verified: boolean;
    verifyNote: string | null;
    status: string;
    discoverySource: string;
    serviceType: string | null;
    assetId: string | null;
    scanId: string | null;
    scanStatus: string | null;
    riskScore: number | null;
    scanSummary: string | null;
    scans: HuntScanView[];
  }>;
  findings: Array<{
    id: string;
    scanId: string;
    title: string;
    severity: string;
    category: string;
    description: string;
    evidence: string | null;
    remediation: string | null;
  }>;
  dorkHits: Array<{
    id: string;
    url: string;
    hostname: string;
    kind: string;
    engine: string;
    query: string;
    fileType: string | null;
    fetched: boolean;
    findings: number;
  }>;
  budget: {
    targets: number;
    verifiedTargets: number;
    scans: number;
    campaigns: number;
    operationsUsed: number;
    commandsUsed: number;
    commandBudget: number;
    responseBytesUsed: number;
    responseByteCap: number;
    elapsedMs: number;
    exploitBudget: number;
    stopAfterFailedProofs: number;
    cancelled: boolean;
  };
};

const SEV_COLOR: Record<string, string> = {
  CRITICAL: "badge badge-danger",
  HIGH: "badge badge-danger",
  MEDIUM: "badge badge-warning",
  LOW: "badge",
  INFO: "badge",
};

const PURPOSE_LABEL: Record<string, string> = {
  WEBSITE: "Website",
  AIINFRA: "AI/GPU infra",
  LLM: "LLM probe",
  DORK: "Dork data",
};

function statusBadge(status: string) {
  const cls =
    status === "DONE" ? "badge badge-success" :
    status === "ERROR" ? "badge badge-danger" :
    status === "SCANNING" ? "badge badge-warning" :
    "badge";
  return <span className={cls}>{status}</span>;
}

export function HuntConsole() {
  const [hunts, setHunts] = useState<Hunt[]>([]);
  const [shodan, setShodan] = useState(true);
  const [netlas, setNetlas] = useState(true);
  const [loading, setLoading] = useState(true);
  const [keywords, setKeywords] = useState("crypto casino");
  const [targets, setTargets] = useState("");
  const [maxTargets, setMaxTargets] = useState(10);
  const [mode, setMode] = useState<"WEBSITE" | "INFRA" | "BOTH">("WEBSITE");
  const [autoScan, setAutoScan] = useState(true);
  const [autoHack, setAutoHack] = useState(false);
  const [reportMode, setReportMode] = useState<"HACK" | "REPORT" | "BOTH">("BOTH");
  const [activeInference, setActiveInference] = useState(false);
  const [storeSecrets, setStoreSecrets] = useState(false);
  const [persistence, setPersistence] = useState(false);
  const [autoDump, setAutoDump] = useState(false);
  const [exploitBudget, setExploitBudget] = useState(10);
  const [dorkPreset, setDorkPreset] = useState("");
  const [dorkDiscovery, setDorkDiscovery] = useState(true);
  const [dorkExposure, setDorkExposure] = useState(true);
  const [dorkData, setDorkData] = useState(false);
  const [dorkBudget, setDorkBudget] = useState(30);
  const [useAssetIndex, setUseAssetIndex] = useState(false);
  const [stopAfterFailedProofs, setStopAfterFailedProofs] = useState(5);
  const [starting, setStarting] = useState(false);
  const [detail, setDetail] = useState<HuntDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const load = useCallback(async () => {
    const res = await fetch("/api/admin/hunts", { cache: "no-store" });
    if (res.ok) {
      const data = await res.json();
      setHunts(data.hunts ?? []);
      setShodan(!!data.shodan);
      setNetlas(!!data.netlas);
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  // Poll while any hunt is in flight.
  const anyActive = hunts.some((h) => h.status === "DISCOVERING" || h.status === "SCANNING" || h.status === "EXPLOITING");
  useEffect(() => {
    if (!anyActive) return;
    const t = setInterval(load, 8000);
    return () => clearInterval(t);
  }, [anyActive, load]);

  async function startHunt() {
    if (!keywords.trim() && !targets.trim()) return;
    setStarting(true);
    try {
      const res = await fetch("/api/admin/hunts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          keywords,
          maxTargets,
          mode,
          autoScan,
          autoHack,
          reportMode,
          activeInference,
          storeSecrets,
          persistence,
          autoDump,
          exploitBudget,
          dorkPreset: dorkPreset || undefined,
          dorkDiscovery,
          dorkExposure,
          dorkData,
          dorkBudget,
          useAssetIndex,
          stopAfterFailedProofs,
          targets: targets.trim() || undefined,
        }),
      });
      if (res.ok) {
        setKeywords("");
        setTargets("");
        await load();
      }
    } finally {
      setStarting(false);
    }
  }

  async function openDetail(id: string) {
    setDetailLoading(true);
    try {
      const res = await fetch(`/api/admin/hunts/${id}`, { cache: "no-store" });
      if (res.ok) setDetail(await res.json());
    } finally {
      setDetailLoading(false);
    }
  }

  async function cancelHunt() {
    if (!detail) return;
    const res = await fetch(`/api/admin/hunts/${detail.hunt.id}/cancel`, { method: "POST" });
    if (res.ok) await openDetail(detail.hunt.id);
  }

  return (
    <div>
      <div className="mb-6 flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <Radar size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">Vuln Hunts</h1>
          <p className="text-sm text-[var(--muted)]">
            Discover targets by keyword (any niche), or name specific sites to target. Scans, exploitation, persistence
            and report drafting are separate opt-ins.
          </p>
        </div>
      </div>

      <div className="card mb-6 p-4">
        <label className="label">Keywords</label>
        <input
          className="input mb-3"
          placeholder="any niche: crypto casino, AI startup, job board, fitness SaaS..."
          value={keywords}
          onChange={(e) => setKeywords(e.target.value)}
        />
        <label className="label">Targeted sites (optional — bypasses keyword discovery)</label>
        <textarea
          className="input mb-3 min-h-[70px] font-mono text-xs"
          placeholder={"example.com\nanother-site.org:8265\nhttps://third.io/dashboard"}
          value={targets}
          onChange={(e) => setTargets(e.target.value)}
        />
        <p className="mb-3 text-xs text-[var(--muted)]">
          Leave empty to discover from keywords. Provide hostnames/URLs (one per line) to hunt specific sites, or
          <code className="mx-1">host:port</code> to hit a specific AI/infra service.
        </p>
        <div className="mb-3 flex flex-wrap items-end gap-3">
          <div>
            <label className="label">Niche preset (dorks)</label>
            <select className="input" value={dorkPreset} onChange={(e) => setDorkPreset(e.target.value)}>
              <option value="">Generic templates</option>
              {Array.from(new Set(DORK_PRESETS.map((p) => p.category))).map((category) => (
                <optgroup key={category} label={category}>
                  {DORK_PRESETS.filter((p) => p.category === category).map((p) => (
                    <option key={p.id} value={p.id} title={p.target}>
                      {p.label}
                    </option>
                  ))}
                </optgroup>
              ))}
            </select>
          </div>
          <div>
            <label className="label">Query budget</label>
            <select className="input" value={dorkBudget} onChange={(e) => setDorkBudget(Number(e.target.value))}>
              <option value={15}>15</option>
              <option value={30}>30</option>
              <option value={60}>60</option>
              <option value={120}>120</option>
            </select>
          </div>
        </div>
        <div className="flex flex-wrap items-end gap-3">
          <div>
            <label className="label">Scope</label>
            <select className="input" value={mode} onChange={(e) => setMode(e.target.value as typeof mode)}>
              <option value="WEBSITE">Website</option>
              <option value="INFRA">AI / GPU infra</option>
              <option value="BOTH">Both</option>
            </select>
          </div>
          <div>
            <label className="label">Max targets</label>
            <select
              className="input"
              value={maxTargets}
              onChange={(e) => setMaxTargets(Number(e.target.value))}
            >
              <option value={5}>5</option>
              <option value={10}>10</option>
              <option value={25}>25</option>
            </select>
          </div>
          <div>
            <label className="label">Reports</label>
            <select
              className="input"
              value={reportMode}
              onChange={(e) => setReportMode(e.target.value as typeof reportMode)}
            >
              <option value="BOTH">Exploit + draft</option>
              <option value="REPORT">Draft only</option>
              <option value="HACK">Exploit only</option>
            </select>
          </div>
          <button
            className="btn btn-primary ml-auto"
            onClick={startHunt}
            disabled={starting || (!keywords.trim() && !targets.trim())}
          >
            {starting ? <Loader2 size={16} className="animate-spin" /> : <Radar size={16} />}
            Start Hunt
          </button>
        </div>

        <div className="mt-4 grid gap-2 border-t border-[var(--border)] pt-3 text-sm sm:grid-cols-2">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={autoScan} onChange={(e) => setAutoScan(e.target.checked)} />
            Run deep scans on verified targets
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={autoHack} onChange={(e) => setAutoHack(e.target.checked)} />
            Auto-approve and run campaigns <span className="text-xs text-[var(--muted)]">(certified connectors only; capped by the budget below)</span>
          </label>
          <label className="flex items-center gap-2">
            <span className="whitespace-nowrap text-sm">Exploit budget</span>
            <input
              type="number"
              min={1}
              max={25}
              value={exploitBudget}
              onChange={(e) => setExploitBudget(Math.max(1, Math.min(25, Number(e.target.value) || 10)))}
              className="input w-24"
            />
            <span className="text-xs text-[var(--muted)]">max campaigns per hunt</span>
          </label>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={activeInference}
              onChange={(e) => setActiveInference(e.target.checked)}
            />
            Active inference <span className="text-xs text-[var(--muted)]">(uses target GPU)</span>
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={storeSecrets} onChange={(e) => setStoreSecrets(e.target.checked)} />
            Store raw secrets in evidence
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={persistence} onChange={(e) => setPersistence(e.target.checked)} />
            Plant persistent admin access <span className="text-xs text-[var(--muted)]">(webshell / plugin shell / reverse shell; artefact tracked with removal contract)</span>
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={autoDump} onChange={(e) => setAutoDump(e.target.checked)} />
            Dump databases <span className="text-xs text-[var(--muted)]">(credential tables only, 8 tables / 750 rows; read-only)</span>
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={dorkDiscovery} onChange={(e) => setDorkDiscovery(e.target.checked)} />
            Dork for targets <span className="text-xs text-[var(--muted)]">(free, no key)</span>
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={dorkExposure} onChange={(e) => setDorkExposure(e.target.checked)} />
            Dork each target for exposed files
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={dorkData} onChange={(e) => setDorkData(e.target.checked)} />
            Dork for data files (csv/sql/pastes)
          </label>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={useAssetIndex}
              onChange={(e) => setUseAssetIndex(e.target.checked)}
            />
            Use indexed assets{" "}
            <span className="text-xs text-[var(--muted)]">
              (preset service/port matches; import on the Assets page)
            </span>
          </label>
          <label className="flex items-center gap-2">
            <span className="whitespace-nowrap text-sm">Stop after</span>
            <input
              type="number"
              min={0}
              max={25}
              value={stopAfterFailedProofs}
              onChange={(e) =>
                setStopAfterFailedProofs(Math.max(0, Math.min(25, Number(e.target.value) || 0)))
              }
              className="input w-20"
            />
            <span className="text-xs text-[var(--muted)]">failed proofs (0 = off)</span>
          </label>
        </div>

        {useAssetIndex && (!dorkPreset || mode === "WEBSITE") && (
          <p className="mt-3 text-xs text-[var(--warning)]">
            {!dorkPreset
              ? "Choose a niche preset with a service/port filter, such as Open MongoDB or Open Redis."
              : "Asset-index rows are verified as infrastructure services; use INFRA or BOTH scope."}
          </p>
        )}

        {!shodan && (
          <p className="mt-3 text-xs text-[var(--warning)]">
            SHODAN_API_KEY is not set — infra discovery falls back to a bounded port sweep of discovered hosts.
          </p>
        )}
        {!netlas && (
          <p className="mt-3 text-xs text-[var(--muted)]">
            NETLAS_API_KEY is not set — the Netlas internet-index source is skipped (search-engine dorking still runs).
          </p>
        )}
      </div>

      {loading ? (
        <div className="flex items-center gap-2 text-sm text-[var(--muted)]">
          <Loader2 size={16} className="animate-spin" /> Loading hunts…
        </div>
      ) : hunts.length === 0 ? (
        <p className="text-sm text-[var(--muted)]">No hunts yet — start one above.</p>
      ) : (
        <div className="space-y-2">
          {hunts.map((h) => (
            <button
              key={h.id}
              className="card block w-full p-4 text-left transition-colors hover:border-[var(--accent)]"
              onClick={() => openDetail(h.id)}
            >
              <div className="flex flex-wrap items-center gap-2">
                {statusBadge(h.status)}
                <span className="badge">{h.mode}</span>
                {h.autoHack && <span className="badge badge-danger">approval pending</span>}
                {h.persistence && <span className="badge">persistence</span>}
                <span className="font-medium">{h.keywords}</span>
                <span className="text-xs text-[var(--muted)]">
                  {h.counts.verified}/{h.counts.total} verified · {h.counts.done} scanned
                </span>
                <span className="ml-auto text-xs text-[var(--muted)]">{formatDate(h.createdAt)}</span>
              </div>
              {h.summary && <p className="mt-1 text-xs text-[var(--muted)]">{h.summary}</p>}
              {h.error && <p className="mt-1 text-xs text-red-500">{h.error}</p>}
            </button>
          ))}
        </div>
      )}

      {detailLoading && (
        <div className="fixed inset-0 z-50 grid place-items-center bg-black/40">
          <Loader2 className="animate-spin text-white" size={28} />
        </div>
      )}

      {detail && (
        <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/50 p-4">
          <div className="card my-8 w-full max-w-3xl p-6">
            <div className="mb-4 flex flex-wrap items-center gap-2">
              {statusBadge(detail.hunt.status)}
              <span className="badge">{detail.hunt.mode}</span>
              <h2 className="text-lg font-semibold">{detail.hunt.keywords}</h2>
              {(detail.hunt.status === "DISCOVERING" || detail.hunt.status === "SCANNING" || detail.hunt.status === "EXPLOITING") && (
                <button className="btn" onClick={() => void cancelHunt()} disabled={detail.hunt.cancelRequested}>
                  {detail.hunt.cancelRequested ? "Cancellation requested" : "Cancel hunt"}
                </button>
              )}
              <button className="btn ml-auto" onClick={() => setDetail(null)}>
                Close
              </button>
            </div>
            <p className="mb-4 text-xs text-[var(--muted)]">
              {detail.hunt.autoHack ? "Campaign preparation ON" : "Campaign preparation OFF"} · Reports:{" "}
              {detail.hunt.reportMode} · Active inference: {detail.hunt.activeInference ? "ON" : "OFF"} ·{" "}
              Secrets: {detail.hunt.storeSecrets ? "stored" : "redacted"} · Persistence:{" "}
              {detail.hunt.persistence ? "required; uncertified stops execution" : "off"} · Dorks:{" "}
              {[detail.hunt.dorkDiscovery && "discovery", detail.hunt.dorkExposure && "exposure", detail.hunt.dorkData && "data"]
                .filter(Boolean)
                .join(", ") || "off"}{" "}
              · Budget: {detail.hunt.dorkBudget}
              {detail.hunt.useAssetIndex ? " · asset index ON" : ""}
              {` · stop after ${detail.hunt.stopAfterFailedProofs} failed proofs`}
            </p>
            {detail.hunt.summary && (
              <p className="mb-4 text-sm text-[var(--muted)]">{detail.hunt.summary}</p>
            )}

            <div className="mb-4 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
              {[
                ["Targets", `${detail.budget.verifiedTargets}/${detail.budget.targets}`],
                ["Scans", detail.budget.scans],
                ["Campaigns", `${detail.budget.campaigns}/${detail.budget.exploitBudget}`],
                ["Elapsed", `${Math.round(detail.budget.elapsedMs / 60_000)}m`],
                ["Operations", detail.budget.operationsUsed],
                ["Commands", `${detail.budget.commandsUsed}/${detail.budget.commandBudget}`],
                [
                  "Response bytes",
                  `${detail.budget.responseBytesUsed}/${detail.budget.responseByteCap}`,
                ],
                ["Proof gate", `${detail.budget.stopAfterFailedProofs} failures`],
              ].map(([label, value]) => (
                <div key={String(label)} className="rounded-md bg-[var(--surface-2)] px-3 py-2">
                  <div className="text-[var(--muted)]">{label}</div>
                  <div className="text-sm font-semibold">{value}</div>
                </div>
              ))}
            </div>

            {detail.dorkHits.length > 0 && (
              <>
                <h3 className="mb-2 text-sm font-semibold">Dork hits ({detail.dorkHits.length})</h3>
                <div className="mb-6 max-h-56 space-y-1 overflow-y-auto rounded-lg bg-[var(--surface-2)] p-2 text-xs">
                  {detail.dorkHits.map((h) => (
                    <div key={h.id} className="flex flex-wrap items-center gap-2">
                      <span className="badge">{h.kind}</span>
                      <a className="link truncate" href={h.url} target="_blank" rel="noreferrer">
                        {h.hostname}
                        {h.fileType ? `.${h.fileType}` : ""}
                      </a>
                      <span className="text-[var(--muted)]">
                        {h.fetched ? `fetched${h.findings ? ` · ${h.findings} secret(s)` : ""}` : "not fetched"} · {h.engine}
                      </span>
                    </div>
                  ))}
                </div>
              </>
            )}

            <h3 className="mb-2 text-sm font-semibold">Targets</h3>
            <div className="mb-6 overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-xs text-[var(--muted)]">
                    <th className="py-2 pr-3">Host</th>
                    <th className="py-2 pr-3">Source</th>
                    <th className="py-2 pr-3">Verified</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2">Scans</th>
                  </tr>
                </thead>
                <tbody>
                  {detail.targets.map((t) => (
                    <tr key={t.id} className="border-b last:border-0 align-top">
                      <td className="py-2 pr-3">
                        <div className="font-mono text-xs">{t.hostname}</div>
                        {t.serviceType && <div className="text-xs text-[var(--muted)]">{t.serviceType}</div>}
                        <div className="text-xs text-[var(--muted)]">{t.verifyNote ?? ""}</div>
                      </td>
                      <td className="py-2 pr-3 text-xs">{t.discoverySource}</td>
                      <td className="py-2 pr-3">{t.verified ? "yes" : "no"}</td>
                      <td className="py-2 pr-3">{statusBadge(t.status)}</td>
                      <td className="py-2">
                        <div className="flex flex-wrap gap-1">
                          {t.scans.length === 0 && <span className="text-xs text-[var(--muted)]">—</span>}
                          {t.scans.map((s) => (
                            <a key={s.id} className="badge" href={`/app/scans/${s.id}`}>
                              {PURPOSE_LABEL[s.purpose] ?? s.purpose} · {s.status}
                              {s.riskScore !== null ? ` · ${s.riskScore}` : ""}
                            </a>
                          ))}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <h3 className="mb-2 text-sm font-semibold">
              Exploitable findings (HIGH/CRITICAL)
            </h3>
            {detail.findings.length === 0 ? (
              <p className="text-sm text-[var(--muted)]">
                No candidate findings yet. Eligible findings become proposals only —
                prepare and explicitly approve them from the campaign console.
              </p>
            ) : (
              <div className="space-y-2">
                {detail.findings.map((f) => (
                  <div key={f.id} className="card p-3">
                    <div className="flex items-center gap-2">
                      <span className={SEV_COLOR[f.severity] ?? "badge"}>{f.severity}</span>
                      <span className="text-sm font-medium">{f.title}</span>
                    </div>
                    <p className="mt-1 line-clamp-3 text-xs text-[var(--muted)]">{f.description}</p>
                    <a className="link mt-1 inline-block text-xs" href={`/app/scans/${f.scanId}`}>
                      Review scan &amp; prepare campaign →
                    </a>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
