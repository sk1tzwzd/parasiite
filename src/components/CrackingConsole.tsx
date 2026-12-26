"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { Copy, Hammer, Loader2, RefreshCw, XCircle } from "lucide-react";

type HashCredential = {
  id: string;
  kind: string;
  login: string | null;
  label: string;
  provider: string;
  sourceUrl: string;
  hashType: string | null;
  crackStatus: string;
  crackedMasked: string | null;
  masked: string;
};

type CrackJobView = {
  id: string;
  source: string;
  mode: number;
  hashType: string;
  attack: string;
  status: string;
  itemCount: number;
  crackedCount: number;
  budgetSeconds: number;
  error: string | null;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
};

type CrackItemView = {
  id: string;
  credentialId: string | null;
  label: string;
  hashType: string;
  hashMasked: string;
  status: string;
  plaintextMasked: string | null;
  crackedAt: string | null;
  error: string | null;
};

type FormatInfo = { id: string; label: string; mode: number; cost: number };

type CrackListing = {
  jobs: CrackJobView[];
  hashCredentials: HashCredential[];
  hashSummary: Array<{ hashType: string; count: number }>;
  formats: FormatInfo[];
  cracker: { configured: boolean; ok: boolean; hashcat: boolean };
};

const ACTIVE = new Set(["QUEUED", "RUNNING"]);

function formatLabel(formats: FormatInfo[], id: string): string {
  return formats.find((format) => format.id === id)?.label ?? id;
}

function timeLabel(value: string | null): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

export function CrackingConsole() {
  const [data, setData] = useState<CrackListing | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [typeFilter, setTypeFilter] = useState("");
  const [attack, setAttack] = useState("DICT_RULES");
  const [rule, setRule] = useState("best64");
  const [mask, setMask] = useState("?l?l?l?l?l?l?d?d");
  const [budget, setBudget] = useState(120);
  const [manualHashes, setManualHashes] = useState("");
  const [manualType, setManualType] = useState("phpass");
  const [manualAttack, setManualAttack] = useState("DICT_RULES");
  const [manualRule, setManualRule] = useState("best64");
  const [manualMask, setManualMask] = useState("?l?l?l?l?l?l?d?d");
  const [manualBudget, setManualBudget] = useState(120);
  const [jobDetail, setJobDetail] = useState<(CrackJobView & { items: CrackItemView[] }) | null>(null);
  const [revealed, setRevealed] = useState<Record<string, string>>({});

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/admin/cracking", { cache: "no-store" });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(String(body.error || "Could not load cracking jobs."));
        return;
      }
      setData(body as CrackListing);
      setError(null);
    } catch {
      setError("Could not load cracking jobs.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const initial = window.setTimeout(() => void load(), 0);
    const timer = window.setInterval(() => void load(), 5000);
    return () => {
      window.clearTimeout(initial);
      window.clearInterval(timer);
    };
  }, [load]);

  const filteredCreds = useMemo(() => {
    if (!data) return [];
    return data.hashCredentials.filter((row) => (typeFilter ? row.hashType === typeFilter : true));
  }, [data, typeFilter]);

  const selectedIds = useMemo(() => Object.keys(selected).filter((id) => selected[id]), [selected]);
  const selectedType = useMemo(() => {
    if (!data) return null;
    const types = new Set(filteredCreds.filter((row) => selected[row.id]).map((row) => row.hashType));
    return types.size === 1 ? [...types][0] ?? null : types.size > 1 ? "MIXED" : null;
  }, [data, filteredCreds, selected]);

  async function queueSelected() {
    if (!selectedIds.length) return;
    setBusy("queue");
    setError(null);
    setNotice(null);
    try {
      const res = await fetch("/api/admin/cracking", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          credentialIds: selectedIds,
          attack,
          ...(attack === "DICT_RULES" ? { rule } : {}),
          ...(attack === "MASK" || attack === "HYBRID" ? { mask } : {}),
          budgetSeconds: budget,
        }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(String(body.error || "Could not queue the crack job."));
        return;
      }
      setNotice(`Queued ${body.itemCount ?? selectedIds.length} hash(es) on the cracker. Progress appears below.`);
      setSelected({});
      await load();
    } finally {
      setBusy(null);
    }
  }

  async function queueManual() {
    if (!manualHashes.trim()) return;
    setBusy("manual");
    setError(null);
    setNotice(null);
    try {
      const res = await fetch("/api/admin/cracking", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          hashes: manualHashes,
          hashType: manualType,
          attack: manualAttack,
          ...(manualAttack === "DICT_RULES" ? { rule: manualRule } : {}),
          ...(manualAttack === "MASK" || manualAttack === "HYBRID" ? { mask: manualMask } : {}),
          budgetSeconds: manualBudget,
        }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(String(body.error || "Could not queue the manual hashes."));
        return;
      }
      setNotice(`Queued ${body.itemCount ?? 0} manual hash(es)${body.skipped ? `; ${body.skipped} value(s) did not match the selected type` : ""}.`);
      setManualHashes("");
      await load();
    } finally {
      setBusy(null);
    }
  }

  async function detect() {
    setBusy("detect");
    setError(null);
    setNotice(null);
    try {
      const res = await fetch("/api/admin/cracking/detect", { method: "POST" });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(String(body.error || "Hash detection failed."));
        return;
      }
      setNotice(`Scanned ${body.scanned ?? 0} stored credentials; tagged ${body.tagged ?? 0} new hash candidate(s).`);
      await load();
    } finally {
      setBusy(null);
    }
  }

  async function openJob(id: string) {
    setBusy(`open:${id}`);
    try {
      const res = await fetch(`/api/admin/cracking/${encodeURIComponent(id)}`, { cache: "no-store" });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(String(body.error || "Could not load the job."));
        return;
      }
      setJobDetail(body.job as CrackJobView & { items: CrackItemView[] });
    } finally {
      setBusy(null);
    }
  }

  async function cancel(jobId: string) {
    setBusy(`cancel:${jobId}`);
    try {
      const res = await fetch(`/api/admin/cracking/${encodeURIComponent(jobId)}/cancel`, { method: "POST" });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) setError(String(body.error || "Cancel failed."));
      await load();
    } finally {
      setBusy(null);
    }
  }

  async function reveal(jobId: string, itemId: string) {
    setBusy(`reveal:${itemId}`);
    try {
      const res = await fetch(`/api/admin/cracking/${encodeURIComponent(jobId)}/reveal`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ itemId }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(String(body.error || "Reveal failed."));
        return;
      }
      setRevealed((current) => ({ ...current, [itemId]: String(body.plaintext ?? "") }));
    } finally {
      setBusy(null);
    }
  }

  const cracker = data?.cracker;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <Hammer size={20} />
        </div>
        <div className="min-w-0">
          <h1 className="text-xl font-semibold">Hash cracking</h1>
          <p className="text-sm text-[var(--muted)]">
            Hashcat jobs run on the internal cracker sidecar (CPU). Raw hashes and cracked plaintexts stay encrypted; lists show masks only.
          </p>
        </div>
        <div className="ml-auto flex items-center gap-2">
          <span className={`badge ${cracker?.ok && cracker.hashcat ? "" : "badge-warning"}`}>
            {cracker?.configured ? (cracker.ok && cracker.hashcat ? "cracker online" : "cracker unavailable") : "CRACKER_URL not configured"}
          </span>
          <button className="btn btn-secondary btn-sm" onClick={() => void detect()} disabled={busy === "detect"}>
            {busy === "detect" ? <Loader2 size={14} className="animate-spin" /> : <RefreshCw size={14} />}
            Detect hashes
          </button>
        </div>
      </div>

      {error && <p className="rounded-md border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">{error}</p>}
      {notice && <p className="rounded-md border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 text-sm">{notice}</p>}

      {data && data.hashSummary.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {data.hashSummary.map((entry) => (
            <button
              key={entry.hashType}
              className={`badge ${typeFilter === entry.hashType ? "badge-accent" : ""}`}
              onClick={() => setTypeFilter(typeFilter === entry.hashType ? "" : entry.hashType)}
              title="Filter hash credentials by type"
            >
              {formatLabel(data.formats, entry.hashType)}: {entry.count}
            </button>
          ))}
        </div>
      )}

      <div className="card space-y-4 p-5">
        <div className="flex items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold">Hash-typed credentials</h2>
            <p className="text-xs text-[var(--muted)]">
              Self-describing hashes found in dumps, .git and dark-web data are tagged automatically. Select rows of one type.
            </p>
          </div>
          <span className="text-xs text-[var(--muted)]">{selectedIds.length} selected</span>
        </div>

        {loading ? (
          <p className="flex items-center gap-2 text-sm text-[var(--muted)]"><Loader2 size={14} className="animate-spin" /> Loading…</p>
        ) : filteredCreds.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">
            No hash-typed credentials yet. Run <b>Detect hashes</b> after recording dump credentials, or use the manual form below.
          </p>
        ) : (
          <div className="max-h-80 overflow-auto rounded-md border">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-[var(--surface-2)] text-[var(--muted)]">
                <tr>
                  <th className="p-2"></th>
                  <th className="p-2">Login / label</th>
                  <th className="p-2">Type</th>
                  <th className="p-2">Hash (masked)</th>
                  <th className="p-2">Crack</th>
                </tr>
              </thead>
              <tbody>
                {filteredCreds.map((row) => (
                  <tr key={row.id} className="border-t">
                    <td className="p-2">
                      <input
                        type="checkbox"
                        checked={!!selected[row.id]}
                        disabled={row.crackStatus === "QUEUED"}
                        onChange={(event) => setSelected((current) => ({ ...current, [row.id]: event.target.checked }))}
                      />
                    </td>
                    <td className="p-2">
                      <div className="font-medium">{row.login || row.label}</div>
                      <div className="text-[var(--muted)]">{row.provider} · {row.sourceUrl.slice(0, 60)}</div>
                    </td>
                    <td className="p-2">{data ? formatLabel(data.formats, row.hashType ?? "") : row.hashType}</td>
                    <td className="p-2 font-mono">{row.masked}</td>
                    <td className="p-2">
                      {row.crackStatus === "CRACKED" ? (
                        <span className="badge">cracked: {row.crackedMasked}</span>
                      ) : row.crackStatus === "QUEUED" ? (
                        <span className="badge badge-warning">queued</span>
                      ) : row.crackStatus === "EXHAUSTED" ? (
                        <span className="badge">not found</span>
                      ) : (
                        <span className="text-[var(--muted)]">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="grid gap-3 sm:grid-cols-4">
          <label className="block space-y-1">
            <span className="label">Attack</span>
            <select className="input" value={attack} onChange={(event) => setAttack(event.target.value)}>
              <option value="DICT_RULES">Dictionary + rules</option>
              <option value="DICT">Dictionary only (fast)</option>
              <option value="MASK">Mask / brute pattern</option>
              <option value="HYBRID">Hybrid: word + mask</option>
            </select>
          </label>
          {attack === "DICT_RULES" && (
            <label className="block space-y-1">
              <span className="label">Rule set</span>
              <select className="input" value={rule} onChange={(event) => setRule(event.target.value)}>
                <option value="best64">best64</option>
                <option value="dive">dive</option>
                <option value="toggles1">toggles1</option>
                <option value="rockyou-30000">rockyou-30000</option>
              </select>
            </label>
          )}
          {(attack === "MASK" || attack === "HYBRID") && (
            <label className="block space-y-1">
              <span className="label">Mask</span>
              <input className="input font-mono text-xs" value={mask} onChange={(event) => setMask(event.target.value)} maxLength={64} placeholder="?l?l?l?l?l?l?d?d" />
            </label>
          )}
          <label className="block space-y-1">
            <span className="label">Budget (seconds)</span>
            <input type="number" min={30} max={1800} className="input" value={budget} onChange={(event) => setBudget(Number(event.target.value) || 120)} />
          </label>
        </div>
        <div className="flex items-center gap-3">
          <button className="btn btn-primary btn-sm" onClick={() => void queueSelected()} disabled={!selectedIds.length || selectedType === "MIXED" || busy === "queue"}>
            {busy === "queue" && <Loader2 size={14} className="animate-spin" />}
            Queue selected ({selectedIds.length})
          </button>
          {selectedType === "MIXED" && <span className="text-xs text-amber-700">Selection mixes hash types — queue one type at a time.</span>}
          {selectedType && selectedType !== "MIXED" && <span className="text-xs text-[var(--muted)]">Type: {data ? formatLabel(data.formats, selectedType) : selectedType}</span>}
        </div>
      </div>

      <div className="card space-y-4 p-5">
        <div>
          <h2 className="text-sm font-semibold">Manual hashes</h2>
          <p className="text-xs text-[var(--muted)]">One hash per line. Values must match the selected type; mismatches are skipped and reported.</p>
        </div>
        <textarea
          className="input h-24 font-mono text-xs"
          value={manualHashes}
          onChange={(event) => setManualHashes(event.target.value)}
          placeholder="$P$B..."
        />
        <div className="grid gap-3 sm:grid-cols-4">
          <label className="block space-y-1">
            <span className="label">Hash type</span>
            <select className="input" value={manualType} onChange={(event) => setManualType(event.target.value)}>
              {(data?.formats ?? []).map((format) => (
                <option key={format.id} value={format.id}>{format.label} (-m {format.mode})</option>
              ))}
            </select>
          </label>
          <label className="block space-y-1">
            <span className="label">Attack</span>
            <select className="input" value={manualAttack} onChange={(event) => setManualAttack(event.target.value)}>
              <option value="DICT_RULES">Dictionary + rules</option>
              <option value="DICT">Dictionary only (fast)</option>
              <option value="MASK">Mask / brute pattern</option>
              <option value="HYBRID">Hybrid: word + mask</option>
            </select>
          </label>
          {manualAttack === "DICT_RULES" ? (
            <label className="block space-y-1">
              <span className="label">Rule set</span>
              <select className="input" value={manualRule} onChange={(event) => setManualRule(event.target.value)}>
                <option value="best64">best64</option>
                <option value="dive">dive</option>
                <option value="toggles1">toggles1</option>
                <option value="rockyou-30000">rockyou-30000</option>
              </select>
            </label>
          ) : (manualAttack === "MASK" || manualAttack === "HYBRID") ? (
            <label className="block space-y-1">
              <span className="label">Mask</span>
              <input className="input font-mono text-xs" value={manualMask} onChange={(event) => setManualMask(event.target.value)} maxLength={64} />
            </label>
          ) : null}
          <label className="block space-y-1">
            <span className="label">Budget (seconds)</span>
            <input type="number" min={30} max={1800} className="input" value={manualBudget} onChange={(event) => setManualBudget(Number(event.target.value) || 120)} />
          </label>
        </div>
        <button className="btn btn-secondary btn-sm" onClick={() => void queueManual()} disabled={!manualHashes.trim() || busy === "manual"}>
          {busy === "manual" && <Loader2 size={14} className="animate-spin" />}
          Queue manual hashes
        </button>
      </div>

      <div className="card space-y-3 p-5">
        <h2 className="text-sm font-semibold">Jobs</h2>
        {!data || data.jobs.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">No crack jobs yet.</p>
        ) : (
          <div className="space-y-2">
            {data.jobs.map((job) => (
              <div key={job.id} className="flex flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-xs">
                <span className="font-mono">{job.id.slice(0, 8)}</span>
                <span className="badge">{job.status}</span>
                <span>{data ? formatLabel(data.formats, job.hashType) : job.hashType}</span>
                <span className="text-[var(--muted)]">-m {job.mode} · {job.attack} · {job.crackedCount}/{job.itemCount} cracked · {job.budgetSeconds}s</span>
                <span className="text-[var(--muted)]">{timeLabel(job.createdAt)}</span>
                <span className="ml-auto flex items-center gap-2">
                  <button className="btn btn-secondary btn-sm" onClick={() => void openJob(job.id)} disabled={busy === `open:${job.id}`}>Items</button>
                  {ACTIVE.has(job.status) && (
                    <button className="btn btn-secondary btn-sm" onClick={() => void cancel(job.id)} disabled={busy === `cancel:${job.id}`}>
                      <XCircle size={14} /> Cancel
                    </button>
                  )}
                </span>
                {job.error && <p className="w-full text-red-700">{job.error}</p>}
              </div>
            ))}
          </div>
        )}
        {jobDetail && (
          <div className="space-y-2 rounded-md border p-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold">Job {jobDetail.id.slice(0, 8)} items</h3>
              <button className="btn btn-ghost btn-sm" onClick={() => setJobDetail(null)}>Close</button>
            </div>
            <div className="max-h-72 overflow-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[var(--surface-2)] text-[var(--muted)]">
                  <tr>
                    <th className="p-2">Label</th>
                    <th className="p-2">Hash (masked)</th>
                    <th className="p-2">Status</th>
                    <th className="p-2">Plaintext</th>
                  </tr>
                </thead>
                <tbody>
                  {jobDetail.items.map((item) => (
                    <tr key={item.id} className="border-t">
                      <td className="p-2">{item.label}</td>
                      <td className="p-2 font-mono">{item.hashMasked}</td>
                      <td className="p-2">{item.status}</td>
                      <td className="p-2">
                        {item.status === "CRACKED" ? (
                          revealed[item.id] !== undefined ? (
                            <span className="inline-flex items-center gap-1 font-mono">
                              {revealed[item.id]}
                              <button
                                className="btn btn-ghost btn-sm !p-1"
                                onClick={() => void navigator.clipboard?.writeText(revealed[item.id] ?? "").catch(() => null)}
                                title="Copy"
                              >
                                <Copy size={12} />
                              </button>
                            </span>
                          ) : (
                            <button className="btn btn-secondary btn-sm" onClick={() => void reveal(jobDetail.id, item.id)} disabled={busy === `reveal:${item.id}`}>
                              Reveal {item.plaintextMasked ? `(${item.plaintextMasked})` : ""}
                            </button>
                          )
                        ) : (
                          <span className="text-[var(--muted)]">{item.error || "—"}</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
