"use client";

import { useCallback, useEffect, useState } from "react";
import { Sparkles, Loader2, RefreshCw } from "lucide-react";

type Run = {
  id: string;
  agent: string;
  status: string;
  inputSummary: string | null;
  outputJson: string | null;
  error: string | null;
  tokensIn: number;
  tokensOut: number;
  itemsCount: number;
  createdAt: number;
  finishedAt: number | null;
};

type Item = {
  id: string;
  runId: string;
  kind: string;
  refId: string | null;
  label: string | null;
  verdict: string;
  confidence: number;
  reason: string | null;
  action: string | null;
  createdAt: number;
};

type AiState = {
  configured: boolean;
  model: string;
  runs: Run[];
  recentFindings: Item[];
  recentLoot: Item[];
  recentExplorer?: Item[];
  recentReports?: Item[];
};

function when(ms: number): string {
  return new Date(ms).toLocaleString();
}

function verdictClass(verdict: string): string {
  if (verdict === "TRUE_POSITIVE" || verdict === "A" || verdict === "HIGH" || verdict === "DATA") return "badge badge-danger";
  if (verdict === "FALSE_POSITIVE" || verdict === "C" || verdict === "LOW") return "badge";
  if (verdict === "NEEDS_REVIEW" || verdict === "B" || verdict === "MEDIUM" || verdict === "FORM") return "badge badge-warning";
  return "badge";
}

function runOutputText(raw: string | null): string | null {
  if (!raw) return null;
  try {
    const j = JSON.parse(raw) as Record<string, unknown>;
    if (typeof j.markdown === "string") return j.markdown;
    if (j.summary && typeof j.summary === "object") {
      const s = j.summary as Record<string, unknown>;
      const exposed = Array.isArray(s.dataExposed)
        ? (s.dataExposed as Array<{ category?: string; evidence?: string }>).map((d) => `- ${d.category ?? ""}: ${d.evidence ?? ""}`).join("\n")
        : "";
      const actions = Array.isArray(s.recommendedActions) ? (s.recommendedActions as string[]).map((a) => `- ${a}`).join("\n") : "";
      return `Sensitivity: ${String(s.sensitivity ?? "")}\n\n${String(s.text ?? "")}\n\nData exposed:\n${exposed}\n\nRecommended actions:\n${actions}\n\nEndpoints:\n${(Array.isArray(j.endpoints) ? (j.endpoints as string[]) : []).join("\n")}`;
    }
    return JSON.stringify(j, null, 2);
  } catch {
    return raw;
  }
}

export default function AiAgentsPage() {
  const [state, setState] = useState<AiState | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [triageLimit, setTriageLimit] = useState(12);
  const [triageSince, setTriageSince] = useState(72);
  const [lootLimit, setLootLimit] = useState(15);
  const [explorerMaxPages, setExplorerMaxPages] = useState(15);
  const [reporterTarget, setReporterTarget] = useState("");
  const [reporterLimit, setReporterLimit] = useState(8);
  const [reporterSince, setReporterSince] = useState(168);
  const [openRun, setOpenRun] = useState<string | null>(null);
  const [runItems, setRunItems] = useState<Item[]>([]);
  const [runOutput, setRunOutput] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/admin/ai", { cache: "no-store" });
      if (res.ok) setState((await res.json()) as AiState);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function run(agent: "triage" | "lootalyst" | "explorer" | "reporter") {
    setBusy(agent);
    setError(null);
    setNotice(null);
    try {
      let body: Record<string, unknown>;
      if (agent === "triage") body = { action: "run", agent, limit: triageLimit, sinceHours: triageSince };
      else if (agent === "explorer") body = { action: "run", agent, maxPages: explorerMaxPages };
      else if (agent === "reporter")
        body = { action: "run", agent, limit: reporterLimit, sinceHours: reporterSince, ...(reporterTarget.trim() ? { target: reporterTarget.trim() } : {}) };
      else body = { action: "run", agent, limit: lootLimit };

      const res = await fetch("/api/admin/ai", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(String(data.error || `Agent run failed (HTTP ${res.status})`));
        return;
      }
      if (data.message) {
        setNotice(String(data.message));
      } else if (agent === "explorer") {
        setNotice(`Explorer: ${(data.pages ?? []).length} page(s) on ${data.host} · sensitivity ${data.summary?.sensitivity ?? "n/a"} · ${data.tokensIn ?? 0}/${data.tokensOut ?? 0} tokens`);
      } else if (agent === "reporter") {
        setNotice(`Reporter: draft "${data.title}" — ${data.findingsUsed} finding(s), ${data.tokensIn ?? 0}/${data.tokensOut ?? 0} tokens. Open the run to read the draft.`);
      } else {
        setNotice(`${agent} agent checked ${data.checked} item(s) — ${JSON.stringify(data.counts)} · ${data.tokensIn ?? 0} in / ${data.tokensOut ?? 0} out tokens`);
      }
      await load();
    } finally {
      setBusy(null);
    }
  }

  async function openRunDetails(runId: string) {
    if (openRun === runId) {
      setOpenRun(null);
      return;
    }
    const res = await fetch(`/api/admin/ai?runId=${encodeURIComponent(runId)}`, { cache: "no-store" });
    if (res.ok) {
      const data = await res.json();
      setRunItems(data.items ?? []);
      setRunOutput(data.run?.outputJson ?? null);
      setOpenRun(runId);
    }
  }

  const explorerItems = (state?.recentExplorer ?? []).filter((i) => i.refId !== "summary").slice(0, 30);
  const explorerSummaries = (state?.recentExplorer ?? []).filter((i) => i.refId === "summary").slice(0, 5);

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <Sparkles size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">AI agents</h1>
          <p className="text-sm text-[var(--muted)]">
            LLM agents that read PARASIITE&apos;s evidence and produce structured verdicts. Explorer is read-only (GET only); agents never modify targets.
          </p>
        </div>
        <button className="btn btn-secondary ml-auto" onClick={() => void load()} disabled={loading}>
          <RefreshCw size={15} /> Refresh
        </button>
      </div>

      {state && (
        <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--muted)]">
          <span className={state.configured ? "badge badge-success" : "badge badge-danger"}>
            {state.configured ? "LLM configured" : "ANTHROPIC_API_KEY missing"}
          </span>
          <span className="badge">model: {state.model}</span>
        </div>
      )}

      {notice && <div className="card p-3 text-xs">{notice}</div>}
      {error && <div className="card p-3 text-sm text-[var(--danger)]">{error}</div>}

      <div className="grid gap-4 md:grid-cols-2">
        <section className="card space-y-3 p-5">
          <div>
            <h2 className="text-sm font-semibold">Triage agent</h2>
            <p className="mt-1 text-xs text-[var(--muted)]">
              Reviews recent scanner findings, labels each TRUE_POSITIVE / FALSE_POSITIVE / NEEDS_REVIEW with confidence, suggested severity and action.
            </p>
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <label className="block space-y-1.5">
              <span className="label">Findings per run</span>
              <input type="number" min={1} max={30} value={triageLimit} onChange={(e) => setTriageLimit(Number(e.target.value) || 1)} className="input w-24" />
            </label>
            <label className="block space-y-1.5">
              <span className="label">Look back (hours)</span>
              <input type="number" min={1} max={720} value={triageSince} onChange={(e) => setTriageSince(Number(e.target.value) || 1)} className="input w-28" />
            </label>
            <button className="btn-primary" disabled={busy !== null} onClick={() => void run("triage")}>
              {busy === "triage" ? <Loader2 size={15} className="animate-spin" /> : <Sparkles size={15} />}
              Run triage agent
            </button>
          </div>
        </section>

        <section className="card space-y-3 p-5">
          <div>
            <h2 className="text-sm font-semibold">Loot analyst</h2>
            <p className="mt-1 text-xs text-[var(--muted)]">
              Groups DARKWEB credential providers by host (counts + validation status only, no plaintext) and grades lead tier A/B/C with a suggested read-only next action.
            </p>
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <label className="block space-y-1.5">
              <span className="label">Providers per run</span>
              <input type="number" min={1} max={30} value={lootLimit} onChange={(e) => setLootLimit(Number(e.target.value) || 1)} className="input w-24" />
            </label>
            <button className="btn-primary" disabled={busy !== null} onClick={() => void run("lootalyst")}>
              {busy === "lootalyst" ? <Loader2 size={15} className="animate-spin" /> : <Sparkles size={15} />}
              Run loot analyst
            </button>
          </div>
        </section>

        <section className="card space-y-3 p-5">
          <div>
            <h2 className="text-sm font-semibold">Explorer agent</h2>
            <p className="mt-1 text-xs text-[var(--muted)]">
              Re-logs in with the latest ACTIVE DARKWEB login, crawls same-host pages read-only (GET only), maps data pages/forms/endpoints and summarises the observed exposure.
            </p>
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <label className="block space-y-1.5">
              <span className="label">Max pages</span>
              <input type="number" min={1} max={30} value={explorerMaxPages} onChange={(e) => setExplorerMaxPages(Number(e.target.value) || 1)} className="input w-24" />
            </label>
            <button className="btn-primary" disabled={busy !== null} onClick={() => void run("explorer")}>
              {busy === "explorer" ? <Loader2 size={15} className="animate-spin" /> : <Sparkles size={15} />}
              Run explorer on next ACTIVE login
            </button>
          </div>
        </section>

        <section className="card space-y-3 p-5">
          <div>
            <h2 className="text-sm font-semibold">Reporter agent</h2>
            <p className="mt-1 text-xs text-[var(--muted)]">
              Generates a Markdown report draft from recent findings (triage verdicts respected). Nothing is sent — review the draft in run output.
            </p>
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <label className="block space-y-1.5">
              <span className="label">Target filter (optional)</span>
              <input value={reporterTarget} onChange={(e) => setReporterTarget(e.target.value)} placeholder="domain / host" className="input w-48" />
            </label>
            <label className="block space-y-1.5">
              <span className="label">Findings</span>
              <input type="number" min={1} max={20} value={reporterLimit} onChange={(e) => setReporterLimit(Number(e.target.value) || 1)} className="input w-20" />
            </label>
            <label className="block space-y-1.5">
              <span className="label">Look back (h)</span>
              <input type="number" min={1} max={720} value={reporterSince} onChange={(e) => setReporterSince(Number(e.target.value) || 1)} className="input w-20" />
            </label>
            <button className="btn-primary" disabled={busy !== null} onClick={() => void run("reporter")}>
              {busy === "reporter" ? <Loader2 size={15} className="animate-spin" /> : <Sparkles size={15} />}
              Run reporter
            </button>
          </div>
        </section>
      </div>

      {explorerSummaries.length > 0 && (
        <section className="space-y-2">
          <h2 className="text-sm font-semibold">Explorer summaries</h2>
          <div className="card divide-y divide-[var(--border)]">
            {explorerSummaries.map((item) => (
              <div key={item.id} className="p-2 text-xs">
                <span className={verdictClass(item.verdict)}>{item.verdict}</span>{" "}
                <span className="font-medium">{item.label}</span>
                <p className="mt-1 text-[var(--muted)]">{item.reason}</p>
                {item.action && <p className="text-[var(--muted)]">→ {item.action}</p>}
              </div>
            ))}
          </div>
        </section>
      )}

      {explorerItems.length > 0 && (
        <section className="space-y-2">
          <h2 className="text-sm font-semibold">Latest explorer pages ({explorerItems.length})</h2>
          <div className="card divide-y divide-[var(--border)]">
            {explorerItems.map((item) => (
              <div key={item.id} className="flex flex-wrap items-center gap-2 p-2 text-xs">
                <span className={verdictClass(item.verdict)}>{item.verdict}</span>
                <span className="font-medium">{item.label}</span>
                <span className="break-all text-[var(--muted)]">{item.refId}</span>
                <span className="w-full text-[var(--muted)]">{item.reason}</span>
              </div>
            ))}
          </div>
        </section>
      )}

      {state && state.recentReports && state.recentReports.length > 0 && (
        <section className="space-y-2">
          <h2 className="text-sm font-semibold">Latest report drafts ({state.recentReports.length})</h2>
          <div className="card divide-y divide-[var(--border)]">
            {state.recentReports.map((item) => (
              <div key={item.id} className="p-2 text-xs">
                <span className={verdictClass(item.verdict)}>{item.verdict}</span> <span className="font-medium">{item.label}</span>
                <p className="mt-1 text-[var(--muted)]">{item.reason}</p>
              </div>
            ))}
          </div>
        </section>
      )}

      {state && state.recentFindings.length > 0 && (
        <section className="space-y-2">
          <h2 className="text-sm font-semibold">Latest finding verdicts ({state.recentFindings.length})</h2>
          <div className="card divide-y divide-[var(--border)]">
            {state.recentFindings.slice(0, 60).map((item) => (
              <div key={item.id} className="flex flex-wrap items-center gap-2 p-2 text-xs">
                <span className={verdictClass(item.verdict)}>{item.verdict}</span>
                <span className="text-[var(--muted)]">{item.confidence}%</span>
                <span className="font-medium">{item.label}</span>
                <span className="text-[var(--muted)]">{item.action}</span>
                <span className="w-full text-[var(--muted)]">{item.reason}</span>
              </div>
            ))}
          </div>
        </section>
      )}

      {state && state.recentLoot.length > 0 && (
        <section className="space-y-2">
          <h2 className="text-sm font-semibold">Latest loot analyst verdicts ({state.recentLoot.length})</h2>
          <div className="card divide-y divide-[var(--border)]">
            {state.recentLoot.slice(0, 60).map((item) => (
              <div key={item.id} className="flex flex-wrap items-center gap-2 p-2 text-xs">
                <span className={verdictClass(item.verdict)}>Tier {item.verdict}</span>
                <span className="font-medium">{item.refId}</span>
                <span className="badge">{item.label}</span>
                <span className="w-full text-[var(--muted)]">{item.action} — {item.reason}</span>
              </div>
            ))}
          </div>
        </section>
      )}

      <section className="space-y-2">
        <h2 className="text-sm font-semibold">Run history</h2>
        {loading ? (
          <div className="flex items-center gap-2 text-sm text-[var(--muted)]"><Loader2 size={16} className="animate-spin" /> Loading…</div>
        ) : !state || state.runs.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">No agent runs yet.</p>
        ) : (
          <div className="space-y-2">
            {state.runs.map((r) => (
              <div key={r.id} className="card p-3 text-xs">
                <button type="button" className="flex w-full flex-wrap items-center gap-2 text-left" onClick={() => void openRunDetails(r.id)}>
                  <span className={r.status === "DONE" ? "badge badge-success" : r.status === "ERROR" ? "badge badge-danger" : "badge"}>{r.status}</span>
                  <span className="font-medium">{r.agent}</span>
                  <span className="text-[var(--muted)]">{r.inputSummary}</span>
                  <span className="ml-auto text-[var(--muted)]">{r.itemsCount} items · {r.tokensIn}/{r.tokensOut} tok · {when(r.createdAt)}</span>
                </button>
                {r.error && <p className="mt-1 text-[var(--danger)]">{r.error}</p>}
                {openRun === r.id && (
                  <div className="mt-2 space-y-1">
                    {runItems.map((item) => (
                      <div key={item.id} className="rounded bg-[var(--surface-2)] p-2">
                        <span className={verdictClass(item.verdict)}>{item.verdict}</span>{" "}
                        <span className="font-medium">{item.label}</span> <span className="text-[var(--muted)]">{item.confidence}%</span>
                        <p className="mt-1 text-[var(--muted)]">{item.reason}</p>
                        {item.action && <p className="text-[var(--muted)]">→ {item.action}</p>}
                      </div>
                    ))}
                    {runOutput && (
                      <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words rounded bg-[var(--surface-2)] p-2 text-[11px]">
                        {runOutputText(runOutput)}
                      </pre>
                    )}
                    {runItems.length === 0 && !runOutput && <p className="text-[var(--muted)]">(no items)</p>}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
