"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  BarChart3,
  CalendarClock,
  CheckCircle2,
  ExternalLink,
  FileText,
  KeyRound,
  Loader2,
  Newspaper,
  Play,
  RefreshCw,
  Settings,
  SkipForward,
  Sparkles,
  Trash2,
  Upload,
} from "lucide-react";

type Question = {
  id: string;
  text: string;
  status: string;
  score: number;
  sourceKind: string;
  sourceUrl: string | null;
  sourceTitle: string | null;
  firstSeenAt: string;
  notes: string | null;
};

type Article = {
  id: string;
  slug: string;
  kind: string;
  status: string;
  qualityScore: number;
  currentVersion: number;
  autoPublished: boolean;
  publishedAt: string | null;
  createdAt: string;
  title: string;
  description: string;
};

type Placement = {
  id: string;
  articleId: string;
  platform: string;
  status: string;
  targetUrl: string | null;
  placementUrl: string | null;
  utmCampaign: string;
  draftText: string;
  notes: string | null;
  article?: { slug: string };
};

type SeoRun = {
  id: string;
  kind: string;
  status: string;
  metricsJson: string;
  error: string | null;
  startedAt: string;
  finishedAt: string | null;
};

type Schedule = {
  enabled: boolean;
  timezone: string;
  researchIntervalMinutes: number;
  dailyCandidateCap: number;
  dailyPublishCap: number;
  sourceQueryCap: number;
  aiDailyCallCap: number;
  publishWindowStartHour: number;
  publishWindowEndHour: number;
  nextResearchAt: string | null;
  nextPublishAt: string | null;
  lastResearchAt: string | null;
  lastPublishAt: string | null;
  lastError: string | null;
};

type Overview = {
  schedule: Schedule;
  questions: Question[];
  articles: Article[];
  placements: Placement[];
  runs: SeoRun[];
  stats: {
    articles: Record<string, number>;
    queuedQuestions: number;
    evidenceSources: number;
    keywordMetrics: number;
  };
};

const TABS = [
  ["research", "Research queue"],
  ["articles", "Articles"],
  ["distribution", "Distribution"],
  ["runs", "Automation log"],
  ["settings", "Settings"],
] as const;

type Tab = (typeof TABS)[number][0];

function when(value: string | null): string {
  if (!value) return "—";
  return new Date(value).toLocaleString();
}

function statusBadge(status: string) {
  const klass = status === "PUBLISHED" ? "badge badge-success" : status === "REVIEW" ? "badge badge-warning" : status === "ERROR" ? "badge badge-danger" : "badge";
  return <span className={klass}>{status}</span>;
}

export function SeoConsole() {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [tab, setTab] = useState<Tab>("research");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [questionText, setQuestionText] = useState("");
  const [csv, setCsv] = useState("");
  const [pack, setPack] = useState<Placement | null>(null);
  const [scheduleForm, setScheduleForm] = useState<Schedule | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const res = await fetch("/api/admin/seo/overview", { cache: "no-store" });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Could not load editorial console.");
      setOverview(data as Overview);
      setScheduleForm((current) => current ?? (data.schedule as Schedule));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => void load(), 0);
    return () => window.clearTimeout(timer);
  }, [load]);

  async function request(url: string, method: string, body?: unknown, label = "request"): Promise<Record<string, unknown>> {
    setBusy(label);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(url, {
        method,
        headers: body ? { "Content-Type": "application/json" } : undefined,
        body: body ? JSON.stringify(body) : undefined,
      });
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) throw new Error(String(data.error || `${label} failed.`));
      await load();
      return data;
    } finally {
      setBusy(null);
    }
  }

  async function action(name: "collect" | "evidence" | "generate" | "publish", extra: Record<string, unknown> = {}, label: string = name) {
    try {
      const data = await request("/api/admin/seo/actions", "POST", { action: name, ...extra }, label);
      setNotice(`${name}: ${JSON.stringify(data).slice(0, 700)}`);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function addQuestion(event: React.FormEvent) {
    event.preventDefault();
    try {
      await request("/api/admin/seo/questions", "POST", { text: questionText.trim() }, "question");
      setQuestionText("");
      setNotice("Question added to the editorial queue.");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function importCsv() {
    if (!csv.trim()) {
      setError("Paste a Keyword Planner CSV or choose the exported file first.");
      return;
    }
    try {
      const data = await request("/api/admin/seo/keywords", "POST", { csv, language: "en", region: "GLOBAL" }, "csv");
      setNotice(`Keyword import: ${data.imported ?? 0} rows, ${data.questions ?? 0} new questions.`);
      setCsv("");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function onCsvFile(file: File | null) {
    if (!file) return;
    if (file.size > 5_000_000) {
      setError("CSV must be 5 MB or smaller.");
      return;
    }
    setCsv(await file.text());
  }

  async function questionAction(id: string, actionName: "approve" | "skip") {
    try {
      await request(`/api/admin/seo/questions/${id}`, "PATCH", { action: actionName }, `question-${actionName}`);
      setNotice(`Question ${actionName === "approve" ? "promoted" : "skipped"}.`);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function articleAction(id: string, actionName: "publish" | "unpublish") {
    try {
      const data = await request(`/api/admin/seo/articles/${id}`, "PATCH", { action: actionName }, `article-${actionName}`);
      setNotice(`${actionName}: ${JSON.stringify(data).slice(0, 500)}`);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function deleteArticle(id: string) {
    if (!window.confirm("Delete this draft and all of its revisions?")) return;
    try {
      await request(`/api/admin/seo/articles/${id}`, "DELETE", undefined, "delete");
      setNotice("Draft deleted.");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function createPack(articleId: string) {
    const platform = window.prompt("Where will this off-site article be placed? (e.g. Medium, LinkedIn, a partner blog)");
    if (!platform?.trim()) return;
    try {
      const data = await request("/api/admin/seo/distribution", "POST", { articleId, platform }, "pack");
      const id = String(data.id ?? "");
      setNotice("Manual placement pack created. Nothing was posted automatically.");
      if (id) {
        const fresh = await fetch("/api/admin/seo/overview", { cache: "no-store" }).then((res) => res.json()).catch(() => null);
        const found = (fresh?.placements as Placement[] | undefined)?.find((placement) => placement.id === id) ?? null;
        setPack(found);
        setTab("distribution");
      }
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function updatePlacement(placement: Placement, status?: string) {
    let placementUrl = placement.placementUrl;
    if (status === "PUBLISHED" && !placementUrl) {
      placementUrl = window.prompt("Placement URL (the live off-site article):") ?? null;
      if (!placementUrl) return;
    }
    try {
      await request(`/api/admin/seo/distribution/${placement.id}`, "PATCH", {
        ...(status ? { status } : {}),
        ...(placementUrl !== placement.placementUrl ? { placementUrl } : {}),
      }, "placement");
      setNotice("Placement updated.");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function saveSchedule(event: React.FormEvent) {
    event.preventDefault();
    if (!scheduleForm) return;
    if (scheduleForm.enabled) {
      const ok = window.confirm(
        "Enable unattended research and auto-publishing? Up to " +
          scheduleForm.dailyCandidateCap +
          " drafts/day and " +
          scheduleForm.dailyPublishCap +
          " published articles/day, only when quality gates pass."
      );
      if (!ok) return;
    }
    try {
      await request("/api/admin/seo/schedule", "PATCH", scheduleForm, "schedule");
      setNotice(scheduleForm.enabled ? "Automation enabled." : "Automation paused.");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  function setField<K extends keyof Schedule>(key: K, value: Schedule[K]) {
    setScheduleForm((current) => (current ? { ...current, [key]: value } : current));
  }

  if (loading) {
    return <div className="card grid min-h-48 place-items-center"><Loader2 className="animate-spin" /></div>;
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start gap-4">
        <div className="grid h-11 w-11 place-items-center rounded-lg bg-[var(--accent-soft)] text-[var(--accent)]"><Newspaper size={22} /></div>
        <div>
          <h1 className="text-2xl font-semibold">Editorial SEO</h1>
          <p className="mt-1 max-w-3xl text-sm text-[var(--muted)]">
            Slow question research, source-grounded drafts and capped automatic publishing. Manual off-site packs are
            never posted by the scheduler.
          </p>
        </div>
        <div className="ml-auto flex items-center gap-2">
          {overview?.schedule.enabled ? <span className="badge badge-success">AUTOMATION ON</span> : <span className="badge">PAUSED</span>}
          <button className="btn-secondary btn-sm" onClick={() => void load()} disabled={Boolean(busy)}>
            <RefreshCw size={14} className={busy === "refresh" ? "animate-spin" : ""} /> Refresh
          </button>
        </div>
      </header>

      {error ? <div role="alert" className="card border-[color-mix(in_srgb,var(--danger)_35%,transparent)] p-4 text-sm text-[var(--danger)]">{error}</div> : null}
      {notice ? <div role="status" className="card border-[color-mix(in_srgb,var(--success)_35%,transparent)] p-4 text-sm text-[var(--success)]">{notice}</div> : null}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <Stat label="Queued questions" value={overview?.stats.queuedQuestions ?? 0} />
        <Stat label="In review" value={overview?.stats.articles.REVIEW ?? 0} />
        <Stat label="Published" value={overview?.stats.articles.PUBLISHED ?? 0} />
        <Stat label="Evidence pages" value={overview?.stats.evidenceSources ?? 0} />
        <Stat label="Planner rows" value={overview?.stats.keywordMetrics ?? 0} />
      </div>

      {overview?.schedule.lastError ? (
        <div className="card p-4 text-xs text-[var(--danger)]"><strong>Last automation error:</strong> {overview.schedule.lastError}</div>
      ) : null}

      <div className="card p-4">
        <div className="flex flex-wrap gap-2">
          <button className="btn-secondary btn-sm" disabled={Boolean(busy)} onClick={() => void action("collect", {}, "collect")}>
            {busy === "collect" ? <Loader2 size={14} className="animate-spin" /> : <Upload size={14} />} Collect public questions
          </button>
          <button className="btn-secondary btn-sm" disabled={Boolean(busy)} onClick={() => void action("evidence", {}, "evidence")}>
            {busy === "evidence" ? <Loader2 size={14} className="animate-spin" /> : <FileText size={14} />} Refresh evidence
          </button>
          <button className="btn-secondary btn-sm" disabled={Boolean(busy)} onClick={() => void action("generate", { max: 1 }, "generate")}>
            {busy === "generate" ? <Loader2 size={14} className="animate-spin" /> : <Sparkles size={14} />} Generate 1 draft
          </button>
          <button className="btn-primary btn-sm" disabled={Boolean(busy)} onClick={() => void action("publish", {}, "publish")}>
            {busy === "publish" ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />} Publish next eligible
          </button>
        </div>
        <p className="mt-3 text-xs leading-5 text-[var(--muted)]">
          Collection uses the Stack Exchange and Hacker News public APIs with source attribution. It stores titles and links only.
          Generation requires fetched official evidence and the configured analysis-engine key.
        </p>
      </div>

      <div className="flex flex-wrap gap-1 border-b pb-px">
        {TABS.map(([id, label]) => (
          <button key={id} onClick={() => setTab(id)} className={`rounded-t-md px-3 py-2 text-sm ${tab === id ? "bg-[var(--surface)] font-medium text-[var(--accent)]" : "text-[var(--muted)] hover:text-[var(--foreground)]"}`}>
            {label}
          </button>
        ))}
      </div>

      {tab === "research" ? (
        <div className="space-y-5">
          <div className="grid gap-4 lg:grid-cols-2">
            <form onSubmit={addQuestion} className="card space-y-3 p-5">
              <h2 className="text-sm font-semibold">Add a question manually</h2>
              <textarea value={questionText} onChange={(event) => setQuestionText(event.target.value)} className="input h-24" placeholder="What should a small business check first after a breach?" />
              <button className="btn-primary btn-sm" disabled={Boolean(busy) || questionText.trim().length < 12}>Add question</button>
            </form>
            <div className="card space-y-3 p-5">
              <h2 className="text-sm font-semibold">Import Google Keyword Planner CSV</h2>
              <input type="file" accept=".csv,text/csv" onChange={(event) => void onCsvFile(event.target.files?.[0] ?? null)} className="block w-full text-xs text-[var(--muted)]" />
              <textarea value={csv} onChange={(event) => setCsv(event.target.value)} className="input h-20 font-mono text-xs" placeholder="Paste the exported CSV here, or select the file above. English header required." />
              <p className="text-[11px] text-[var(--muted)]">Competition in Planner is advertising competition, not organic difficulty. Volume is prioritisation data only.</p>
              <button className="btn-secondary btn-sm" onClick={() => void importCsv()} disabled={Boolean(busy) || !csv.trim()}>
                {busy === "csv" ? <Loader2 size={14} className="animate-spin" /> : <KeyRound size={14} />} Import keywords
              </button>
            </div>
          </div>

          <div className="card overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="border-b text-left text-xs text-[var(--muted)]"><th className="p-3">Question</th><th className="p-3">Source</th><th className="p-3">Score</th><th className="p-3">State</th><th className="p-3">Actions</th></tr></thead>
              <tbody>
                {(overview?.questions ?? []).map((question) => (
                  <tr key={question.id} className="border-b align-top last:border-0">
                    <td className="max-w-xl p-3">
                      <p className="font-medium">{question.text}</p>
                      {question.notes ? <p className="mt-1 text-[11px] text-[var(--muted)]">{question.notes}</p> : null}
                    </td>
                    <td className="p-3 text-xs">
                      <span className="badge">{question.sourceKind}</span>
                      {question.sourceUrl ? <a href={question.sourceUrl} target="_blank" rel="noopener noreferrer" className="mt-1 flex items-center gap-1 text-[var(--accent)]">Source <ExternalLink size={11} /></a> : null}
                      <div className="mt-1 text-[var(--muted)]">{when(question.firstSeenAt)}</div>
                    </td>
                    <td className="p-3 font-mono text-xs">{question.score}</td>
                    <td className="p-3">{statusBadge(question.status)}</td>
                    <td className="p-3">
                      <div className="flex flex-wrap gap-1.5">
                        {question.status === "QUEUED" ? (
                          <button className="btn-primary btn-sm" disabled={Boolean(busy)} onClick={() => void action("generate", { questionId: question.id, max: 1 }, `generate-${question.id}`)}>
                            {busy === `generate-${question.id}` ? <Loader2 size={12} className="animate-spin" /> : <Sparkles size={12} />} Draft
                          </button>
                        ) : null}
                        {question.status === "CLUSTERED" || question.status === "SKIPPED" ? (
                          <button className="btn-secondary btn-sm" onClick={() => void questionAction(question.id, "approve")}><CheckCircle2 size={12} /> Promote</button>
                        ) : null}
                        {question.status === "QUEUED" || question.status === "CLUSTERED" ? (
                          <button className="btn-secondary btn-sm" onClick={() => void questionAction(question.id, "skip")}><SkipForward size={12} /> Skip</button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                ))}
                {!overview?.questions.length ? <tr><td colSpan={5} className="p-8 text-center text-sm text-[var(--muted)]">No research questions yet. Import Planner keywords or collect public questions.</td></tr> : null}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {tab === "articles" ? (
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead><tr className="border-b text-left text-xs text-[var(--muted)]"><th className="p-3">Article</th><th className="p-3">Type</th><th className="p-3">Quality</th><th className="p-3">State</th><th className="p-3">Dates</th><th className="p-3">Actions</th></tr></thead>
            <tbody>
              {(overview?.articles ?? []).map((article) => (
                <tr key={article.id} className="border-b align-top last:border-0">
                  <td className="max-w-lg p-3">
                    <Link href={`/app/admin/seo/articles/${article.id}`} className="font-medium hover:text-[var(--accent)]">{article.title}</Link>
                    <p className="mt-1 line-clamp-2 text-xs text-[var(--muted)]">{article.description}</p>
                    {article.status === "PUBLISHED" ? <Link href={`/blog/${article.slug}`} target="_blank" className="mt-1 inline-flex items-center gap-1 text-[11px] text-[var(--accent)]">Public page <ExternalLink size={10} /></Link> : null}
                  </td>
                  <td className="p-3 text-xs"><span className="badge">{article.kind}</span></td>
                  <td className="p-3 font-mono text-xs">{article.qualityScore}</td>
                  <td className="p-3">{statusBadge(article.status)}{article.autoPublished ? <div className="mt-1 text-[10px] text-[var(--muted)]">auto-published</div> : null}</td>
                  <td className="p-3 text-[11px] text-[var(--muted)]">Created {when(article.createdAt)}<br />Published {when(article.publishedAt)}</td>
                  <td className="p-3">
                    <div className="flex flex-wrap gap-1.5">
                      <Link href={`/app/admin/seo/articles/${article.id}`} className="btn-secondary btn-sm">Edit</Link>
                      {article.status === "PUBLISHED" ? (
                        <button className="btn-secondary btn-sm" onClick={() => void articleAction(article.id, "unpublish")}>Unpublish</button>
                      ) : (
                        <button className="btn-secondary btn-sm" onClick={() => void articleAction(article.id, "publish")}>Publish</button>
                      )}
                      <button className="btn-secondary btn-sm" onClick={() => void createPack(article.id)}>Pack</button>
                      {article.status !== "PUBLISHED" ? <button className="btn-secondary btn-sm" onClick={() => void deleteArticle(article.id)}><Trash2 size={12} /></button> : null}
                    </div>
                  </td>
                </tr>
              ))}
              {!overview?.articles.length ? <tr><td colSpan={6} className="p-8 text-center text-sm text-[var(--muted)]">No articles yet. Generate a draft or run the launch seed.</td></tr> : null}
            </tbody>
          </table>
        </div>
      ) : null}

      {tab === "distribution" ? (
        <div className="grid gap-5 lg:grid-cols-2">
          <div className="card overflow-x-auto">
            <div className="border-b p-4"><h2 className="text-sm font-semibold">Manual placements</h2><p className="mt-1 text-xs text-[var(--muted)]">Track what was published, where, and with which UTM campaign.</p></div>
            <table className="w-full text-sm">
              <thead><tr className="border-b text-left text-xs text-[var(--muted)]"><th className="p-3">Platform</th><th className="p-3">Article</th><th className="p-3">State</th><th className="p-3">Link</th></tr></thead>
              <tbody>
                {(overview?.placements ?? []).map((placement) => (
                  <tr key={placement.id} className="border-b last:border-0">
                    <td className="p-3 font-medium">{placement.platform}</td>
                    <td className="p-3 text-xs">{placement.article?.slug ?? "—"}</td>
                    <td className="p-3">
                      <select className="input !w-auto text-xs" value={placement.status} onChange={(event) => void updatePlacement(placement, event.target.value)}>
                        {["DRAFT", "PLANNED", "PUBLISHED", "REJECTED"].map((status) => <option key={status}>{status}</option>)}
                      </select>
                    </td>
                    <td className="p-3 text-xs">
                      {placement.placementUrl ? <a href={placement.placementUrl} target="_blank" rel="noopener noreferrer" className="text-[var(--accent)]">Open</a> : <button className="underline" onClick={() => void setPack(placement)}>View pack</button>}
                    </td>
                  </tr>
                ))}
                {!overview?.placements.length ? <tr><td colSpan={4} className="p-8 text-center text-sm text-[var(--muted)]">Create a pack from the Articles tab.</td></tr> : null}
              </tbody>
            </table>
          </div>
          <div className="card p-4">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold">Pack preview</h2>
              {pack ? <button className="btn-secondary btn-xs" onClick={() => void navigator.clipboard?.writeText(pack.draftText)}>Copy</button> : null}
            </div>
            {pack ? (
              <>
                <p className="mt-2 text-xs text-[var(--muted)]">{pack.platform} · status {pack.status}</p>
                <textarea readOnly value={pack.draftText} className="input mt-3 h-[520px] font-mono text-[11px]" />
              </>
            ) : <p className="mt-4 text-sm text-[var(--muted)]">Select a pack to inspect the original off-site brief, disclosure and tracked URL.</p>}
          </div>
        </div>
      ) : null}

      {tab === "runs" ? (
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead><tr className="border-b text-left text-xs text-[var(--muted)]"><th className="p-3">Kind</th><th className="p-3">State</th><th className="p-3">Started</th><th className="p-3">Finished</th><th className="p-3">Metrics / error</th></tr></thead>
            <tbody>
              {(overview?.runs ?? []).map((run) => (
                <tr key={run.id} className="border-b align-top last:border-0">
                  <td className="p-3">{run.kind}</td>
                  <td className="p-3">{statusBadge(run.status)}</td>
                  <td className="p-3 text-xs">{when(run.startedAt)}</td>
                  <td className="p-3 text-xs">{when(run.finishedAt)}</td>
                  <td className="max-w-xl p-3 font-mono text-[11px] text-[var(--muted)]">{run.error || run.metricsJson}</td>
                </tr>
              ))}
              {!overview?.runs.length ? <tr><td colSpan={5} className="p-8 text-center text-sm text-[var(--muted)]">No automation runs yet.</td></tr> : null}
            </tbody>
          </table>
        </div>
      ) : null}

      {tab === "settings" && scheduleForm ? (
        <form onSubmit={saveSchedule} className="card space-y-5 p-5">
          <div className="flex items-start gap-3">
            <Settings size={20} className="mt-0.5 text-[var(--accent)]" />
            <div><h2 className="text-sm font-semibold">Research and publishing cadence</h2><p className="mt-1 text-xs leading-5 text-[var(--muted)]">Times are interpreted in the IANA timezone below and stored as UTC. The worker checks once a minute but will publish zero if no draft passes quality gates.</p></div>
          </div>
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={scheduleForm.enabled} onChange={(event) => setField("enabled", event.target.checked)} /> Enable unattended automation</label>
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
            <label className="space-y-1.5"><span className="label">Timezone</span><input className="input" value={scheduleForm.timezone} onChange={(event) => setField("timezone", event.target.value)} placeholder="Europe/London" /></label>
            <label className="space-y-1.5"><span className="label">Research every (hours)</span><input className="input" type="number" min={6} max={168} value={scheduleForm.researchIntervalMinutes / 60} onChange={(event) => setField("researchIntervalMinutes", (Number(event.target.value) || 6) * 60)} /></label>
            <label className="space-y-1.5"><span className="label">Drafts / day cap</span><input className="input" type="number" min={0} max={10} value={scheduleForm.dailyCandidateCap} onChange={(event) => setField("dailyCandidateCap", Number(event.target.value))} /></label>
            <label className="space-y-1.5"><span className="label">Auto-publish / day</span><input className="input" type="number" min={0} max={2} value={scheduleForm.dailyPublishCap} onChange={(event) => setField("dailyPublishCap", Number(event.target.value))} /></label>
            <label className="space-y-1.5"><span className="label">Source query budget</span><input className="input" type="number" min={0} max={8} value={scheduleForm.sourceQueryCap} onChange={(event) => setField("sourceQueryCap", Number(event.target.value))} /></label>
            <label className="space-y-1.5"><span className="label">AI calls / day cap</span><input className="input" type="number" min={0} max={50} value={scheduleForm.aiDailyCallCap} onChange={(event) => setField("aiDailyCallCap", Number(event.target.value))} /></label>
            <label className="space-y-1.5"><span className="label">Window starts (0–23)</span><input className="input" type="number" min={0} max={23} value={scheduleForm.publishWindowStartHour} onChange={(event) => setField("publishWindowStartHour", Number(event.target.value))} /></label>
            <label className="space-y-1.5"><span className="label">Window ends (1–24)</span><input className="input" type="number" min={1} max={24} value={scheduleForm.publishWindowEndHour} onChange={(event) => setField("publishWindowEndHour", Number(event.target.value))} /></label>
          </div>
          <div className="flex flex-wrap gap-4 text-xs text-[var(--muted)]">
            <span>Next research: {when(scheduleForm.nextResearchAt)}</span>
            <span>Next publish check: {when(scheduleForm.nextPublishAt)}</span>
            <span>Last research: {when(scheduleForm.lastResearchAt)}</span>
            <span>Last publish: {when(scheduleForm.lastPublishAt)}</span>
          </div>
          <button className="btn-primary" type="submit" disabled={Boolean(busy)}>{busy === "schedule" ? <Loader2 size={15} className="animate-spin" /> : <CalendarClock size={15} />} Save settings</button>
        </form>
      ) : null}

      <section className="card p-5 text-xs leading-6 text-[var(--muted)]">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-[var(--foreground)]"><BarChart3 size={15} /> What this does — and does not claim</h2>
        <p className="mt-2">Question collection uses permitted public APIs and stores short titles plus source links. No Google Search results are scraped. Planner CSV competition is advertising competition, not organic SEO difficulty. Structured data helps machines understand visible content; it does not guarantee Google or AI visibility. Off-site publishing and backlink placement remain manual.</p>
      </section>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: number }) {
  return <div className="card p-4"><div className="text-xs text-[var(--muted)]">{label}</div><div className="mt-1 text-2xl font-semibold">{value}</div></div>;
}

