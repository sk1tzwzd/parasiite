"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowLeft, ExternalLink, Loader2, Save, Send, Upload } from "lucide-react";

type Props = {
  article: {
    id: string;
    slug: string;
    kind: string;
    status: string;
    qualityScore: number;
    currentVersion: number;
    publishedAt: string | null;
  };
  current: {
    versionNumber: number;
    title: string;
    description: string;
    directAnswer: string;
    primaryKeyword: string;
    keywords: string[];
    blocksJson: string;
    sourcesJson: string;
    claimsJson: string;
    qualityJson: string;
  };
  placements: Array<{ id: string; platform: string; status: string; placementUrl: string | null }>;
};

function qualityIssues(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw) as { issues?: unknown };
    return Array.isArray(parsed.issues) ? parsed.issues.filter((item): item is string => typeof item === "string") : [];
  } catch {
    return [];
  }
}

export function ArticleEditor({ article, current, placements }: Props) {
  const router = useRouter();
  const [title, setTitle] = useState(current.title);
  const [description, setDescription] = useState(current.description);
  const [directAnswer, setDirectAnswer] = useState(current.directAnswer);
  const [primaryKeyword, setPrimaryKeyword] = useState(current.primaryKeyword);
  const [keywords, setKeywords] = useState(current.keywords.join(", "));
  const [blocksJson, setBlocksJson] = useState(current.blocksJson);
  const [sourcesJson, setSourcesJson] = useState(current.sourcesJson);
  const [claimsJson, setClaimsJson] = useState(current.claimsJson);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const issues = qualityIssues(current.qualityJson);

  async function request(body: Record<string, unknown>, label: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`/api/admin/seo/articles/${article.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(String(data.error || `${label} failed.`));
      setNotice(`${label} complete.`);
      router.refresh();
      return data;
    } finally {
      setBusy(false);
    }
  }

  async function save(event: React.FormEvent) {
    event.preventDefault();
    try {
      const blocks = JSON.parse(blocksJson);
      const sources = JSON.parse(sourcesJson);
      const claims = JSON.parse(claimsJson);
      const data = await request({
        action: "save",
        title,
        description,
        directAnswer,
        primaryKeyword,
        keywords: keywords.split(",").map((value) => value.trim()).filter(Boolean),
        blocks,
        sources,
        claims,
      }, "Save revision");
      setNotice(`Revision saved. Quality score ${data.qualityScore ?? "?"}/100.`);
    } catch (err) {
      setError(err instanceof SyntaxError ? `Invalid JSON: ${err.message}` : (err as Error).message);
    }
  }

  async function publish() {
    try {
      await request({ action: "publish" }, "Publish");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function unpublish() {
    try {
      await request({ action: "unpublish" }, "Unpublish");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function createPack() {
    const platform = window.prompt("Platform for this manual off-site pack:");
    if (!platform?.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/admin/seo/distribution", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ articleId: article.id, platform }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(String(data.error || "Could not create pack."));
      setNotice("Distribution pack created. It is listed below and in the main console.");
      router.refresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-center gap-3">
        <Link href="/app/admin/seo" className="btn-secondary btn-sm"><ArrowLeft size={14} /> Console</Link>
        <div className="min-w-0 flex-1">
          <p className="text-xs text-[var(--muted)]">Version {current.versionNumber} · {article.kind} · {article.status}</p>
          <h1 className="truncate text-xl font-semibold">{title}</h1>
        </div>
        <span className={`badge ${article.qualityScore >= 82 ? "badge-success" : article.qualityScore >= 60 ? "badge-warning" : "badge-danger"}`}>Quality {article.qualityScore}</span>
        {article.status === "PUBLISHED" ? (
          <>
            <Link href={`/blog/${article.slug}`} target="_blank" className="btn-secondary btn-sm">Public page <ExternalLink size={13} /></Link>
            <button className="btn-secondary btn-sm" onClick={() => void unpublish()} disabled={busy}>Unpublish</button>
          </>
        ) : (
          <button className="btn-primary btn-sm" onClick={() => void publish()} disabled={busy}><Upload size={13} /> Publish</button>
        )}
        <button className="btn-secondary btn-sm" onClick={() => void createPack()} disabled={busy}>Distribution pack</button>
      </header>

      {error ? <div className="card p-4 text-sm text-[var(--danger)]">{error}</div> : null}
      {notice ? <div className="card p-4 text-sm text-[var(--success)]">{notice}</div> : null}
      {issues.length ? (
        <div className="card p-4 text-xs text-[var(--warning)]">
          <strong>Quality checks:</strong>
          <ul className="mt-2 list-disc space-y-1 pl-5">{issues.map((issue) => <li key={issue}>{issue}</li>)}</ul>
        </div>
      ) : null}

      <form onSubmit={save} className="space-y-5">
        <section className="card space-y-4 p-5">
          <h2 className="text-sm font-semibold">Search and answer fields</h2>
          <label className="block space-y-1.5"><span className="label">Title</span><input className="input" value={title} onChange={(event) => setTitle(event.target.value)} /></label>
          <label className="block space-y-1.5"><span className="label">Meta description</span><textarea className="input h-20" value={description} onChange={(event) => setDescription(event.target.value)} /></label>
          <label className="block space-y-1.5"><span className="label">Direct answer (visible)</span><textarea className="input h-32" value={directAnswer} onChange={(event) => setDirectAnswer(event.target.value)} /></label>
          <div className="grid gap-4 md:grid-cols-2">
            <label className="block space-y-1.5"><span className="label">Primary question phrase</span><input className="input" value={primaryKeyword} onChange={(event) => setPrimaryKeyword(event.target.value)} /></label>
            <label className="block space-y-1.5"><span className="label">Keywords (comma separated)</span><input className="input" value={keywords} onChange={(event) => setKeywords(event.target.value)} /></label>
          </div>
        </section>

        <section className="grid gap-5 lg:grid-cols-2">
          <div className="card p-4">
            <label className="block space-y-2"><span className="label">Visible blocks (JSON)</span><textarea className="input h-[620px] font-mono text-[11px]" value={blocksJson} onChange={(event) => setBlocksJson(event.target.value)} /></label>
          </div>
          <div className="space-y-5">
            <div className="card p-4">
              <label className="block space-y-2"><span className="label">Sources (JSON; at least 2)</span><textarea className="input h-64 font-mono text-[11px]" value={sourcesJson} onChange={(event) => setSourcesJson(event.target.value)} /></label>
            </div>
            <div className="card p-4">
              <label className="block space-y-2"><span className="label">Claim → source map (JSON)</span><textarea className="input h-56 font-mono text-[11px]" value={claimsJson} onChange={(event) => setClaimsJson(event.target.value)} /></label>
            </div>
          </div>
        </section>

        <div className="card space-y-2 p-4 text-xs leading-5 text-[var(--muted)]">
          <p>Auto-publish requires a quality score of at least 82, 650 words, four headings, three cited sources and similarity at or below 0.72. Manual publish requires at least two sources and score 60.</p>
          <p>Every save creates a new immutable version. Editing a published article keeps it public and updates its visible modification date.</p>
        </div>

        <button type="submit" className="btn-primary" disabled={busy}>{busy ? <Loader2 size={15} className="animate-spin" /> : <Save size={15} />} Save new revision</button>
      </form>

      <section className="card p-4">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><Send size={15} /> Manual placements</h2>
        {placements.length === 0 ? <p className="mt-2 text-sm text-[var(--muted)]">No off-site pack created yet.</p> : (
          <div className="mt-3 space-y-2">
            {placements.map((placement) => (
              <div key={placement.id} className="flex items-center gap-3 rounded-md border p-3 text-xs">
                <span className="font-medium">{placement.platform}</span>
                <span className="badge">{placement.status}</span>
                {placement.placementUrl ? <a href={placement.placementUrl} target="_blank" rel="noopener noreferrer" className="ml-auto text-[var(--accent)]">Open</a> : null}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
