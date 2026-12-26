import Link from "next/link";
import { ArrowUpRight, Clock3 } from "lucide-react";
import type { PublicArticle } from "@/lib/seo/public";

function label(kind: string): string {
  if (kind === "THREAT_BRIEF") return "Threat briefing";
  if (kind === "COMPARISON") return "Buying guide";
  return "Field guide";
}

export function ArticleCard({ article }: { article: PublicArticle }) {
  const words = `${article.directAnswer} ${article.blocks
    .map((block) => (block.type === "paragraph" ? block.text : ""))
    .join(" ")}`.split(/\s+/).length;
  const minutes = Math.max(4, Math.round(words / 220));
  return (
    <article className="card card-interactive flex h-full flex-col p-6">
      <div className="flex items-center justify-between gap-3">
        <span className="badge badge-accent">{label(article.kind)}</span>
        <span className="flex items-center gap-1 text-xs text-[var(--muted)]">
          <Clock3 size={12} /> {minutes} min
        </span>
      </div>
      <h2 className="mt-5 text-xl font-semibold leading-snug tracking-tight">
        <Link href={`/blog/${article.slug}`} className="hover:text-[var(--accent)]">
          {article.title}
        </Link>
      </h2>
      <p className="mt-3 line-clamp-4 text-sm leading-6 text-[var(--muted)]">{article.description}</p>
      <div className="mt-auto flex items-center justify-between border-t pt-4 text-xs text-[var(--muted)]">
        <time dateTime={article.publishedAt.toISOString()}>
          {article.publishedAt.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })}
        </time>
        <Link href={`/blog/${article.slug}`} className="inline-flex items-center gap-1 font-medium text-[var(--accent)]">
          Read <ArrowUpRight size={13} />
        </Link>
      </div>
    </article>
  );
}
