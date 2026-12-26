import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { ArrowLeft, CalendarDays, ExternalLink, ShieldCheck } from "lucide-react";
import { MarketingNav } from "@/components/MarketingNav";
import { JsonLd } from "@/components/JsonLd";
import { ArticleBody } from "@/components/seo/ArticleBody";
import { ArticleCard } from "@/components/seo/ArticleCard";
import { ArticleCta } from "@/components/seo/ArticleCta";
import { getPublishedArticle, getRelatedArticles } from "@/lib/seo/public";
import { articleBreadcrumbJsonLd, articleJsonLd } from "@/lib/seo/schema";
import { SITE_NAME, SITE_URL } from "@/lib/site";

type PageProps = { params: Promise<{ slug: string }> };

export async function generateMetadata({ params }: PageProps): Promise<Metadata> {
  const { slug } = await params;
  const article = await getPublishedArticle(slug);
  if (!article) {
    return { title: "Article not found", robots: { index: false, follow: false } };
  }
  const canonical = `${SITE_URL}/blog/${article.slug}`;
  const image = `${SITE_URL}/blog/${article.slug}/og`;
  return {
    title: article.title,
    description: article.description,
    keywords: article.keywords,
    alternates: { canonical },
    openGraph: {
      type: "article",
      title: article.title,
      description: article.description,
      url: canonical,
      siteName: SITE_NAME,
      publishedTime: article.publishedAt.toISOString(),
      modifiedTime: article.updatedAt.toISOString(),
      authors: [`${SITE_NAME} Editorial`],
      images: [{ url: image, width: 1200, height: 630, alt: article.title }],
    },
    twitter: {
      card: "summary_large_image",
      title: article.title,
      description: article.description,
      images: [image],
    },
  };
}

function date(value: Date): string {
  return value.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });
}

function hostname(value: string): string {
  try {
    return new URL(value).hostname.replace(/^www\./, "");
  } catch {
    return value;
  }
}

export default async function ArticlePage({ params }: PageProps) {
  const { slug } = await params;
  const article = await getPublishedArticle(slug);
  if (!article) notFound();
  const related = await getRelatedArticles(article, 3);
  const headings = article.blocks.filter((block) => block.type === "heading");

  return (
    <div className="min-h-screen">
      <JsonLd data={articleJsonLd(article)} />
      <JsonLd data={articleBreadcrumbJsonLd(article)} />
      <MarketingNav />
      <main>
        <article className="px-5 pb-20 pt-10 md:pt-14">
          <div className="mx-auto max-w-5xl">
            <nav aria-label="Breadcrumb" className="flex flex-wrap items-center gap-2 text-xs text-[var(--muted)]">
              <Link href="/" className="hover:text-[var(--foreground)]">Home</Link>
              <span>/</span>
              <Link href="/blog" className="hover:text-[var(--foreground)]">Blog</Link>
              <span>/</span>
              <span className="max-w-[420px] truncate text-[var(--foreground-2)]">{article.title}</span>
            </nav>

            <header className="mt-8 border-b pb-9">
              <div className="flex flex-wrap items-center gap-2">
                <span className="badge badge-accent">
                  {article.kind === "THREAT_BRIEF" ? "Threat briefing" : article.kind === "COMPARISON" ? "Buying guide" : "Field guide"}
                </span>
                <span className="badge">Global English</span>
              </div>
              <h1 className="mt-5 max-w-4xl text-3xl font-semibold leading-tight tracking-tight md:text-5xl">{article.title}</h1>
              <p className="mt-5 max-w-3xl text-base leading-7 text-[var(--muted)]">{article.description}</p>
              <div className="mt-6 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-[var(--muted)]">
                <span className="flex items-center gap-1.5"><CalendarDays size={13} /> Published {date(article.publishedAt)}</span>
                {article.updatedAt.getTime() > article.publishedAt.getTime() ? (
                  <span>Updated {date(article.updatedAt)}</span>
                ) : null}
                <span className="flex items-center gap-1.5"><ShieldCheck size={13} /> {article.sources.length} cited sources</span>
                <span>By {SITE_NAME} Editorial</span>
              </div>
            </header>

            <div className="mt-9 grid gap-11 lg:grid-cols-[minmax(0,1fr)_220px]">
              <div className="min-w-0">
                <section aria-labelledby="direct-answer" className="rounded-xl border bg-[var(--surface)] p-6">
                  <h2 id="direct-answer" className="text-xs font-semibold text-[var(--accent)]">Direct answer</h2>
                  <p className="mt-3 text-lg leading-8 text-[var(--foreground)]">{article.directAnswer}</p>
                </section>

                <ArticleBody blocks={article.blocks} />
                <ArticleCta slug={article.slug} kind={article.kind} spot="end" />

                <section aria-labelledby="sources" className="mt-12 border-t pt-8">
                  <h2 id="sources" className="text-lg font-semibold">Sources and further reading</h2>
                  <p className="mt-2 text-sm leading-6 text-[var(--muted)]">
                    Facts and time-sensitive claims are checked against these official documents. Product availability,
                    prices and plan features change—verify them directly before buying.
                  </p>
                  <ol className="mt-5 space-y-3">
                    {article.sources.map((source) => (
                      <li key={source.url} className="rounded-lg border bg-[var(--surface)] p-4">
                        <a href={source.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-start gap-2 text-sm font-medium text-[var(--accent)] hover:underline">
                          {source.title} <ExternalLink size={13} className="mt-1 shrink-0" />
                        </a>
                        <p className="mt-1 text-xs text-[var(--muted)]">
                          {source.publisher} · {hostname(source.url)}
                          {source.publishedAt ? ` · ${source.publishedAt}` : ""}
                        </p>
                      </li>
                    ))}
                  </ol>
                </section>

                <aside className="mt-9 rounded-lg border bg-[var(--surface-2)] p-5 text-xs leading-6 text-[var(--muted)]">
                  <strong className="text-[var(--foreground-2)]">How this article was made:</strong> drafted as part of a
                  source-grounded editorial workflow, checked against the cited documents above and screened for similarity,
                  citation coverage and unsupported product claims. It is not presented as independent lab testing unless
                  the article explicitly says so. {SITE_NAME} is an authorised security-testing product and is disclosed
                  where it is mentioned.
                </aside>

                <Link href="/blog" className="mt-8 inline-flex items-center gap-2 text-sm text-[var(--muted)] hover:text-[var(--foreground)]">
                  <ArrowLeft size={14} /> All field notes
                </Link>
              </div>

              {headings.length > 0 ? (
                <aside className="hidden lg:block">
                  <div className="sticky top-24">
                    <p className="text-xs font-semibold text-[var(--foreground-2)]">In this guide</p>
                    <nav aria-label="Article contents" className="mt-3 space-y-2 border-l pl-4 text-xs leading-5 text-[var(--muted)]">
                      {headings.slice(0, 10).map((heading, index) => (
                        <p key={`${heading.text}-${index}`}>{heading.text}</p>
                      ))}
                    </nav>
                  </div>
                </aside>
              ) : null}
            </div>
          </div>
        </article>

        {related.length > 0 ? (
          <section className="border-t px-5 py-14">
            <div className="mx-auto max-w-6xl">
              <p className="eyebrow">Keep reading</p>
              <h2 className="mt-1 text-2xl font-semibold tracking-tight">Related field notes</h2>
              <div className="mt-6 grid gap-5 md:grid-cols-2 lg:grid-cols-3">
                {related.map((item) => <ArticleCard key={item.id} article={item} />)}
              </div>
            </div>
          </section>
        ) : null}
      </main>
    </div>
  );
}
