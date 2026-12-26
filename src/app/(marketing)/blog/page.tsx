import type { Metadata } from "next";
import Link from "next/link";
import { ArrowRight, BookOpen, CheckCircle2, Search } from "lucide-react";
import { MarketingNav } from "@/components/MarketingNav";
import { ParasiiteLogo } from "@/components/ParasiiteLogo";
import { JsonLd } from "@/components/JsonLd";
import { ArticleCard } from "@/components/seo/ArticleCard";
import { listPublishedArticles } from "@/lib/seo/public";
import { blogIndexJsonLd } from "@/lib/seo/schema";
import { SITE_URL } from "@/lib/site";

export const metadata: Metadata = {
  title: "Cybersecurity field notes",
  description:
    "Source-led answers to practical cybersecurity questions: choosing a security suite, assessing AI threats, exposed services, leaked secrets and what to check first.",
  alternates: { canonical: `${SITE_URL}/blog` },
  openGraph: {
    title: "Cybersecurity field notes · PARASIITE",
    description: "Practical, source-led cybersecurity answers from the PARASIITE editorial team.",
    url: `${SITE_URL}/blog`,
    type: "website",
  },
};

export default async function BlogPage() {
  const posts = await listPublishedArticles(60);
  return (
    <div className="min-h-screen">
      <JsonLd data={blogIndexJsonLd(posts)} />
      <MarketingNav />
      <main>
        <section className="px-5 pb-12 pt-14 md:pb-16 md:pt-20">
          <div className="mx-auto max-w-6xl">
            <p className="eyebrow">Cybersecurity field notes</p>
            <h1 className="mt-2 max-w-3xl text-4xl font-semibold leading-tight tracking-tight md:text-5xl">
              Straight answers to the security questions people actually ask.
            </h1>
            <p className="mt-5 max-w-2xl text-base leading-7 text-[var(--muted)]">
              No breathless threat headlines and no invented product ratings. Each guide starts with a direct
              answer, cites official sources and tells you what to verify before you buy or deploy.
            </p>
            <div className="mt-7 flex flex-wrap gap-x-6 gap-y-2 text-sm text-[var(--foreground-2)]">
              <span className="flex items-center gap-2"><Search size={15} className="text-[var(--accent)]" /> Question-led</span>
              <span className="flex items-center gap-2"><CheckCircle2 size={15} className="text-[var(--accent)]" /> Cited</span>
              <span className="flex items-center gap-2"><BookOpen size={15} className="text-[var(--accent)]" /> Updated when facts change</span>
            </div>
          </div>
        </section>

        <section className="px-5 pb-20">
          <div className="mx-auto max-w-6xl">
            {posts.length === 0 ? (
              <div className="card p-8 text-center">
                <p className="font-medium">The first field notes are being reviewed.</p>
                <p className="mt-2 text-sm text-[var(--muted)]">
                  New source-led guides are published after factual and citation checks.{" "}
                  <Link href="/docs" className="text-[var(--accent)] underline">Read the product documentation</Link>{" "}
                  in the meantime.
                </p>
              </div>
            ) : (
              <div className="grid gap-5 md:grid-cols-2 lg:grid-cols-3">
                {posts.map((article) => <ArticleCard key={article.id} article={article} />)}
              </div>
            )}
          </div>
        </section>

        <section className="border-t px-5 py-14">
          <div className="mx-auto flex max-w-6xl flex-col items-start gap-6 md:flex-row md:items-center">
            <ParasiiteLogo size={42} />
            <div className="flex-1">
              <h2 className="text-xl font-semibold">Want the checklist run against your own surface?</h2>
              <p className="mt-1 text-sm text-[var(--muted)]">
                PARASIITE scans authorised web apps, APIs and infrastructure, then records what is actually exploitable.
              </p>
            </div>
            <Link href="/#pricing" className="btn-primary px-5">
              View plans <ArrowRight size={15} />
            </Link>
          </div>
        </section>
      </main>
    </div>
  );
}
