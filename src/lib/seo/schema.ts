import { SITE_NAME, SITE_URL } from "@/lib/site";
import type { PublicArticle } from "./public";

export function articleJsonLd(article: PublicArticle) {
  return {
    "@context": "https://schema.org",
    "@type": "BlogPosting",
    "@id": `${SITE_URL}/blog/${article.slug}#article`,
    mainEntityOfPage: `${SITE_URL}/blog/${article.slug}`,
    headline: article.title,
    description: article.description,
    image: [`${SITE_URL}/blog/${article.slug}/og`],
    datePublished: article.publishedAt.toISOString(),
    dateModified: article.updatedAt.toISOString(),
    inLanguage: article.language,
    articleSection: article.kind === "THREAT_BRIEF" ? "Threat briefings" : article.kind === "COMPARISON" ? "Buying guides" : "Guides",
    author: {
      "@type": "Organization",
      name: `${SITE_NAME} Editorial`,
      url: `${SITE_URL}/blog`,
    },
    publisher: {
      "@type": "Organization",
      name: SITE_NAME,
      url: SITE_URL,
      logo: {
        "@type": "ImageObject",
        url: `${SITE_URL}/icon-512.png`,
      },
    },
    citation: article.sources.map((source) => source.url),
    keywords: article.keywords,
    isAccessibleForFree: true,
  };
}

export function articleBreadcrumbJsonLd(article: PublicArticle) {
  return {
    "@context": "https://schema.org",
    "@type": "BreadcrumbList",
    itemListElement: [
      { "@type": "ListItem", position: 1, name: "Home", item: SITE_URL },
      { "@type": "ListItem", position: 2, name: "Blog", item: `${SITE_URL}/blog` },
      { "@type": "ListItem", position: 3, name: article.title },
    ],
  };
}

export function blogIndexJsonLd(posts: PublicArticle[]) {
  return {
    "@context": "https://schema.org",
    "@type": "CollectionPage",
    "@id": `${SITE_URL}/blog#page`,
    name: "PARASIITE cybersecurity field notes",
    description: "Practical, source-led answers to common cybersecurity questions.",
    url: `${SITE_URL}/blog`,
    isPartOf: { "@type": "WebSite", name: SITE_NAME, url: SITE_URL },
    mainEntity: {
      "@type": "ItemList",
      numberOfItems: posts.length,
      itemListElement: posts.slice(0, 20).map((post, index) => ({
        "@type": "ListItem",
        position: index + 1,
        url: `${SITE_URL}/blog/${post.slug}`,
        name: post.title,
      })),
    },
  };
}
