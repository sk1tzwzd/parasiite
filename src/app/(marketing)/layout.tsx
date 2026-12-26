import type { Metadata } from "next";
import { AI_NAME, SITE_DESCRIPTION, SITE_KEYWORDS, SITE_NAME, SITE_TAGLINE, SITE_URL } from "@/lib/site";
import { JsonLd } from "@/components/JsonLd";

export const metadata: Metadata = {
  title: {
    absolute: `${SITE_NAME} — ${SITE_TAGLINE}`,
  },
  description: SITE_DESCRIPTION,
  keywords: SITE_KEYWORDS,
  alternates: {
    canonical: SITE_URL,
  },
  openGraph: {
    title: `${SITE_NAME} — ${SITE_TAGLINE}`,
    description: SITE_DESCRIPTION,
    url: SITE_URL,
    siteName: SITE_NAME,
    type: "website",
    locale: "en_US",
    images: [{ url: "/icon-512.png", width: 512, height: 512, alt: SITE_NAME }],
  },
  twitter: {
    card: "summary",
    title: `${SITE_NAME} — ${SITE_TAGLINE}`,
    description: SITE_DESCRIPTION,
    images: ["/icon-512.png"],
  },
  robots: {
    index: true,
    follow: true,
  },
};

const GITHUB_URL = "https://github.com/sk1tzwzd/parasiite";

const organizationLd = {
  "@context": "https://schema.org",
  "@type": "Organization",
  name: SITE_NAME,
  url: SITE_URL,
  logo: `${SITE_URL}/icon-512.png`,
  description: SITE_DESCRIPTION,
  sameAs: ["https://github.com/sk1tzwzd/parasiite"],
};

const softwareLd = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: SITE_NAME,
  applicationCategory: "SecurityApplication",
  operatingSystem: "Web",
  url: SITE_URL,
  description: SITE_DESCRIPTION,
  offers: {
    "@type": "Offer",
    price: "0",
    priceCurrency: "USD",
    url: GITHUB_URL,
  },
  featureList: [
    "Eight scanner types: Code, Website, Dependencies, Passwords, Network, Secrets, AI/GPU infrastructure, Cloud storage",
    "25 certified connectors with typed access proof (HOST_EXECUTION, APP_ADMIN, DATA_READ, SERVICE_ACCESS)",
    "34 nonce-verified exploit modules",
    "Encrypted loot vault, credential inventory, provenance and signed exports",
    "Hash cracking, SQL and multi-engine dumps, wallet derivation with read-only balances",
    "Hunts: dork presets, passive asset index, .git recovery, paste and dark-web sweeps",
    "On-demand monitoring, alerts, reports and daily digests",
    `${AI_NAME} with your own Anthropic, DeepSeek or Kimi key (optional)`,
  ],
};

const websiteLd = {
  "@context": "https://schema.org",
  "@type": "WebSite",
  name: SITE_NAME,
  url: SITE_URL,
  description: SITE_DESCRIPTION,
  publisher: {
    "@type": "Organization",
    name: SITE_NAME,
  },
};

export default function MarketingLayout({ children }: { children: React.ReactNode }) {
  return (
    <>
      <JsonLd data={organizationLd} />
      <JsonLd data={softwareLd} />
      <JsonLd data={websiteLd} />
      {children}
    </>
  );
}
