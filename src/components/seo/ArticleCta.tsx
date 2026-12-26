"use client";

import Link from "next/link";
import { ArrowRight, ScanSearch } from "lucide-react";

type CtaProps = {
  slug: string;
  kind: string;
  spot: "mid" | "end";
};

function track(slug: string, kind: string, spot: string) {
  const target = window as unknown as {
    gtag?: (command: string, eventName: string, params: Record<string, string>) => void;
  };
  target.gtag?.("event", "article_cta_click", {
    article_slug: slug,
    article_kind: kind,
    cta_spot: spot,
    destination: "pricing",
  });
}

export function ArticleCta({ slug, kind, spot }: CtaProps) {
  const isThreat = kind === "THREAT_BRIEF";
  return (
    <aside className={`mt-10 rounded-xl border p-6 ${spot === "mid" ? "bg-[var(--accent-soft)]" : "bg-[var(--surface)]"}`}>
      <div className="flex flex-col gap-5 md:flex-row md:items-center">
        <span className="grid h-11 w-11 shrink-0 place-items-center rounded-lg bg-[var(--surface)] text-[var(--accent)] ring-1 ring-[color-mix(in_srgb,var(--accent)_20%,transparent)]">
          <ScanSearch size={21} />
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-sm font-semibold">
            {isThreat ? "Check what is exposed before prioritising the next fix." : "Turn the checklist into evidence."}
          </p>
          <p className="mt-1 text-sm leading-6 text-[var(--muted)]">
            PARASIITE discovers internet-facing services, scans for exploitable weaknesses and records bounded proof.
            Authorised testing only. Free and self-hosted.
          </p>
        </div>
        <Link
          href={`/?content=${encodeURIComponent(slug)}#how-it-works`}
          onClick={() => track(slug, kind, spot)}
          className="btn-primary shrink-0 px-5"
        >
          See how it works <ArrowRight size={15} />
        </Link>
      </div>
    </aside>
  );
}
