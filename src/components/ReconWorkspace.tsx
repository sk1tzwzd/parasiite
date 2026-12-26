"use client";

import { useState } from "react";
import { Mail, ShieldAlert, ShieldCheck } from "lucide-react";
import { ChecksConsole } from "./ChecksConsole";
import { DataExposureConsole } from "./DataExposureConsole";
import { LeadScraperConsole } from "./LeadScraperConsole";
import { PanelTabs, type PanelTab } from "./PanelTabs";

type Tab = "checks" | "scraper" | "exposure";

const TABS: PanelTab<Tab>[] = [
  { id: "checks", label: "IDOR checks", icon: ShieldCheck },
  { id: "scraper", label: "Lead scraper", icon: Mail },
  { id: "exposure", label: "Data exposure", icon: ShieldAlert },
];

function resolveTab(value?: string): Tab {
  return TABS.some((t) => t.id === value) ? (value as Tab) : "checks";
}

/** Recon tools: two-identity IDOR checks, lead/contact scraping, data-exposure scan. */
export function ReconWorkspace({ initialTab }: { initialTab?: string }) {
  const [tab, setTab] = useState<Tab>(() => resolveTab(initialTab));
  return (
    <div>
      <PanelTabs tabs={TABS} value={tab} onChange={setTab} label="Recon" />
      {tab === "checks" && <ChecksConsole />}
      {tab === "scraper" && <LeadScraperConsole />}
      {tab === "exposure" && <DataExposureConsole />}
    </div>
  );
}
