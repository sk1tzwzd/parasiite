"use client";

import { useState } from "react";
import { CalendarClock, Crosshair, Radar } from "lucide-react";
import { CampaignConsole } from "./CampaignConsole";
import { HuntConsole } from "./HuntConsole";
import { PanelTabs, type PanelTab } from "./PanelTabs";
import { SchedulesConsole } from "./SchedulesConsole";

type Tab = "manual" | "auto" | "exploits";

const TABS: PanelTab<Tab>[] = [
  { id: "manual", label: "Manual hunt", icon: Radar },
  { id: "auto", label: "Auto-hunt", icon: CalendarClock },
  { id: "exploits", label: "Exploit runs", icon: Crosshair },
];

function resolveTab(value?: string): Tab {
  return TABS.some((t) => t.id === value) ? (value as Tab) : "manual";
}

/** One page for every hunt flavour: manual hunts, recurring auto-hunts, exploit runs. */
export function HuntWorkspace({ initialTab, findingId = "" }: { initialTab?: string; findingId?: string }) {
  const [tab, setTab] = useState<Tab>(() => resolveTab(initialTab));
  return (
    <div>
      <PanelTabs tabs={TABS} value={tab} onChange={setTab} label="Hunts" />
      {tab === "manual" && <HuntConsole />}
      {tab === "auto" && <SchedulesConsole />}
      {tab === "exploits" && <CampaignConsole initialFindingId={findingId} />}
    </div>
  );
}
