"use client";

import { useState } from "react";
import { Database, Hammer, KeyRound, KeySquare, Wallet } from "lucide-react";
import { CrackingConsole } from "./CrackingConsole";
import { CredentialsConsole } from "./CredentialsConsole";
import { LootConsole } from "./LootConsole";
import { PanelTabs, type PanelTab } from "./PanelTabs";
import { SecretHarvester } from "./SecretHarvester";
import { WalletsConsole } from "./WalletsConsole";

type Tab = "databases" | "credentials" | "secrets" | "cracking" | "wallets";

const TABS: PanelTab<Tab>[] = [
  { id: "databases", label: "Database dumps", icon: Database },
  { id: "credentials", label: "Credentials", icon: KeyRound },
  { id: "secrets", label: "Secret harvest", icon: KeySquare },
  { id: "cracking", label: "Cracking", icon: Hammer },
  { id: "wallets", label: "Wallets", icon: Wallet },
];

function resolveTab(value?: string): Tab {
  return TABS.some((t) => t.id === value) ? (value as Tab) : "databases";
}

/** Everything harvested, in one place: database dumps, credential inventory, harvested secrets. */
export function LootWorkspace({ initialTab }: { initialTab?: string }) {
  const [tab, setTab] = useState<Tab>(() => resolveTab(initialTab));
  return (
    <div>
      <PanelTabs tabs={TABS} value={tab} onChange={setTab} label="Loot" />
      {tab === "databases" && <LootConsole />}
      {tab === "credentials" && <CredentialsConsole />}
      {tab === "secrets" && <SecretHarvester />}
      {tab === "cracking" && <CrackingConsole />}
      {tab === "wallets" && <WalletsConsole />}
    </div>
  );
}
