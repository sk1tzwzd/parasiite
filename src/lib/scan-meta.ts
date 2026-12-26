import { Code2, Globe, Package, KeyRound, Network, Cpu, Bot, ShieldAlert, Cloud } from "lucide-react";
import type { ScanType } from "@/lib/types";

export const SCAN_TYPE_META: Record<
  ScanType,
  { icon: typeof Code2; label: string; short: string }
> = {
  CODE: { icon: Code2, label: "Code Scan", short: "Code" },
  WEBSITE: { icon: Globe, label: "Website Scan", short: "Web" },
  DEPENDENCY: { icon: Package, label: "Dependency Scan", short: "Deps" },
  PASSWORD: { icon: KeyRound, label: "Password Audit", short: "Passwords" },
  NETWORK: { icon: Network, label: "Network Scan", short: "Network" },
  AIINFRA: { icon: Cpu, label: "AI/GPU Infra", short: "AI Infra" },
  LLM: { icon: Bot, label: "AI / LLM Scan", short: "AI/LLM" },
  SECRETS: { icon: ShieldAlert, label: "Secret Leak Scan", short: "Secrets" },
  STORAGE: { icon: Cloud, label: "Cloud Storage", short: "Storage" },
};
