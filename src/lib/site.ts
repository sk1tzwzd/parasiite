/** Canonical public site URL for SEO (sitemap, robots, Open Graph). */
export const SITE_URL = (process.env.NEXT_PUBLIC_SITE_URL || "http://localhost:3000").replace(/\/$/, "");

export const SITE_NAME = "PARASIITE";
export const SITE_TAGLINE = "Self-hosted offensive security console — scan, prove exploits, harvest loot";

/** Product name of the AI-assisted analysis engine. */
export const AI_NAME = "PARASIITE AI";

export const SITE_DESCRIPTION =
  "PARASIITE is a free, self-hosted offensive security console. It discovers exposed web apps and services, scans for SQL injection, XSS, LFI, SSRF, secrets and database exposure, proves exploits with typed access proof through 25 certified connectors, and keeps encrypted loot, dumps, cracked hashes and wallets in one place.";

export const SITE_KEYWORDS = [
  "authorized security testing",
  "attack surface management",
  "offensive security console",
  "self-hosted pentest tool",
  "vulnerability scanner",
  "SQL injection scanner",
  "stored XSS scanner",
  "exposed database scanner",
  "open MongoDB scanner",
  "open Elasticsearch scanner",
  "read-only database audit",
  "leaked API key scanner",
  "git exposure scanner",
  "public paste secret scanner",
  "SSH vulnerability scanner",
  "exposed AI infrastructure scanner",
  "GPU pod security scanner",
  "prompt injection scanner",
  "hash cracking",
  "wallet derivation",
  "evidence-backed exploitation",
  "PARASIITE",
];
