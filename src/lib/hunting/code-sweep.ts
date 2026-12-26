/**
 * Code-leak sweep — searches public code/package sources for leaked keys.
 *
 * Sources (all opt-in, bounded):
 *   - Explicit URLs supplied by the operator (≤5)
 *   - GitHub code search API when GITHUB_TOKEN is configured
 *   - Search-engine dork fallback for github.com / gist.github.com (no key)
 *   - npm registry package READMEs matching the keyword (no key)
 *
 * Fetched text runs through the same secret detectors, read-only validators
 * and encrypted vault rows as the paste sweep. PyPI is not indexed here.
 */
import { prisma } from "../db";
import { assertActiveAdmin } from "../campaigns/access-control";
import { accessFingerprint, sealSecret } from "../campaigns/vault";
import { recordDetectedSecret } from "../loot/credentials";
import { dork } from "./dork";
import { detectSecrets, validateSecret } from "../scanners/secrets";
import { assertPublicUrl } from "../scanners/ssrf";

const TIMEOUT_MS = 8_000;
const MAX_FILES = 12;
const MAX_SECRETS = 30;
const MAX_VALIDATIONS = 3;
const MAX_FILE_BYTES = 300_000;

type TextSource = { url: string; text: string };

async function fetchText(rawUrl: string, headers?: Record<string, string>): Promise<{ status: number; text: string } | null> {
  const safe = await assertPublicUrl(rawUrl).catch(() => null);
  if (!safe) return null;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(safe, {
      redirect: "follow",
      signal: controller.signal,
      headers: { "User-Agent": "PARASIITE-Code-Sweeper/1", Accept: "*/*", ...(headers ?? {}) },
    });
    const text = res.ok ? Buffer.from(await res.arrayBuffer()).subarray(0, MAX_FILE_BYTES).toString("utf8") : "";
    return { status: res.status, text };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function rawGithubCandidate(url: string): string | null {
  try {
    const u = new URL(url);
    if (u.hostname === "github.com") {
      // /<owner>/<repo>/blob/<branch>/<path...> → raw.githubusercontent.com
      const parts = u.pathname.split("/").filter(Boolean);
      if (parts.length >= 5 && parts[2] === "blob") {
        const [owner, repo, , branch, ...rest] = parts;
        return `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${rest.join("/")}`;
      }
      return null;
    }
    if (u.hostname === "gist.github.com") {
      const parts = u.pathname.split("/").filter(Boolean);
      if (parts.length >= 2) return `https://gist.githubusercontent.com/${parts[0]}/${parts[1]}/raw/`;
      return null;
    }
    if (u.hostname === "raw.githubusercontent.com") return u.toString();
    return null;
  } catch {
    return null;
  }
}

async function collectFromGithubSearch(keyword: string, token: string, sources: TextSource[]): Promise<{ found: number; note: string }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(`https://api.github.com/search/code?q=${encodeURIComponent(keyword)}&per_page=10`, {
      signal: controller.signal,
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "User-Agent": "PARASIITE-Code-Sweeper/1",
        "X-GitHub-Api-Version": "2022-11-28",
      },
    });
    if (!res.ok) return { found: 0, note: `GitHub code search returned HTTP ${res.status}.` };
    const data = (await res.json()) as { items?: Array<{ repository?: { full_name?: string }; path?: string; html_url?: string }> };
    let found = 0;
    for (const item of (data.items ?? []).slice(0, 8)) {
      if (sources.length >= MAX_FILES) break;
      const fullName = item.repository?.full_name;
      const path = item.path;
      if (!fullName || !path || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(fullName)) continue;
      const apiUrl = `https://api.github.com/repos/${fullName}/contents/${path.split("/").map(encodeURIComponent).join("/")}`;
      const raw = await fetchText(apiUrl, { Accept: "application/vnd.github.raw+json", Authorization: `Bearer ${token}` });
      if (!raw || raw.status !== 200 || !raw.text) continue;
      sources.push({ url: item.html_url ?? `https://github.com/${fullName}/blob/HEAD/${path}`, text: raw.text });
      found++;
    }
    return { found, note: `GitHub code search: ${found} file(s) fetched.` };
  } catch {
    return { found: 0, note: "GitHub code search request failed." };
  } finally {
    clearTimeout(timer);
  }
}

async function collectFromDork(keyword: string, sources: TextSource[]): Promise<number> {
  const queries = [
    `site:github.com "${keyword}"`,
    `site:gist.github.com "${keyword}"`,
  ];
  const tried = new Set<string>();
  let found = 0;
  for (const query of queries) {
    if (sources.length >= MAX_FILES) break;
    const hits = await dork(query, "DATA", { limit: 10 }).catch(() => []);
    for (const hit of hits) {
      if (sources.length >= MAX_FILES) break;
      const raw = rawGithubCandidate(hit.url);
      if (!raw || tried.has(raw)) continue;
      tried.add(raw);
      const text = await fetchText(raw);
      if (!text || text.status !== 200 || !text.text) continue;
      sources.push({ url: hit.url, text: text.text });
      found++;
    }
  }
  return found;
}

async function collectFromNpm(keyword: string, sources: TextSource[]): Promise<number> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  let names: string[] = [];
  try {
    const res = await fetch(`https://registry.npmjs.org/-/v1/search?text=${encodeURIComponent(keyword)}&size=4`, {
      signal: controller.signal,
      headers: { Accept: "application/json", "User-Agent": "PARASIITE-Code-Sweeper/1" },
    });
    if (!res.ok) return 0;
    const data = (await res.json()) as { objects?: Array<{ package?: { name?: string } }> };
    names = (data.objects ?? [])
      .map((entry) => entry.package?.name ?? "")
      .filter((name) => /^(?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]{1,80}$/i.test(name))
      .slice(0, 3);
  } catch {
    return 0;
  } finally {
    clearTimeout(timer);
  }
  let found = 0;
  for (const name of names) {
    if (sources.length >= MAX_FILES) break;
    try {
      const res = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name)}`, {
        signal: AbortSignal.timeout(TIMEOUT_MS),
        headers: { Accept: "application/json", "User-Agent": "PARASIITE-Code-Sweeper/1" },
      });
      if (!res.ok) continue;
      const data = (await res.json()) as { readme?: unknown };
      if (typeof data.readme !== "string" || data.readme.length < 20) continue;
      sources.push({ url: `https://www.npmjs.com/package/${name}`, text: data.readme.slice(0, MAX_FILE_BYTES) });
      found++;
    } catch {
      /* skip package */
    }
  }
  return found;
}

export async function sweepCodeLeaks(userId: string, input: { keywords?: string; urls?: string[] }) {
  await assertActiveAdmin(userId);
  const keyword = (input.keywords ?? "").trim().slice(0, 80);
  if (!keyword) throw new Error("Enter a keyword or domain to search for.");
  const sources: TextSource[] = [];
  const notes: string[] = [];

  // Explicit URLs are fetched first.
  for (const raw of (input.urls ?? []).slice(0, 5)) {
    let url: string;
    try {
      url = new URL(raw).toString();
    } catch {
      continue;
    }
    const res = await fetchText(url);
    if (res && res.status === 200 && res.text) sources.push({ url, text: res.text });
  }

  const token = process.env.GITHUB_TOKEN?.trim();
  let githubFound = 0;
  if (token) {
    const gh = await collectFromGithubSearch(keyword, token, sources);
    githubFound = gh.found;
    notes.push(gh.note);
  } else {
    notes.push("GITHUB_TOKEN not set: using search-engine dork fallback for GitHub.");
  }
  const dorkFound = sources.length < MAX_FILES ? await collectFromDork(keyword, sources).catch(() => 0) : 0;
  const npmFound = sources.length < MAX_FILES ? await collectFromNpm(keyword, sources).catch(() => 0) : 0;

  let inserted = 0;
  let validated = 0;
  const returned: Array<{ id: string; provider: string; label: string; masked: string; sourceUrl: string; validationStatus: string }> = [];
  outer: for (const source of sources) {
    for (const detected of detectSecrets(source.text)) {
      if (inserted >= MAX_SECRETS) break outer;
      const fingerprint = accessFingerprint(detected.detectorId, "", detected.secret);
      const exists = await prisma.harvestedSecret.findUnique({
        where: { userId_detectorId_fingerprint: { userId, detectorId: detected.detectorId, fingerprint } },
        select: { id: true },
      });
      if (exists) continue;
      let validationStatus = "UNVALIDATED";
      let validationDetail: string | null = null;
      if (validated < MAX_VALIDATIONS) {
        const validation = await validateSecret(detected);
        validated++;
        validationStatus = validation.status.toUpperCase();
        validationDetail = validation.detail.slice(0, 500);
      }
      const row = await prisma.harvestedSecret.create({
        data: {
          userId,
          scanId: null,
          sourceUrl: source.url,
          detectorId: detected.detectorId,
          provider: detected.provider,
          label: detected.label,
          type: detected.type,
          masked: detected.masked,
          fingerprint,
          ciphertext: sealSecret(detected.secret),
          validationStatus,
          validationDetail,
        },
        select: { id: true, provider: true, label: true, masked: true, sourceUrl: true, validationStatus: true },
      });
      await recordDetectedSecret({ userId, sourceKind: "HARVEST", sourceUrl: source.url, sourceId: row.id, detected }).catch(() => false);
      returned.push(row);
      inserted++;
    }
  }

  return {
    keywords: keyword,
    filesScanned: sources.length,
    inserted,
    validated,
    secrets: returned,
    sources: { github: githubFound, dork: dorkFound, npm: npmFound },
    notes,
    note: "Search coverage is partial. Validation proves only that a credential currently answers a read-only provider request.",
  };
}
