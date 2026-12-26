/**
 * WordPress plugin/theme version fingerprint + curated known-vulnerability match.
 *
 * Version sources, in order:
 *   1. Asset URLs in crawled HTML/JS (`/wp-content/plugins/<slug>/...?ver=X`)
 *   2. `/wp-content/plugins/<slug>/readme.txt` (`Stable tag:`) for plugins
 *      that are in the offline vulnerability DB but had no exposed version
 *   3. `/wp-content/themes/<slug>/style.css` (`Version:`) for themes
 *
 * Everything is a public, unauthenticated GET; bounded (20 slugs, 12 readme
 * fetches) and read-only. A version match is a candidate, never exploit proof.
 * Also checks whether xmlrpc.php answers `system.listMethods` (one POST).
 */

import type { FindingInput } from "../types";
import { assertPublicUrl } from "./ssrf";
import { pace, withNet, type NetContext } from "./net-options";
import { WP_VULN_DB, WP_VULN_DB_UPDATED, type WpVulnEntry } from "./wp-vuln-db";

const TIMEOUT_MS = 10_000;
const MAX_LOOKUP_BODY = 100_000;
const MAX_SLUGS = 20;
const MAX_LOOKUPS = 12;
const MAX_FINDINGS = 10;

export type WpComponent = { slug: string; type: "plugin" | "theme"; version: string | null };

export type WpVulnResult = {
  detected: boolean;
  components: WpComponent[];
  evidenceLines: string[];
  findings: FindingInput[];
};

/** Parse a dotted numeric version prefix; null when it is not version-like. */
export function parseVersion(raw: string): number[] | null {
  const m = raw.trim().match(/^v?(\d+(?:\.\d+){0,4})/i);
  if (!m) return null;
  return m[1]!.split(".").map((part) => Number.parseInt(part, 10));
}

/** Numeric segment comparison (missing segments are zero). */
export function compareVersions(a: string, b: string): number {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (!pa || !pb) return 0;
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const x = pa[i] ?? 0;
    const y = pb[i] ?? 0;
    if (x !== y) return x - y;
  }
  return 0;
}

/** True only when the detected version is strictly below the fixed version. */
export function isAffected(version: string, entry: WpVulnEntry): boolean {
  if (!parseVersion(version)) return false;
  return compareVersions(version, entry.fixed) < 0;
}

/** Extract plugin/theme slugs (and `?ver=` when present) from HTML/JS text. */
export function extractWpComponents(html: string): WpComponent[] {
  const seen = new Map<string, WpComponent>();
  const re = /wp-content\/(plugins|themes)\/([A-Za-z0-9][A-Za-z0-9._-]{0,64})\/([^"'\s<>)]{0,300})/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(html))) {
    const type = match[1] === "plugins" ? "plugin" : "theme";
    const slug = match[2]!.toLowerCase();
    if (!/^[a-z0-9][a-z0-9._-]*$/.test(slug)) continue;
    const rest = match[3] ?? "";
    // Version can sit on the asset URL itself, or on an immediately following
    // query string in the same tag (e.g. relative URL escaped differently).
    const near = html.slice(match.index, match.index + 500);
    const vm = rest.match(/[?&]ver=([0-9][0-9A-Za-z._-]{0,20})/i)
      ?? near.match(/[?&]ver=([0-9][0-9A-Za-z._-]{0,20})/i);
    const version = vm ? vm[1]!.replace(/[^0-9A-Za-z._-].*$/, "") : null;
    const key = `${type}:${slug}`;
    const existing = seen.get(key);
    if (!existing) seen.set(key, { slug, type, version });
    else if (!existing.version && version) existing.version = version;
    if (seen.size >= 40) break;
  }
  return [...seen.values()];
}

export function looksLikeWordPress(html: string): boolean {
  return /wp-content\/|wp-includes\/|wp-json/i.test(html)
    || /<meta[^>]+name=["']generator["'][^>]+content=["']WordPress/i.test(html);
}

async function fetchText(url: string, ctx: NetContext, accept: string): Promise<{ status: number; body: string } | null> {
  const safe = await assertPublicUrl(url).catch(() => null);
  if (!safe) return null;
  await pace(ctx);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(safe.toString(), withNet(ctx, {
      redirect: "follow",
      signal: controller.signal,
      headers: { "User-Agent": "PARASIITE-Scanner/1.0 (+authorized scan)", Accept: accept },
    }));
    const body = (await res.text().catch(() => "")).slice(0, MAX_LOOKUP_BODY);
    return { status: res.status, body };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function lookupVersion(origin: URL, type: "plugin" | "theme", slug: string, ctx: NetContext): Promise<string | null> {
  if (type === "plugin") {
    const res = await fetchText(new URL(`/wp-content/plugins/${slug}/readme.txt`, origin).toString(), ctx, "text/plain,*/*");
    if (!res || res.status !== 200) return null;
    const stable = res.body.match(/^\s*Stable tag:\s*([0-9][0-9A-Za-z._-]*)/im)?.[1] ?? null;
    return stable ? stable.replace(/[^0-9A-Za-z._-].*$/, "") : null;
  }
  const res = await fetchText(new URL(`/wp-content/themes/${slug}/style.css`, origin).toString(), ctx, "text/css,*/*");
  if (!res || res.status !== 200) return null;
  const version = res.body.match(/^\s*Version:\s*([0-9][0-9A-Za-z._-]*)/im)?.[1] ?? null;
  return version ? version.replace(/[^0-9A-Za-z._-].*$/, "") : null;
}

/** One bounded XML-RPC system.listMethods POST. Never throws. */
async function probeXmlrpc(origin: URL, ctx: NetContext): Promise<{ enabled: boolean; methods: string[] }> {
  const safe = await assertPublicUrl(new URL("/xmlrpc.php", origin).toString()).catch(() => null);
  if (!safe) return { enabled: false, methods: [] };
  await pace(ctx);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const post = await fetch(safe.toString(), withNet(ctx, {
      method: "POST",
      redirect: "follow",
      signal: controller.signal,
      headers: { "User-Agent": "PARASIITE-Scanner/1.0 (+authorized scan)", "Content-Type": "text/xml", Accept: "*/*" },
      body: `<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>`,
    }));
    if (post.status !== 200) return { enabled: false, methods: [] };
    const body = (await post.text().catch(() => "")).slice(0, 60_000);
    if (!body.includes("<methodResponse>") || !body.includes("system.listMethods")) return { enabled: false, methods: [] };
    const methods = [...body.matchAll(/<string>([A-Za-z0-9_.-]{2,80})<\/string>/g)]
      .map((m) => m[1]!)
      .filter((name, index, list) => list.indexOf(name) === index)
      .slice(0, 60);
    return { enabled: true, methods };
  } catch {
    return { enabled: false, methods: [] };
  } finally {
    clearTimeout(timer);
  }
}

export async function probeWpVulns(origin: URL, pagesHtml: string[], ctx: NetContext): Promise<WpVulnResult> {
  const blob = pagesHtml.join("\n").slice(0, 2_000_000);
  if (!looksLikeWordPress(blob)) return { detected: false, components: [], evidenceLines: [], findings: [] };

  const generator = blob.match(/<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s+([0-9][0-9A-Za-z._-]*)/i)?.[1] ?? null;
  const components = extractWpComponents(blob).slice(0, MAX_SLUGS);

  const entriesBySlug = new Map<string, WpVulnEntry[]>();
  for (const entry of WP_VULN_DB) {
    const key = `${entry.type}:${entry.slug}`;
    entriesBySlug.set(key, [...(entriesBySlug.get(key) ?? []), entry]);
  }

  // Only fetch readme/style for DB-known components whose version was not exposed.
  let lookups = 0;
  for (const component of components) {
    if (component.version || lookups >= MAX_LOOKUPS) continue;
    if (!entriesBySlug.has(`${component.type}:${component.slug}`)) continue;
    lookups++;
    const version = await lookupVersion(origin, component.type, component.slug, ctx).catch(() => null);
    if (version) component.version = version;
  }

  const evidenceLines: string[] = [];
  const findings: FindingInput[] = [];
  evidenceLines.push(
    `WordPress detected${generator ? ` (generator meta: ${generator})` : ""}; components observed: ${components.length}. Offline vulnerability DB updated ${WP_VULN_DB_UPDATED}.`
  );
  if (components.length) {
    evidenceLines.push(
      `Components: ${components
        .map((c) => `${c.type} ${c.slug}${c.version ? ` ${c.version}` : " (version not exposed)"}`)
        .join("; ")}`
    );
  } else {
    evidenceLines.push("No plugin/theme asset paths were exposed in the scanned pages.");
  }

  let matched = 0;
  const matchedKeys = new Set<string>();
  outer: for (const component of components) {
    const entries = entriesBySlug.get(`${component.type}:${component.slug}`) ?? [];
    if (!entries.length || !component.version || !parseVersion(component.version)) continue;
    for (const entry of entries) {
      if (!isAffected(component.version, entry)) continue;
      const key = `${component.type}:${component.slug}:${entry.cve ?? entry.title}`;
      if (matchedKeys.has(key)) continue;
      matchedKeys.add(key);
      const label = `${entry.type === "plugin" ? "Plugin" : "Theme"} ${entry.slug} ${component.version}`;
      findings.push({
        title: `WordPress ${entry.type} ${entry.slug} ${component.version} — ${entry.title}${entry.cve ? ` (${entry.cve})` : ""}`,
        severity: entry.severity,
        category: "WordPress",
        description:
          `${entry.description} The exposed version (${component.version}) is older than the fixed version (${entry.fixed}). ` +
          "This is a version-fingerprint candidate, not exploit proof — confirm the installed version in wp-admin before upgrading.",
        evidence: `Detected component: ${label}\nFixed in: ${entry.fixed}\nCVE: ${entry.cve ?? "n/a"}\nSource: public page assets and/or readme.txt.`,
        remediation: `Update ${entry.slug} to ${entry.fixed} or later; review logs for exploitation indicators and rotate credentials if compromise is suspected.`,
        references: [entry.reference],
      });
      evidenceLines.push(`Known-vulnerability candidate: ${label} < ${entry.fixed} — ${entry.cve ?? entry.title} (${entry.severity}).`);
      matched++;
      if (matched >= MAX_FINDINGS) break outer;
    }
  }
  if (components.length && matched === 0) {
    evidenceLines.push("No curated known-vulnerability version match for the components above.");
  }

  const xmlrpc = await probeXmlrpc(origin, ctx).catch(() => null);
  if (xmlrpc?.enabled) {
    const detail = `XML-RPC enabled: system.listMethods answered with ${xmlrpc.methods.length} method(s)${xmlrpc.methods.length ? ` (${xmlrpc.methods.slice(0, 8).join(", ")})` : ""}.`;
    evidenceLines.push(detail);
    findings.push({
      title: "WordPress XML-RPC enabled (system.listMethods)",
      severity: "LOW",
      category: "WordPress",
      description:
        "xmlrpc.php answers system.listMethods without authentication. XML-RPC is commonly abused for credential brute-force via system.multicall and for pingback-based SSRF; many sites do not need it.",
      evidence: detail,
      remediation: "Disable XML-RPC if unused (server rule or security plugin), rate-limit wp-login.php and xmlrpc.php, and enforce strong passwords/2FA.",
      references: ["https://developer.wordpress.org/advanced-administration/security/hardening/"],
    });
  }

  return { detected: true, components, evidenceLines, findings };
}
