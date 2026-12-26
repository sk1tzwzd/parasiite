/**
 * WordPress AI Engine plugin — MCP unauthenticated bearer token exposure
 * (CVE-2025-11749).
 *
 * When the plugin's "No-Auth URL" option is enabled (<= 3.1.3), its REST routes
 * `/mcp/v1/<bearer-token>/sse` are listed in the public /wp-json/ index. The
 * token grants administrator-level MCP tool access (e.g. wp_create_user).
 *
 * Bounded: at most two GET requests, read-only.
 */

import type { FindingInput } from "../types";
import { pace, withNet, type NetContext } from "./net-options";

const UA = "PARASIITE-Scanner/1.0 (+authorized scan)";
const TIMEOUT_MS = 12_000;
const TOKEN_RE = /^[A-Za-z0-9_-]{6,160}$/;

export type WpMcpProbeResult = {
  token: string | null;
  evidenceLines: string[];
  findings: FindingInput[];
};

type RestIndex = {
  routes?: Record<string, unknown>;
  namespaces?: string[];
};

function tokenFromRoutes(routes: Record<string, unknown>): string | null {
  for (const route of Object.keys(routes)) {
    const m = route.match(/^\/mcp\/v1\/([^/]+)\/sse\/?$/);
    if (m && TOKEN_RE.test(m[1]!)) return m[1]!;
  }
  return null;
}

async function fetchJson(url: string, ctx?: NetContext): Promise<{ status: number; json: RestIndex | null }> {
  await pace(ctx);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(
      url,
      withNet(ctx, {
        headers: { Accept: "application/json", "User-Agent": UA },
        signal: controller.signal,
        redirect: "follow",
      })
    );
    const text = await res.text().catch(() => "");
    if (!res.ok) return { status: res.status, json: null };
    try {
      const parsed = JSON.parse(text) as RestIndex;
      return { status: res.status, json: parsed && typeof parsed === "object" ? parsed : null };
    } catch {
      return { status: res.status, json: null };
    }
  } catch {
    return { status: 0, json: null };
  } finally {
    clearTimeout(timer);
  }
}

export async function probeWpMcp(origin: URL, ctx?: NetContext): Promise<WpMcpProbeResult | null> {
  const base = origin.origin;
  let token: string | null = null;
  let routeCount = 0;

  // The plugin namespace index is the cheapest place to spot the token route.
  const ns = await fetchJson(`${base}/wp-json/mcp/v1/`, ctx);
  if (ns.json?.routes && Object.keys(ns.json.routes).length > 0) {
    routeCount = Object.keys(ns.json.routes).length;
    token = tokenFromRoutes(ns.json.routes);
  }
  if (!token) {
    const idx = await fetchJson(`${base}/wp-json/`, ctx);
    if (idx.json?.routes) {
      const mcpRoutes = Object.fromEntries(
        Object.entries(idx.json.routes).filter(([route]) => route.startsWith("/mcp/v1/"))
      );
      if (Object.keys(mcpRoutes).length) {
        routeCount = Object.keys(mcpRoutes).length;
        token = tokenFromRoutes(mcpRoutes);
      }
    }
  }

  if (!routeCount) return null;

  if (!token) {
    return {
      token: null,
      evidenceLines: [
        `AI Engine MCP REST namespace present (${routeCount} route(s)) but no literal token route is exposed in the index (token hidden or no-auth URL disabled).`,
      ],
      findings: [],
    };
  }

  return {
    token,
    evidenceLines: [
      `AI Engine MCP bearer token exposed via /wp-json/ index: token ${token.slice(0, 6)}…${token.slice(-4)} (${token.length} chars).`,
    ],
    findings: [
      {
        title: "WordPress AI Engine MCP leaks its bearer token (CVE-2025-11749) — admin takeover",
        severity: "CRITICAL",
        category: "WordPress / AI Engine MCP",
        description:
          "The AI Engine plugin registers /mcp/v1/<token>/sse 'No-Auth URL' routes without hiding them from the public REST index. " +
          "The exposed bearer token grants unauthenticated access to the MCP endpoint, whose tools include wp_create_user / wp_update_user — " +
          "an attacker can create a new administrator account and take over the WordPress site.",
        evidence:
          `GET ${base}/wp-json/mcp/v1/ → route /mcp/v1/<token>/sse\n` +
          `Token: ${token}`,
        remediation:
          "Update AI Engine to 3.1.4+ (hides the route), disable the MCP 'No-Auth URL' option, rotate the bearer token, and audit administrator accounts.",
        references: [
          "https://www.wordfence.com/blog/2025/11/100000-wordpress-sites-affected-by-privilege-escalation-vulnerability-in-ai-engine-wordpress-plugin/",
          "https://www.cve.org/CVERecord?id=CVE-2025-11749",
        ],
      },
    ],
  };
}
