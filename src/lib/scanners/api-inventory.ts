/**
 * Bounded API-surface inventory.
 *
 * Reads only well-known metadata paths on the already-authorized origin. It does
 * not call endpoints found in the schema and never sends credentials.
 */

import type { FindingInput } from "../types";
import { assertPublicUrl } from "./ssrf";
import { pace, withNet, type NetContext } from "./net-options";

const PATHS = [
  "/openapi.json",
  "/swagger.json",
  "/v3/api-docs",
  "/swagger/v1/swagger.json",
  "/graphql?query=%7B__typename%7D",
  "/sitemap.xml",
];
const MAX_BODY = 300_000;
const TIMEOUT_MS = 8_000;

type ApiDocument = {
  path: string;
  kind: "openapi" | "graphql" | "sitemap";
  endpoints: string[];
  auth: string[];
  servers: string[];
};

export type ApiInventoryResult = {
  documents: ApiDocument[];
  evidenceLines: string[];
  findings: FindingInput[];
};

export function urlsFromSitemap(body: string): string[] {
  const out: string[] = [];
  for (const match of body.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
    if (match[1] && out.length < 100) out.push(match[1].slice(0, 300));
  }
  return out;
}

/** Parse an OpenAPI/Swagger document without trusting or calling its servers. */
export function parseOpenApi(
  body: string,
  path: string
): { endpoints: string[]; auth: string[]; servers: string[] } | null {
  let doc: unknown;
  try {
    doc = JSON.parse(body);
  } catch {
    return null;
  }
  if (!doc || typeof doc !== "object") return null;
  const obj = doc as Record<string, unknown>;
  if (!obj.openapi && !obj.swagger) return null;
  const paths = obj.paths && typeof obj.paths === "object" ? Object.keys(obj.paths as object) : [];
  const endpoints = paths
    .filter((p) => p.startsWith("/"))
    .slice(0, 100)
    .map((p) => p.slice(0, 300));
  const auth = new Set<string>();
  const schemes = obj.components && typeof obj.components === "object"
    ? (obj.components as Record<string, unknown>).securitySchemes
    : undefined;
  if (schemes && typeof schemes === "object") {
    for (const [name, value] of Object.entries(schemes as Record<string, unknown>)) {
      const type = value && typeof value === "object" ? (value as Record<string, unknown>).type : undefined;
      auth.add(typeof type === "string" ? `${name}:${type}` : name);
    }
  }
  const servers: string[] = [];
  if (Array.isArray(obj.servers)) {
    for (const server of obj.servers.slice(0, 10)) {
      if (server && typeof server === "object") {
        const url = (server as Record<string, unknown>).url;
        if (typeof url === "string") servers.push(url.slice(0, 300));
      }
    }
  }
  return { endpoints, auth: [...auth].slice(0, 20), servers };
}

function inventoryFinding(doc: ApiDocument): FindingInput | null {
  if (!doc.endpoints.length) return null;
  const evidence = [
    `Document: ${doc.path}`,
    `Kind: ${doc.kind}`,
    `Endpoints (${doc.endpoints.length}): ${doc.endpoints.slice(0, 40).join(", ")}`,
    doc.auth.length ? `Auth schemes: ${doc.auth.join(", ")}` : "Auth schemes: none declared",
    doc.servers.length ? `Declared servers: ${doc.servers.join(", ")}` : "Declared servers: none",
    "Read-only inventory; no endpoint from this document was called.",
  ].join("\n").slice(0, 3800);
  return {
    title: `Public ${doc.kind === "graphql" ? "GraphQL" : "API"} schema exposes ${doc.endpoints.length} endpoint${doc.endpoints.length === 1 ? "" : "s"}`,
    severity: "LOW",
    category: "API_INVENTORY",
    description:
      "A public schema or sitemap is readable without authentication. It discloses the application surface and can shorten an attacker's discovery phase. Authentication may still be required on individual endpoints.",
    evidence,
    remediation:
      "Remove production schemas from public reach or restrict them to the intended audience. Confirm every disclosed endpoint enforces authentication and authorization.",
    references: ["https://owasp.org/www-project-api-security/"],
  };
}

async function readPath(origin: URL, path: string, ctx: NetContext): Promise<{ path: string; body: string; contentType: string } | null> {
  const target = await assertPublicUrl(new URL(path, origin).toString());
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    await pace(ctx);
    const res = await fetch(
      target.toString(),
      withNet(ctx, {
        redirect: "manual",
        signal: controller.signal,
        headers: {
          Accept: "application/json, application/xml, text/xml, */*;q=0.5",
          "User-Agent": "PARASIITE-Scanner/1.0 (+authorized metadata inventory)",
        },
      })
    );
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => null);
      return null;
    }
    const contentType = res.headers.get("content-type") ?? "";
    const body = (await res.text().catch(() => "")).slice(0, MAX_BODY);
    return { path, body, contentType };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** Probe the six metadata paths with at most four requests in flight. */
export async function probeApiInventory(origin: URL, ctx: NetContext): Promise<ApiInventoryResult> {
  const documents: ApiDocument[] = [];
  const evidenceLines: string[] = [];
  const findings: FindingInput[] = [];
  let cursor = 0;
  const worker = async () => {
    while (cursor < PATHS.length) {
      const path = PATHS[cursor++]!;
      const result = await readPath(origin, path, ctx);
      if (!result || !result.body.trim()) continue;

      if (path.startsWith("/graphql")) {
        try {
          const json = JSON.parse(result.body) as { data?: unknown };
          if (json?.data && typeof json.data === "object") {
            const fields = Object.keys(json.data as object).slice(0, 20);
            const doc: ApiDocument = { path, kind: "graphql", endpoints: fields, auth: [], servers: [] };
            documents.push(doc);
            evidenceLines.push(`GraphQL metadata answered: ${fields.join(", ") || "(data object)"}`);
          }
        } catch {
          /* not JSON */
        }
        continue;
      }

      if (path === "/sitemap.xml" || result.contentType.includes("xml")) {
        const urls = urlsFromSitemap(result.body);
        if (urls.length) {
          const doc: ApiDocument = { path, kind: "sitemap", endpoints: urls, auth: [], servers: [] };
          documents.push(doc);
          evidenceLines.push(`Sitemap exposes ${urls.length} URL(s); first: ${urls.slice(0, 5).join(", ")}`);
          findings.push({
            title: `Public sitemap exposes ${urls.length} URL${urls.length === 1 ? "" : "s"}`,
            severity: "INFO",
            category: "API_INVENTORY",
            description:
              "The sitemap is public. This is normal for many sites, but it discloses URLs that are not otherwise linked.",
            evidence: `Document: ${result.path}\nURLs: ${urls.slice(0, 50).join("\n")}\nNo listed URL was called.`.slice(0, 3800),
            remediation: "Confirm every listed path is intended to be public.",
            references: [],
          });
        }
        continue;
      }

      const parsed = parseOpenApi(result.body, result.path);
      if (!parsed) continue;
      const doc: ApiDocument = { path: result.path, kind: "openapi", ...parsed };
      documents.push(doc);
      evidenceLines.push(
        `OpenAPI ${result.path}: ${doc.endpoints.length} path(s), auth=${doc.auth.join(",") || "none"}`
      );
      const finding = inventoryFinding(doc);
      if (finding) findings.push(finding);
    }
  };
  await Promise.allSettled(Array.from({ length: Math.min(4, PATHS.length) }, worker));
  return { documents, evidenceLines, findings };
}
