/**
 * Explorer agent — read-only mapping of an ACTIVE DARKWEB login's session.
 *
 * Logs in with a credential already confirmed by the login checker, then
 * crawls same-host links (GET only, bounded pages/depth), lists data/form
 * pages, collects admin/API-looking endpoints, and asks the LLM to summarise
 * the observed exposure from evidence only. Never submits forms or changes data.
 */
import { z } from "zod";
import { prisma } from "../db";
import { callJsonModel } from "./llm";
import { addItems, createRun, finishRun } from "./store";
import { openAuthenticatedSession, type HttpResp } from "../loot/login-check";

export type ExplorePage = {
  url: string;
  finalUrl: string;
  status: number;
  title: string;
  kind: "DATA" | "FORM" | "PAGE" | "ERROR";
  tableRows: number;
  forms: number;
  indicators: string[];
  snippet: string;
};

export type ExplorerSummary = {
  text: string;
  sensitivity: "LOW" | "MEDIUM" | "HIGH";
  dataExposed: Array<{ category: string; evidence: string }>;
  recommendedActions: string[];
};

export type ExplorerResult = {
  runId: string | null;
  agent: "explorer";
  host: string;
  login: string;
  flow?: string;
  pages: ExplorePage[];
  endpoints: string[];
  summary: ExplorerSummary | null;
  tokensIn: number;
  tokensOut: number;
  message?: string;
};

const summarySchema = z.object({
  summary: z.string().max(1500),
  sensitivity: z.enum(["LOW", "MEDIUM", "HIGH"]),
  data_exposed: z
    .array(z.object({ category: z.string().max(80), evidence: z.string().max(320) }))
    .max(12)
    .optional()
    .default([]),
  recommended_actions: z.array(z.string().max(240)).max(8).optional().default([]),
});

const KEY_PATTERNS: Array<[string, RegExp]> = [
  ["patient", /\bpatients?\b|المرضى|مريض/i],
  ["consultation", /\bconsult|استشار/i],
  ["appointment", /\bappoint|موعد|مواعيد/i],
  ["invoice", /\binvoice|billing|payment|فاتور/i],
  ["order", /\borders?\b|طلبات|طلب/i],
  ["user", /\busers?\b|employee|staff|مستخدم|موظف/i],
  ["doctor", /\bdoctors?\b|طبيب|أطباء|دكتور/i],
  ["email", /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i],
  ["phone", /\+?\d[\d -]{8,}\d/],
  ["search", /type=["']?search|name=["']?search|بحث/i],
  ["export", /export|csv|xlsx?|pdf|download|تصدير/i],
];

const SKIP_LINK_RE = /(logout|signout|sign-out|sign_out|action=logout)/i;
const ASSET_RE = /\.(css|js|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp3|mp4|zip|rar)(\?|$)/i;

function normalizeUrl(raw: string): string {
  try {
    const u = new URL(raw);
    u.hash = "";
    return u.toString();
  } catch {
    return raw;
  }
}

function cleanText(html: string): string {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&#\d+;/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function pageTitle(html: string): string {
  const m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  return m ? cleanText(m[1] ?? "").slice(0, 120) : "";
}

function detectIndicators(text: string): string[] {
  const hay = text.slice(0, 250_000);
  return KEY_PATTERNS.filter(([, re]) => re.test(hay)).map(([key]) => key);
}

function extractLinks(html: string, baseUrl: string, host: string): string[] {
  const out: string[] = [];
  const re = /href\s*=\s*(?:"([^"]+)"|'([^']+)')/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html))) {
    const raw = (m[1] ?? m[2] ?? "").trim().replace(/&amp;/g, "&");
    if (!raw || raw.startsWith("#") || /^(javascript|mailto|tel|data):/i.test(raw)) continue;
    if (SKIP_LINK_RE.test(raw) || ASSET_RE.test(raw)) continue;
    try {
      const u = new URL(raw, baseUrl);
      const h = u.hostname.toLowerCase().replace(/^www\./, "");
      if (h !== host) continue;
      u.hash = "";
      out.push(u.toString());
    } catch {
      /* ignore malformed href */
    }
  }
  return [...new Set(out)];
}

function collectEndpoints(html: string, endpoints: Set<string>): void {
  const add = (raw: string) => {
    const clean = raw.trim();
    if (!clean.startsWith("/") || clean.length < 2) return;
    if (ASSET_RE.test(clean)) return;
    const canonical = clean.split("?")[0]!.replace(/\/\d+(?=\/|$)/g, "/{id}");
    endpoints.add(canonical.slice(0, 160));
  };
  const hrefRe = /href\s*=\s*(?:"([^"]+)"|'([^']+)')/gi;
  let m: RegExpExecArray | null;
  while ((m = hrefRe.exec(html))) {
    const raw = (m[1] ?? m[2] ?? "").trim();
    if (/^\/(?!\/)/.test(raw) && /(admin|api|patient|consult|appoint|portal|clinic|order|user|invoice|report)/i.test(raw)) add(raw);
  }
  const scriptRe = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
  while ((m = scriptRe.exec(html))) {
    const code = m[1] ?? "";
    const urlRe = /["'`](\/(?!\/)[A-Za-z0-9_\-./{}$:]+)["'`]/g;
    let u: RegExpExecArray | null;
    while ((u = urlRe.exec(code))) {
      const candidate = u[1] ?? "";
      if (/(admin|api|patient|consult|appoint|portal|clinic|order|user|invoice|report)/i.test(candidate)) add(candidate);
    }
  }
}

const EXPLORER_SYSTEM = `You are PARASIITE's explorer agent. You are given a read-only map of pages reached inside an authenticated web session (same host only, GET requests only). For each page: URL, HTTP status, title, kind (DATA = table of records, FORM, PAGE, ERROR = unreachable/4xx/5xx), table row count, form count, detected indicators, and a short text snippet.

From the supplied evidence ONLY, produce ONE JSON object:
{
  "summary": "2-4 sentences: what this login can access and what data appears exposed",
  "sensitivity": "LOW" | "MEDIUM" | "HIGH",
  "data_exposed": [{"category": "e.g. patient consultations", "evidence": "short quote/observation from a page"}],   // max 8, only what pages actually show
  "recommended_actions": ["concrete read-only next step", ...]                                                     // max 5
}
Do not invent data or CVEs. ERROR pages were unreachable — do not treat them as findings. Return only the JSON object.`;

export async function runExplorerAgent(
  userId: string,
  opts: { credentialId?: string; host?: string; maxPages?: number } = {}
): Promise<ExplorerResult> {
  const maxPages = Math.min(Math.max(Math.floor(opts.maxPages ?? 15), 1), 30);
  const cred = await prisma.lootCredential.findFirst({
    where: {
      userId,
      sourceKind: "DARKWEB",
      validationStatus: "ACTIVE",
      ...(opts.credentialId ? { id: opts.credentialId } : {}),
      ...(opts.host ? { OR: [{ provider: { contains: opts.host } }, { sourceUrl: { contains: opts.host } }] } : {}),
    },
    orderBy: { lastCheckedAt: "desc" },
    select: { id: true, login: true, provider: true, sourceUrl: true, secretCipher: true },
  });
  if (!cred) {
    return {
      runId: null,
      agent: "explorer",
      host: opts.host ?? "",
      login: "",
      pages: [],
      endpoints: [],
      summary: null,
      tokensIn: 0,
      tokensOut: 0,
      message: "No ACTIVE DARKWEB login found — run the login checker first.",
    };
  }
  const session = await openAuthenticatedSession({
    login: cred.login ?? "",
    secretCipher: cred.secretCipher,
    sourceUrl: cred.sourceUrl,
  });
  if (!session) {
    return {
      runId: null,
      agent: "explorer",
      host: cred.provider,
      login: cred.login ?? "",
      pages: [],
      endpoints: [],
      summary: null,
      tokensIn: 0,
      tokensOut: 0,
      message: "Could not re-establish the authenticated session (login or proxy failure).",
    };
  }
  const host = session.host;
  const runId = await createRun(userId, "explorer", `host=${host} credential=${cred.login ?? ""} maxPages=${maxPages}`);

  try {
    const pages: ExplorePage[] = [];
    const endpoints = new Set<string>();
    const visited = new Set<string>();
    const queue: Array<{ url: string; depth: number }> = [{ url: normalizeUrl(session.landingUrl), depth: 0 }];
    let usedLanding = false;

    while (queue.length > 0 && pages.length < maxPages) {
      const { url, depth } = queue.shift()!;
      if (visited.has(url)) continue;
      visited.add(url);

      let resp: HttpResp | null = null;
      if (!usedLanding && url === normalizeUrl(session.landingUrl)) {
        usedLanding = true;
        resp = { status: 200, location: null, body: session.landingBody, finalUrl: session.landingUrl, header: () => null };
      } else {
        try {
          resp = await session.request(url, { follow: 2, timeoutMs: 9000 });
        } catch {
          resp = null;
        }
      }

      if (!resp || resp.status >= 400) {
        const errorPage: ExplorePage = {
          url,
          finalUrl: resp?.finalUrl ?? url,
          status: resp?.status ?? 0,
          title: "",
          kind: "ERROR",
          tableRows: 0,
          forms: 0,
          indicators: [],
          snippet: "",
        };
        pages.push(errorPage);
        continue;
      }

      const body = resp.body;
      const title = pageTitle(body);
      const text = cleanText(body);
      const tableRows = (body.match(/<tr[\s>]/gi) ?? []).length;
      const forms = (body.match(/<form\b/gi) ?? []).length;
      const indicators = detectIndicators(`${text.slice(0, 60_000)} ${body.slice(0, 80_000)}`);
      const dataish = indicators.some((k) => ["patient", "consultation", "appointment", "invoice", "order", "user", "doctor"].includes(k));
      const kind: ExplorePage["kind"] = tableRows >= 3 && dataish ? "DATA" : forms > 0 ? "FORM" : "PAGE";
      pages.push({
        url,
        finalUrl: resp.finalUrl,
        status: resp.status,
        title,
        kind,
        tableRows,
        forms,
        indicators,
        snippet: text.slice(0, 300),
      });
      collectEndpoints(body, endpoints);

      if (depth < 2) {
        for (const next of extractLinks(body, resp.finalUrl, host)) {
          if (!visited.has(next) && queue.length < 400) queue.push({ url: next, depth: depth + 1 });
        }
      }
    }

    // Keep only reachable pages for the LLM summary; store everything as items.
    await addItems(
      runId,
      userId,
      "EXPLORER",
      pages.map((p) => ({
        refId: p.url,
        label: p.title || p.finalUrl.slice(0, 180),
        verdict: p.kind,
        confidence: p.kind === "DATA" ? 80 : p.kind === "FORM" ? 55 : p.kind === "PAGE" ? 40 : 15,
        reason: `${p.status} · rows=${p.tableRows} forms=${p.forms} · ${p.indicators.slice(0, 6).join(",") || "no markers"} · ${p.snippet.slice(0, 140)}`,
        action: p.kind === "DATA" ? "Review page (read-only) for record listings/exports" : p.kind === "FORM" ? "Inspect form fields read-only" : "",
      }))
    );

    const reachable = pages.filter((p) => p.kind !== "ERROR").slice(0, 25);
    let summary: ExplorerSummary | null = null;
    let tokensIn = 0;
    let tokensOut = 0;
    if (reachable.length > 0) {
      const payload = reachable.map((p) => ({
        url: p.url,
        status: p.status,
        title: p.title,
        kind: p.kind,
        tableRows: p.tableRows,
        forms: p.forms,
        indicators: p.indicators,
        snippet: p.snippet.slice(0, 220),
      }));
      const endpointList = [...endpoints].slice(0, 50);
      try {
        const llm = await callJsonModel({
          system: EXPLORER_SYSTEM,
          user: `Host: ${host}\nPages (${payload.length}, JSON array):\n${JSON.stringify(payload)}\n\nDistinct endpoint-like paths seen: ${JSON.stringify(endpointList)}\n\nReturn the JSON summary object.`,
          maxTokens: 1800,
          parse: (raw) => summarySchema.parse(raw),
        });
        tokensIn = llm.inputTokens;
        tokensOut = llm.outputTokens;
        summary = {
          text: llm.data.summary.slice(0, 1200),
          sensitivity: llm.data.sensitivity,
          dataExposed: llm.data.data_exposed.map((d) => ({ category: d.category, evidence: d.evidence })),
          recommendedActions: llm.data.recommended_actions,
        };
        await addItems(runId, userId, "EXPLORER", [
          {
            refId: "summary",
            label: `Explorer summary (${host})`,
            verdict: summary.sensitivity,
            confidence: 80,
            reason: summary.text.slice(0, 500),
            action: summary.recommendedActions.slice(0, 4).join(" | ").slice(0, 200),
          },
        ]);
      } catch (error) {
        summary = null;
        await addItems(runId, userId, "EXPLORER", [
          {
            refId: "summary",
            label: `Explorer summary failed (${host})`,
            verdict: "ERROR",
            confidence: 10,
            reason: error instanceof Error ? error.message.slice(0, 300) : "LLM summary failed",
            action: "",
          },
        ]);
      }
    }

    const endpointArr = [...endpoints].slice(0, 80);
    await finishRun(runId, {
      status: "DONE",
      outputJson: JSON.stringify({ host, login: cred.login, flow: session.flow, pages: pages.length, endpoints: endpointArr, summary }).slice(0, 60_000),
      tokensIn,
      tokensOut,
      itemsCount: pages.length + (summary ? 1 : 0),
    });

    return {
      runId,
      agent: "explorer",
      host,
      login: cred.login ?? "",
      flow: session.flow,
      pages,
      endpoints: endpointArr,
      summary,
      tokensIn,
      tokensOut,
    };
  } catch (error) {
    await finishRun(runId, { status: "ERROR", error: error instanceof Error ? error.message : "explorer agent failed" });
    throw error;
  } finally {
    await session.close();
  }
}
