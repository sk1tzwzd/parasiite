/**
 * Admin panel / console fingerprint probes (bounded, read-only GETs).
 *
 * Detects Jenkins, Grafana, RabbitMQ management, Tomcat Manager, Apache Solr,
 * Hadoop YARN ResourceManager, etcd, Consul and a MinIO health endpoint. Each
 * finding includes the exact base URL for the PANEL_ADMIN connector. Detection
 * is a candidate only — access is proven by the approved connector.
 */

import type { FindingInput, Severity } from "../types";
import { assertPublicUrl } from "./ssrf";
import { pace, withNet, type NetContext } from "./net-options";

const TIMEOUT_MS = 8_000;
const MAX_BODY = 80_000;

export type AdminPanelsResult = { evidenceLines: string[]; findings: FindingInput[] };

type ProbeResponse = { status: number; body: string; headers: Headers };

const LABELS: Record<string, string> = {
  JENKINS: "Jenkins",
  GRAFANA: "Grafana",
  RABBITMQ: "RabbitMQ management",
  TOMCAT: "Tomcat Manager",
  SOLR: "Apache Solr admin",
  YARN: "Hadoop YARN ResourceManager",
  ETCD: "etcd",
  CONSUL: "Consul",
  MINIO: "MinIO",
};

const OPEN_PANELS = new Set(["SOLR", "YARN", "ETCD", "CONSUL"]);

async function get(url: string, ctx: NetContext): Promise<ProbeResponse | null> {
  const safe = await assertPublicUrl(url).catch(() => null);
  if (!safe) return null;
  await pace(ctx);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(safe.toString(), withNet(ctx, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: { "User-Agent": "PARASIITE-Scanner/1.0 (+authorized scan)", Accept: "application/json, text/html;q=0.8, */*;q=0.5" },
    }));
    const body = (await res.text().catch(() => "")).slice(0, MAX_BODY);
    return { status: res.status, body, headers: res.headers };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function safeJson(text: string): Record<string, unknown> | null {
  try {
    const value = JSON.parse(text) as unknown;
    return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export async function probeAdminPanels(origin: URL, ctx: NetContext): Promise<AdminPanelsResult> {
  const o = origin.origin;
  const hits: Array<{ panel: string; baseUrl: string; detail: string }> = [];
  const add = (panel: string, baseUrl: string, detail: string) => {
    if (hits.some((hit) => hit.panel === panel && hit.baseUrl === baseUrl)) return;
    hits.push({ panel, baseUrl, detail });
  };

  // Jenkins: /api/json (root or /jenkins) with a Jenkins marker or X-Jenkins header.
  for (const base of [`${o}/jenkins`, o]) {
    const res = await get(`${base}/api/json?tree=id,mode`, ctx);
    if (!res) continue;
    const json = safeJson(res.body);
    const xJenkins = res.headers.get("x-jenkins");
    if (res.status === 200 && json && (typeof json.mode === "string" || xJenkins)) {
      add("JENKINS", base, `Jenkins API answered${xJenkins ? ` (X-Jenkins ${xJenkins.slice(0, 24)})` : ""}.`);
      break;
    }
    if (res.status === 401 && xJenkins) {
      add("JENKINS", base, `Jenkins API requires authentication (X-Jenkins ${xJenkins.slice(0, 24)}).`);
      break;
    }
  }

  // Grafana: /api/health (root or /grafana) returns JSON with version/database.
  for (const base of [`${o}/grafana`, o]) {
    const res = await get(`${base}/api/health`, ctx);
    const json = safeJson(res?.body ?? "");
    if (res?.status === 200 && json && typeof json.version === "string" && ("database" in json || "commit" in json)) {
      add("GRAFANA", base, `Grafana health endpoint answered (version ${json.version.slice(0, 24)}).`);
      break;
    }
  }

  // RabbitMQ management API: overview JSON, or 401 with a RabbitMQ Basic realm.
  {
    const res = await get(`${o}/api/overview`, ctx);
    const json = safeJson(res?.body ?? "");
    if (res?.status === 200 && json && ("rabbitmq_version" in json || "management_version" in json)) {
      add("RABBITMQ", o, `RabbitMQ management API answered without auth (${String(json.rabbitmq_version ?? json.management_version ?? "")}).`);
    } else if (res?.status === 401 && /rabbitmq/i.test(res.headers.get("www-authenticate") ?? "")) {
      add("RABBITMQ", o, "RabbitMQ management API requires HTTP Basic authentication.");
    }
  }

  // Apache Solr admin system info.
  {
    const res = await get(`${o}/solr/admin/info/system?wt=json`, ctx);
    const json = safeJson(res?.body ?? "");
    if (res?.status === 200 && json && (json.lucene || typeof json.solr_home === "string")) {
      add("SOLR", o, "Solr admin system info is readable without authentication.");
    }
  }

  // Hadoop YARN ResourceManager cluster info.
  {
    const res = await get(`${o}/ws/v1/cluster/info`, ctx);
    const json = safeJson(res?.body ?? "");
    if (res?.status === 200 && json && json.clusterInfo) {
      add("YARN", o, "Hadoop YARN ResourceManager cluster info is readable without authentication.");
    }
  }

  // etcd version endpoint.
  {
    const res = await get(`${o}/version`, ctx);
    const json = safeJson(res?.body ?? "");
    if (res?.status === 200 && json && typeof json.etcdserver === "string" && typeof json.etcdcluster === "string") {
      add("ETCD", o, `etcd /version answered without authentication (${json.etcdserver.slice(0, 24)}).`);
    }
  }

  // Consul status/leader.
  {
    const res = await get(`${o}/v1/status/leader`, ctx);
    try {
      const leader = JSON.parse(res?.body ?? "") as unknown;
      if (res?.status === 200 && typeof leader === "string" && leader.length >= 3) {
        add("CONSUL", o, `Consul status/leader answered without authentication (leader ${leader.slice(0, 60)}).`);
      }
    } catch {
      /* not consul */
    }
  }

  // MinIO health endpoint (liveness only; scanner note, no PANEL_ADMIN adapter).
  // Real MinIO answers 200 with an EMPTY body; a redirect-followed SPA/CF 404
  // page also returns 200, so require the empty-body or minio-marker signature.
  {
    const res = await get(`${o}/minio/health/live`, ctx);
    const body = (res?.body ?? "").trim();
    if (res?.status === 200 && (body.length === 0 || /minio/i.test(body))) {
      add("MINIO", o, "MinIO health endpoint answered (MinIO object storage likely present).");
    }
  }

  // Tomcat Manager interface.
  {
    const res = await get(`${o}/manager/html`, ctx);
    const www = res?.headers.get("www-authenticate") ?? "";
    if (res && ((res.status === 401 && /tomcat/i.test(www)) || (res.status === 200 && /Tomcat Web Application Manager/i.test(res.body)))) {
      add("TOMCAT", o, "Tomcat Manager interface present (HTTP Basic realm).");
    }
  }

  const findings: FindingInput[] = hits.map((hit) => {
    const label = LABELS[hit.panel] ?? hit.panel;
    const open = OPEN_PANELS.has(hit.panel);
    const severity: Severity = open ? "MEDIUM" : "LOW";
    return {
      title: `${label} admin interface exposed (${hit.panel})`,
      severity,
      category: "Admin Panel",
      description:
        `${hit.detail} An exposed ${label} interface is a high-value target for default or reused credentials and known panel vulnerabilities. ` +
        (open
          ? "The status endpoint answered without authentication; the PANEL_ADMIN connector can prove service access with a read-only proof."
          : "Detection is an unauthenticated signature check only; the PANEL_ADMIN connector can prove authenticated access with one supplied credential."),
      evidence: `URL: ${hit.baseUrl}\nPanel: ${hit.panel}\n${hit.detail}\nBounded read-only GET probe; no credential was attempted by the scanner.`,
      remediation: open
        ? `Restrict ${label} to trusted networks or enable authentication/authorization, and keep it patched.`
        : `Restrict ${label} to trusted networks, enforce strong unique credentials and MFA where supported, and keep it patched.`,
      references: [],
    };
  });

  const evidenceLines = hits.length
    ? hits.map((hit) => `${hit.panel} at ${hit.baseUrl} — ${hit.detail}`)
    : ["No Jenkins/Grafana/RabbitMQ/Tomcat/Solr/YARN/etcd/Consul/MinIO panel signature detected on this origin."];

  return { evidenceLines, findings };
}
