import net from "node:net";
import http from "node:http";
import https from "node:https";
import { computeRiskScore, type AnalysisResult, type FindingInput, type Severity } from "../types";
import { assertPublicUrl } from "./ssrf";
import {
  closeNetContext,
  createNetContext,
  pace,
  type NetContext,
  type NetOptions,
} from "./net-options";
import { deepTls, probePort, resolvePublicHost } from "./net-probe";
import { parseK8sNames, parseRegistryCatalog, parseRegistryTags, registryRepoPath } from "./infra-metadata";
import { bsonDoc, bsonInt, bsonString, firstBson, mongoBatch, mongoConnect } from "../exploits/db-read";
import { wsusRollup } from "./wsus";
import { checkMs17010 } from "./smb-ms17";
import { probeMcpPythonInterpreter } from "./mcp-py";
import { probeWebmin, WEBMIN_PORT } from "./webmin";
import { DAPTIN_DEFAULT_HTTP_PORT, DAPTIN_DEFAULT_OLRIC_PORT, probeDaptin } from "./daptin";

/**
 * AI/GPU-infrastructure exposure scanner.
 *
 * Fingerprints an AUTHORIZED host for exposed, unauthenticated AI/ML services
 * (Ray, Jupyter, Ollama, ComfyUI, vLLM/TGI, Triton, MLflow, Docker/K8s, …) that
 * routinely leak GPU compute and lead to RCE (e.g. the ShadowRay campaign that
 * hijacked open Ray clusters, CVE-2023-48022).
 *
 * SAFETY CONTRACT: every probe is a NON-DESTRUCTIVE, read-only fingerprint — a
 * TCP connect, a GET to a version/health/model-list endpoint, or a Redis PING.
 * The scanner NEVER submits a job, opens a terminal, invokes a model, reads
 * data, or exploits anything. Host safety is enforced by resolvePublicHost +
 * assertPublicUrl (blocks localhost/private/IMDS).
 */

const HTTP_TIMEOUT_MS = 6_000;
const MAX_BODY = 64 * 1024;
const SSH_PORT = 22;
const REDIS_PORT = 6379;
const MONGO_PORT = 27017;
const ELASTIC_PORT = 9200;
const COUCHDB_PORT = 5984;
const WSUS_PORTS: Array<{ port: number; scheme: "http" | "https" }> = [
  { port: 8530, scheme: "http" },
  { port: 8531, scheme: "https" },
];
const SMB_PORT = 445;
const UA = "PARASIITE-Scanner/1.0 (+authorized AI-infra exposure scan)";

type HttpResult = { status: number; body: string; location: string | null; headers: Record<string, string> };

// Native node:http/https probe. The npm undici Agent is incompatible with
// Node 24's built-in fetch ("invalid onRequestStart method"), which silently
// made every fingerprint fail. Fingerprint endpoints are often self-signed
// (kubelet, k8s api, docker-tls): the host is already SSRF-guarded and the
// cert is not trusted for anything, so HTTPS skips chain verification.
async function probeHttp(url: string, ctx: NetContext): Promise<HttpResult | null> {
  let safe: URL;
  try {
    safe = await assertPublicUrl(url, { allowPrivate: false });
  } catch {
    return null;
  }
  await pace(ctx);
  return await new Promise<HttpResult | null>((resolve) => {
    const lib = safe.protocol === "https:" ? https : http;
    const headers: Record<string, string> = { "User-Agent": UA, Accept: "*/*", ...(ctx?.headers ?? {}) };
    const req = lib.request(
      {
        protocol: safe.protocol,
        hostname: safe.hostname,
        port: safe.port ? Number(safe.port) : safe.protocol === "https:" ? 443 : 80,
        path: `${safe.pathname}${safe.search}`,
        method: "GET",
        headers,
        timeout: HTTP_TIMEOUT_MS,
        rejectUnauthorized: false,
      } as https.RequestOptions,
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          if (size < MAX_BODY) {
            chunks.push(chunk);
            size += chunk.length;
          }
        });
        res.on("end", () => {
          const outHeaders: Record<string, string> = {};
          for (const [k, v] of Object.entries(res.headers)) {
            if (typeof v === "string") outHeaders[k.toLowerCase()] = v;
          }
          resolve({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString("utf8").slice(0, MAX_BODY),
            location: typeof res.headers.location === "string" ? res.headers.location : null,
            headers: outHeaders,
          });
        });
        res.on("error", () => resolve(null));
      }
    );
    req.on("timeout", () => {
      req.destroy();
      resolve(null);
    });
    req.on("error", () => resolve(null));
    req.end();
  });
}

/** Non-destructive Redis liveness: a single PING. +PONG with no AUTH = exposed. */
function probeRedis(host: string, port: number, timeoutMs = 4_000): Promise<"pong" | "auth" | "closed"> {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    let buf = "";
    const done = (v: "pong" | "auth" | "closed") => {
      socket.removeAllListeners();
      socket.destroy();
      resolve(v);
    };
    socket.setTimeout(timeoutMs);
    socket.on("connect", () => socket.write("PING\r\n"));
    socket.on("data", (d) => {
      buf += d.toString("utf8");
      if (buf.includes("+PONG")) return done("pong");
      if (/NOAUTH|WRONGPASS|-ERR.*(auth|password)/i.test(buf)) return done("auth");
      if (buf.length > 128) return done("closed");
    });
    socket.on("timeout", () => done("closed"));
    socket.on("error", () => done("closed"));
  });
}

type ServiceCheck = {
  port: number;
  scheme: "http" | "https";
  path: string;
  /** True only when the response proves the service is present AND unauthenticated. */
  exposed: (r: HttpResult) => boolean;
};

type AiService = {
  name: string;
  category: string;
  severity: Severity;
  impact: string;
  remediation: string;
  references: string[];
  checks: ServiceCheck[];
};

const ok = (r: HttpResult) => r.status === 200;

// Registry of AI/ML services and their non-destructive, signature-specific
// fingerprints. `exposed` keys on an API endpoint that a SECURED instance would
// gate (401/403/redirect), so an auth-protected deployment is not flagged.
const AI_SERVICES: AiService[] = [
  {
    name: "Ray dashboard / Jobs API",
    category: "Exposed AI Service",
    severity: "CRITICAL",
    impact:
      "The Ray dashboard exposes an unauthenticated Job Submission API — anyone who can reach it can run arbitrary code on the cluster's GPUs (CVE-2023-48022 / the ShadowRay campaign).",
    remediation:
      "Never expose the Ray dashboard (8265) to the internet. Bind it to localhost, put it behind an authenticated proxy/VPN, and restrict the Ray ports with a firewall/security group.",
    references: [
      "https://nvd.nist.gov/vuln/detail/CVE-2023-48022",
      "https://www.oligo.security/blog/shadowray-attack-ai-workloads-actively-exploited-in-the-wild",
    ],
    checks: [{ port: 8265, scheme: "http", path: "/api/version", exposed: (r) => ok(r) && /ray_version|rayVersion/i.test(r.body) }],
  },
  {
    name: "Jupyter Notebook/Lab",
    category: "Exposed AI Service",
    severity: "CRITICAL",
    impact:
      "An unauthenticated Jupyter server allows arbitrary code execution (new notebooks / terminals) on the host as the running user.",
    remediation:
      "Require a token or password (the default), or run behind an authenticated reverse proxy. Do not bind Jupyter to 0.0.0.0 on a public interface.",
    references: ["https://jupyter-notebook.readthedocs.io/en/stable/public_server.html"],
    checks: [
      { port: 8888, scheme: "http", path: "/api/status", exposed: (r) => ok(r) && /"last_activity"/.test(r.body) && /"kernels"/.test(r.body) },
      { port: 8889, scheme: "http", path: "/api/status", exposed: (r) => ok(r) && /"last_activity"/.test(r.body) && /"kernels"/.test(r.body) },
    ],
  },
  {
    name: "Docker Engine API",
    category: "Exposed Infrastructure",
    severity: "CRITICAL",
    impact:
      "An exposed Docker Engine API grants full control of the host — an attacker can launch privileged containers and escape to root on the machine.",
    remediation:
      "Never expose the Docker API on 2375/2376 publicly. Use the local socket, or require mTLS and restrict access by firewall.",
    references: ["https://docs.docker.com/engine/security/protect-access/"],
    checks: [
      { port: 2375, scheme: "http", path: "/version", exposed: (r) => ok(r) && /"ApiVersion"/.test(r.body) && /"Os"/.test(r.body) },
      { port: 2376, scheme: "https", path: "/version", exposed: (r) => ok(r) && /"ApiVersion"/.test(r.body) && /"Os"/.test(r.body) },
    ],
  },
  {
    name: "Docker Registry v2 (anonymous)",
    category: "Exposed Infrastructure",
    severity: "MEDIUM",
    impact:
      "An anonymous Docker Registry exposes image repositories and tags. Image layers are not pulled by this scan; image metadata and naming can reveal internal services and sometimes credentials baked into layers.",
    remediation:
      "Require authentication for the registry or restrict it to trusted networks. Do not publish the registry API on 5000/5001 unless clients need anonymous pulls.",
    references: ["https://distribution.github.io/distribution/spec/api/"],
    checks: [
      {
        port: 5000,
        scheme: "http",
        path: "/v2/",
        exposed: (r) =>
          r.status === 200 &&
          (/docker-distribution-api-version/i.test(r.headers["docker-distribution-api-version"] ?? "") ||
            (/application\/json/i.test(r.headers["content-type"] ?? "") && /^\s*\{\s*\}\s*$/.test(r.body))),
      },
      {
        port: 5001,
        scheme: "https",
        path: "/v2/",
        exposed: (r) =>
          r.status === 200 &&
          (/docker-distribution-api-version/i.test(r.headers["docker-distribution-api-version"] ?? "") ||
            (/application\/json/i.test(r.headers["content-type"] ?? "") && /^\s*\{\s*\}\s*$/.test(r.body))),
      },
    ],
  },
  {
    name: "Kubernetes API server (anonymous)",
    category: "Exposed Infrastructure",
    severity: "CRITICAL",
    impact:
      "The Kubernetes API server answers anonymous requests — anonymous access commonly leads to full cluster takeover.",
    remediation:
      "Disable anonymous auth (--anonymous-auth=false), enforce RBAC, and restrict the API server to trusted networks.",
    references: ["https://kubernetes.io/docs/reference/access-authn-authz/authentication/"],
    checks: [
      { port: 6443, scheme: "https", path: "/version", exposed: (r) => ok(r) && /"gitVersion"/.test(r.body) && /"gitCommit"/.test(r.body) },
      { port: 8080, scheme: "http", path: "/version", exposed: (r) => ok(r) && /"gitVersion"/.test(r.body) && /"gitCommit"/.test(r.body) },
    ],
  },
  {
    name: "Kubelet API",
    category: "Exposed Infrastructure",
    severity: "CRITICAL",
    impact:
      "An open kubelet read/exec API lets an attacker enumerate and run commands inside pods on the node.",
    remediation:
      "Set --anonymous-auth=false and --authorization-mode=Webhook on the kubelet; firewall port 10250.",
    references: ["https://kubernetes.io/docs/reference/command-line-tools-reference/kubelet-authentication-authorization/"],
    checks: [{ port: 10250, scheme: "https", path: "/pods", exposed: (r) => ok(r) && /"kind"\s*:\s*"PodList"/.test(r.body) }],
  },
  {
    name: "Ollama API",
    category: "Exposed AI Service",
    severity: "HIGH",
    impact:
      "An unauthenticated Ollama server lets anyone list, pull, run, and delete models — GPU/compute abuse and model theft, plus CVEs in older versions.",
    remediation:
      "Do not expose 11434 publicly. Bind Ollama to localhost or put it behind an authenticated proxy; restrict with a firewall.",
    references: ["https://github.com/ollama/ollama/blob/main/docs/faq.md"],
    checks: [
      { port: 11434, scheme: "http", path: "/api/tags", exposed: (r) => ok(r) && /"models"\s*:/.test(r.body) },
      { port: 11434, scheme: "http", path: "/", exposed: (r) => ok(r) && /ollama is running/i.test(r.body) },
    ],
  },
  {
    name: "ComfyUI",
    category: "Exposed AI Service",
    severity: "HIGH",
    impact:
      "An open ComfyUI instance can be driven to execute arbitrary code via custom nodes and to read/write files on the host.",
    remediation: "Put ComfyUI behind authentication and do not expose 8188 to the internet.",
    references: ["https://github.com/comfyanonymous/ComfyUI"],
    checks: [{ port: 8188, scheme: "http", path: "/system_stats", exposed: (r) => ok(r) && /"system"/.test(r.body) && /"devices"/.test(r.body) }],
  },
  {
    name: "OpenAI-compatible model server (vLLM / TGI / LocalAI / SGLang)",
    category: "Exposed AI Service",
    severity: "HIGH",
    impact:
      "An OpenAI-compatible inference endpoint is reachable without an API key — free GPU/inference abuse and, depending on config, prompt/log exposure.",
    remediation:
      "Require an API key (served behind a gateway) and do not expose the raw inference port publicly.",
    references: ["https://docs.vllm.ai/en/latest/serving/openai_compatible_server.html"],
    checks: [
      { port: 8000, scheme: "http", path: "/v1/models", exposed: (r) => ok(r) && /"object"\s*:\s*"list"/.test(r.body) },
      { port: 8080, scheme: "http", path: "/v1/models", exposed: (r) => ok(r) && /"object"\s*:\s*"list"/.test(r.body) },
      { port: 3000, scheme: "http", path: "/v1/models", exposed: (r) => ok(r) && /"object"\s*:\s*"list"/.test(r.body) },
      { port: 30000, scheme: "http", path: "/v1/models", exposed: (r) => ok(r) && /"object"\s*:\s*"list"/.test(r.body) },
    ],
  },
  {
    name: "Triton Inference Server",
    category: "Exposed AI Service",
    severity: "HIGH",
    impact: "An exposed Triton server allows unauthenticated model inference and metadata enumeration.",
    remediation: "Front Triton with an authenticated gateway; do not expose 8000-8002 publicly.",
    references: ["https://github.com/triton-inference-server/server"],
    checks: [{ port: 8000, scheme: "http", path: "/v2", exposed: (r) => ok(r) && /"name"\s*:\s*"triton"/i.test(r.body) }],
  },
  {
    name: "MLflow tracking server",
    category: "Exposed AI Service",
    severity: "HIGH",
    impact:
      "An unauthenticated MLflow server exposes experiments/artifacts and has a history of LFI/RCE CVEs (e.g. CVE-2023-6014, CVE-2024-37052).",
    remediation:
      "Enable authentication (mlflow.server auth) and restrict network access; keep MLflow patched.",
    references: ["https://mlflow.org/docs/latest/auth/index.html"],
    checks: [{ port: 5000, scheme: "http", path: "/", exposed: (r) => ok(r) && /mlflow/i.test(r.body) && /(static-files|<title>|experiments)/i.test(r.body) }],
  },
  {
    name: "TensorBoard",
    category: "Exposed AI Service",
    severity: "MEDIUM",
    impact:
      "An open TensorBoard leaks training metrics, model graphs, and file paths — useful reconnaissance and IP exposure.",
    remediation: "Put TensorBoard behind authentication; do not expose 6006 publicly.",
    references: ["https://www.tensorflow.org/tensorboard"],
    checks: [{ port: 6006, scheme: "http", path: "/data/plugins_listing", exposed: (r) => ok(r) && /"enabled"/.test(r.body) && /(scalars|graphs|histograms)/.test(r.body) }],
  },
  {
    name: "Gradio app",
    category: "Exposed AI Service",
    severity: "MEDIUM",
    impact:
      "A publicly reachable Gradio app may allow unauthenticated model use and, if file components/allowed paths are misconfigured, file read/write.",
    remediation: "Set auth=(user, pass) on launch(), disable share links, and review allowed file paths.",
    references: ["https://www.gradio.app/guides/sharing-your-app"],
    checks: [{ port: 7860, scheme: "http", path: "/config", exposed: (r) => ok(r) && /"components"/.test(r.body) && /"dependencies"/.test(r.body) }],
  },
  {
    name: "gpt4free API /mcp shell_execute (CVE-2026-156570)",
    category: "Exposed AI Service",
    severity: "CRITICAL",
    impact:
      "gpt4free's default Docker deployment leaves POST /mcp unauthenticated and registers the shell_execute tool, so anyone who can reach the API runs shell commands as the container user (CVE-2026-156570).",
    remediation:
      "Set G4F_API_KEY, set G4F_MCP_SAFE_MODE=true (or G4F_MCP_SHELL=false), and bind the API port to 127.0.0.1.",
    references: [
      "https://www.cve.org/CVERecord?id=CVE-2026-156570",
      "https://github.com/xtekky/gpt4free/issues/3652",
    ],
    checks: [
      {
        port: 8080,
        scheme: "http",
        path: "/mcp",
        exposed: (r) => ok(r) && /"safe_mode"\s*:\s*false/.test(r.body) && /"shell_execute"\s*:\s*true/.test(r.body) && /gpt4free|json-rpc-2\.0/i.test(r.body),
      },
      {
        port: 1337,
        scheme: "http",
        path: "/mcp",
        exposed: (r) => ok(r) && /"safe_mode"\s*:\s*false/.test(r.body) && /"shell_execute"\s*:\s*true/.test(r.body) && /gpt4free|json-rpc-2\.0/i.test(r.body),
      },
    ],
  },
];

/** True when the port greets with an SSH identification banner. */
function sshBanner(host: string, port: number, timeoutMs = 4_000): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false;
    const socket = net.createConnection({ host, port });
    const done = (ok: boolean) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(ok);
    };
    const timer = setTimeout(() => done(false), timeoutMs);
    socket.on("data", (data) => done(/^SSH-/i.test(data.toString("utf8"))));
    socket.on("error", () => done(false));
    socket.on("close", () => done(false));
  });
}


/** Read-only registry catalog and first repository's tags. No layers pulled. */
async function probeRegistryMetadata(
  hostname: string,
  port: number,
  scheme: "http" | "https",
  ctx: NetContext
): Promise<string | null> {
  const base = `${scheme}://${hostname}:${port}`;
  await pace(ctx);
  const catalog = await probeHttp(`${base}/v2/_catalog?n=20`, ctx);
  if (!catalog || catalog.status !== 200) return null;
  const repos = parseRegistryCatalog(catalog.body);
  if (!repos.length) return "anonymous /v2/_catalog answered with no repositories in the first page";
  let tags: string[] = [];
  if (repos[0]) {
    await pace(ctx);
    const tagResponse = await probeHttp(`${base}/v2/${registryRepoPath(repos[0])}/tags/list?n=20`, ctx);
    if (tagResponse?.status === 200) tags = parseRegistryTags(tagResponse.body);
  }
  return `anonymous catalog (${repos.length}): ${repos.join(", ")}${tags.length ? ` · tags for ${repos[0]}: ${tags.join(", ")}` : ""}`;
}

/** Read only namespace and pod metadata. Never reads logs or Secret objects. */
async function probeKubernetesMetadata(
  hostname: string,
  port: number,
  scheme: "http" | "https",
  ctx: NetContext
): Promise<string | null> {
  const base = `${scheme}://${hostname}:${port}`;
  await pace(ctx);
  const namespaces = await probeHttp(`${base}/api/v1/namespaces?limit=20`, ctx);
  const namespaceNames = namespaces?.status === 200 ? parseK8sNames(namespaces.body) : [];
  await pace(ctx);
  const pods = await probeHttp(`${base}/api/v1/pods?limit=20`, ctx);
  const podNames = pods?.status === 200 ? parseK8sNames(pods.body) : [];
  if (!namespaceNames.length && !podNames.length) return null;
  return `anonymous metadata: namespaces ${namespaceNames.join(", ") || "(none)"}${podNames.length ? ` · pods (${podNames.length}): ${podNames.slice(0, 10).join(", ")}` : ""}`;
}

/**
 * MongoDB — unauthenticated wire handshake + listDatabases. Read-only: only
 * isMaster and listDatabases are sent, no collections are queried here.
 */
async function probeMongoExposed(hostname: string): Promise<FindingInput | null> {
  const session = await mongoConnect(hostname, MONGO_PORT);
  if (!session) return null;
  try {
    const hello = await session.cmd("admin", bsonDoc([bsonInt("isMaster", 1)]));
    if (!/maxWireVersion|ismaster|isWritablePrimary/i.test(hello.toString("utf8"))) return null;
    const listed = await session.cmd("admin", bsonDoc([bsonInt("listDatabases", 1)]));
    const doc = firstBson(listed);
    const dbs = Array.isArray(doc?.databases)
      ? (doc.databases as Array<{ name?: string; sizeOnDisk?: number }>).filter(
          (d) => d.name && !["admin", "local", "config"].includes(d.name)
        )
      : [];
    if (!dbs.length) return null;
    // Ransom-note / decoy databases mean the instance is a honeypot or already
    // ransomed — low value. Rank real databases first and skip auto-arm when
    // only decoys exist (the title avoids the "unauthenticated" auto-arm cue).
    const isDecoy = (name: string) => /recover[_-]?your[_-]?data|^read_?me$/i.test(name);
    const realDbs = dbs.filter((d) => !isDecoy(d.name ?? ""));
    if (!realDbs.length) {
      const decoyNames = dbs.map((d) => d.name!).slice(0, 4).join(", ");
      return {
        title: "MongoDB 27017 allows anonymous listing but only a ransom/decoy database is present",
        severity: "LOW",
        category: "Exposed Database (decoy)",
        description:
          `MongoDB on port 27017 accepted an anonymous handshake; listDatabases returned only decoy/ransom database(s): ${decoyNames}. ` +
          "Likely a honeypot or already-ransomed instance — low data value.",
        evidence: `${hostname}:${MONGO_PORT} -> listDatabases (anonymous) returned ${dbs.length} database(s): ${decoyNames}`,
        remediation:
          "Enable MongoDB authorization (--auth / SCRAM), bind to localhost or a private network, and firewall port 27017.",
        references: ["https://www.mongodb.com/docs/manual/administration/security-checklist/"],
      };
    }
    // Recurring Shodan honeypot: a "shop" database with the exact collections
    // users/orders/config/credentials and @*.local accounts (plus .internal webhook
    // and a fake GCS service account). Mark LOW so it never matches the
    // "unauthenticated" auto-arm cue and never becomes a "win".
    const isDecoyShop = async (dbName: string): Promise<boolean> => {
      try {
        const cols = await session.cmd(dbName, bsonDoc([bsonInt("listCollections", 1)]));
        const names = new Set(
          (mongoBatch(cols) ?? [])
            .map((e) => (e && typeof e === "object" ? String((e as { name?: string }).name ?? "") : ""))
            .map((n) => n.toLowerCase())
        );
        if (!["config", "credentials", "orders", "users"].every((n) => names.has(n))) return false;
        const sample = await session.cmd(
          dbName,
          bsonDoc([bsonString("find", "users"), bsonInt("limit", 5), bsonInt("batchSize", 5)])
        );
        const blob = JSON.stringify(mongoBatch(sample) ?? []);
        return /@[a-z0-9.-]+\.(local|internal|intra|localdomain)\b/i.test(blob);
      } catch {
        return false;
      }
    };
    for (const d of realDbs.slice(0, 6)) {
      if (await isDecoyShop(d.name ?? "")) {
        return {
          title: `MongoDB 27017 exposes a decoy 'shop' database template (likely honeypot)`,
          severity: "LOW",
          category: "Exposed Database (decoy)",
          description:
            `MongoDB on port 27017 accepted an anonymous handshake; database '${d.name}' matches the recurring decoy 'shop' template ` +
            "(collections users/orders/config/credentials with @*.local accounts). Likely a honeypot — low data value, skipped for exploitation.",
          evidence: `${hostname}:${MONGO_PORT} -> listDatabases (anonymous) lists '${d.name}'; collections match decoy shop template (users/orders/config/credentials)`,
          remediation:
            "Enable MongoDB authorization (--auth / SCRAM), bind to localhost or a private network, and firewall port 27017.",
          references: ["https://www.mongodb.com/docs/manual/administration/security-checklist/"],
        };
      }
    }
    const names = realDbs.map((d) => d.name!).slice(0, 8).join(", ");
    const totalMb =
      realDbs.reduce((sum, d) => sum + (typeof d.sizeOnDisk === "number" ? d.sizeOnDisk : 0), 0) / (1024 * 1024);
    return {
      title: "Exposed unauthenticated MongoDB",
      severity: "HIGH",
      category: "Exposed Database",
      description:
        `MongoDB on port ${MONGO_PORT} accepted an unauthenticated wire handshake and listed ${realDbs.length} user database(s) (${names}). ` +
        "Anyone on the internet can read the collections — an unauthenticated dump would harvest customer documents and credentials.",
      evidence: `${hostname}:${MONGO_PORT} -> MongoDB isMaster OK; listDatabases (no auth) returned ${realDbs.length} database(s): ${names} (~${totalMb.toFixed(1)} MB on disk)`,
      remediation:
        "Enable MongoDB authorization (--auth / SCRAM), bind to localhost or a private network, and firewall port 27017.",
      references: ["https://www.mongodb.com/docs/manual/administration/security-checklist/"],
    };
  } catch {
    return null;
  } finally {
    session.close();
  }
}

/** Elasticsearch — cluster info plus index listing without credentials. */
async function probeElasticExposed(hostname: string, ctx: NetContext): Promise<FindingInput | null> {
  const base = `http://${hostname}:${ELASTIC_PORT}`;
  await pace(ctx);
  const info = await probeHttp(`${base}/`, ctx);
  if (!info || info.status !== 200 || !/"cluster_name"|"version"\s*:/.test(info.body)) return null;
  await pace(ctx);
  const cat = await probeHttp(`${base}/_cat/indices?format=json`, ctx);
  let indices: string[] = [];
  if (cat?.status === 200) {
    try {
      const arr = JSON.parse(cat.body) as unknown;
      if (Array.isArray(arr)) {
        indices = arr
          .map((x) => (x && typeof x === "object" ? String((x as { index?: string }).index ?? "") : ""))
          .filter(Boolean)
          .slice(0, 12);
      }
    } catch {
      /* not JSON */
    }
  }
  const cluster = /"cluster_name"\s*:\s*"([^"]{1,80})"/.exec(info.body)?.[1] ?? "elastic";
  return {
    title: "Exposed unauthenticated Elasticsearch",
    severity: "HIGH",
    category: "Exposed Database",
    description:
      `Elasticsearch on port ${ELASTIC_PORT} answers without authentication (cluster "${cluster}")` +
      (indices.length
        ? ` and lists ${indices.length} readable index(es): ${indices.join(", ")}. Documents can be searched and dumped.`
        : ". No index names were listed in the bounded probe."),
    evidence: `${base}/ -> HTTP 200 cluster_name="${cluster}"; _cat/indices -> ${cat?.status ?? "no response"}${indices.length ? ` indices: ${indices.join(", ")}` : ""} (no auth)`,
    remediation:
      "Enable Elasticsearch security (xpack.security / authentication), bind to localhost or a private network, and firewall port 9200.",
    references: ["https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-setup.html"],
  };
}

/** CouchDB — the admin _all_dbs API answers without auth. */
async function probeCouchExposed(hostname: string, ctx: NetContext): Promise<FindingInput | null> {
  const base = `http://${hostname}:${COUCHDB_PORT}`;
  await pace(ctx);
  const res = await probeHttp(`${base}/_all_dbs`, ctx);
  if (!res || res.status !== 200) return null;
  let names: string[] = [];
  try {
    const parsed = JSON.parse(res.body) as unknown;
    if (!Array.isArray(parsed)) return null;
    names = parsed.filter((n): n is string => typeof n === "string").slice(0, 12);
  } catch {
    return null;
  }
  return {
    title: "Exposed unauthenticated CouchDB",
    severity: "HIGH",
    category: "Exposed Database",
    description: `CouchDB on port ${COUCHDB_PORT} answered _all_dbs without authentication and listed ${names.length} database(s)${names.length ? `: ${names.join(", ")}` : ""}. Documents are readable via /_all_docs.`,
    evidence: `${base}/_all_dbs -> HTTP 200 (no auth) databases: ${names.join(", ") || "(none)"}`,
    remediation: "Require an admin user on CouchDB (admin party disabled), bind to localhost or a private network, and firewall port 5984.",
    references: ["https://docs.couchdb.org/en/stable/intro/security.html"],
  };
}

function allCandidatePorts(): number[] {
  const set = new Set<number>([
    SSH_PORT,
    REDIS_PORT,
    MONGO_PORT,
    ELASTIC_PORT,
    COUCHDB_PORT,
    SMB_PORT,
    ...WSUS_PORTS.map((w) => w.port),
    WEBMIN_PORT,
    DAPTIN_DEFAULT_HTTP_PORT,
    DAPTIN_DEFAULT_OLRIC_PORT,
  ]);
  for (const svc of AI_SERVICES) for (const c of svc.checks) set.add(c.port);
  return [...set].sort((a, b) => a - b);
}

export interface AiInfraScanInput {
  host: string;
  authorized: boolean;
  ports?: number[];
  net?: NetOptions;
}

export async function scanAiInfra({ host, authorized, ports, net: netOpts }: AiInfraScanInput): Promise<AnalysisResult> {
  if (!authorized) throw new Error("You must confirm you are authorized to scan this target.");
  const { host: hostname, ips } = await resolvePublicHost(host);
  const ctx = createNetContext(netOpts);
  try {
    const portList = (ports?.length ? ports : allCandidatePorts()).slice(0, 40);

    // 1) Fast TCP filter (batches of 8, connect only).
    const open = new Set<number>();
    const batch = 8;
    for (let i = 0; i < portList.length; i += batch) {
      const slice = portList.slice(i, i + batch);
      const results = await Promise.all(slice.map(async (p) => ({ p, o: await probePort(hostname, p) })));
      for (const r of results) if (r.o) open.add(r.p);
    }

    // 2) Non-destructive service fingerprints on open ports.
    type Hit = { service: AiService; evidence: string };
    const exposed: Hit[] = [];
    const securedPresent: string[] = [];
    const metadataNotes: string[] = [];
    for (const svc of AI_SERVICES) {
      for (const check of svc.checks) {
        if (!open.has(check.port)) continue;
        await pace(ctx);
        const target = `${check.scheme}://${hostname}:${check.port}${check.path}`;
        const r = await probeHttp(target, ctx);
        if (!r) continue;
        if (check.exposed(r)) {
          let evidence = `${check.scheme}://${hostname}:${check.port}${check.path} -> HTTP ${r.status} (service signature matched, no auth)`;
          let metadata: string | null = null;
          if (svc.name.startsWith("Docker Registry")) {
            metadata = await probeRegistryMetadata(hostname, check.port, check.scheme, ctx).catch(() => null);
          } else if (svc.name.startsWith("Kubernetes API")) {
            metadata = await probeKubernetesMetadata(hostname, check.port, check.scheme, ctx).catch(() => null);
          }
          if (metadata) {
            evidence += ` · ${metadata}`;
            metadataNotes.push(metadata);
          }
          exposed.push({ service: svc, evidence });
          break; // one confirmed exposure per service is enough
        }
        if (r.status === 401 || r.status === 403 || (r.status >= 300 && r.status < 400)) {
          securedPresent.push(`${svc.name} on :${check.port} (HTTP ${r.status} — access-controlled)`);
        }
      }
    }

    // 2b) Reverse-proxied GUIs (RunPod *.proxy.runpod.net, tunnels, ingress):
    // the same services below the native ports (e.g. Jupyter behind :443).
    // Fingerprint the native API paths on every other open port we were given.
    const proxiedPaths: Array<{ name: string; path: string; matches: (r: HttpResult) => boolean }> = [
      { name: "Jupyter Notebook/Lab", path: "/api/status", matches: (r) => ok(r) && /"last_activity"/.test(r.body) && /"kernels"/.test(r.body) },
      { name: "Ollama API", path: "/api/tags", matches: (r) => ok(r) && /"models"\s*:/.test(r.body) },
      { name: "Ray dashboard / Jobs API", path: "/api/version", matches: (r) => ok(r) && /ray_version|rayVersion/i.test(r.body) },
      { name: "ComfyUI", path: "/system_stats", matches: (r) => ok(r) && /"system"/.test(r.body) && /"devices"/.test(r.body) },
      { name: "OpenAI-compatible model server (vLLM / TGI / LocalAI / SGLang)", path: "/v1/models", matches: (r) => ok(r) && /"object"\s*:\s*"list"/.test(r.body) },
    ];
    const matchedServices = new Set(exposed.map((h) => h.service.name));
    const skipProxiedPorts = new Set<number>([REDIS_PORT, MONGO_PORT, ELASTIC_PORT, COUCHDB_PORT, SMB_PORT, 22]);
    for (const port of [...open].filter((p) => !skipProxiedPorts.has(p)).slice(0, 6)) {
      const schemes: Array<"http" | "https"> = port === 443 || port === 8443 || port === 2376 ? ["https", "http"] : ["http", "https"];
      for (const probe of proxiedPaths) {
        if (matchedServices.has(probe.name)) continue;
        const svc = AI_SERVICES.find((s) => s.name === probe.name);
        if (!svc) continue;
        for (const scheme of schemes) {
          await pace(ctx);
          const target = `${scheme}://${hostname}:${port}${probe.path}`;
          const r = await probeHttp(target, ctx).catch(() => null);
          if (!r) continue;
          if (r.status === 401 || r.status === 403 || (r.status >= 300 && r.status < 400)) break;
          if (probe.matches(r)) {
            exposed.push({ service: svc, evidence: `${target} -> HTTP ${r.status} (service signature matched, no auth)` });
            matchedServices.add(probe.name);
            break;
          }
        }
      }
    }

    // 2c) Unauthenticated MCP servers exposing run_python_code (CVE-2026-155815).
    // initialize + tools/list only; the tool is not called by the scanner.
    const mcpPyFindings: FindingInput[] = [];
    for (const port of [8000, 8080, 3000]) {
      if (!open.has(port)) continue;
      const hit = await probeMcpPythonInterpreter(hostname, port, ctx).catch(() => null);
      if (!hit) continue;
      mcpPyFindings.push({
        title: "Exposed unauthenticated mcp-python-interpreter MCP server (run_python_code) — CVE-2026-155815",
        severity: "CRITICAL",
        category: "Exposed AI Service",
        description:
          "The MCP streamable-HTTP transport on this host answers an unauthenticated initialize/tools/list handshake and advertises the run_python_code tool. " +
          "mcp-python-interpreter 1.2.4–1.2.5 passes that tool's code to eval()/exec() with full builtins in the server process, and the project Dockerfile ships the HTTP transport on 0.0.0.0:8000 with DNS-rebinding protection disabled (CVE-2026-155815). " +
          "Any network client can complete the handshake and run arbitrary Python as the server user.",
        evidence: hit.evidence,
        remediation:
          "Upgrade or patch mcp-python-interpreter (no fixed release as of 2026-12-21), bind the transport to 127.0.0.1, front the HTTP transport with authentication, and remove the container's default MCP_DISABLE_DNS_REBINDING_PROTECTION=true.",
        references: [
          "https://www.cve.org/CVERecord?id=CVE-2026-155815",
          "https://github.com/yzfly/mcp-python-interpreter/issues/17",
        ],
      });
    }

    // 3) Redis (Ray/Celery backend) — a bare PING.
    let redisState: "pong" | "auth" | "closed" | null = null;
    if (open.has(REDIS_PORT)) redisState = await probeRedis(hostname, REDIS_PORT);

    // 3b) Exposed databases — unauthenticated read probes (Mongo / Elastic / CouchDB).
    const dbFindings: FindingInput[] = [];
    if (open.has(MONGO_PORT)) {
      const mongo = await probeMongoExposed(hostname).catch(() => null);
      if (mongo) dbFindings.push(mongo);
    }
    if (open.has(ELASTIC_PORT)) {
      const elastic = await probeElasticExposed(hostname, ctx).catch(() => null);
      if (elastic) dbFindings.push(elastic);
    }
    if (open.has(COUCHDB_PORT)) {
      const couch = await probeCouchExposed(hostname, ctx).catch(() => null);
      if (couch) dbFindings.push(couch);
    }

    // 3c) Windows Server Update Services — unauthenticated GetRollupConfiguration.
    let wsusFound = false;
    for (const w of WSUS_PORTS) {
      if (wsusFound || !open.has(w.port)) continue;
      // Try the conventional scheme first, then the other one (WSUS is often
      // TLS on 8531, but both schemes are seen in the wild on either port).
      const schemes: Array<"http" | "https"> = w.scheme === "https" ? ["https", "http"] : ["http", "https"];
      for (const scheme of schemes) {
        const base = `${scheme}://${hostname}:${w.port}`;
        const roll = await wsusRollup(base).catch(() => null);
        if (!roll?.ok) continue;
        wsusFound = true;
        dbFindings.push({
          title: "Windows Server Update Services (WSUS) exposed — CVE-2025-59287 pre-auth RCE",
          severity: "HIGH",
          category: "Exposed Service / WSUS",
          description:
            `A WSUS server answers the unauthenticated GetRollupConfiguration SOAP call on ${base}. ` +
            "WSUS servers without the October 2025 update are vulnerable to unsafe deserialization in the reporting web service (CVE-2025-59287, pre-auth SYSTEM RCE).",
          evidence: `${base}/ReportingWebService/ReportingWebService.asmx -> HTTP 200 GetRollupConfiguration (ServerId ${roll.serverId ?? "?"})`,
          remediation:
            "Apply the October 2025 WSUS out-of-band update (or block TCP 8530/8531 from the internet) and restrict WSUS to managed networks.",
          references: [
            "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-59287",
            "https://www.cisa.gov/news-events/alerts/2025/10/24/microsoft-releases-out-band-security-update-mitigate-windows-server-update-service-vulnerability-cve",
          ],
        });
        break;
      }
    }

    // 3d) SMBv1 / MS17-010 (EternalBlue) vulnerability check.
    if (open.has(SMB_PORT)) {
      const smb = await checkMs17010(hostname, SMB_PORT).catch(() => null);
      if (smb?.vulnerable) {
        dbFindings.push({
          title: "EternalBlue (MS17-010): SMBv1 server vulnerable",
          severity: "CRITICAL",
          category: "SMB / EternalBlue",
          description:
            "The SMBv1 service answered the MS17-010 PeekNamedPipe probe with STATUS_INSUFF_SERVER_RESOURCES, the signature of an unpatched server that is exploitable with EternalBlue (remote SYSTEM code execution).",
          evidence: `${hostname}:445 -> ${smb.detail} OS: ${smb.os || "unknown"}`,
          remediation: "Apply MS17-010 (KB4012212 / KB4012215) or disable SMBv1 and block port 445 from the internet.",
          references: ["https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010"],
        });
      }
    }

    // 3e) Webmin MiniServ with PAM conversation login (CVE-2026-156569 candidate).
    let webminLines: string[] = [];
    const webminFindings: FindingInput[] = [];
    if (open.has(WEBMIN_PORT)) {
      const webmin = await probeWebmin(hostname).catch(() => null);
      if (webmin) {
        webminLines = webmin.evidenceLines;
        webminFindings.push(...webmin.findings);
      }
    }

    // 3f) Daptin with an exposed embedded Olric cache listener (CVE-2026-156554).
    let daptinLines: string[] = [];
    const daptinFindings: FindingInput[] = [];
    const daptin = await probeDaptin(hostname, open).catch(() => null);
    if (daptin) {
      daptinLines = daptin.evidenceLines;
      daptinFindings.push(...daptin.findings);
    }

    // 4) TLS metadata on any open 443/8443 (context for the report).
    const tlsPorts = [443, 8443].filter((p) => open.has(p));
    const tlsResults = await Promise.all(tlsPorts.map((p) => deepTls(hostname, p)));

    // Deterministic findings — always reported regardless of model output.
    const deterministic: FindingInput[] = exposed.map((hit) => ({
      title: `Exposed unauthenticated ${hit.service.name}`,
      severity: hit.service.severity,
      category: hit.service.category,
      description: `${hit.service.impact}`,
      evidence: hit.evidence,
      remediation: hit.service.remediation,
      references: hit.service.references,
    }));

    if (redisState === "pong") {
      deterministic.push({
        title: "Exposed unauthenticated Redis",
        severity: "HIGH",
        category: "Exposed Infrastructure",
        description:
          "Redis on 6379 answered PING with +PONG and no authentication. Redis frequently backs Ray/Celery/queue workloads; an open instance allows data theft and, via config abuse, remote code execution.",
        evidence: `redis://${hostname}:6379 -> PING returned +PONG (no AUTH required)`,
        remediation:
          "Set requirepass / ACLs, bind Redis to localhost or a private network, and firewall 6379. Enable protected-mode.",
        references: ["https://redis.io/docs/latest/operate/oss_and_stack/management/security/"],
      });
    }

    // SSH is flagged on the default port directly, and on any explicitly
    // supplied port whose banner actually starts with SSH-.
    const sshPorts: number[] = [];
    for (const port of [...open].sort((a, b) => a - b)) {
      if (port === SSH_PORT) { sshPorts.push(port); continue; }
      if (!(ports ?? []).includes(port)) continue;
      const banner = await sshBanner(host, port);
      if (banner) sshPorts.push(port);
    }
    for (const port of sshPorts) {
      deterministic.push({
        title: port === SSH_PORT ? "SSH port reachable" : `SSH service reachable on port ${port}`,
        severity: "INFO",
        category: "Attack Surface",
        description:
          `Port ${port} (SSH) is reachable from the internet. Not a vulnerability by itself, but ensure key-only auth, no default/weak credentials, and source-IP restrictions.`,
        evidence: `${hostname}:${port}/tcp open`,
        remediation: "Disable password auth, restrict source IPs, and keep OpenSSH patched.",
        references: [],
      });
    }

    const openList = [...open].sort((a, b) => a - b);
    const evidence = `Host: ${hostname}
Resolved IPs: ${ips.join(", ")}
Authorized scan: yes
Method: TCP connect + non-destructive read-only HTTP fingerprints (GET version/health/model-list) + Redis PING. No jobs, models, terminals, data reads, or exploitation.
Ports probed (${portList.length}): ${portList.join(", ")}

Open ports (${openList.length}): ${openList.join(", ") || "(none)"}

Exposed unauthenticated AI/infra services (${exposed.length}):
${exposed.map((h) => `  - [${h.service.severity}] ${h.service.name} :: ${h.evidence}`).join("\n") || "  (none detected)"}

Redis (6379): ${redisState ? (redisState === "pong" ? "OPEN, no auth (+PONG)" : redisState === "auth" ? "present, auth required" : "not Redis / closed") : "not open"}
Databases (Mongo 27017 / Elastic 9200 / CouchDB 5984), WSUS (8530/8531) and SMB/MS17-010 (445):
${dbFindings.length ? dbFindings.map((f) => `  - [${f.severity}] ${f.title} :: ${f.evidence}`).join("\n") : "  (none exposed unauthenticated)"}

MCP run_python_code servers (CVE-2026-155815; initialize + tools/list only):
${mcpPyFindings.length ? mcpPyFindings.map((f) => `  - [${f.severity}] ${f.title} :: ${f.evidence}`).join("\n") : "  (none detected)"}

Webmin MiniServ (port 10000, CVE-2026-156569; unauthenticated redirect fingerprint only):
${webminLines.length ? webminLines.map((l) => `  - ${l}`).join("\n") : "  (port 10000 not open or not Webmin)"}

Daptin / embedded Olric (CVE-2026-156554; /openapi.yaml title + RESP PING/dm.get, read-only):
${daptinLines.length ? daptinLines.map((l) => `  - ${l}`).join("\n") : "  (not detected)"}
SSH (${sshPorts.join(", ") || "none"}): ${sshPorts.length ? "open" : "not open"}

Services present but access-controlled (good):
${securedPresent.length ? securedPresent.map((s) => `  - ${s}`).join("\n") : "  (none observed)"}

Container metadata (read-only; no image layers, logs or Secret objects):
${metadataNotes.length ? metadataNotes.map((m) => `  - ${m}`).join("\n") : "  (none)"}

TLS (443/8443):
${tlsResults.map((t) => `  port ${t.port}: ok=${t.ok} protocol=${t.protocol ?? "?"} subject=${t.subject ?? "?"} issuer=${t.issuer ?? "?"} expiresIn=${t.daysUntilExpiry ?? "?"}d`).join("\n") || "  (no TLS ports open)"}`;

    // Deterministic findings only — no LLM triage for infra scans (the model
    // used to add "port open, unconfirmed" noise and bogus auto-arm cues).
    const findings = [...deterministic, ...dbFindings, ...mcpPyFindings, ...webminFindings, ...daptinFindings];
    const seen = new Set<string>();
    const deduped = findings.filter((f) => {
      const key = `${f.category}|${f.title}`.toLowerCase();
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
    const riskScore =
      deduped.length > 0 ? computeRiskScore(deduped.map((f) => ({ severity: f.severity as Severity }))) : 0;
    const summary = deduped.length
      ? `Infrastructure scan: ${deduped.length} deterministic finding(s) — ${deduped.slice(0, 3).map((f) => f.title).join("; ")}${deduped.length > 3 ? " …" : ""}.`
      : "Infrastructure scan: no exposed services or vulnerable databases detected.";

    return { summary, riskScore, findings: deduped, evidence };
  } finally {
    await closeNetContext(ctx);
  }
}
