import { createHash } from "node:crypto";
import { PANEL_IDS, PANEL_KEYWORDS, PANEL_NEEDS_CREDENTIAL, type PanelId } from "./panels";

export const CERTIFIED_CONNECTORS = [
  "SQLI_DATA", "SQLI_RCE", "WORDPRESS_ADMIN", "MYSQL_READ", "RAY_EXEC",
  "JUPYTER_EXEC", "DOCKER_EXEC", "OLLAMA_HOST",
  "POSTGRES_READ", "MONGO_READ", "REDIS_READ", "ELASTIC_READ", "LFI_READ", "SSH_EXEC",
  "SSTI_ECHO", "CRLF_HEADER", "OPEN_REDIRECT", "HOST_HEADER", "XXE_READ", "JWT_FORGE", "REQ_SMUGGLE", "NEMESIIS_RCE",
  "REACT2SHELL_RCE", "WPMCP_ADMIN", "WSUS_RCE", "GRAV_SSTI", "ETERNALBLUE_RCE",
  "G4F_EXEC", "MCP_PY_EXEC", "ROLLER_OGNL_RCE", "WEBMIN_PAM_RCE", "DAPTIN_OLRIC_CACHE",
  "PANEL_ADMIN",
] as const;
export type CertifiedConnector = (typeof CERTIFIED_CONNECTORS)[number];

/**
 * Optional visitor script planted together with persistence. It is part of the
 * approved plan (and therefore the plan hash); the URL is public, not a secret.
 */
export type VisitorScript = { url: string; skipLoggedIn: boolean };

export { PANEL_IDS, PANEL_NEEDS_CREDENTIAL, PANEL_KEYWORDS, type PanelId } from "./panels";

export type CampaignPlan =
  | { connector: "SQLI_DATA"; operation: "READ_PROTECTED_SAMPLE"; accessClass: "DATA_READ"; target: { url: string; param: string }; database: string; table: string }
  | { connector: "SQLI_RCE"; operation: "EXECUTE_NONCE"; accessClass: "HOST_EXECUTION"; target: { url: string; param: string }; visitorScript?: VisitorScript }
  | { connector: "WORDPRESS_ADMIN"; operation: "AUTHENTICATE_ADMIN"; accessClass: "APP_ADMIN"; target: { origin: string }; credentialArtifactId: string; sessionArtifactId?: string; visitorScript?: VisitorScript }
  | { connector: "MYSQL_READ"; operation: "READ_ONE_ROW"; accessClass: "DATA_READ"; target: { host: string; port: number }; database: string; table: string; credentialArtifactId: string }
  | { connector: "RAY_EXEC"; operation: "EXECUTE_NONCE"; accessClass: "HOST_EXECUTION"; target: { baseUrl: string } }
  | { connector: "JUPYTER_EXEC"; operation: "EXECUTE_NONCE"; accessClass: "HOST_EXECUTION"; target: { baseUrl: string } }
  | { connector: "DOCKER_EXEC"; operation: "EXECUTE_NONCE"; accessClass: "HOST_EXECUTION"; target: { baseUrl: string } }
  | { connector: "OLLAMA_HOST"; operation: "HOST_MODEL"; accessClass: "SERVICE_ACCESS"; target: { baseUrl: string }; model: string }
  | { connector: "POSTGRES_READ"; operation: "READ_ONE_ROW"; accessClass: "DATA_READ"; target: { host: string; port: number }; database: string; credentialArtifactId: string }
  | { connector: "MONGO_READ"; operation: "READ_ONE_DOCUMENT"; accessClass: "DATA_READ"; target: { host: string; port: number } }
  | { connector: "REDIS_READ"; operation: "READ_ONE_KEY"; accessClass: "DATA_READ"; target: { host: string; port: number } }
  | { connector: "ELASTIC_READ"; operation: "READ_ONE_DOCUMENT"; accessClass: "DATA_READ"; target: { baseUrl: string } }
  | { connector: "LFI_READ"; operation: "READ_ONE_FILE"; accessClass: "DATA_READ"; target: { url: string; param: string }; file: string }
  | { connector: "SSH_EXEC"; operation: "EXECUTE_NONCE"; accessClass: "HOST_EXECUTION"; target: { host: string; port: number }; mode: "PASSWORD" | "KEY"; credentialArtifactId: string; usernames?: string[] }
  | { connector: "SSTI_ECHO"; operation: "ECHO_EXPRESSION"; accessClass: "CODE_EXECUTION"; target: { url: string; param: string } }
  | { connector: "CRLF_HEADER"; operation: "INJECT_HEADER"; accessClass: "RESPONSE_CONTROL"; target: { url: string; param: string } }
  | { connector: "OPEN_REDIRECT"; operation: "FOLLOW_CANARY"; accessClass: "REDIRECT_CONTROL"; target: { url: string; param: string }; canary: string }
  | { connector: "HOST_HEADER"; operation: "FORGE_HOST"; accessClass: "RESPONSE_CONTROL"; target: { url: string } }
  | { connector: "XXE_READ"; operation: "READ_ONE_FILE"; accessClass: "DATA_READ"; target: { url: string }; file: string }
  | { connector: "JWT_FORGE"; operation: "FORGE_TOKEN"; accessClass: "APP_ADMIN"; target: { url: string }; token: string; via: { kind: "header" | "cookie" | "param"; name: string } }
  | { connector: "REQ_SMUGGLE"; operation: "DESYNC_PROBE"; accessClass: "RESPONSE_CONTROL"; target: { url: string } }
  | { connector: "NEMESIIS_RCE"; operation: "EXECUTE_NONCE"; accessClass: "HOST_EXECUTION"; target: { url: string } }
  | { connector: "REACT2SHELL_RCE"; operation: "EXECUTE_NONCE"; accessClass: "HOST_EXECUTION"; target: { url: string } }
  | { connector: "WPMCP_ADMIN"; operation: "CREATE_ADMIN"; accessClass: "APP_ADMIN"; target: { origin: string }; token: string }
  | { connector: "WSUS_RCE"; operation: "EXECUTE_NONCE"; accessClass: "HOST_EXECUTION"; target: { baseUrl: string } }
  | { connector: "GRAV_SSTI"; operation: "EXECUTE_NONCE"; accessClass: "HOST_EXECUTION"; target: { url: string }; credentialArtifactId: string }
  | { connector: "ETERNALBLUE_RCE"; operation: "CHECK_VULNERABLE"; accessClass: "SERVICE_ACCESS"; target: { host: string; port: number } }
  | { connector: "G4F_EXEC"; operation: "EXECUTE_NONCE"; accessClass: "HOST_EXECUTION"; target: { baseUrl: string } }
  | { connector: "MCP_PY_EXEC"; operation: "EXECUTE_NONCE"; accessClass: "HOST_EXECUTION"; target: { baseUrl: string } }
  | { connector: "ROLLER_OGNL_RCE"; operation: "EXECUTE_NONCE"; accessClass: "HOST_EXECUTION"; target: { url: string } }
  | { connector: "WEBMIN_PAM_RCE"; operation: "EXECUTE_NONCE"; accessClass: "HOST_EXECUTION"; target: { baseUrl: string } }
  | { connector: "DAPTIN_OLRIC_CACHE"; operation: "WRITE_CACHE_NONCE"; accessClass: "SERVICE_ACCESS"; target: { baseUrl: string; olricPort: number } }
  | { connector: "PANEL_ADMIN"; operation: "AUTHENTICATE_ADMIN" | "CHECK_SERVICE"; accessClass: "APP_ADMIN" | "SERVICE_ACCESS"; target: { baseUrl: string }; panel: PanelId; credentialArtifactId: string };

export type CandidateTarget = Omit<CampaignPlan, "credentialArtifactId" | "database" | "table"> & { credentialArtifactId?: never };

export const CONNECTOR_KIND = {
  SQLI_DATA: "SQLI",
  SQLI_RCE: "SQLI",
  WORDPRESS_ADMIN: "ADMINPANEL",
  MYSQL_READ: "DBTAKEOVER",
  RAY_EXEC: "RUNPOD",
  JUPYTER_EXEC: "RUNPOD",
  DOCKER_EXEC: "RUNPOD",
  OLLAMA_HOST: "RUNPOD",
  POSTGRES_READ: "DBTAKEOVER",
  MONGO_READ: "DBTAKEOVER",
  REDIS_READ: "DBTAKEOVER",
  ELASTIC_READ: "DBTAKEOVER",
  LFI_READ: "LFI",
  SSH_EXEC: "SSH",
  SSTI_ECHO: "SSTI",
  CRLF_HEADER: "CRLF",
  OPEN_REDIRECT: "OPENREDIRECT",
  HOST_HEADER: "HOSTHEADER",
  XXE_READ: "XXE",
  JWT_FORGE: "JWTFORGE",
  REQ_SMUGGLE: "SMUGGLE",
  NEMESIIS_RCE: "NEMESIIS",
  REACT2SHELL_RCE: "REACT2SHELL",
  WPMCP_ADMIN: "WPMCP",
  WSUS_RCE: "WSUS",
  GRAV_SSTI: "GRAV",
  ETERNALBLUE_RCE: "ETERNALBLUE",
  G4F_EXEC: "G4F",
  MCP_PY_EXEC: "MCPPY",
  ROLLER_OGNL_RCE: "ROLLER",
  WEBMIN_PAM_RCE: "WEBMIN",
  DAPTIN_OLRIC_CACHE: "DAPTIN",
  PANEL_ADMIN: "ADMINPANEL",
} as const;

/**
 * Per-campaign operation ceiling. Persistence adds the shell-planting and
 * verification steps, so those campaigns get a larger — still fixed — budget.
 */
export function operationBudget(connector: CertifiedConnector, persistence = false): number {
  if (connector === "WORDPRESS_ADMIN") return persistence ? 14 : 5;
  if (connector === "RAY_EXEC") return persistence ? 18 : 16;
  if (connector === "JUPYTER_EXEC" || connector === "DOCKER_EXEC") return persistence ? 12 : 10;
  if (connector === "OLLAMA_HOST") return 6;
  if (connector === "POSTGRES_READ") return 5;
  if (connector === "MONGO_READ" || connector === "REDIS_READ" || connector === "ELASTIC_READ") return 8;
  if (connector === "LFI_READ") return 3;
  if (connector === "SSH_EXEC") return 3;
  if (connector === "SSTI_ECHO") return 3;
  if (connector === "CRLF_HEADER") return 2;
  if (connector === "OPEN_REDIRECT") return 2;
  if (connector === "HOST_HEADER") return 2;
  if (connector === "XXE_READ") return 2;
  if (connector === "JWT_FORGE") return 6;
  if (connector === "REQ_SMUGGLE") return 3;
  if (connector === "NEMESIIS_RCE") return 8;
  if (connector === "REACT2SHELL_RCE") return 3;
  if (connector === "WPMCP_ADMIN") return 6;
  if (connector === "WSUS_RCE") return 2;
  if (connector === "GRAV_SSTI") return 6;
  if (connector === "ETERNALBLUE_RCE") return 3;
  if (connector === "G4F_EXEC") return 4;
  if (connector === "MCP_PY_EXEC") return 8;
  if (connector === "ROLLER_OGNL_RCE") return 4;
  if (connector === "WEBMIN_PAM_RCE") return 4;
  if (connector === "DAPTIN_OLRIC_CACHE") return 6;
  if (connector === "PANEL_ADMIN") return 4;
  if (connector === "SQLI_RCE") return persistence ? 12 : 1;
  return 1;
}

/** Total target-response bytes, independent of the operation count. */
export function responseByteCap(connector: CertifiedConnector, persistence = false): number {
  if (connector === "WORDPRESS_ADMIN") return persistence ? 1_048_576 : 65_536;
  if (connector === "RAY_EXEC" || connector === "JUPYTER_EXEC" || connector === "DOCKER_EXEC") return 65_536;
  if (connector === "OLLAMA_HOST") return 131_072;
  if (connector === "SQLI_RCE" || connector === "SQLI_DATA") return 12_000;
  if (connector === "MONGO_READ" || connector === "REDIS_READ" || connector === "ELASTIC_READ") return 65_536;
  if (connector === "POSTGRES_READ") return 16_384;
  if (connector === "LFI_READ") return 65_536;
  if (connector === "SSH_EXEC") return 12_288;
  if (connector === "SSTI_ECHO" || connector === "HOST_HEADER" || connector === "XXE_READ" || connector === "JWT_FORGE") return 32_768;
  if (connector === "CRLF_HEADER") return 16_384;
  if (connector === "OPEN_REDIRECT") return 8_192;
  if (connector === "REQ_SMUGGLE") return 49_152;
  if (connector === "NEMESIIS_RCE") return 16_384;
  if (connector === "REACT2SHELL_RCE") return 32_768;
  if (connector === "WPMCP_ADMIN") return 32_768;
  if (connector === "WSUS_RCE") return 16_384;
  if (connector === "GRAV_SSTI") return 32_768;
  if (connector === "ETERNALBLUE_RCE") return 16_384;
  if (connector === "G4F_EXEC" || connector === "ROLLER_OGNL_RCE" || connector === "WEBMIN_PAM_RCE") return 32_768;
  if (connector === "MCP_PY_EXEC") return 49_152;
  if (connector === "DAPTIN_OLRIC_CACHE") return 16_384;
  if (connector === "PANEL_ADMIN") return 32_768;
  return 6_000;
}

function cleanBaseUrl(raw: string): URL | null {
  try {
    const url = new URL(raw.replace(/[.,;]+$/, ""));
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return null;
    url.hash = "";
    return url;
  } catch {
    return null;
  }
}

/** Public http(s) visitor-script URL: no credentials, bounded length. */
export function cleanVisitorScriptUrl(raw: string): string | null {
  if (typeof raw !== "string" || raw.length < 1 || raw.length > 2000) return null;
  try {
    const url = new URL(raw);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return null;
    return url.toString();
  } catch {
    return null;
  }
}

/** Parse an optional approved visitorScript object; null when absent or invalid. */
export function parseVisitorScript(value: unknown): VisitorScript | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const v = value as Record<string, unknown>;
  const url = typeof v.url === "string" ? cleanVisitorScriptUrl(v.url) : null;
  if (!url) return null;
  if (v.skipLoggedIn !== undefined && typeof v.skipLoggedIn !== "boolean") return null;
  return { url, skipLoggedIn: v.skipLoggedIn !== false };
}

/** Service base URL without trailing slash; optional path prefix is preserved. */
function cleanServiceBaseUrl(raw: string): string | null {
  const u = cleanBaseUrl(raw);
  if (!u || u.search || u.hash) return null;
  const pathname = u.pathname.replace(/\/+$/, "");
  return `${u.origin}${pathname}`;
}

function cleanHttpUrl(raw: string): { url: string; param: string } | null {
  const url = cleanBaseUrl(raw);
  if (!url) return null;
  const param = [...url.searchParams.keys()].find((key) => /^(id|cat|page|item|prod|user|q|s|search)/i.test(key)) ?? url.searchParams.keys().next().value;
  if (!param || param.length > 128) return null;
  return { url: url.toString(), param };
}

/** Proposal only. Execution never reparses finding text to expand scope. */
export function candidatePlan(connector: CertifiedConnector, finding: { title: string; description: string; evidence: string | null }): CampaignPlan | null {
  const blob = `${finding.title}\n${finding.description}\n${finding.evidence ?? ""}`;
  if (connector === "SQLI_DATA" || connector === "SQLI_RCE") {
    const urls = [...blob.matchAll(/https?:\/\/[^\s"'<>)\]]+/gi)].map((m) => m[0]);
    const target = cleanHttpUrl(urls.find((u) => u.includes("?")) ?? urls[0] ?? "");
    if (!target) return null;
    return connector === "SQLI_RCE"
      ? { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target }
      : { connector, operation: "READ_PROTECTED_SAMPLE", accessClass: "DATA_READ", target, database: "", table: "" };
  }
  if (connector === "WORDPRESS_ADMIN") {
    if (!/\bwordpress\b|\bwp-login\b|\bwp-admin\b/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const parsed = cleanBaseUrl(raw);
    if (!parsed) return null;
    const origin = parsed.origin;
    return { connector, operation: "AUTHENTICATE_ADMIN", accessClass: "APP_ADMIN", target: { origin }, credentialArtifactId: "" };
  }
  if (connector === "MYSQL_READ") {
    if (!/\b(?:mysql|mariadb)\b/i.test(blob)) return null;
    const match = blob.match(/([a-z0-9.-]+\.[a-z]{2,})(?::(\d{1,5}))?/i);
    if (!match || !match[1]) return null;
    const port = match[2] ? Number(match[2]) : 3306;
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return {
      connector,
      operation: "READ_ONE_ROW",
      accessClass: "DATA_READ",
      target: { host: match[1].toLowerCase(), port },
      database: "",
      table: "",
      credentialArtifactId: "",
    };
  }
  if (connector === "POSTGRES_READ" || connector === "MONGO_READ" || connector === "REDIS_READ") {
    const keyword = connector === "POSTGRES_READ" ? /\b(?:postgres(?:ql)?|pgsql)\b|\b5432\b/i
      : connector === "MONGO_READ" ? /\bmongo(?:db)?\b|\b27017\b/i
      : /\bredis\b|\b6379\b/i;
    if (!keyword.test(blob)) return null;
    const match = blob.match(/([a-z0-9.-]+\.[a-z]{2,})(?::(\d{1,5}))?/i)
      ?? blob.match(/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?/);
    if (!match || !match[1]) return null;
    const port = match[2] ? Number(match[2]) : connector === "POSTGRES_READ" ? 5432 : connector === "MONGO_READ" ? 27017 : 6379;
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    if (connector === "POSTGRES_READ") {
      return { connector, operation: "READ_ONE_ROW", accessClass: "DATA_READ", target: { host: match[1].toLowerCase(), port }, database: "", credentialArtifactId: "" };
    }
    if (connector === "MONGO_READ") {
      return { connector, operation: "READ_ONE_DOCUMENT", accessClass: "DATA_READ", target: { host: match[1].toLowerCase(), port } };
    }
    return { connector, operation: "READ_ONE_KEY", accessClass: "DATA_READ", target: { host: match[1].toLowerCase(), port } };
  }
  if (connector === "ELASTIC_READ") {
    if (!/\belastic(?:search)?\b|\b9200\b/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    let base: URL | null = null;
    if (raw) {
      const parsed = cleanBaseUrl(raw);
      base = parsed ? new URL(parsed.origin) : null;
    } else {
      const host = blob.match(/([a-z0-9.-]+\.[a-z]{2,})(?::(\d{1,5}))?/i);
      if (host?.[1]) base = new URL(`http://${host[1].toLowerCase()}:${host[2] ? Number(host[2]) : 9200}`);
    }
    if (!base) return null;
    return { connector, operation: "READ_ONE_DOCUMENT", accessClass: "DATA_READ", target: { baseUrl: base.origin } };
  }
  if (connector === "LFI_READ") {
    if (!/\blfi\b|local file inclusion|path traversal|file inclusion|arbitrary file read/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    const target = raw ? cleanHttpUrl(raw) : null;
    if (!target) return null;
    return { connector, operation: "READ_ONE_FILE", accessClass: "DATA_READ", target, file: "../../../../etc/passwd" };
  }
  if (connector === "SSH_EXEC") {
    if (!/\bssh\b|openssh|port 22\b/i.test(blob)) return null;
    const match = blob.match(/([a-z0-9.-]+\.[a-z]{2,})(?::(\d{1,5}))?/i)
      ?? blob.match(/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?/);
    if (!match || !match[1]) return null;
    const port = match[2] ? Number(match[2]) : 22;
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { host: match[1].toLowerCase(), port }, mode: "PASSWORD", credentialArtifactId: "" };
  }
  if (connector === "SSTI_ECHO") {
    if (!/\bssti\b|server-side template injection|template injection/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    const target = raw ? cleanHttpUrl(raw) : null;
    if (!target) return null;
    return { connector, operation: "ECHO_EXPRESSION", accessClass: "CODE_EXECUTION", target };
  }
  if (connector === "CRLF_HEADER") {
    if (!/\bcrlf\b|header injection|response splitting/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    const target = raw ? cleanHttpUrl(raw) : null;
    if (!target) return null;
    return { connector, operation: "INJECT_HEADER", accessClass: "RESPONSE_CONTROL", target };
  }
  if (connector === "OPEN_REDIRECT") {
    if (!/\bopen redirect\b|url redirect/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    const target = raw ? cleanHttpUrl(raw) : null;
    if (!target) return null;
    return { connector, operation: "FOLLOW_CANARY", accessClass: "REDIRECT_CONTROL", target, canary: "https://example.com/" };
  }
  if (connector === "HOST_HEADER") {
    if (!/\bhost header\b/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const base = cleanBaseUrl(raw);
    if (!base) return null;
    return { connector, operation: "FORGE_HOST", accessClass: "RESPONSE_CONTROL", target: { url: base.toString() } };
  }
  if (connector === "XXE_READ") {
    if (!/\bxxe\b|xml external entity/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const base = cleanBaseUrl(raw);
    if (!base) return null;
    return { connector, operation: "READ_ONE_FILE", accessClass: "DATA_READ", target: { url: base.toString() }, file: "/etc/passwd" };
  }
  if (connector === "JWT_FORGE") {
    if (!/\bjwt\b|json web token/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    const target = raw ? cleanHttpUrl(raw) : null;
    if (!target) return null;
    const token = blob.match(/\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{0,}\b/)?.[0];
    if (!token || token.length > 8192) return null;
    return { connector, operation: "FORGE_TOKEN", accessClass: "APP_ADMIN", target, token, via: { kind: "header", name: "Authorization" } };
  }
  if (connector === "REQ_SMUGGLE") {
    if (!/\bsmuggl\b|\bdesync\b|\bcl\.te\b|\bte\.cl\b/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const base = cleanBaseUrl(raw);
    if (!base) return null;
    return { connector, operation: "DESYNC_PROBE", accessClass: "RESPONSE_CONTROL", target: { url: base.toString() } };
  }
  if (connector === "NEMESIIS_RCE") {
    if (!/\bnemesiis?\b|cve-2026-142748|nemesis/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const base = cleanBaseUrl(raw);
    if (!base) return null;
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { url: base.toString() } };
  }
  if (connector === "REACT2SHELL_RCE") {
    if (!/\breact2shell\b|cve-2025-55182|react server components/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const base = cleanBaseUrl(raw);
    if (!base) return null;
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { url: base.toString() } };
  }
  if (connector === "G4F_EXEC") {
    if (!/gpt4free|\bg4f\b|shell_execute|cve-2026-156570/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const base = cleanBaseUrl(raw);
    if (!base) return null;
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { baseUrl: base.origin } };
  }
  if (connector === "MCP_PY_EXEC") {
    if (!/mcp-python-interpreter|run_python_code|cve-2026-155815/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const base = cleanBaseUrl(raw);
    if (!base) return null;
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { baseUrl: base.origin } };
  }
  if (connector === "ROLLER_OGNL_RCE") {
    if (!/apache roller|\broller\b|cve-2026-134176/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const base = cleanBaseUrl(raw);
    if (!base) return null;
    // Preserve a context prefix when the finding points at /<context>/roller-ui/install/….
    const contextPrefix = raw.match(/^https?:\/\/[^/]+(\/[^?#]*?)?\/roller-ui\//i)?.[1] ?? "";
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { url: `${base.origin}${contextPrefix}/` } };
  }
  if (connector === "WEBMIN_PAM_RCE") {
    if (!/webmin|miniserv|cve-2026-156569/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const base = cleanBaseUrl(raw);
    if (!base) return null;
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { baseUrl: base.origin } };
  }
  if (connector === "DAPTIN_OLRIC_CACHE") {
    if (!/daptin|olric|cve-2026-156554/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const base = cleanBaseUrl(raw);
    if (!base) return null;
    // Prefer an Olric endpoint named in the evidence ("Olric tcp host:5336"); otherwise derive it from the HTTP port.
    const olricMatch = blob.match(/olric[^\n]{0,80}?:(\d{2,5})\b/i);
    const httpPort = base.port ? Number(base.port) : base.protocol === "https:" ? 443 : 80;
    const derived = httpPort > 2000 ? httpPort - 1000 : httpPort + 1000;
    const olricPort = olricMatch ? Number(olricMatch[1]) : derived;
    if (!Number.isInteger(olricPort) || olricPort < 1 || olricPort > 65535) return null;
    return { connector, operation: "WRITE_CACHE_NONCE", accessClass: "SERVICE_ACCESS", target: { baseUrl: base.origin, olricPort } };
  }
  if (connector === "WPMCP_ADMIN") {
    if (!/\bmcp\b|ai engine|11749/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const base = cleanBaseUrl(raw);
    if (!base) return null;
    const token =
      blob.match(/\bToken:\s*([A-Za-z0-9_-]{6,160})/i)?.[1] ??
      blob.match(/\/mcp\/v1\/([A-Za-z0-9_-]{6,160})\/sse/i)?.[1];
    if (!token) return null;
    return { connector, operation: "CREATE_ADMIN", accessClass: "APP_ADMIN", target: { origin: base.origin }, token };
  }
  if (connector === "WSUS_RCE") {
    if (!/\bwsus\b|cve-2025-59287/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const base = cleanBaseUrl(raw);
    if (!base) return null;
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { baseUrl: base.origin } };
  }
  if (connector === "GRAV_SSTI") {
    if (!/\bgrav\b/i.test(blob)) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    if (!raw) return null;
    const base = cleanBaseUrl(raw);
    if (!base) return null;
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { url: `${base.origin}/` }, credentialArtifactId: "" };
  }
  if (connector === "ETERNALBLUE_RCE") {
    if (!/eternalblue|ms17-010|\bsmbv?1?\b/i.test(blob)) return null;
    const match = blob.match(/([a-z0-9.-]+\.[a-z]{2,})(?::(\d{1,5}))?/i) ?? blob.match(/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?/);
    if (!match || !match[1]) return null;
    const port = match[2] ? Number(match[2]) : 445;
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { connector, operation: "CHECK_VULNERABLE", accessClass: "SERVICE_ACCESS", target: { host: match[1].toLowerCase(), port } };
  }
  if (connector === "PANEL_ADMIN") {
    const panel = PANEL_IDS.find((id) => PANEL_KEYWORDS[id].test(blob));
    if (!panel) return null;
    const raw = blob.match(/https?:\/\/[^\s"'<>)\]]+/i)?.[0];
    const baseUrl = raw ? cleanServiceBaseUrl(raw) : null;
    if (!baseUrl) return null;
    const needsCredential = PANEL_NEEDS_CREDENTIAL[panel];
    return {
      connector,
      panel,
      operation: needsCredential ? "AUTHENTICATE_ADMIN" : "CHECK_SERVICE",
      accessClass: needsCredential ? "APP_ADMIN" : "SERVICE_ACCESS",
      target: { baseUrl },
      credentialArtifactId: "",
    };
  }
  const service = connector === "JUPYTER_EXEC" ? "jupyter"
    : connector === "DOCKER_EXEC" ? "docker"
    : connector === "OLLAMA_HOST" ? "ollama" : "ray";
  const openaiCompat = /openai-compatible/i.test(blob);
  if (connector === "OLLAMA_HOST") {
    if (!/\bollama\b/i.test(blob) && !openaiCompat) return null;
  } else if (!new RegExp(`\\b${service}\\b`, "i").test(blob)) return null;
  const urlMatch = blob.match(/https?:\/\/([a-z0-9.-]+(?::\d+)?)/i);
  const raw = urlMatch?.[1] ?? blob.match(/\b((?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?)\b/i)?.[1];
  if (!raw) return null;
  const defaultPort = service === "jupyter" ? 8888 : service === "docker" ? 2375 : service === "ollama" ? (openaiCompat && !/\bollama\b/i.test(blob) ? 8000 : 11434) : 8265;
  // Preserve https for reverse-proxied services (RunPod *.proxy.runpod.net on :443 etc.).
  const scheme = urlMatch?.[0]?.toLowerCase().startsWith("https://") ? "https" : "http";
  try {
    const base = new URL(`${scheme}://${raw.includes(":") ? raw : `${raw}:${defaultPort}`}`);
    if (base.username || base.password || base.pathname !== "/" || base.search || base.hash) return null;
    if (connector === "OLLAMA_HOST") return { connector, operation: "HOST_MODEL", accessClass: "SERVICE_ACCESS", target: { baseUrl: base.origin }, model: "" };
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { baseUrl: base.origin } };
  } catch {
    return null;
  }
}

export function parsePlan(json: string): CampaignPlan {
  let value: unknown;
  try { value = JSON.parse(json); } catch { throw new Error("Campaign plan is malformed."); }
  if (!value || typeof value !== "object") throw new Error("Campaign plan is invalid.");
  const v = value as Record<string, unknown>;
  const connector = CERTIFIED_CONNECTORS.includes(v.connector as CertifiedConnector) ? v.connector as CertifiedConnector : null;
  const target = v.target;
  if (!connector || !target || typeof target !== "object") throw new Error("Campaign plan scope is invalid.");
  const operation = v.operation;
  const accessClass = v.accessClass;
  if ((connector === "SQLI_DATA" || connector === "SQLI_RCE")) {
    const t = target as Record<string, unknown>;
    const checked = typeof t.url === "string" ? cleanHttpUrl(t.url) : null;
    if (!checked || checked.param !== t.param) throw new Error("SQLi plan target is invalid.");
    if (operation !== (connector === "SQLI_RCE" ? "EXECUTE_NONCE" : "READ_PROTECTED_SAMPLE") || accessClass !== (connector === "SQLI_RCE" ? "HOST_EXECUTION" : "DATA_READ")) throw new Error("SQLi plan operation is invalid.");
    if (connector === "SQLI_RCE") {
      const visitorScript = v.visitorScript === undefined ? null : parseVisitorScript(v.visitorScript);
      if (v.visitorScript !== undefined && !visitorScript) throw new Error("SQLi visitor script is invalid.");
      return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: checked, ...(visitorScript ? { visitorScript } : {}) };
    }
    if (v.visitorScript !== undefined) throw new Error("SQLi visitor script is only valid with SQLI_RCE.");
    if (typeof v.database !== "string" || typeof v.table !== "string" || !/^[a-z0-9_]{1,64}$/i.test(v.database) || !/^[a-z0-9_]{1,64}$/i.test(v.table)) throw new Error("SQLi sample scope must name one database and table.");
    return { connector, operation: "READ_PROTECTED_SAMPLE", accessClass: "DATA_READ", target: checked, database: v.database, table: v.table };
  }
  if (connector === "WORDPRESS_ADMIN") {
    const t = target as Record<string, unknown>;
    if (typeof t.origin !== "string" || typeof v.credentialArtifactId !== "string") throw new Error("WordPress plan is incomplete.");
    const hasSession = typeof v.sessionArtifactId === "string" && v.sessionArtifactId.length > 0;
    if (!hasSession && !v.credentialArtifactId) throw new Error("WordPress plan has no authentication artifact.");
    const checked = cleanBaseUrl(t.origin);
    if (!checked || checked.origin !== t.origin || checked.toString() !== `${t.origin}/`) throw new Error("WordPress plan origin is invalid.");
    if (operation !== "AUTHENTICATE_ADMIN" || accessClass !== "APP_ADMIN" || v.credentialArtifactId.length > 128) throw new Error("WordPress plan operation is invalid.");
    if (v.sessionArtifactId !== undefined && (typeof v.sessionArtifactId !== "string" || v.sessionArtifactId.length < 1 || v.sessionArtifactId.length > 128)) throw new Error("WordPress session artifact is invalid.");
    const visitorScript = v.visitorScript === undefined ? null : parseVisitorScript(v.visitorScript);
    if (v.visitorScript !== undefined && !visitorScript) throw new Error("WordPress visitor script is invalid.");
    return {
      connector, operation: "AUTHENTICATE_ADMIN", accessClass: "APP_ADMIN", target: { origin: t.origin },
      credentialArtifactId: v.credentialArtifactId,
      ...(typeof v.sessionArtifactId === "string" ? { sessionArtifactId: v.sessionArtifactId } : {}),
      ...(visitorScript ? { visitorScript } : {}),
    };
  }
  if (connector === "MYSQL_READ") {
    const t = target as Record<string, unknown>;
    if (typeof t.host !== "string" || !/^[a-z0-9.-]+$/i.test(t.host) || typeof t.port !== "number" || !Number.isInteger(t.port) || t.port < 1 || t.port > 65535) throw new Error("MySQL plan target is invalid.");
    if (typeof v.database !== "string" || typeof v.table !== "string" || typeof v.credentialArtifactId !== "string" || v.credentialArtifactId.length > 128) throw new Error("MySQL plan is incomplete.");
    if (operation !== "READ_ONE_ROW" || accessClass !== "DATA_READ" || !/^[a-z0-9_]{1,64}$/i.test(v.database) || !/^[a-z0-9_]{1,64}$/i.test(v.table)) throw new Error("MySQL plan operation is invalid.");
    return { connector, operation: "READ_ONE_ROW", accessClass: "DATA_READ", target: { host: t.host, port: t.port }, database: v.database, table: v.table, credentialArtifactId: v.credentialArtifactId };
  }
  if (connector === "POSTGRES_READ") {
    const t = target as Record<string, unknown>;
    if (typeof t.host !== "string" || !/^[a-z0-9.-]+$/i.test(t.host) || typeof t.port !== "number" || !Number.isInteger(t.port) || t.port < 1 || t.port > 65535) throw new Error("PostgreSQL plan target is invalid.");
    if (typeof v.database !== "string" || !/^[a-z0-9_]{1,64}$/i.test(v.database)) throw new Error("PostgreSQL plan database is invalid.");
    if (typeof v.credentialArtifactId !== "string" || v.credentialArtifactId.length > 128) throw new Error("PostgreSQL plan is missing its credential reference.");
    if (operation !== "READ_ONE_ROW" || accessClass !== "DATA_READ") throw new Error("PostgreSQL plan operation is invalid.");
    return { connector, operation: "READ_ONE_ROW", accessClass: "DATA_READ", target: { host: t.host, port: t.port }, database: v.database, credentialArtifactId: v.credentialArtifactId };
  }
  if (connector === "MONGO_READ" || connector === "REDIS_READ") {
    const t = target as Record<string, unknown>;
    if (typeof t.host !== "string" || !/^[a-z0-9.-]+$/i.test(t.host) || typeof t.port !== "number" || !Number.isInteger(t.port) || t.port < 1 || t.port > 65535) throw new Error("Database plan target is invalid.");
    const expected = connector === "MONGO_READ" ? "READ_ONE_DOCUMENT" : "READ_ONE_KEY";
    if (operation !== expected || accessClass !== "DATA_READ") throw new Error("Database plan operation is invalid.");
    return { connector, operation: expected, accessClass: "DATA_READ", target: { host: t.host, port: t.port } } as CampaignPlan;
  }
  if (connector === "ELASTIC_READ") {
    const t = target as Record<string, unknown>;
    if (typeof t.baseUrl !== "string") throw new Error("Elasticsearch plan target is invalid.");
    const checked = cleanBaseUrl(t.baseUrl);
    if (!checked || checked.origin !== t.baseUrl) throw new Error("Elasticsearch plan origin is invalid.");
    if (operation !== "READ_ONE_DOCUMENT" || accessClass !== "DATA_READ") throw new Error("Elasticsearch plan operation is invalid.");
    return { connector, operation: "READ_ONE_DOCUMENT", accessClass: "DATA_READ", target: { baseUrl: t.baseUrl } };
  }
  if (connector === "LFI_READ") {
    const t = target as Record<string, unknown>;
    const checked = typeof t.url === "string" ? cleanHttpUrl(t.url) : null;
    if (!checked || checked.param !== t.param) throw new Error("LFI plan target is invalid.");
    if (typeof v.file !== "string" || v.file.length < 1 || v.file.length > 200 || !/^[\x20-\x7e]+$/.test(v.file) || v.file.includes("://")) throw new Error("LFI plan file path is invalid.");
    if (operation !== "READ_ONE_FILE" || accessClass !== "DATA_READ") throw new Error("LFI plan operation is invalid.");
    return { connector, operation: "READ_ONE_FILE", accessClass: "DATA_READ", target: checked, file: v.file };
  }
  if (connector === "SSH_EXEC") {
    const t = target as Record<string, unknown>;
    if (typeof t.host !== "string" || !/^[a-z0-9.-]+$/i.test(t.host) || typeof t.port !== "number" || !Number.isInteger(t.port) || t.port < 1 || t.port > 65535) throw new Error("SSH plan target is invalid.");
    if (v.mode !== "PASSWORD" && v.mode !== "KEY") throw new Error("SSH plan mode is invalid.");
    if (typeof v.credentialArtifactId !== "string" || v.credentialArtifactId.length > 128) throw new Error("SSH plan is missing its credential reference.");
    if (operation !== "EXECUTE_NONCE" || accessClass !== "HOST_EXECUTION") throw new Error("SSH plan operation is invalid.");
    const usernames = v.mode === "KEY" && Array.isArray(v.usernames)
      ? (v.usernames as unknown[]).filter((name): name is string => typeof name === "string" && /^[a-zA-Z0-9_.-]{1,32}$/.test(name)).slice(0, 2)
      : [];
    if (v.usernames !== undefined && (!Array.isArray(v.usernames) || usernames.length !== (v.usernames as unknown[]).length || usernames.length > 2)) throw new Error("SSH plan usernames are invalid.");
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { host: t.host, port: t.port }, mode: v.mode, credentialArtifactId: v.credentialArtifactId, ...(usernames.length ? { usernames } : {}) };
  }
  if (connector === "SSTI_ECHO") {
    const t = target as Record<string, unknown>;
    const checked = typeof t.url === "string" ? cleanHttpUrl(t.url) : null;
    if (!checked || checked.param !== t.param) throw new Error("SSTI plan target is invalid.");
    if (operation !== "ECHO_EXPRESSION" || accessClass !== "CODE_EXECUTION") throw new Error("SSTI plan operation is invalid.");
    return { connector, operation: "ECHO_EXPRESSION", accessClass: "CODE_EXECUTION", target: checked };
  }
  if (connector === "CRLF_HEADER") {
    const t = target as Record<string, unknown>;
    const checked = typeof t.url === "string" ? cleanHttpUrl(t.url) : null;
    if (!checked || checked.param !== t.param) throw new Error("CRLF plan target is invalid.");
    if (operation !== "INJECT_HEADER" || accessClass !== "RESPONSE_CONTROL") throw new Error("CRLF plan operation is invalid.");
    return { connector, operation: "INJECT_HEADER", accessClass: "RESPONSE_CONTROL", target: checked };
  }
  if (connector === "OPEN_REDIRECT") {
    const t = target as Record<string, unknown>;
    const checked = typeof t.url === "string" ? cleanHttpUrl(t.url) : null;
    if (!checked || checked.param !== t.param) throw new Error("Redirect plan target is invalid.");
    if (typeof v.canary !== "string" || v.canary.length > 2000) throw new Error("Redirect plan canary is invalid.");
    const canary = cleanBaseUrl(v.canary);
    if (!canary || !["http:", "https:"].includes(canary.protocol)) throw new Error("Redirect plan canary must be an http(s) URL.");
    if (operation !== "FOLLOW_CANARY" || accessClass !== "REDIRECT_CONTROL") throw new Error("Redirect plan operation is invalid.");
    return { connector, operation: "FOLLOW_CANARY", accessClass: "REDIRECT_CONTROL", target: checked, canary: v.canary };
  }
  if (connector === "HOST_HEADER") {
    const t = target as Record<string, unknown>;
    if (typeof t.url !== "string") throw new Error("Host-header plan target is invalid.");
    const checked = cleanBaseUrl(t.url);
    if (!checked) throw new Error("Host-header plan URL is invalid.");
    if (operation !== "FORGE_HOST" || accessClass !== "RESPONSE_CONTROL") throw new Error("Host-header plan operation is invalid.");
    return { connector, operation: "FORGE_HOST", accessClass: "RESPONSE_CONTROL", target: { url: checked.toString() } };
  }
  if (connector === "XXE_READ") {
    const t = target as Record<string, unknown>;
    if (typeof t.url !== "string") throw new Error("XXE plan target is invalid.");
    const checkedUrl = cleanBaseUrl(t.url);
    if (!checkedUrl) throw new Error("XXE plan URL is invalid.");
    if (typeof v.file !== "string" || v.file.length < 1 || v.file.length > 200 || !/^[\x20-\x7e]+$/.test(v.file) || v.file.includes("://")) throw new Error("XXE plan file path is invalid.");
    if (operation !== "READ_ONE_FILE" || accessClass !== "DATA_READ") throw new Error("XXE plan operation is invalid.");
    return { connector, operation: "READ_ONE_FILE", accessClass: "DATA_READ", target: { url: checkedUrl.toString() }, file: v.file };
  }
  if (connector === "JWT_FORGE") {
    const t = target as Record<string, unknown>;
    if (typeof t.url !== "string") throw new Error("JWT plan target is invalid.");
    const checkedUrl = cleanBaseUrl(t.url);
    if (!checkedUrl) throw new Error("JWT plan URL is invalid.");
    if (typeof v.token !== "string" || !/^eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{0,}$/.test(v.token) || v.token.length > 8192) throw new Error("JWT plan token is invalid.");
    const via = v.via as Record<string, unknown> | undefined;
    if (!via || (via.kind !== "header" && via.kind !== "cookie" && via.kind !== "param") || typeof via.name !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(via.name)) throw new Error("JWT plan delivery is invalid.");
    if (operation !== "FORGE_TOKEN" || accessClass !== "APP_ADMIN") throw new Error("JWT plan operation is invalid.");
    return { connector, operation: "FORGE_TOKEN", accessClass: "APP_ADMIN", target: { url: checkedUrl.toString() }, token: v.token, via: { kind: via.kind, name: via.name } };
  }
  if (connector === "REQ_SMUGGLE") {
    const t = target as Record<string, unknown>;
    if (typeof t.url !== "string") throw new Error("Smuggle plan target is invalid.");
    const checkedUrl = cleanBaseUrl(t.url);
    if (!checkedUrl) throw new Error("Smuggle plan URL is invalid.");
    if (operation !== "DESYNC_PROBE" || accessClass !== "RESPONSE_CONTROL") throw new Error("Smuggle plan operation is invalid.");
    return { connector, operation: "DESYNC_PROBE", accessClass: "RESPONSE_CONTROL", target: { url: checkedUrl.toString() } };
  }
  if (connector === "NEMESIIS_RCE") {
    const t = target as Record<string, unknown>;
    if (typeof t.url !== "string") throw new Error("NemesIIS plan target is invalid.");
    const checkedUrl = cleanBaseUrl(t.url);
    if (!checkedUrl) throw new Error("NemesIIS plan URL is invalid.");
    if (operation !== "EXECUTE_NONCE" || accessClass !== "HOST_EXECUTION") throw new Error("NemesIIS plan operation is invalid.");
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { url: checkedUrl.toString() } };
  }
  if (connector === "REACT2SHELL_RCE") {
    const t = target as Record<string, unknown>;
    if (typeof t.url !== "string") throw new Error("RCE plan target is invalid.");
    const checkedUrl = cleanBaseUrl(t.url);
    if (!checkedUrl) throw new Error("RCE plan URL is invalid.");
    if (operation !== "EXECUTE_NONCE" || accessClass !== "HOST_EXECUTION") throw new Error("RCE plan operation is invalid.");
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { url: checkedUrl.toString() } };
  }
  if (connector === "G4F_EXEC" || connector === "MCP_PY_EXEC") {
    const t = target as Record<string, unknown>;
    if (typeof t.baseUrl !== "string") throw new Error("MCP service plan target is invalid.");
    const checked = cleanBaseUrl(t.baseUrl);
    if (!checked || checked.origin !== t.baseUrl) throw new Error("MCP service plan origin is invalid.");
    if (operation !== "EXECUTE_NONCE" || accessClass !== "HOST_EXECUTION") throw new Error("MCP service plan operation is invalid.");
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { baseUrl: t.baseUrl } };
  }
  if (connector === "ROLLER_OGNL_RCE") {
    const t = target as Record<string, unknown>;
    if (typeof t.url !== "string") throw new Error("Roller plan target is invalid.");
    const checkedUrl = cleanBaseUrl(t.url);
    if (!checkedUrl) throw new Error("Roller plan URL is invalid.");
    if (operation !== "EXECUTE_NONCE" || accessClass !== "HOST_EXECUTION") throw new Error("Roller plan operation is invalid.");
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { url: checkedUrl.toString() } };
  }
  if (connector === "WEBMIN_PAM_RCE") {
    const t = target as Record<string, unknown>;
    if (typeof t.baseUrl !== "string") throw new Error("Webmin plan target is invalid.");
    const checked = cleanBaseUrl(t.baseUrl);
    if (!checked || checked.origin !== t.baseUrl) throw new Error("Webmin plan origin is invalid.");
    if (operation !== "EXECUTE_NONCE" || accessClass !== "HOST_EXECUTION") throw new Error("Webmin plan operation is invalid.");
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { baseUrl: t.baseUrl } };
  }
  if (connector === "DAPTIN_OLRIC_CACHE") {
    const t = target as Record<string, unknown>;
    if (typeof t.baseUrl !== "string") throw new Error("Daptin plan target is invalid.");
    const checked = cleanBaseUrl(t.baseUrl);
    if (!checked || checked.origin !== t.baseUrl) throw new Error("Daptin plan origin is invalid.");
    if (typeof t.olricPort !== "number" || !Number.isInteger(t.olricPort) || t.olricPort < 1 || t.olricPort > 65535) throw new Error("Daptin plan Olric port is invalid.");
    if (operation !== "WRITE_CACHE_NONCE" || accessClass !== "SERVICE_ACCESS") throw new Error("Daptin plan operation is invalid.");
    return { connector, operation: "WRITE_CACHE_NONCE", accessClass: "SERVICE_ACCESS", target: { baseUrl: t.baseUrl, olricPort: t.olricPort } };
  }
  if (connector === "GRAV_SSTI") {
    const t = target as Record<string, unknown>;
    if (typeof t.url !== "string") throw new Error("Grav plan target is invalid.");
    const checkedUrl = cleanBaseUrl(t.url);
    if (!checkedUrl) throw new Error("Grav plan URL is invalid.");
    if (typeof v.credentialArtifactId !== "string" || v.credentialArtifactId.length > 128) throw new Error("Grav plan is missing its credential reference.");
    if (operation !== "EXECUTE_NONCE" || accessClass !== "HOST_EXECUTION") throw new Error("Grav plan operation is invalid.");
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { url: checkedUrl.toString() }, credentialArtifactId: v.credentialArtifactId };
  }
  if (connector === "WPMCP_ADMIN") {
    const t = target as Record<string, unknown>;
    if (typeof t.origin !== "string" || typeof v.token !== "string" || !/^[A-Za-z0-9_-]{6,160}$/.test(v.token)) throw new Error("WPMCP plan is invalid.");
    const checked = cleanBaseUrl(t.origin);
    if (!checked || checked.origin !== t.origin || checked.toString() !== `${t.origin}/`) throw new Error("WPMCP plan origin is invalid.");
    if (operation !== "CREATE_ADMIN" || accessClass !== "APP_ADMIN") throw new Error("WPMCP plan operation is invalid.");
    return { connector, operation: "CREATE_ADMIN", accessClass: "APP_ADMIN", target: { origin: t.origin }, token: v.token };
  }
  if (connector === "WSUS_RCE") {
    const t = target as Record<string, unknown>;
    if (typeof t.baseUrl !== "string") throw new Error("WSUS plan target is invalid.");
    const checked = cleanBaseUrl(t.baseUrl);
    if (!checked || checked.origin !== t.baseUrl) throw new Error("WSUS plan origin is invalid.");
    if (operation !== "EXECUTE_NONCE" || accessClass !== "HOST_EXECUTION") throw new Error("WSUS plan operation is invalid.");
    return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { baseUrl: t.baseUrl } };
  }
  if (connector === "ETERNALBLUE_RCE") {
    const t = target as Record<string, unknown>;
    if (typeof t.host !== "string" || !/^[a-z0-9.-]+$/i.test(t.host) || typeof t.port !== "number" || !Number.isInteger(t.port) || t.port < 1 || t.port > 65535) throw new Error("SMB plan target is invalid.");
    if (operation !== "CHECK_VULNERABLE" || accessClass !== "SERVICE_ACCESS") throw new Error("SMB plan operation is invalid.");
    return { connector, operation: "CHECK_VULNERABLE", accessClass: "SERVICE_ACCESS", target: { host: t.host, port: t.port } };
  }
  if (connector === "PANEL_ADMIN") {
    const t = target as Record<string, unknown>;
    if (typeof t.baseUrl !== "string") throw new Error("Panel plan target is invalid.");
    const baseUrl = cleanServiceBaseUrl(t.baseUrl);
    if (!baseUrl || baseUrl !== t.baseUrl) throw new Error("Panel plan target is invalid.");
    const panel = PANEL_IDS.includes(v.panel as PanelId) ? (v.panel as PanelId) : null;
    if (!panel) throw new Error("Panel plan panel is invalid.");
    if (typeof v.credentialArtifactId !== "string" || v.credentialArtifactId.length > 128) throw new Error("Panel plan is missing its credential reference.");
    const needsCredential = PANEL_NEEDS_CREDENTIAL[panel];
    if (operation !== (needsCredential ? "AUTHENTICATE_ADMIN" : "CHECK_SERVICE") || accessClass !== (needsCredential ? "APP_ADMIN" : "SERVICE_ACCESS")) {
      throw new Error("Panel plan operation is invalid.");
    }
    return {
      connector,
      operation: needsCredential ? "AUTHENTICATE_ADMIN" : "CHECK_SERVICE",
      accessClass: needsCredential ? "APP_ADMIN" : "SERVICE_ACCESS",
      target: { baseUrl },
      panel,
      credentialArtifactId: v.credentialArtifactId,
    };
  }
  const t = target as Record<string, unknown>;
  if (typeof t.baseUrl !== "string") throw new Error("Service plan target is invalid.");
  const checked = cleanBaseUrl(t.baseUrl);
  if (!checked || checked.toString() !== `${t.baseUrl}/`) throw new Error("Service plan origin is invalid.");
  if (connector === "OLLAMA_HOST") {
    if (operation !== "HOST_MODEL" || accessClass !== "SERVICE_ACCESS") throw new Error("Ollama plan operation is invalid.");
    if (typeof v.model !== "string" || !/^[A-Za-z0-9._:/-]{1,160}$/.test(v.model)) throw new Error("Ollama model id is invalid.");
    return { connector, operation: "HOST_MODEL", accessClass: "SERVICE_ACCESS", target: { baseUrl: t.baseUrl }, model: v.model };
  }
  if (operation !== "EXECUTE_NONCE" || accessClass !== "HOST_EXECUTION") throw new Error("Service plan operation is invalid.");
  return { connector, operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { baseUrl: t.baseUrl } };
}

export function canonicalPlan(plan: CampaignPlan): string {
  const checked = parsePlan(JSON.stringify(plan));
  // Sorted recursively so any semantically identical approval has one hash.
  const sort = (value: unknown): unknown => Array.isArray(value) ? value.map(sort) : value && typeof value === "object"
    ? Object.fromEntries(Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => [k, sort(v)])) : value;
  return JSON.stringify(sort(checked));
}

export function hashPlan(plan: CampaignPlan): string {
  return createHash("sha256").update(canonicalPlan(plan), "utf8").digest("hex");
}

export /** UI/report label: identity only, never credential values. */
function targetLabel(plan: CampaignPlan): string {
  switch (plan.connector) {
    case "SQLI_DATA": return `${plan.target.url} [${plan.target.param}] ${plan.database}/${plan.table}`;
    case "SQLI_RCE": return `${plan.target.url} [${plan.target.param}]`;
    case "WORDPRESS_ADMIN": return plan.target.origin;
    case "MYSQL_READ": return `${plan.target.host}:${plan.target.port}/${plan.database}/${plan.table}`;
    case "RAY_EXEC": case "JUPYTER_EXEC": case "DOCKER_EXEC": return plan.target.baseUrl;
    case "OLLAMA_HOST": return `${plan.target.baseUrl} :: ${plan.model}`;
    case "POSTGRES_READ": return `${plan.target.host}:${plan.target.port}/${plan.database}`;
    case "MONGO_READ": case "REDIS_READ": return `${plan.target.host}:${plan.target.port}`;
    case "ELASTIC_READ": return plan.target.baseUrl;
    case "LFI_READ": return `${plan.target.url} [${plan.target.param}] ${plan.file}`;
    case "SSH_EXEC": return `${plan.target.host}:${plan.target.port} (${plan.mode})`;
    case "SSTI_ECHO":
    case "CRLF_HEADER": return `${plan.target.url} [${plan.target.param}]`;
    case "OPEN_REDIRECT": return `${plan.target.url} [${plan.target.param}] -> ${plan.canary}`;
    case "HOST_HEADER":
    case "REQ_SMUGGLE": return plan.target.url;
    case "XXE_READ": return `${plan.target.url} ${plan.file}`;
    case "JWT_FORGE": return `${plan.target.url} (via ${plan.via.kind}:${plan.via.name})`;
    case "NEMESIIS_RCE": return plan.target.url;
    case "REACT2SHELL_RCE": return plan.target.url;
    case "WPMCP_ADMIN": return plan.target.origin;
    case "WSUS_RCE": return plan.target.baseUrl;
    case "GRAV_SSTI": return plan.target.url;
    case "ETERNALBLUE_RCE": return `${plan.target.host}:${plan.target.port}`;
    case "G4F_EXEC": case "MCP_PY_EXEC": case "WEBMIN_PAM_RCE": return plan.target.baseUrl;
    case "ROLLER_OGNL_RCE": return plan.target.url;
    case "DAPTIN_OLRIC_CACHE": return `${plan.target.baseUrl} (olric :${plan.target.olricPort})`;
    case "PANEL_ADMIN": return `${plan.panel} ${plan.target.baseUrl}`;
  }
}

/** Public-address checks are necessary but never substitute for exact scope. */
export async function assertPublicPlanTarget(plan: CampaignPlan): Promise<void> {
  const { resolvePublicHost } = await import("../scanners/net-probe");
  if (plan.connector === "MYSQL_READ" || plan.connector === "POSTGRES_READ" || plan.connector === "MONGO_READ" || plan.connector === "REDIS_READ" || plan.connector === "SSH_EXEC" || plan.connector === "ETERNALBLUE_RCE") {
    await resolvePublicHost(plan.target.host);
  } else if (plan.connector === "ELASTIC_READ" || plan.connector === "WSUS_RCE") {
    const { assertPublicUrl } = await import("../scanners/ssrf");
    await assertPublicUrl(plan.target.baseUrl);
  } else if (plan.connector === "LFI_READ") {
    const { assertPublicUrl } = await import("../scanners/ssrf");
    await assertPublicUrl(plan.target.url);
  } else {
    const { assertPublicUrl } = await import("../scanners/ssrf");
    if (["RAY_EXEC", "JUPYTER_EXEC", "DOCKER_EXEC", "OLLAMA_HOST", "G4F_EXEC", "MCP_PY_EXEC", "WEBMIN_PAM_RCE", "DAPTIN_OLRIC_CACHE"].includes(plan.connector)) {
      await assertPublicUrl((plan as Extract<CampaignPlan, { target: { baseUrl: string } }>).target.baseUrl);
    } else if (plan.connector === "WORDPRESS_ADMIN" || plan.connector === "WPMCP_ADMIN") {
      await assertPublicUrl(plan.target.origin);
    } else if (plan.connector === "PANEL_ADMIN") {
      await assertPublicUrl(plan.target.baseUrl);
    } else if (plan.connector === "SQLI_DATA" || plan.connector === "SQLI_RCE" || plan.connector === "SSTI_ECHO" || plan.connector === "CRLF_HEADER" || plan.connector === "OPEN_REDIRECT" || plan.connector === "HOST_HEADER" || plan.connector === "XXE_READ" || plan.connector === "JWT_FORGE" || plan.connector === "REQ_SMUGGLE" || plan.connector === "NEMESIIS_RCE" || plan.connector === "REACT2SHELL_RCE" || plan.connector === "GRAV_SSTI" || plan.connector === "ROLLER_OGNL_RCE") {
      await assertPublicUrl(plan.target.url);
    }
  }
}
