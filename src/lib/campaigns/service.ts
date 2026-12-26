import { randomUUID } from "node:crypto";
import { prisma } from "../db";
import { detectExploitKind } from "../exploits/types";
import { assertActiveAdmin, assertAuthorizedScanConfig } from "./access-control";
import {
  assertPublicPlanTarget,
  canonicalPlan,
  candidatePlan,
  cleanVisitorScriptUrl,
  CONNECTOR_KIND,
  hashPlan,
  operationBudget,
  parsePlan,
  responseByteCap,
  targetLabel,
  type CampaignPlan,
  type CertifiedConnector,
  type VisitorScript,
} from "./connectors";
import { packCredential, storeCredential } from "./vault";

const APPROVAL_TTL_MS = 15 * 60_000;
const LEASE_MS = 2 * 60_000;
const REARM_COOLDOWN_MS = 10 * 60_000;
const DUPLICATE_PLAN_ERROR = "An active campaign already contains this exact plan. Resolve that campaign before preparing another identical plan.";

export class CampaignError extends Error {
  readonly status: number;

  constructor(message: string, status = 409) {
    super(message);
    this.name = "CampaignError";
    this.status = status;
  }
}

type PrepareInput = {
  findingId: string;
  connector: CertifiedConnector;
  storeSecrets?: boolean;
  autoReport?: boolean;
  credential?: { username: string; password: string; database?: string; table?: string };
  resource?: { database: string; table: string };
  accessArtifactId?: string;
  /** OLLAMA_HOST target model; approved before download. */
  model?: string;
  /** LFI_READ / XXE_READ file path, approved before the request. */
  file?: string;
  /** SSH_EXEC private key (PEM). One of password or key is required. */
  privateKey?: string;
  /** Bounded username candidates for key auth (max 2). */
  usernames?: string[];
  /** OPEN_REDIRECT canary URL, approved before the request. */
  canary?: string;
  /** JWT_FORGE token to forge against. */
  token?: string;
  /** JWT_FORGE delivery: where the token is sent. */
  via?: { kind: "header" | "cookie" | "param"; name: string };
  persistence?: boolean;
  autoDump?: boolean;
  /** Optional visitor script planted with persistence (WORDPRESS_ADMIN / SQLI_RCE). */
  visitorScript?: { url: string; skipLoggedIn?: boolean };
};

async function audit(campaignId: string, actorUserId: string | null, action: string, detail?: string): Promise<void> {
  await prisma.campaignAuditEvent.create({ data: { campaignId, actorUserId, action, detail: detail?.slice(0, 1000) } });
}

export async function prepareCampaign(userId: string, input: PrepareInput) {
  await assertActiveAdmin(userId);
  await reconcileExpiredCampaigns();
  if (!(input.connector in CONNECTOR_KIND)) throw new CampaignError("Unsupported connector.", 400);
  const visitorScript = readVisitorScript(input);
  if (visitorScript && input.connector !== "WORDPRESS_ADMIN" && input.connector !== "SQLI_RCE") {
    throw new CampaignError("Visitor script injection is supported for WORDPRESS_ADMIN and SQLI_RCE only.", 400);
  }
  const finding = await prisma.finding.findFirst({
    where: { id: input.findingId, scan: { target: { userId } }, scanId: { not: "" } },
    include: { scan: { include: { target: true } } },
  });
  if (!finding) throw new CampaignError("Finding not found.", 404);
  if (finding.scan.status !== "DONE") throw new CampaignError("Only completed scans can supply campaign candidates.", 400);
  assertAuthorizedScanConfig(finding.scan.target.scanConfig);
  if (detectExploitKind(finding) !== CONNECTOR_KIND[input.connector] || !CERTIFIED_KIND_CHECK(input.connector, finding)) {
    throw new CampaignError("The selected connector does not match the verified finding.", 400);
  }
  const recent = await prisma.exploitRun.findFirst({
    where: { findingId: finding.id, kind: CONNECTOR_KIND[input.connector], success: true, createdAt: { gt: new Date(Date.now() - REARM_COOLDOWN_MS) } },
    select: { id: true },
  });
  if (recent) throw new CampaignError("A successful run on this finding is still within the re-arm cooldown.");
  const activeCount = await prisma.exploitCampaign.count({ where: { creatorId: userId, status: { in: ["AWAITING_APPROVAL", "QUEUED", "RUNNING", "COMMAND_RUNNING", "CANCEL_REQUESTED"] } } });
  if (activeCount >= 10) throw new CampaignError("Approve, execute, cancel, or reconcile an active campaign before preparing more.");

  const candidate = candidatePlan(input.connector, finding);
  if (!candidate) throw new CampaignError("A precise target and connector prerequisite could not be established. No payload was sent.", 422);
  let plan: CampaignPlan;
  let credential: { username: string; password: string } | null = null;
  if (input.connector === "SQLI_DATA") {
    if (candidate.connector !== "SQLI_DATA") throw new CampaignError("Invalid connector proposal.", 400);
    const database = input.resource?.database ?? "";
    const table = input.resource?.table ?? "";
    if (!/^[a-z0-9_]{1,64}$/i.test(database) || !/^[a-z0-9_]{1,64}$/i.test(table)) {
      throw new CampaignError("SQLi sampling requires an explicit database and table; broad dumping is not approved.", 400);
    }
    plan = { ...candidate, database, table };
  } else if (input.connector === "SQLI_RCE") {
    if (candidate.connector !== "SQLI_RCE") throw new CampaignError("Invalid connector proposal.", 400);
    plan = { ...candidate, ...(visitorScript ? { visitorScript } : {}) };
  } else if (input.connector === "RAY_EXEC" || input.connector === "JUPYTER_EXEC" || input.connector === "DOCKER_EXEC") {
    if (candidate.connector !== input.connector) throw new CampaignError("Invalid connector proposal.", 400);
    plan = candidate;
  } else if (input.connector === "OLLAMA_HOST") {
    if (candidate.connector !== "OLLAMA_HOST") throw new CampaignError("Invalid connector proposal.", 400);
    const model = input.model?.trim() ?? "";
    if (!/^[A-Za-z0-9._:/-]{1,160}$/.test(model)) throw new CampaignError("Enter one valid Ollama model ID.", 400);
    plan = { ...candidate, model };
  } else if (input.connector === "POSTGRES_READ") {
    if (candidate.connector !== "POSTGRES_READ") throw new CampaignError("Invalid connector proposal.", 400);
    credential = readCredentialInput(input, false);
    const database = input.credential?.database ?? "";
    if (!/^[a-z0-9_]{1,64}$/i.test(database)) throw new CampaignError("Choose one PostgreSQL database.", 400);
    plan = { ...candidate, database, credentialArtifactId: "pending" };
  } else if (input.connector === "MONGO_READ" || input.connector === "REDIS_READ") {
    if (candidate.connector !== input.connector) throw new CampaignError("Invalid connector proposal.", 400);
    plan = candidate;
  } else if (input.connector === "ELASTIC_READ") {
    if (candidate.connector !== "ELASTIC_READ") throw new CampaignError("Invalid connector proposal.", 400);
    plan = candidate;
  } else if (input.connector === "LFI_READ") {
    if (candidate.connector !== "LFI_READ") throw new CampaignError("Invalid connector proposal.", 400);
    const file = input.file?.trim() || candidate.file;
    if (!/^[\x20-\x7e]{1,200}$/.test(file) || file.includes("://")) throw new CampaignError("Enter one printable file path (no scheme).", 400);
    plan = { ...candidate, file };
  } else if (input.connector === "SSH_EXEC") {
    if (candidate.connector !== "SSH_EXEC") throw new CampaignError("Invalid connector proposal.", 400);
    const supplied = readCredentialInput(input, true);
    const key = input.privateKey?.trim() ?? "";
    if (key && !/-----BEGIN [A-Z ]+PRIVATE KEY-----/.test(key)) throw new CampaignError("The private key must be one PEM block.", 400);
    if (!key && !supplied.password) throw new CampaignError("Provide one SSH password or one private key.", 400);
    plan = { ...candidate, mode: key ? "KEY" : "PASSWORD", credentialArtifactId: "pending", ...(key ? { usernames: normalizeSshUsernames(input.usernames, supplied.username) } : {}) };
    // Key auth stores the PEM as the secret; password auth stores the password.
    credential = { username: supplied.username, password: key || supplied.password };
  } else if (input.connector === "WORDPRESS_ADMIN") {
    if (candidate.connector !== "WORDPRESS_ADMIN") throw new CampaignError("Invalid connector proposal.", 400);
    if (input.accessArtifactId) {
      const session = await prisma.accessArtifact.findFirst({
        where: { id: input.accessArtifactId, userId, provider: "wordpress_session", status: "ACTIVE", OR: [{ expiresAt: null }, { expiresAt: { gt: new Date() } }] },
      });
      if (!session) throw new CampaignError("Selected WordPress session is unavailable, expired, or burned.", 409);
      if (session.target !== candidate.target.origin) throw new CampaignError("Selected WordPress session belongs to a different origin.", 409);
      plan = { ...candidate, credentialArtifactId: "", sessionArtifactId: session.id, ...(visitorScript ? { visitorScript } : {}) };
    } else {
      credential = readCredentialInput(input, false);
      plan = { ...candidate, credentialArtifactId: "pending", ...(visitorScript ? { visitorScript } : {}) };
    }
  } else if (input.connector === "WPMCP_ADMIN") {
    if (candidate.connector !== "WPMCP_ADMIN") throw new CampaignError("Invalid connector proposal.", 400);
    plan = candidate;
  } else if (input.connector === "GRAV_SSTI") {
    if (candidate.connector !== "GRAV_SSTI") throw new CampaignError("Invalid connector proposal.", 400);
    credential = readCredentialInput(input, false);
    plan = { ...candidate, credentialArtifactId: "pending" };
  } else if (input.connector === "PANEL_ADMIN") {
    if (candidate.connector !== "PANEL_ADMIN") throw new CampaignError("Invalid connector proposal.", 400);
    // Open-service panels (Solr, YARN, etcd, Consul) accept an empty password.
    credential = readCredentialInput(input, candidate.accessClass === "SERVICE_ACCESS");
    plan = { ...candidate, credentialArtifactId: "pending" };
  } else if (input.connector === "REACT2SHELL_RCE" || input.connector === "WSUS_RCE" || input.connector === "ETERNALBLUE_RCE" || input.connector === "SSTI_ECHO" || input.connector === "CRLF_HEADER" || input.connector === "HOST_HEADER" || input.connector === "REQ_SMUGGLE" || input.connector === "NEMESIIS_RCE" || input.connector === "G4F_EXEC" || input.connector === "MCP_PY_EXEC" || input.connector === "ROLLER_OGNL_RCE" || input.connector === "WEBMIN_PAM_RCE" || input.connector === "DAPTIN_OLRIC_CACHE") {
    if (candidate.connector !== input.connector) throw new CampaignError("Invalid connector proposal.", 400);
    plan = candidate;
  } else if (input.connector === "OPEN_REDIRECT") {
    if (candidate.connector !== "OPEN_REDIRECT") throw new CampaignError("Invalid connector proposal.", 400);
    const canary = input.canary?.trim() || candidate.canary;
    let canaryUrl: URL;
    try {
      canaryUrl = new URL(canary);
    } catch {
      throw new CampaignError("Enter one valid canary URL.", 400);
    }
    if (!["http:", "https:"].includes(canaryUrl.protocol)) throw new CampaignError("The canary must be an http(s) URL.", 400);
    plan = { ...candidate, canary: canaryUrl.toString() };
  } else if (input.connector === "XXE_READ") {
    if (candidate.connector !== "XXE_READ") throw new CampaignError("Invalid connector proposal.", 400);
    const file = input.file?.trim() || candidate.file;
    if (!/^[\x20-\x7e]{1,200}$/.test(file) || file.includes("://")) throw new CampaignError("Enter one printable file path (no scheme).", 400);
    plan = { ...candidate, file };
  } else if (input.connector === "JWT_FORGE") {
    if (candidate.connector !== "JWT_FORGE") throw new CampaignError("Invalid connector proposal.", 400);
    const token = input.token?.trim() || candidate.token;
    if (!/^eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{0,}$/.test(token) || token.length > 8192) throw new CampaignError("Enter one valid JWT (dot-separated segments).", 400);
    const viaName = input.via?.name?.trim() || candidate.via.name;
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(viaName)) throw new CampaignError("Enter a valid header, cookie, or parameter name.", 400);
    const viaKind = input.via?.kind ?? candidate.via.kind;
    plan = { ...candidate, token, via: { kind: viaKind, name: viaName } };
  } else {
    if (candidate.connector !== "MYSQL_READ") throw new CampaignError("Invalid connector proposal.", 400);
    credential = readCredentialInput(input, true);
    const database = input.credential?.database ?? "";
    const table = input.credential?.table ?? "";
    if (!/^[a-z0-9_]{1,64}$/i.test(database) || !/^[a-z0-9_]{1,64}$/i.test(table)) {
      throw new CampaignError("Choose one database and one table containing only letters, digits, and underscores.", 400);
    }
    plan = { ...candidate, database, table, credentialArtifactId: "pending" };
  }
  await assertPublicPlanTarget(plan); // exact scope is validated again at dispatch.
  const campaign = await prisma.exploitCampaign.create({
    data: {
      creatorId: userId,
      findingId: finding.id,
      scanId: finding.scanId,
      kind: CONNECTOR_KIND[input.connector],
      connector: input.connector,
      target: targetLabel(plan),
      planJson: canonicalPlan(plan),
      planHash: randomUUID(),
      expiresAt: new Date(Date.now() + APPROVAL_TTL_MS),
      status: "PREPARING",
      persistence: input.persistence === true,
      autoDump: input.autoDump === true,
      storeSecrets: input.storeSecrets === true,
      autoReport: input.autoReport === true,
      operationBudget: operationBudget(input.connector, input.persistence === true),
      responseByteCap: responseByteCap(input.connector, input.persistence === true),
    },
    select: { id: true },
  });
  try {
    if (credential) {
      const artifact = await storeCredential({
        campaignId: campaign.id,
        userId,
        provider: input.connector === "WORDPRESS_ADMIN" ? "wordpress" : input.connector === "GRAV_SSTI" ? "grav" : input.connector === "MYSQL_READ" ? "mysql" : input.connector === "SSH_EXEC" ? "ssh" : input.connector === "PANEL_ADMIN" ? "panel" : "postgres",
        username: credential.username,
        secret: packCredential(credential.username, credential.password),
      });
      if (plan.connector !== "WORDPRESS_ADMIN" && plan.connector !== "GRAV_SSTI" && plan.connector !== "MYSQL_READ" && plan.connector !== "POSTGRES_READ" && plan.connector !== "SSH_EXEC" && plan.connector !== "PANEL_ADMIN") {
        throw new CampaignError("Credential envelope was bound to an unexpected connector; no payload was dispatched.");
      }
      plan = { ...plan, credentialArtifactId: artifact.id };
    }
    const canonical = canonicalPlan(plan);
    const finalHash = hashPlan(plan);
    // Historical CANCELLED/DONE rows retain their hash for audit, so lookup by
    // plan hash is not unique; only an active equivalent blocks a new plan.
    const equivalent = await prisma.exploitCampaign.findFirst({
      where: {
        planHash: finalHash,
        id: { not: campaign.id },
        OR: [
          { status: { in: ["RUNNING", "COMMAND_RUNNING", "CANCEL_REQUESTED", "RECONCILE_REQUIRED"] } },
          { expiresAt: { gt: new Date() }, status: { in: ["PREPARING", "AWAITING_APPROVAL", "QUEUED"] } },
        ],
      },
      select: { id: true },
    });
    if (equivalent) throw new CampaignError(DUPLICATE_PLAN_ERROR);
    const final = await prisma.exploitCampaign.update({
      where: { id: campaign.id },
      data: {
        planJson: canonical,
        planHash: finalHash,
        target: targetLabel(plan),
        status: "AWAITING_APPROVAL",
        steps: { create: { status: "PREPARED" } },
      },
      include: { steps: true },
    });
    await audit(final.id, userId, "PREPARED", `${final.connector}; approval expires in 15 minutes; no exploit payload sent`);
    return final;
  } catch (error) {
    // A duplicate proposal must not retain the only allowed hash forever. Its
    // pre-dispatch cancellation leaves the original active plan untouched.
    const duplicate = error instanceof CampaignError && error.message === DUPLICATE_PLAN_ERROR;
    await prisma.exploitCampaign.update({
      where: { id: campaign.id },
      data: { status: duplicate ? "CANCELLED" : "ERROR", error: "Preparation stopped before approval; no payload was dispatched." },
    }).catch(() => null);
    throw error;
  }
}

/** Visitor script is only valid together with persistence, on supported connectors. */
function readVisitorScript(input: PrepareInput): VisitorScript | undefined {
  if (!input.visitorScript) return undefined;
  if (input.persistence !== true) throw new CampaignError("A visitor script is planted only when persistence is enabled.", 400);
  const raw = typeof input.visitorScript.url === "string" ? input.visitorScript.url.trim() : "";
  const url = cleanVisitorScriptUrl(raw);
  if (!url) throw new CampaignError("Enter one http(s) visitor script URL (max 2000 characters, no embedded credentials).", 400);
  return { url, skipLoggedIn: input.visitorScript.skipLoggedIn !== false };
}

function normalizeSshUsernames(input: string[] | undefined, fallback: string): string[] {
  const names = [fallback, ...(input ?? [])]
    .map((name) => name.trim())
    .filter((name) => /^[a-zA-Z0-9_.-]{1,32}$/.test(name));
  return [...new Set(names)].slice(0, 2);
}

function readCredentialInput(input: PrepareInput, allowEmptyPassword: boolean): { username: string; password: string } {  const c = input.credential;
  if (!c || typeof c.username !== "string" || typeof c.password !== "string" || !c.username.trim() || c.username.length > 128 || c.password.length > 4096 || (!allowEmptyPassword && !c.password)) {
    throw new CampaignError("Supply one explicit credential. Default credential spraying is not a campaign.", 400);
  }
  if (/[\0\r\n]/.test(c.username)) throw new CampaignError("Credential identity contains an unsupported separator.", 400);
  return { username: c.username, password: c.password };
}

// Detection supplies a candidate, never proof. Service and port checks are
// deliberately fixed here so an operator cannot turn one service into another.
function CERTIFIED_KIND_CHECK(connector: CertifiedConnector, finding: { title: string; description: string; evidence: string | null }): boolean {
  if (connector === "RAY_EXEC") return /\bray\b/i.test(`${finding.title} ${finding.description}`);
  if (connector === "JUPYTER_EXEC") return /\bjupyter\b/i.test(`${finding.title} ${finding.description}`);
  if (connector === "DOCKER_EXEC") return /\bdocker\b/i.test(`${finding.title} ${finding.description}`);
  if (connector === "OLLAMA_HOST") return /\bollama\b|openai-compatible/i.test(`${finding.title} ${finding.description}`);
  if (connector === "WORDPRESS_ADMIN") return /\bwordpress\b|\bwp-login\b|\bwp-admin\b/i.test(`${finding.title} ${finding.description}`);
  if (connector === "MYSQL_READ") return /\b(?:mysql|mariadb)\b/i.test(`${finding.title} ${finding.description}`);
  if (connector === "POSTGRES_READ") return /\b(?:postgres(?:ql)?|pgsql)\b/i.test(`${finding.title} ${finding.description}`);
  if (connector === "MONGO_READ") return /\bmongo(?:db)?\b/i.test(`${finding.title} ${finding.description}`);
  if (connector === "REDIS_READ") return /\bredis\b/i.test(`${finding.title} ${finding.description}`);
  if (connector === "ELASTIC_READ") return /\belastic(?:search)?\b/i.test(`${finding.title} ${finding.description}`);
  if (connector === "LFI_READ") return /\blfi\b|local file inclusion|path traversal|file inclusion|arbitrary file read/i.test(`${finding.title} ${finding.description}`);
  if (connector === "SSH_EXEC") return /\bssh\b|openssh|port 22\b/i.test(`${finding.title} ${finding.description}`);
  if (connector === "SSTI_ECHO") return /\bssti\b|server-side template injection|template injection/i.test(`${finding.title} ${finding.description}`);
  if (connector === "CRLF_HEADER") return /\bcrlf\b|header injection|response splitting/i.test(`${finding.title} ${finding.description}`);
  if (connector === "OPEN_REDIRECT") return /\bopen redirect\b|url redirect/i.test(`${finding.title} ${finding.description}`);
  if (connector === "HOST_HEADER") return /\bhost header\b/i.test(`${finding.title} ${finding.description}`);
  if (connector === "XXE_READ") return /\bxxe\b|xml external entity/i.test(`${finding.title} ${finding.description}`);
  if (connector === "JWT_FORGE") return /\bjwt\b|json web token/i.test(`${finding.title} ${finding.description}`);
  if (connector === "REQ_SMUGGLE") return /\bsmuggl\b|\bdesync\b|\bcl\.te\b|\bte\.cl\b/i.test(`${finding.title} ${finding.description}`);
  if (connector === "NEMESIIS_RCE") return /\bnemesiis?\b|cve-2026-142748|nemesis/i.test(`${finding.title} ${finding.description}`);
  if (connector === "REACT2SHELL_RCE") return /react2shell|cve-2025-55182|react server components/i.test(`${finding.title} ${finding.description}`);
  if (connector === "WPMCP_ADMIN") return /mcp\/v1|ai engine|cve-2025-11749|11749/i.test(`${finding.title} ${finding.description}`);
  if (connector === "WSUS_RCE") return /\bwsus\b|cve-2025-59287|update services/i.test(`${finding.title} ${finding.description}`);
  if (connector === "GRAV_SSTI") return /\bgrav\b/i.test(`${finding.title} ${finding.description}`);
  if (connector === "ETERNALBLUE_RCE") return /eternalblue|ms17-010/i.test(`${finding.title} ${finding.description}`);
  if (connector === "G4F_EXEC") return /gpt4free|\bg4f\b|cve-2026-156570|shell_execute/i.test(`${finding.title} ${finding.description}`);
  if (connector === "MCP_PY_EXEC") return /mcp-python-interpreter|run_python_code|cve-2026-155815/i.test(`${finding.title} ${finding.description}`);
  if (connector === "ROLLER_OGNL_RCE") return /apache roller|cve-2026-134176|ognl/i.test(`${finding.title} ${finding.description}`);
  if (connector === "WEBMIN_PAM_RCE") return /webmin|miniserv|cve-2026-156569/i.test(`${finding.title} ${finding.description}`);
  if (connector === "DAPTIN_OLRIC_CACHE") return /daptin|olric|cve-2026-156554/i.test(`${finding.title} ${finding.description}`);
  if (connector === "PANEL_ADMIN") return /admin panel|jenkins|grafana|rabbitmq|tomcat|solr|hadoop|yarn|etcd|consul/i.test(`${finding.title} ${finding.description}`);
  return true;
}

export async function approveCampaign(userId: string, campaignId: string, planHash: string) {
  await assertActiveAdmin(userId);
  const stored = await prisma.exploitCampaign.findFirst({
    where: { id: campaignId, creatorId: userId, status: "AWAITING_APPROVAL", planHash, expiresAt: { gt: new Date() } },
    select: { planJson: true },
  });
  if (stored && hashPlan(parsePlan(stored.planJson)) !== planHash) {
    throw new CampaignError("Stored plan content no longer matches its approval hash; it cannot be queued.");
  }
  const approved = await prisma.exploitCampaign.updateMany({
    where: { id: campaignId, creatorId: userId, status: "AWAITING_APPROVAL", planHash, expiresAt: { gt: new Date() } },
    data: { status: "QUEUED", approvedById: userId, approvedAt: new Date() },
  });
  if (approved.count !== 1) throw new CampaignError("Approval expired, was already consumed, or does not match the immutable plan.");
  await audit(campaignId, userId, "APPROVED", planHash);
}

export async function cancelCampaign(userId: string, campaignId: string): Promise<void> {
  await assertActiveAdmin(userId);
  const row = await prisma.exploitCampaign.findFirst({ where: { id: campaignId, creatorId: userId }, select: { status: true } });
  if (!row) throw new CampaignError("Campaign not found.", 404);
  const next = ["RUNNING", "COMMAND_RUNNING"].includes(row.status) ? "CANCEL_REQUESTED" : ["AWAITING_APPROVAL", "QUEUED", "PREPARING"].includes(row.status) ? "CANCELLED" : null;
  if (!next) throw new CampaignError("Campaign cannot transition to cancellation from its current state.");
  await prisma.exploitCampaign.update({ where: { id: campaignId }, data: { status: next, leaseUntil: null } });
  await audit(campaignId, userId, next, next === "CANCEL_REQUESTED" ? "Cooperative stop requested; already-executed effects may remain." : "Cancelled before dispatch.");
}

let reclaimGate: Promise<void> | null = null;
export async function reconcileExpiredCampaigns(): Promise<void> {
  if (reclaimGate) return reclaimGate;
  reclaimGate = (async () => {
    const expired = await prisma.exploitCampaign.findMany({
      where: { status: { in: ["AWAITING_APPROVAL", "QUEUED"] }, expiresAt: { lte: new Date() } },
      select: { id: true },
      take: 50,
    });
    for (const campaign of expired) {
      await prisma.exploitCampaign.updateMany({ where: { id: campaign.id, status: { in: ["AWAITING_APPROVAL", "QUEUED"] }, expiresAt: { lte: new Date() } }, data: { status: "EXPIRED", error: "Approval window ended before dispatch; no payload was sent." } });
      await prisma.campaignStep.updateMany({ where: { campaignId: campaign.id, status: "PREPARED" }, data: { status: "EXPIRED", finishedAt: new Date() } });
      await audit(campaign.id, null, "EXPIRED", "Approval window elapsed before dispatch.");
    }

    const stale = await prisma.exploitCampaign.findMany({
      where: { status: { in: ["RUNNING", "COMMAND_RUNNING"] }, leaseUntil: { lt: new Date() } },
      include: { steps: true },
      take: 10,
    });
    for (const campaign of stale) {
      // Do not dispatch again: an old process may still be executing remotely.
      await prisma.exploitCampaign.updateMany({
        where: { id: campaign.id, status: campaign.status, leaseUntil: campaign.leaseUntil },
        data: { status: "RECONCILE_REQUIRED", error: "Execution lease expired. A remote effect may already have occurred; reconcile before retrying." },
      });
      await prisma.campaignStep.updateMany({ where: { campaignId: campaign.id, status: { in: ["DISPATCHED", "RUNNING"] } }, data: { status: "RECONCILE_REQUIRED" } });
      await audit(campaign.id, null, "RECONCILE_REQUIRED", "Lease expired; no automatic replay attempted.");
    }
  })().finally(() => { reclaimGate = null; });
  return reclaimGate;
}

let drainGate: Promise<void> | null = null;
export function drainCampaigns(): Promise<void> {
  if (drainGate) return drainGate;
  drainGate = (async () => {
    for (let count = 0; count < 100; count++) {
      const candidate = await prisma.exploitCampaign.findFirst({ where: { status: "QUEUED", expiresAt: { gt: new Date() } }, orderBy: { createdAt: "asc" }, select: { id: true } });
      if (!candidate) return;
      const claimed = await prisma.exploitCampaign.updateMany({
        where: { id: candidate.id, status: "QUEUED", expiresAt: { gt: new Date() } },
        data: { status: "RUNNING", startedAt: new Date(), leaseUntil: new Date(Date.now() + LEASE_MS) },
      });
      if (claimed.count !== 1) continue;
      await executeClaimedCampaign(candidate.id);
    }
    // Large operator batches continue without another approval; a short timer
    // prevents route background scopes from all ending with queued work stuck.
    setTimeout(() => void drainCampaigns().catch(() => null), 1_000);
  })().finally(() => { drainGate = null; });
  return drainGate;
}

/**
 * Claim and run one specific queued campaign. Hunt auto-approval uses this so a
 * hunt executes only its own plans instead of draining the global queue.
 * Returns false when another worker already claimed it.
 */
export async function runCampaignNow(campaignId: string): Promise<boolean> {
  const claimed = await prisma.exploitCampaign.updateMany({
    where: { id: campaignId, status: "QUEUED", expiresAt: { gt: new Date() } },
    data: { status: "RUNNING", startedAt: new Date(), leaseUntil: new Date(Date.now() + LEASE_MS) },
  });
  if (claimed.count !== 1) return false;
  await executeClaimedCampaign(campaignId);
  return true;
}

async function executeClaimedCampaign(campaignId: string, commandStepId?: string): Promise<void> {
  const campaign = await prisma.exploitCampaign.findUnique({ where: { id: campaignId }, include: { steps: true } });
  const step = commandStepId
    ? campaign?.steps.find((row) => row.id === commandStepId)
    : campaign?.steps.find((row) => !row.command && row.status === "PREPARED");
  if (!campaign || !step) return;
  const isCommand = !!step.command;
  const activeStatus = isCommand ? "COMMAND_RUNNING" : "RUNNING";
  if (campaign.status !== activeStatus) return;
  const responseCap = isCommand ? 12_000 : campaign.responseByteCap;
  const controller = new AbortController();
  let heartbeat: ReturnType<typeof setInterval> | undefined;
  let watcher: ReturnType<typeof setInterval> | undefined;
  let runId: string | undefined;
  let responseBytes = 0;
  try {
    await assertActiveAdmin(campaign.creatorId);
    const target = await prisma.target.findFirst({ where: { scans: { some: { id: campaign.scanId } } }, select: { scanConfig: true } });
    assertAuthorizedScanConfig(target?.scanConfig ?? null);
    const plan = parsePlan(campaign.planJson);
    if (hashPlan(plan) !== campaign.planHash || campaign.connector !== plan.connector || !campaign.approvedAt || !campaign.approvedById) {
      throw new CampaignError("Approved plan binding is invalid; refusing dispatch.");
    }
    await assertPublicPlanTarget(plan);
    const { startExploitRun, executeExploitRun } = await import("../exploits");
    const finding = await prisma.finding.findUnique({ where: { id: campaign.findingId } });
    if (!finding) throw new CampaignError("Campaign finding disappeared before dispatch.");
    const started = await startExploitRun({
      finding: { id: finding.id, scanId: finding.scanId, title: finding.title, severity: finding.severity, category: finding.category, description: finding.description, evidence: finding.evidence },
      userId: campaign.creatorId,
      storeSecrets: campaign.storeSecrets,
      persistence: campaign.persistence,
      autoDump: campaign.autoDump,
      autoReport: isCommand ? false : campaign.autoReport,
      campaignId,
      skipCooldown: isCommand,
    });
    runId = started.runId;
    await prisma.campaignStep.update({ where: { id: step.id }, data: { runId, status: "DISPATCHED", startedAt: new Date() } });
    await audit(campaignId, campaign.creatorId, "DISPATCHED", "Run linked before connector invocation; uncertainty will not trigger replay.");
    const control = {
      signal: controller.signal,
      beforeOperation: async () => {
        if (controller.signal.aborted) throw new Error("Campaign cancelled before connector operation.");
        const reserved = await prisma.exploitCampaign.updateMany({
          where: {
            id: campaignId,
            status: activeStatus,
            leaseUntil: { gt: new Date() },
            ...(isCommand ? {} : { operationsUsed: { lt: campaign.operationBudget } }),
          },
          data: { operationsUsed: { increment: 1 } },
        });
        if (reserved.count !== 1) {
          controller.abort(new Error("Campaign stopped or operation budget exhausted."));
          throw new Error("Campaign stopped or operation budget exhausted.");
        }
      },
      accountResponseBytes: async (bytes: number) => {
        responseBytes += Math.max(0, bytes);
        const accounted = await prisma.exploitCampaign.update({ where: { id: campaignId }, data: { responseBytesUsed: { increment: Math.max(0, bytes) } } });
        if (responseBytes > responseCap || (!isCommand && accounted.responseBytesUsed > campaign.responseByteCap)) {
          controller.abort(new Error("Campaign response-byte budget exceeded."));
          throw new Error("Campaign response-byte budget exceeded.");
        }
      },
    };
    heartbeat = setInterval(() => {
      void prisma.exploitCampaign.updateMany({ where: { id: campaignId, status: activeStatus }, data: { leaseUntil: new Date(Date.now() + LEASE_MS) } }).catch(() => null);
    }, 15_000);
    heartbeat.unref();
    watcher = setInterval(() => {
      void prisma.exploitCampaign.findUnique({ where: { id: campaignId }, select: { status: true } }).then((current) => {
        if (!current || current.status !== activeStatus) controller.abort(new Error("Campaign cancellation requested."));
      }).catch(() => null);
    }, 2_000);
    watcher.unref();
    await executeExploitRun(runId, { campaignId, stepId: step.id, plan, control, command: step.command ?? undefined });
    const current = await prisma.exploitCampaign.findUnique({ where: { id: campaignId }, select: { status: true } });
    const terminal = current?.status === "CANCEL_REQUESTED" ? "CANCELLED" : "DONE";
    await prisma.campaignStep.update({ where: { id: step.id }, data: { status: terminal, finishedAt: new Date() } });
    await prisma.exploitCampaign.update({ where: { id: campaignId }, data: { status: terminal, finishedAt: new Date(), leaseUntil: null } });
    await audit(campaignId, campaign.creatorId, terminal, terminal === "CANCELLED"
      ? "Connector stopped for cooperative cancellation; executed effects may remain. Inspect the linked run."
      : "Connector returned; inspect the linked run and access proof.");
  } catch (error) {
    controller.abort(error);
    if (runId) {
      const { failExploitRun } = await import("../exploits");
      await failExploitRun(runId, error instanceof Error ? error.message : "Campaign execution failed; remote effects require reconciliation.");
    }
    const consumed = await prisma.exploitCampaign.findUnique({ where: { id: campaignId }, select: { operationsUsed: true } }).catch(() => null);
    // Once a connector operation was reserved, a thrown error may hide a remote
    // effect. Before reservation, ERROR is sufficient and clearly pre-dispatch.
    const terminal = consumed?.operationsUsed ? "RECONCILE_REQUIRED" : "ERROR";
    await prisma.campaignStep.update({ where: { id: step.id }, data: { status: terminal, finishedAt: new Date() } }).catch(() => null);
    await prisma.exploitCampaign.update({
      where: { id: campaignId },
      data: { status: terminal, error: (error instanceof Error ? error.message : "Campaign execution failed").slice(0, 2000), finishedAt: new Date(), leaseUntil: null },
    }).catch(() => null);
    await audit(campaignId, null, terminal, terminal === "RECONCILE_REQUIRED"
      ? "Execution threw after reserving an operation; remote effects may remain and no automatic replay was attempted."
      : "Execution threw before connector dispatch; no automatic replay was attempted.").catch(() => null);
  } finally {
    if (heartbeat) clearInterval(heartbeat);
    if (watcher) clearInterval(watcher);
  }
}

/** Used by follow-up commands after their step/campaign transition was claimed. */
export async function executeOpenedStep(campaignId: string, stepId: string): Promise<void> {
  await executeClaimedCampaign(campaignId, stepId);
}

export async function listCampaigns(userId: string) {
  await reconcileExpiredCampaigns();
  const rows = await prisma.exploitCampaign.findMany({
    where: { creatorId: userId },
    orderBy: { createdAt: "desc" },
    take: 50,
    include: {
      steps: { include: { proof: true } },
      auditEvents: { orderBy: { createdAt: "desc" }, take: 5 },
    },
  });
  const [artifacts, accessArtifacts] = await Promise.all([
    prisma.secretArtifact.findMany({ where: { userId, campaignId: { in: rows.map((r) => r.id) } }, select: { campaignId: true, provider: true, fingerprint: true, consumedAt: true } }),
    prisma.accessArtifact.findMany({
      where: { userId, campaignId: { in: rows.map((r) => r.id) } },
      select: { id: true, campaignId: true, provider: true, target: true, label: true, fingerprint: true, status: true, expiresAt: true, lastVerifiedAt: true },
    }),
  ]);
  return rows.map((row) => {
    let plan: CampaignPlan | null = null;
    try { plan = parsePlan(row.planJson); } catch { /* malformed/incomplete drafts cannot be approved */ }
    return {
      ...row,
      plan,
      planJson: undefined,
      artifacts: artifacts.filter((a) => a.campaignId === row.id),
      accessArtifacts: accessArtifacts.filter((a) => a.campaignId === row.id),
    };
  });
}
