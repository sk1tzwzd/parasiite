"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  FileCheck2,
  Loader2,
  Plus,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import type { CampaignPlan, CertifiedConnector } from "@/lib/campaigns/connectors";

type CampaignStatus =
  | "PREPARING"
  | "AWAITING_APPROVAL"
  | "QUEUED"
  | "RUNNING"
  | "COMMAND_RUNNING"
  | "CANCEL_REQUESTED"
  | "CANCELLED"
  | "EXPIRED"
  | "ERROR"
  | "RECONCILE_REQUIRED"
  | "DONE";

type AccessProofView = {
  accessClass: string;
  principalFingerprint: string | null;
  negativeControl: boolean;
  observedAt: string;
};

type CampaignStepView = {
  id: string;
  status: string;
  command: string | null;
  runId: string | null;
  proof?: AccessProofView | null;
};

type AccessArtifactView = {
  id: string;
  provider: string;
  target: string;
  label: string;
  fingerprint: string;
  status: string;
  expiresAt: string | null;
  lastVerifiedAt: string | null;
};

type CampaignView = {
  id: string;
  findingId: string;
  scanId: string;
  connector: CertifiedConnector;
  kind: string;
  target: string;
  status: CampaignStatus;
  operationBudget: number;
  operationsUsed: number;
  commandBudget: number;
  commandsUsed: number;
  responseByteCap: number;
  responseBytesUsed: number;
  storeSecrets: boolean;
  autoReport: boolean;
  error: string | null;
  createdAt: string;
  expiresAt: string;
  approvedAt: string | null;
  planHash: string;
  plan: CampaignPlan | null;
  steps: CampaignStepView[];
  auditEvents: Array<{ action: string; detail: string | null; createdAt: string }>;
  artifacts: Array<{ provider: string; fingerprint: string; consumedAt: string | null }>;
  accessArtifacts: AccessArtifactView[];
};

type PreparePayload = {
  findingId: string;
  connector: CertifiedConnector;
  storeSecrets: boolean;
  autoReport: boolean;
  credential?: { username: string; password: string; database?: string; table?: string };
  resource?: { database: string; table: string };
  accessArtifactId?: string;
  model?: string;
  file?: string;
  privateKey?: string;
  canary?: string;
  token?: string;
  via?: { kind: "header" | "cookie" | "param"; name: string };
  persistence?: boolean;
  autoDump?: boolean;
  visitorScript?: { url: string; skipLoggedIn?: boolean };
};

const ACTIVE_USAGE_STATUSES = new Set<CampaignStatus>(["RUNNING", "COMMAND_RUNNING", "CANCEL_REQUESTED", "DONE", "ERROR", "RECONCILE_REQUIRED"]);

function clipped(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max)}…` : value;
}

function returnedDate(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Invalid returned date" : date.toLocaleString();
}

async function jsonObject(res: Response): Promise<Record<string, unknown>> {
  const body: unknown = await res.json().catch(() => null);
  return body !== null && typeof body === "object" && !Array.isArray(body) ? body as Record<string, unknown> : {};
}

function responseError(data: Record<string, unknown>): string | null {
  return typeof data.error === "string" && data.error ? data.error : null;
}

function statusMessage(status: CampaignStatus): string {
  switch (status) {
    case "PREPARING":
      return "Preparation is still in progress. No execution approval has been given.";
    case "AWAITING_APPROVAL":
      return "Prepared only. Review the exact immutable plan before explicitly approving execution.";
    case "QUEUED":
      return "The exact plan was approved and queued. Queue state alone does not establish access or cleanup.";
    case "RUNNING":
      return "Execution is marked running. Remote effects may already have occurred.";
    case "COMMAND_RUNNING":
      return "One approved follow-up command is running under the original campaign scope; the rest of the queue is blocked.";
    case "CANCEL_REQUESTED":
      return "Stop requested. Cancellation is cooperative; prior remote effects may remain.";
    case "CANCELLED":
      return "Cancellation was recorded. If dispatch had started, prior remote effects may remain; inspect the audit context.";
    case "EXPIRED":
      return "The approval window elapsed before dispatch. No connector operation was sent for this proposal.";
    case "ERROR":
      return "An error was returned. Remote effects may have occurred; review the item before any further attempt.";
    case "RECONCILE_REQUIRED":
      return "Remote effects may have occurred. No automatic replay is safe without review.";
    case "DONE":
      return "An attempt returned. DONE alone is not evidence of access and does not guarantee remote cleanup.";
  }
}

function StatusBadge({ status }: { status: CampaignStatus }) {
  const warning = status === "PREPARING" || status === "AWAITING_APPROVAL" || status === "QUEUED" || status === "RUNNING" || status === "COMMAND_RUNNING" || status === "CANCEL_REQUESTED" || status === "EXPIRED";
  const danger = status === "ERROR" || status === "RECONCILE_REQUIRED";
  return (
    <span className={`badge ${warning ? "badge-warning" : danger ? "badge-danger" : status === "DONE" ? "badge-success" : ""}`}>
      {warning ? <AlertTriangle size={12} /> : null}
      {status === "RECONCILE_REQUIRED" ? "NEEDS REVIEW" : status === "AWAITING_APPROVAL" ? "AWAIT APPROVAL" : status.replaceAll("_", " ")}
    </span>
  );
}

export function CampaignConsole({ initialFindingId = "" }: { initialFindingId?: string }) {
  const [campaigns, setCampaigns] = useState<CampaignView[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [pending, setPending] = useState<string | null>(null);
  const pendingRef = useRef<string | null>(null);
  const latestLoad = useRef(0);

  const [findingId, setFindingId] = useState(() => initialFindingId.slice(0, 64));
  const [connector, setConnector] = useState<CertifiedConnector>("SQLI_RCE");
  const [storeSecrets, setStoreSecrets] = useState(false);
  const [autoReport, setAutoReport] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [database, setDatabase] = useState("");
  const [table, setTable] = useState("");
  const [commandInput, setCommandInput] = useState<Record<string, string>>({});
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [sessionArtifactId, setSessionArtifactId] = useState("");
  const [model, setModel] = useState("");
  const [persistence, setPersistence] = useState(false);
  const [autoDump, setAutoDump] = useState(false);
  const [visitorScriptUrl, setVisitorScriptUrl] = useState("");
  const [visitorSkipLoggedIn, setVisitorSkipLoggedIn] = useState(true);
  const [filePath, setFilePath] = useState("../../../../etc/passwd");
  const [privateKey, setPrivateKey] = useState("");
  const [canary, setCanary] = useState("https://example.com/");
  const [jwtToken, setJwtToken] = useState("");
  const [viaKind, setViaKind] = useState<"header" | "cookie" | "param">("header");
  const [viaName, setViaName] = useState("Authorization");

  const load = useCallback(async () => {
    const request = ++latestLoad.current;
    try {
      const res = await fetch("/api/admin/campaigns", { cache: "no-store" });
      const data = await jsonObject(res);
      if (request !== latestLoad.current) return;
      const error = responseError(data);
      if (!res.ok || error || !Array.isArray(data.campaigns)) {
        setLoadError(clipped(error ?? "Campaign listing failed; no new list state was applied.", 2000));
        setLoading(false);
        return;
      }
      setCampaigns(data.campaigns as CampaignView[]);
      setLoadError(null);
      setLoading(false);
    } catch {
      if (request !== latestLoad.current) return;
      setLoadError("Campaign listing failed in this client; no new list state was applied.");
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const initial = window.setTimeout(() => void load(), 0);
    const poll = window.setInterval(() => void load(), 8000);
    return () => {
      window.clearTimeout(initial);
      window.clearInterval(poll);
    };
  }, [load]);

  function claimPending(key: string): boolean {
    if (pendingRef.current !== null) return false;
    pendingRef.current = key;
    setPending(key);
    return true;
  }

  function releasePending() {
    pendingRef.current = null;
    setPending(null);
  }

  async function prepare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const candidateFindingId = findingId.trim();
    if (!candidateFindingId) {
      setActionError("Enter the finding ID that the server should use to derive a candidate.");
      return;
    }
    if (!claimPending("prepare")) return;
    setActionError(null);
    setNotice(null);
    const payload: PreparePayload = {
      findingId: candidateFindingId,
      connector,
      storeSecrets,
      autoReport,
      persistence,
      autoDump,
    };
    if (persistence && (connector === "WORDPRESS_ADMIN" || connector === "SQLI_RCE") && visitorScriptUrl.trim()) {
      payload.visitorScript = { url: visitorScriptUrl.trim(), skipLoggedIn: visitorSkipLoggedIn };
    }
    if (connector === "SQLI_DATA") {
      payload.resource = { database: database.trim(), table: table.trim() };
    } else if (connector === "WORDPRESS_ADMIN") {
      if (sessionArtifactId) payload.accessArtifactId = sessionArtifactId;
      else payload.credential = { username: username.trim(), password };
    } else if (connector === "PANEL_ADMIN") {
      // Password may be empty for open panels (Solr, YARN, etcd, Consul).
      payload.credential = { username: username.trim(), password };
    } else if (connector === "MYSQL_READ") {
      payload.credential = { username: username.trim(), password, database: database.trim(), table: table.trim() };
    } else if (connector === "POSTGRES_READ") {
      payload.credential = { username: username.trim(), password, database: database.trim() };
    } else if (connector === "LFI_READ" || connector === "XXE_READ") {
      payload.file = filePath.trim();
    } else if (connector === "SSH_EXEC") {
      payload.credential = { username: username.trim(), password };
      if (privateKey.trim()) payload.privateKey = privateKey.trim();
    } else if (connector === "OPEN_REDIRECT") {
      payload.canary = canary.trim();
    } else if (connector === "JWT_FORGE") {
      payload.token = jwtToken.trim();
      payload.via = { kind: viaKind, name: viaName.trim() };
    } else if (connector === "OLLAMA_HOST") {
      payload.model = model.trim();
    }
    try {
      const res = await fetch("/api/admin/campaigns", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await jsonObject(res);
      const error = responseError(data);
      const prepared = data.campaign !== null && typeof data.campaign === "object";
      if (!res.ok || error || data.ok !== true || !prepared) {
        setActionError(clipped(error ?? "Preparation was not confirmed; no approval was sent by this console.", 2000));
        return;
      }
      setNotice("Prepared only. Review the exact returned plan below; preparation did not approve execution.");
      setUsername("");
      setPassword("");
      setSessionArtifactId("");
      setModel("");
      setJwtToken("");
      await load();
    } catch {
      setActionError("The preparation request failed in this client. Refresh before reconciliation; the server may have received it.");
    } finally {
      releasePending();
    }
  }

  async function approve(campaign: CampaignView) {
    if (
      campaign.status !== "AWAITING_APPROVAL" ||
      campaign.plan === null ||
      campaign.plan.connector !== campaign.connector ||
      !/^[a-f0-9]{64}$/.test(campaign.planHash)
    ) {
      setActionError("Approval unavailable: this item lacks a matching typed plan and a full exact plan hash.");
      return;
    }
    const campaignId = campaign.id;
    const planHash = campaign.planHash;
    if (!claimPending(`approve:${campaignId}`)) return;
    setActionError(null);
    setNotice(null);
    try {
      const res = await fetch("/api/admin/campaigns", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ campaignId, planHash }),
      });
      const data = await jsonObject(res);
      const error = responseError(data);
      if (!res.ok || error || data.ok !== true || data.status !== "QUEUED") {
        setActionError(clipped(error ?? "Approval was not confirmed as QUEUED. Refresh and inspect this item before another decision.", 2000));
        return;
      }
      setNotice("Approval returned QUEUED. Polling now; queued state alone is not evidence of access or cleanup.");
      await load();
    } catch {
      setActionError("The approval request failed in this client. Refresh before reconciliation; the server may have received it.");
    } finally {
      releasePending();
    }
  }

  async function cancel(campaign: CampaignView) {
    if (!["PREPARING", "AWAITING_APPROVAL", "QUEUED", "RUNNING", "COMMAND_RUNNING"].includes(campaign.status)) return;
    if (!claimPending(`cancel:${campaign.id}`)) return;
    const wasRunning = campaign.status === "RUNNING" || campaign.status === "COMMAND_RUNNING";
    setActionError(null);
    setNotice(null);
    try {
      const res = await fetch(`/api/admin/campaigns/${encodeURIComponent(campaign.id)}`, { method: "DELETE" });
      const data = await jsonObject(res);
      const error = responseError(data);
      if (!res.ok || error || data.ok !== true) {
        setActionError(clipped(error ?? "Cancellation was not confirmed; no new campaign status was assumed.", 2000));
        return;
      }
      setNotice(wasRunning
        ? "Stop requested. Polling for CANCEL_REQUESTED or another returned state; prior remote effects may remain."
        : "Cancellation returned successfully. Polling for the recorded state; inspect this item rather than assuming any remote outcome.");
      await load();
    } catch {
      setActionError("The cancellation request failed in this client. Refresh before reconciliation; the server may have received it.");
    } finally {
      releasePending();
    }
  }

  async function runCommand(campaign: CampaignView) {
    const command = (commandInput[campaign.id] ?? "").trim();
    if (!command || !claimPending(`command:${campaign.id}`)) return;
    setActionError(null);
    setNotice(null);
    try {
      const res = await fetch(`/api/admin/campaigns/${encodeURIComponent(campaign.id)}/commands`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ command }),
      });
      const data = await jsonObject(res);
      const error = responseError(data);
      if (!res.ok || error || data.ok !== true) {
        setActionError(clipped(error ?? "Command was not confirmed; refresh before retrying.", 2000));
        return;
      }
      setCommandInput((current) => ({ ...current, [campaign.id]: "" }));
      setNotice("Command returned. It has its own proof step; campaign status is shown from the server.");
      await load();
    } catch {
      setActionError("The command request failed in this client. Refresh before retrying; the server may have received it.");
    } finally {
      releasePending();
    }
  }

  async function artifactAction(artifact: AccessArtifactView, action: "reveal" | "verify" | "burn") {
    if (!claimPending(`artifact:${action}:${artifact.id}`)) return;
    setActionError(null);
    setNotice(null);
    try {
      const url = `/api/admin/access-artifacts/${encodeURIComponent(artifact.id)}${action === "reveal" ? "?reveal=1" : action === "verify" ? "/verify" : ""}`;
      const res = await fetch(url, { method: action === "burn" ? "DELETE" : action === "verify" ? "POST" : "GET", cache: "no-store" });
      const data = await jsonObject(res);
      const error = responseError(data);
      if (!res.ok || error) {
        setActionError(clipped(error ?? `${action} was not confirmed.`, 2000));
        return;
      }
      if (action === "reveal") {
        const body = data.artifact as { secret?: unknown } | undefined;
        if (typeof body?.secret !== "string") {
          setActionError("Reveal returned no active secret.");
          return;
        }
        setRevealed((current) => ({ ...current, [artifact.id]: body.secret as string }));
        setNotice("Secret revealed in this browser only. It is not copied to reports or local storage.");
      } else if (action === "verify") {
        setNotice("Session re-verified against its protected origin.");
        await load();
      } else {
        setRevealed((current) => { const next = { ...current }; delete next[artifact.id]; return next; });
        setNotice("Artifact burned for this tool. External revocation is separate.");
        await load();
      }
    } catch {
      setActionError(`${action} failed in this client. No new artifact state was assumed.`);
    } finally {
      releasePending();
    }
  }

  const availableSessions = campaigns.flatMap((campaign) =>
    (campaign.accessArtifacts ?? [])
      .filter((artifact) => artifact.provider === "wordpress_session" && artifact.status === "ACTIVE")
      .map((artifact) => ({ ...artifact, campaignTarget: campaign.target })),
  );
  const awaitingCount = campaigns.filter((campaign) => campaign.status === "AWAITING_APPROVAL").length;

  return (
    <div className="space-y-6">
      <header className="space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-2xl font-semibold tracking-tight">Exploit runs</h1>
          <span className="badge badge-accent"><ShieldCheck size={12} /> Admin only</span>
        </div>
        <p className="max-w-4xl text-sm leading-relaxed text-[var(--muted)]">
          Prepare a bounded plan (including SSRF/DNS preflight), explicitly review and approve its exact hash, then execution may begin.
          Preparation is not approval. Hunts may auto-approve; manual plans always require the hash.
          Persistence, when enabled, plants exactly one nonce-gated artefact (WordPress plugin shell and admin account, SQLi webshell, or a reverse shell) that is recorded with an expiry and an explicit removal contract.
        </p>
        <p className="max-w-4xl text-xs leading-relaxed text-[var(--muted)]">
          The server derives a candidate from <code>findingId</code>; this console has no target URL override. It displays plan and proof metadata, not raw run evidence or credential contents.
        </p>
      </header>

      <section className="card space-y-5 p-5" aria-labelledby="prepare-heading">
        <div className="space-y-1">
          <h2 id="prepare-heading" className="text-base font-semibold">Prepare a review item</h2>
          <p className="text-sm text-[var(--muted)]">
            Preparation performs SSRF/DNS preflight but does not approve execution. Credentials below are sent only in this POST body, never in the URL or localStorage.
          </p>
        </div>
        <form method="post" onSubmit={prepare} className="space-y-5" autoComplete="off">
          <div className="grid gap-4 md:grid-cols-2">
            <label className="block space-y-1.5">
              <span className="label">Finding ID (server-side candidate source)</span>
              <input
                name="findingId"
                required
                maxLength={64}
                value={findingId}
                onChange={(event) => setFindingId(event.target.value)}
                className="input font-mono text-xs"
                placeholder="Finding ID, not a target URL"
              />
            </label>
            <label className="block space-y-1.5">
              <span className="label">Certified connector</span>
              <select
                name="connector"
                value={connector}
                onChange={(event) => setConnector(event.target.value as CertifiedConnector)}
                className="input"
              >
                <option value="SQLI_RCE">SQLI_RCE — execute one nonce command</option>
                <option value="SQLI_DATA">SQLI_DATA — read at most one selected row</option>
                <option value="WORDPRESS_ADMIN">WORDPRESS_ADMIN — credential or retained session</option>
                <option value="MYSQL_READ">MYSQL_READ — read one selected row with one explicit credential</option>
                <option value="RAY_EXEC">RAY_EXEC — submit one nonce job, then request bounded cleanup</option>
                <option value="JUPYTER_EXEC">JUPYTER_EXEC — create one kernel and prove nonce output</option>
                <option value="DOCKER_EXEC">DOCKER_EXEC — create one networkless container and prove output</option>
                <option value="OLLAMA_HOST">OLLAMA_HOST — pull/verify one model and test inference</option>
                <option value="POSTGRES_READ">POSTGRES_READ — one row with an explicit credential</option>
                <option value="MONGO_READ">MONGO_READ — one document from an unauthenticated MongoDB</option>
                <option value="REDIS_READ">REDIS_READ — one key from an unauthenticated Redis</option>
                <option value="ELASTIC_READ">ELASTIC_READ — one document from an unsecured Elasticsearch</option>
                <option value="LFI_READ">LFI_READ — one bounded file read through an approved parameter</option>
                <option value="SSH_EXEC">SSH_EXEC — one nonce command with a supplied password or key</option>
                <option value="SSTI_ECHO">SSTI_ECHO — prove template expression evaluation with a negative control</option>
                <option value="CRLF_HEADER">CRLF_HEADER — prove response header injection with a nonce</option>
                <option value="OPEN_REDIRECT">OPEN_REDIRECT — prove a redirect to the approved canary</option>
                <option value="HOST_HEADER">HOST_HEADER — prove the server trusts a forged Host header</option>
                <option value="XXE_READ">XXE_READ — one bounded file read via an XML external entity</option>
                <option value="JWT_FORGE">JWT_FORGE — prove a forged JWT (alg=none / weak secret) is accepted</option>
                <option value="REQ_SMUGGLE">REQ_SMUGGLE — probe CL.TE request desync on one connection</option>
                <option value="NEMESIIS_RCE">NEMESIIS_RCE - one-shot CVE-2026-142748 proof (ASP.NET Framework RCE)</option>
                <option value="REACT2SHELL_RCE">REACT2SHELL_RCE - CVE-2025-55182 RCE proof (React Server Components / Next.js)</option>
                <option value="WPMCP_ADMIN">WPMCP_ADMIN - CVE-2025-11749 WordPress AI Engine MCP admin creation</option>
                <option value="WSUS_RCE">WSUS_RCE - CVE-2025-59287 WSUS deserialization RCE (callback proof)</option>
                <option value="GRAV_SSTI">GRAV_SSTI - Grav CMS Twig SSTI sandbox bypass (editor credential)</option>
                <option value="ETERNALBLUE_RCE">ETERNALBLUE_RCE - MS17-010 SMBv1 exploit</option>
                <option value="G4F_EXEC">G4F_EXEC - CVE-2026-156570 gpt4free /mcp shell_execute RCE</option>
                <option value="MCP_PY_EXEC">MCP_PY_EXEC - CVE-2026-155815 mcp-python-interpreter run_python_code RCE</option>
                <option value="ROLLER_OGNL_RCE">ROLLER_OGNL_RCE - CVE-2026-134176 Apache Roller installer page-title OGNL RCE</option>
                <option value="WEBMIN_PAM_RCE">WEBMIN_PAM_RCE - CVE-2026-156569 Webmin PAM conversation login bypass to root shell</option>
                <option value="DAPTIN_OLRIC_CACHE">DAPTIN_OLRIC_CACHE - CVE-2026-156554 Daptin unauthenticated Olric cache write/read/delete</option>
                <option value="PANEL_ADMIN">PANEL_ADMIN - Jenkins / Grafana / RabbitMQ / Tomcat / Solr / YARN / etcd / Consul</option>
              </select>
            </label>
          </div>

          {connector === "SQLI_DATA" && (
            <div className="grid gap-4 rounded-md border bg-[var(--surface-2)] p-4 sm:grid-cols-2">
              <label className="block space-y-1.5">
                <span className="label">Selected database</span>
                <input name="database" required pattern="[A-Za-z0-9_]+" maxLength={64} value={database} onChange={(event) => setDatabase(event.target.value)} className="input" />
              </label>
              <label className="block space-y-1.5">
                <span className="label">Selected table (at most one row)</span>
                <input name="table" required pattern="[A-Za-z0-9_]+" maxLength={64} value={table} onChange={(event) => setTable(event.target.value)} className="input" />
              </label>
            </div>
          )}

          {connector === "OLLAMA_HOST" && (
            <label className="block space-y-1.5 rounded-md border bg-[var(--surface-2)] p-4">
              <span className="label">Ollama model ID</span>
              <input required maxLength={160} value={model} onChange={(event) => setModel(event.target.value)} className="input font-mono text-xs" placeholder="e.g. huihui_ai/... or a selected abliterated model" />
              <span className="text-xs text-[var(--muted)]">The model may already exist or will be pulled under the campaign budget. It remains stored on the target; no deletion is implied.</span>
            </label>
          )}

          {connector === "SQLI_RCE" && (
            <label className="flex items-start gap-3 rounded-md border bg-[var(--surface-2)] p-4">
              <input type="checkbox" checked={autoDump} onChange={(event) => setAutoDump(event.target.checked)} className="mt-1" />
              <span>
                <span className="label">Dump credential-bearing tables after proof</span>
                <span className="block text-xs text-[var(--muted)]">
                  Read-only extraction bounded to 8 tables and 750 rows/table. Produces per-table CSV, a credentials CSV, a manifest and a schema summary on the Loot page.
                </span>
              </span>
            </label>
          )}

          {connector !== "SQLI_DATA" && connector !== "MYSQL_READ" && connector !== "OLLAMA_HOST" && connector !== "PANEL_ADMIN" && !["SSTI_ECHO", "CRLF_HEADER", "OPEN_REDIRECT", "HOST_HEADER", "XXE_READ", "JWT_FORGE", "REQ_SMUGGLE", "G4F_EXEC", "MCP_PY_EXEC", "ROLLER_OGNL_RCE", "WEBMIN_PAM_RCE", "DAPTIN_OLRIC_CACHE"].includes(connector) && (
            <label className="flex items-start gap-3 rounded-md border bg-[var(--surface-2)] p-4">
              <input type="checkbox" checked={persistence} onChange={(event) => setPersistence(event.target.checked)} className="mt-1" />
              <span>
                <span className="label">Plant persistent admin access after proof</span>
                <span className="block text-xs text-[var(--muted)]">
                  Plants exactly one artefact with a 7-day expiry and a recorded removal contract: WordPress plugin shell + admin account, SQLi webshell (writable webroot required), or a bounded reverse shell. Removal is verified from the Artefacts screen.
                </span>
              </span>
            </label>
          )}

          {persistence && (connector === "WORDPRESS_ADMIN" || connector === "SQLI_RCE") && (
            <div className="space-y-3 rounded-md border bg-[var(--surface-2)] p-4">
              <label className="block space-y-1.5">
                <span className="label">Visitor script URL (optional)</span>
                <input
                  type="url"
                  maxLength={2000}
                  value={visitorScriptUrl}
                  onChange={(event) => setVisitorScriptUrl(event.target.value)}
                  className="input font-mono text-xs"
                  placeholder="https://cdn.example.com/visitor.js"
                />
                <span className="text-xs text-[var(--muted)]">
                  Planted with the persistence artefact as <code>&lt;script defer src=&quot;…&quot;&gt;</code>: WordPress plugin footer hook, or PHP
                  auto_prepend_file through the SQLi webshell. Approved as part of the exact plan; no external script response is trusted.
                </span>
              </label>
              <label className="flex items-center gap-2 text-xs text-[var(--muted)]">
                <input type="checkbox" checked={visitorSkipLoggedIn} onChange={(event) => setVisitorSkipLoggedIn(event.target.checked)} />
                Skip logged-in WordPress users (recommended while you are still working)
              </label>
            </div>
          )}

          {(connector === "LFI_READ" || connector === "XXE_READ") && (
            <label className="block space-y-1.5 rounded-md border bg-[var(--surface-2)] p-4">
              <span className="label">{connector === "XXE_READ" ? "File path to read via the XML entity" : "File path to read"}</span>
              <input required maxLength={200} value={filePath} onChange={(event) => setFilePath(event.target.value)} className="input font-mono text-xs" placeholder={connector === "XXE_READ" ? "/etc/passwd" : "../../../../etc/passwd"} />
              <span className="text-xs text-[var(--muted)]">One path only, printable, no scheme. /etc/passwd reads are signature-verified; other files must return non-HTML multi-line text.</span>
            </label>
          )}

          {connector === "OPEN_REDIRECT" && (
            <label className="block space-y-1.5 rounded-md border bg-[var(--surface-2)] p-4">
              <span className="label">Canary URL (the redirect target to verify against)</span>
              <input required type="url" maxLength={2000} value={canary} onChange={(event) => setCanary(event.target.value)} className="input font-mono text-xs" placeholder="https://example.com/" />
              <span className="text-xs text-[var(--muted)]">The scanner never fetches the canary; it only verifies the redirect Location matches it.</span>
            </label>
          )}

          {connector === "JWT_FORGE" && (
            <div className="space-y-4 rounded-md border bg-[var(--surface-2)] p-4">
              <label className="block space-y-1.5">
                <span className="label">Baseline JWT you hold (the token to forge against)</span>
                <textarea maxLength={8192} value={jwtToken} onChange={(event) => setJwtToken(event.target.value)} className="input h-24 font-mono text-xs" placeholder="eyJhbGciOi..." />
                <span className="text-xs text-[var(--muted)]">A baseline request first proves the token is accepted; forged variants are alg=none stripping and HS256 re-signing with five common weak secrets.</span>
              </label>
              <div className="grid gap-4 sm:grid-cols-2">
                <label className="block space-y-1.5">
                  <span className="label">Token delivery</span>
                  <select value={viaKind} onChange={(event) => setViaKind(event.target.value as "header" | "cookie" | "param")} className="input">
                    <option value="header">Authorization header</option>
                    <option value="cookie">Cookie</option>
                    <option value="param">Query parameter</option>
                  </select>
                </label>
                <label className="block space-y-1.5">
                  <span className="label">Header / cookie / param name</span>
                  <input required maxLength={64} pattern="[A-Za-z0-9_-]+" value={viaName} onChange={(event) => setViaName(event.target.value)} className="input font-mono text-xs" />
                </label>
              </div>
            </div>
          )}

          {connector === "PANEL_ADMIN" && (
            <div className="space-y-4 rounded-md border bg-[var(--surface-2)] p-4">
              <p className="text-xs text-[var(--muted)]">
                One explicit credential (HTTP Basic) for Jenkins, Grafana, RabbitMQ management or Tomcat manager. For open-service panels
                (Solr, YARN, etcd, Consul) enter any username (e.g. <span className="font-mono">anonymous</span>) and leave the password empty.
                The panel type is derived from the finding.
              </p>
              <div className="grid gap-4 sm:grid-cols-2">
                <label className="block space-y-1.5">
                  <span className="label">Username</span>
                  <input name="panel-username" required maxLength={128} value={username} onChange={(event) => setUsername(event.target.value)} className="input" autoComplete="username" placeholder="anonymous (open panels) or panel login" />
                </label>
                <label className="block space-y-1.5">
                  <span className="label">Password (may be empty for open panels)</span>
                  <input name="panel-password" type="password" maxLength={4096} value={password} onChange={(event) => setPassword(event.target.value)} className="input" autoComplete="current-password" />
                </label>
              </div>
            </div>
          )}

          {(connector === "WORDPRESS_ADMIN" || connector === "MYSQL_READ" || connector === "POSTGRES_READ" || connector === "SSH_EXEC") && (
            <div className="space-y-4 rounded-md border bg-[var(--surface-2)] p-4">
              {connector === "WORDPRESS_ADMIN" && availableSessions.length > 0 && (
                <label className="block space-y-1.5">
                  <span className="label">Use an active retained session (optional)</span>
                  <select value={sessionArtifactId} onChange={(event) => setSessionArtifactId(event.target.value)} className="input">
                    <option value="">Use username/password</option>
                    {availableSessions.map((session) => (
                      <option key={session.id} value={session.id}>
                        {session.target} · expires {session.expiresAt ? returnedDate(session.expiresAt) : "unknown"}
                      </option>
                    ))}
                  </select>
                  <span className="text-xs text-[var(--muted)]">The server still verifies that the session belongs to the finding&apos;s exact origin.</span>
                </label>
              )}
              {!sessionArtifactId && (
                <>
                  <p className="text-xs text-[var(--muted)]">One explicit username/password credential is required; this is not a default-credential spray.</p>
                  <div className="grid gap-4 sm:grid-cols-2">
                    <label className="block space-y-1.5">
                      <span className="label">Username</span>
                      <input name="username" required maxLength={128} value={username} onChange={(event) => setUsername(event.target.value)} className="input" autoComplete="username" />
                    </label>
                    <label className="block space-y-1.5">
                      <span className="label">Password</span>
                      <input name="password" type="password" required maxLength={4096} value={password} onChange={(event) => setPassword(event.target.value)} className="input" autoComplete="current-password" />
                    </label>
                  </div>
                </>
              )}
              {connector === "MYSQL_READ" && (
                <div className="grid gap-4 sm:grid-cols-2">
                  <label className="block space-y-1.5">
                    <span className="label">Selected database</span>
                    <input name="database" required pattern="[A-Za-z0-9_]+" maxLength={64} value={database} onChange={(event) => setDatabase(event.target.value)} className="input" />
                  </label>
                  <label className="block space-y-1.5">
                    <span className="label">Selected table (one row)</span>
                    <input name="table" required pattern="[A-Za-z0-9_]+" maxLength={64} value={table} onChange={(event) => setTable(event.target.value)} className="input" />
                  </label>
                </div>
              )}
              {connector === "POSTGRES_READ" && (
                <label className="block space-y-1.5">
                  <span className="label">Database (the connector reads one row from the first public table)</span>
                  <input name="pgdatabase" required pattern="[A-Za-z0-9_]+" maxLength={64} value={database} onChange={(event) => setDatabase(event.target.value)} className="input" />
                </label>
              )}
              {connector === "SSH_EXEC" && (
                <label className="block space-y-1.5">
                  <span className="label">Private key (optional — password above is then optional)</span>
                  <textarea maxLength={16384} value={privateKey} onChange={(event) => setPrivateKey(event.target.value)} className="input h-28 font-mono text-xs" placeholder={"-----BEGIN OPENSSH PRIVATE KEY-----"} />
                  <span className="text-xs text-[var(--muted)]">One PEM block. Host keys are accepted and their fingerprint recorded in the evidence.</span>
                </label>
              )}
            </div>
          )}

          <div className="grid gap-4 lg:grid-cols-2">
            <label className="flex items-start gap-3 rounded-md border p-4 text-sm">
              <input type="checkbox" checked={storeSecrets} onChange={(event) => setStoreSecrets(event.target.checked)} className="mt-1" />
              <span>
                <span className="block font-medium">Allow raw captured proof rows/output in run evidence</span>
                <span className="mt-1 block text-xs text-[var(--muted)]">This is a raw-proof retention preference. It does not print passwords or cookies into this console.</span>
              </span>
            </label>
            <label className="flex items-start gap-3 rounded-md border p-4 text-sm">
              <input type="checkbox" checked={autoReport} onChange={(event) => setAutoReport(event.target.checked)} className="mt-1" />
              <span>
                <span className="block font-medium">Request an independent bug-bounty draft</span>
                <span className="mt-1 block text-xs text-[var(--muted)]">An explicit draft option, separate from access and approval. It does not assert that a report was submitted.</span>
              </span>
            </label>
          </div>

          <button type="submit" disabled={pending !== null || !findingId.trim()} className="btn-primary">
            {pending === "prepare" ? <Loader2 size={15} className="animate-spin" /> : <Plus size={15} />}
            {pending === "prepare" ? "Preparing…" : "Prepare only — do not approve"}
          </button>
        </form>
      </section>

      {actionError && <div role="alert" className="card whitespace-pre-wrap break-words p-4 text-sm text-[var(--danger)]">{actionError}</div>}
      {notice && <div role="status" className="card whitespace-pre-wrap break-words p-4 text-sm text-[var(--foreground-2)]">{notice}</div>}

      <section className="space-y-4" aria-labelledby="review-heading">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 id="review-heading" className="text-base font-semibold">Campaign review ledger</h2>
            <p className="text-xs text-[var(--muted)]">{awaitingCount} awaiting explicit approval · {campaigns.length} returned item(s)</p>
          </div>
          <button type="button" onClick={() => void load()} disabled={loading} className="btn-secondary btn-sm">
            <RefreshCw size={13} /> Refresh returned state
          </button>
        </div>

        {loadError && <div role="alert" className="card whitespace-pre-wrap break-words p-4 text-sm text-[var(--danger)]">{loadError}</div>}
        {loading ? (
          <div className="card grid place-items-center py-14 text-[var(--muted)]"><Loader2 className="animate-spin" /></div>
        ) : campaigns.length === 0 && !loadError ? (
          <div className="card p-5 text-sm text-[var(--muted)]">No campaign proposals were returned. Preparing an item does not approve it.</div>
        ) : (
          <div className="space-y-4">
            {campaigns.map((campaign) => {
              const hasProof = campaign.steps.some((step) => step.proof != null);
              const canApprove = campaign.status === "AWAITING_APPROVAL" &&
                campaign.plan !== null &&
                campaign.plan.connector === campaign.connector &&
                /^[a-f0-9]{64}$/.test(campaign.planHash);
              const showUsage = ACTIVE_USAGE_STATUSES.has(campaign.status) || campaign.operationsUsed > 0 || campaign.responseBytesUsed > 0;
              const approvePending = pending === `approve:${campaign.id}`;
              const cancelPending = pending === `cancel:${campaign.id}`;
              const hostProof = campaign.steps.some((step) => step.proof?.accessClass === "HOST_EXECUTION");
              const commandsLeft = Math.min(campaign.commandBudget, 5) - campaign.commandsUsed;
              const canCommand = campaign.status === "DONE" && hostProof &&
                ["SQLI_RCE", "RAY_EXEC", "JUPYTER_EXEC", "DOCKER_EXEC", "G4F_EXEC", "MCP_PY_EXEC", "WEBMIN_PAM_RCE"].includes(campaign.connector) && commandsLeft > 0;
              return (
                <article key={campaign.id} className={`card space-y-5 p-5 ${campaign.status === "AWAITING_APPROVAL" ? "border-[var(--warning)]" : ""}`}>
                  <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-start">
                    <div className="min-w-0 space-y-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusBadge status={campaign.status} />
                        {campaign.status === "DONE" && <span className="badge badge-success"><CheckCircle2 size={12} /> Attempt returned</span>}
                        {hasProof && <span className="badge badge-success"><ShieldCheck size={12} /> Typed access evidence returned</span>}
                      </div>
                      <h3 className="break-words text-base font-semibold">{campaign.connector} · {campaign.plan?.operation ?? "Typed plan unavailable"}</h3>
                      <p className="break-all text-xs text-[var(--muted)]">Campaign <code>{clipped(campaign.id, 128)}</code> · Created {returnedDate(campaign.createdAt)}</p>
                    </div>
                    <div className="text-xs text-[var(--muted)] sm:text-right">
                      <p>Approval window closes: <time>{returnedDate(campaign.expiresAt)}</time></p>
                      {campaign.approvedAt && <p>Approval recorded: <time>{returnedDate(campaign.approvedAt)}</time></p>}
                    </div>
                  </div>

                  <div className={`rounded-md p-3 text-sm ${campaign.status === "ERROR" || campaign.status === "RECONCILE_REQUIRED" ? "bg-[var(--danger-soft)] text-[var(--danger)]" : campaign.status === "DONE" || campaign.status === "CANCELLED" ? "bg-[var(--surface-2)] text-[var(--foreground-2)]" : "bg-[var(--warning-soft)] text-[var(--foreground-2)]"}`}>
                    {statusMessage(campaign.status)}
                  </div>

                  <dl className="grid gap-4 text-sm md:grid-cols-2 xl:grid-cols-4">
                    <div>
                      <dt className="label">Operation (prepared scope)</dt>
                      <dd className="mt-1 break-words font-mono text-xs">{campaign.plan?.operation ?? "Unavailable — no typed plan returned"}</dd>
                    </div>
                    <div>
                      <dt className="label">Access class (prepared scope)</dt>
                      <dd className="mt-1 break-words font-mono text-xs">{campaign.plan?.accessClass ?? "Unavailable — no typed plan returned"}</dd>
                    </div>
                    <div>
                      <dt className="label">Connector</dt>
                      <dd className="mt-1 font-mono text-xs">{campaign.connector}</dd>
                    </div>
                    <div>
                      <dt className="label">Finding kind</dt>
                      <dd className="mt-1 break-all font-mono text-xs">{clipped(campaign.kind, 64)}</dd>
                    </div>
                  </dl>

                  <div className="space-y-2">
                    <p className="label">Exact target / selected resource</p>
                    <code className="block whitespace-pre-wrap break-all rounded-md bg-[var(--surface-2)] p-3 text-xs">{clipped(campaign.target, 2000)}</code>
                    <p className="label pt-2">Immutable plan hash</p>
                    <code className="block break-all rounded-md bg-[var(--surface-2)] p-3 text-xs">{clipped(campaign.planHash, 128)}</code>
                  </div>

                  <dl className="grid gap-4 rounded-md border p-4 text-sm sm:grid-cols-2 lg:grid-cols-4">
                    <div>
                      <dt className="label">{campaign.connector} operation budget</dt>
                      <dd className="mt-1 font-medium">{campaign.operationBudget.toLocaleString()}</dd>
                      <dd className="mt-1 text-xs text-[var(--muted)]">Connector-operation allowance, not a target HTTP-request count.</dd>
                    </div>
                    <div>
                      <dt className="label">Response-byte cap (separate limit)</dt>
                      <dd className="mt-1 font-medium">{campaign.responseByteCap.toLocaleString()} bytes</dd>
                    </div>
                    <div>
                      <dt className="label">Raw proof retention preference</dt>
                      <dd className="mt-1 text-xs">{campaign.storeSecrets ? "Allow raw captured proof rows/output in run evidence" : "Raw captured proof rows/output not opted in"}</dd>
                    </div>
                    <div>
                      <dt className="label">Independent bug-bounty draft option</dt>
                      <dd className="mt-1 text-xs">{campaign.autoReport ? "Requested at preparation; not proof of submission" : "Not requested at preparation"}</dd>
                    </div>
                  </dl>

                  {showUsage && (
                    <dl className="grid gap-4 rounded-md bg-[var(--surface-2)] p-4 text-sm sm:grid-cols-2">
                      <div><dt className="label">Operations used (returned)</dt><dd className="mt-1">{campaign.operationsUsed.toLocaleString()}</dd></div>
                      <div><dt className="label">Response bytes used (returned)</dt><dd className="mt-1">{campaign.responseBytesUsed.toLocaleString()}</dd></div>
                      <div><dt className="label">Follow-up commands</dt><dd className="mt-1">{campaign.commandsUsed}/{Math.min(campaign.commandBudget, 5)}</dd></div>
                    </dl>
                  )}

                  <dl className="grid gap-3 text-xs text-[var(--muted)] sm:grid-cols-2">
                    <div><dt className="label">Finding ID</dt><dd className="mt-1 break-all font-mono">{clipped(campaign.findingId, 128)}</dd></div>
                    <div><dt className="label">Scan ID</dt><dd className="mt-1 break-all font-mono">{clipped(campaign.scanId, 128)}</dd></div>
                  </dl>

                  {campaign.error && (
                    <div className="space-y-1">
                      <p className="label text-[var(--danger)]">Returned error</p>
                      <p className="whitespace-pre-wrap break-words rounded-md bg-[var(--danger-soft)] p-3 text-sm text-[var(--danger)]">{clipped(campaign.error, 2000)}</p>
                    </div>
                  )}

                  {campaign.status === "AWAITING_APPROVAL" && (
                    <div className="space-y-3 rounded-md border border-[var(--warning)] bg-[var(--warning-soft)] p-4">
                      <p className="text-sm">
                        Approval below binds this campaign ID to the full hash shown above. Review the exact operation, access class, connector, target and limits before acting.
                      </p>
                      {!canApprove && <p className="text-xs text-[var(--danger)]">Approval is disabled because a matching typed plan or full lowercase 64-character hash was not returned.</p>}
                      <div className="flex flex-wrap gap-2">
                        <button type="button" onClick={() => void approve(campaign)} disabled={!canApprove || pending !== null} className="btn-primary">
                          {approvePending ? <Loader2 size={15} className="animate-spin" /> : <FileCheck2 size={15} />}
                          {approvePending ? "Approving…" : "Approve this exact plan"}
                        </button>
                        <button type="button" onClick={() => void cancel(campaign)} disabled={pending !== null} className="btn-secondary">
                          {cancelPending ? <Loader2 size={15} className="animate-spin" /> : <XCircle size={15} />}
                          {cancelPending ? "Cancelling…" : "Cancel draft"}
                        </button>
                      </div>
                    </div>
                  )}

                  {["PREPARING", "QUEUED", "RUNNING", "COMMAND_RUNNING"].includes(campaign.status) && (
                    <div className="flex flex-wrap items-center gap-3">
                      <button type="button" onClick={() => void cancel(campaign)} disabled={pending !== null} className="btn-secondary btn-sm">
                        {cancelPending ? <Loader2 size={13} className="animate-spin" /> : <XCircle size={13} />}
                        {["RUNNING", "COMMAND_RUNNING"].includes(campaign.status) ? "Request cooperative stop" : "Cancel before dispatch"}
                      </button>
                      {["RUNNING", "COMMAND_RUNNING"].includes(campaign.status) && <span className="text-xs text-[var(--muted)]">A stop request does not undo prior remote effects.</span>}
                    </div>
                  )}

                  {campaign.steps.length > 0 && (
                    <section className="space-y-3" aria-label="Returned campaign steps">
                      <h4 className="text-sm font-semibold">Returned steps and operator inspection</h4>
                      <ol className="space-y-3">
                        {campaign.steps.map((step) => (
                          <li key={step.id} className="space-y-3 rounded-md border p-4 text-sm">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="badge">Step {clipped(step.id, 80)}</span>
                              <span className="badge">{clipped(step.status, 64)}</span>
                              {step.command && <span className="badge">follow-up command</span>}
                            </div>
                            {step.command && <code className="block whitespace-pre-wrap break-all rounded-md bg-[var(--surface-2)] p-2 text-xs">{clipped(step.command, 200)}</code>}
                            {step.runId ? (
                              <Link href={`/app/scans/${encodeURIComponent(campaign.scanId)}`} className="inline-flex items-center gap-1.5 text-xs text-[var(--accent)] underline">
                                Inspect operator run <code>{clipped(step.runId, 80)}</code> in scan <ExternalLink size={12} />
                              </Link>
                            ) : <p className="text-xs text-[var(--muted)]">No operator run ID returned for this step.</p>}
                            {step.proof ? (
                              <div className="space-y-3 rounded-md bg-[var(--success-soft)] p-4">
                                <p className="flex items-center gap-1.5 text-sm font-medium text-[var(--success)]"><ShieldCheck size={14} /> Typed access proof returned for this attempt</p>
                                <dl className="grid gap-3 text-xs sm:grid-cols-2">
                                  <div><dt className="label">Access class</dt><dd className="mt-1 break-all font-mono">{clipped(step.proof.accessClass, 64)}</dd></div>
                                  <div><dt className="label">Principal fingerprint</dt><dd className="mt-1 break-all font-mono">{step.proof.principalFingerprint ? clipped(step.proof.principalFingerprint, 256) : "Not returned"}</dd></div>
                                  <div><dt className="label">Negative-control fact</dt><dd className="mt-1 font-mono">Reported boolean: {String(step.proof.negativeControl)}</dd></div>
                                  <div><dt className="label">Observed at</dt><dd className="mt-1">{returnedDate(step.proof.observedAt)}</dd></div>
                                </dl>
                                <p className="text-xs text-[var(--muted)]">This returned proof is not a guarantee of remote cleanup.</p>
                              </div>
                            ) : (
                              <p className="text-xs text-[var(--muted)]">No typed access proof was returned for this step; do not infer access from status alone.</p>
                            )}
                          </li>
                        ))}
                      </ol>
                    </section>
                  )}

                  {canCommand && (
                    <section className="space-y-3 rounded-md border p-4" aria-label="Approved follow-up command">
                      <div>
                        <h4 className="text-sm font-semibold">Run one follow-up command</h4>
                        <p className="mt-1 text-xs text-[var(--muted)]">
                          Uses the same exact target and approval. Each command is a new step with its own proof. {commandsLeft} command(s) remain.
                        </p>
                      </div>
                      <form
                        className="flex flex-col gap-2 sm:flex-row"
                        onSubmit={(event) => { event.preventDefault(); void runCommand(campaign); }}
                      >
                        <input
                          value={commandInput[campaign.id] ?? ""}
                          onChange={(event) => setCommandInput((current) => ({ ...current, [campaign.id]: event.target.value }))}
                          maxLength={200}
                          className="input flex-1 font-mono text-xs"
                          placeholder={campaign.connector === "SQLI_RCE" ? "id; pwd; ls -la" : campaign.connector === "DOCKER_EXEC" ? "id; uname -a" : campaign.connector === "G4F_EXEC" ? "id; pwd; ls -la" : campaign.connector === "MCP_PY_EXEC" ? "import os; print(os.getpid(), os.getcwd())" : campaign.connector === "WEBMIN_PAM_RCE" ? "id; hostname; uname -a" : "nvidia-smi; whoami"}
                        />
                        <button type="submit" disabled={pending !== null || !(commandInput[campaign.id] ?? "").trim()} className="btn-primary btn-sm">
                          {pending === `command:${campaign.id}` ? <Loader2 size={13} className="animate-spin" /> : <FileCheck2 size={13} />}
                          {pending === `command:${campaign.id}` ? "Running…" : "Run command"}
                        </button>
                      </form>
                      <p className="text-xs text-[var(--muted)]">A failure can move the campaign to reconciliation; do not blindly repeat write commands.</p>
                    </section>
                  )}

                  {(campaign.accessArtifacts ?? []).length > 0 && (
                    <section className="space-y-3" aria-label="Reusable encrypted access">
                      <div>
                        <h4 className="text-sm font-semibold">Reusable encrypted access</h4>
                        <p className="mt-1 text-xs text-[var(--muted)]">Reveal is browser-only. Burn only affects this stored artifact, not the account on the target.</p>
                      </div>
                      {campaign.accessArtifacts.map((artifact) => (
                        <div key={artifact.id} className="space-y-3 rounded-md border border-[var(--success)] p-4 text-sm">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="badge badge-success"><ShieldCheck size={12} /> {clipped(artifact.status, 32)}</span>
                            <span className="font-medium">{clipped(artifact.label, 120)}</span>
                          </div>
                          <p className="break-all font-mono text-xs">{clipped(artifact.target, 1000)}</p>
                          <p className="break-all text-xs text-[var(--muted)]">
                            Provider <code>{clipped(artifact.provider, 80)}</code> · fingerprint <code>{clipped(artifact.fingerprint, 128)}</code>
                          </p>
                          <p className="text-xs text-[var(--muted)]">
                            {artifact.expiresAt ? `Expires ${returnedDate(artifact.expiresAt)}` : "No expiry returned."}
                            {artifact.lastVerifiedAt ? ` · Last verified ${returnedDate(artifact.lastVerifiedAt)}` : ""}
                          </p>
                          {revealed[artifact.id] && (
                            <div className="space-y-2">
                              <textarea readOnly value={revealed[artifact.id]} className="input min-h-20 font-mono text-xs" />
                              <button
                                type="button"
                                className="btn-secondary btn-sm"
                                onClick={() => void navigator.clipboard?.writeText(revealed[artifact.id] ?? "").then(() => setNotice("Session copied to clipboard.")).catch(() => null)}
                              >
                                Copy secret
                              </button>
                            </div>
                          )}
                          <div className="flex flex-wrap gap-2">
                            <button type="button" onClick={() => void artifactAction(artifact, "reveal")} disabled={pending !== null || artifact.status !== "ACTIVE"} className="btn-secondary btn-sm">
                              {pending === `artifact:reveal:${artifact.id}` ? <Loader2 size={13} className="animate-spin" /> : null} Reveal
                            </button>
                            {artifact.provider === "wordpress_session" && (
                              <button type="button" onClick={() => void artifactAction(artifact, "verify")} disabled={pending !== null || artifact.status !== "ACTIVE"} className="btn-secondary btn-sm">
                                {pending === `artifact:verify:${artifact.id}` ? <Loader2 size={13} className="animate-spin" /> : <ShieldCheck size={13} />} Verify session
                              </button>
                            )}
                            <button type="button" onClick={() => void artifactAction(artifact, "burn")} disabled={pending !== null || artifact.status === "BURNED"} className="btn-secondary btn-sm">
                              {pending === `artifact:burn:${artifact.id}` ? <Loader2 size={13} className="animate-spin" /> : <XCircle size={13} />} Burn
                            </button>
                          </div>
                        </div>
                      ))}
                    </section>
                  )}

                  {campaign.artifacts.length > 0 && (
                    <section className="space-y-2" aria-label="Returned artifact metadata">
                      <h4 className="text-sm font-semibold">Artifact metadata (no credential contents)</h4>
                      <ul className="space-y-2">
                        {campaign.artifacts.map((artifact, index) => (
                          <li key={`${artifact.provider}:${artifact.fingerprint}:${index}`} className="rounded-md bg-[var(--surface-2)] p-3 text-xs">
                            <p>Provider: <code>{clipped(artifact.provider, 80)}</code> · Fingerprint: <code className="break-all">{clipped(artifact.fingerprint, 256)}</code></p>
                            <p className="mt-1 text-[var(--muted)]">{artifact.consumedAt ? `Consumption timestamp: ${returnedDate(artifact.consumedAt)}` : "No consumption timestamp returned"}</p>
                          </li>
                        ))}
                      </ul>
                    </section>
                  )}

                  {campaign.auditEvents.length > 0 && (
                    <details className="rounded-md border p-3 text-sm">
                      <summary className="cursor-pointer font-medium">Returned audit events ({campaign.auditEvents.length})</summary>
                      <ol className="mt-3 space-y-3">
                        {campaign.auditEvents.map((event, index) => (
                          <li key={`${event.action}:${event.createdAt}:${index}`} className="border-l-2 pl-3 text-xs">
                            <p><code>{clipped(event.action, 128)}</code> · {returnedDate(event.createdAt)}</p>
                            <p className="mt-1 whitespace-pre-wrap break-words text-[var(--muted)]">{event.detail ? clipped(event.detail, 1000) : "No audit detail returned."}</p>
                          </li>
                        ))}
                      </ol>
                    </details>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
