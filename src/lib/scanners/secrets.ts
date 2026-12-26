import { analyze } from "../claude";
import { computeRiskScore, type AnalysisResult, type FindingInput, type Severity } from "../types";
import { assertPublicUrl } from "./ssrf";

/**
 * Secret-leak scanner for shared AI-tool transcripts / pastes.
 *
 * Fetches a PUBLIC share URL (Claude Code / ChatGPT share pages, GitHub gists,
 * pastebins), extracts text, and detects leaked API keys, private keys, crypto
 * wallet material and DB connection strings. When `validate` is enabled it does
 * READ-ONLY liveness checks against provider APIs so an owner can be warned to
 * rotate. It never mutates provider state and never touches crypto funds.
 *
 * Safety invariants:
 *  - Raw secrets are redacted before persistence and before any AI call.
 *  - Fetch is SSRF-guarded (public http/https only; loopback + metadata blocked).
 *  - Validation is opt-in, count-capped, short-timeout, and strictly read-only.
 */

export interface SecretScanInput {
  url: string;
  validate?: boolean;
}

const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";
const MAX_BYTES = 2_000_000;
const FETCH_TIMEOUT_MS = 15_000;
const MAX_REDIRECTS = 5;
const MAX_MATCHES_PER_DETECTOR = 25;
const MAX_VALIDATIONS = 15;
const VALIDATION_TIMEOUT_MS = 6_000;
const MAX_FINDINGS = 100;

// ── Fetching ────────────────────────────────────────────────────────────────

/** Follow redirects manually, re-running the SSRF guard on every hop. */
async function safeFetchText(rawUrl: string): Promise<{ finalUrl: string; status: number; text: string }> {
  let current = (await assertPublicUrl(rawUrl)).toString();
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    let res: Response;
    try {
      res = await fetch(current, {
        redirect: "manual",
        signal: controller.signal,
        headers: { "User-Agent": UA, Accept: "*/*" },
      });
    } finally {
      clearTimeout(timer);
    }
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      if (!loc) return { finalUrl: current, status: res.status, text: "" };
      current = (await assertPublicUrl(new URL(loc, current).toString())).toString();
      continue;
    }
    const buf = await res.arrayBuffer();
    const text = Buffer.from(buf.slice(0, MAX_BYTES)).toString("utf8");
    return { finalUrl: current, status: res.status, text };
  }
  throw new Error("Too many redirects while fetching the share URL.");
}

/** Map common share hosts to their raw/content endpoint. */
function normalizeShareUrl(raw: string): { fetchUrl: string; kind: "gist-api" | "raw" } {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return { fetchUrl: raw, kind: "raw" };
  }
  const host = u.hostname.toLowerCase();
  const segs = u.pathname.split("/").filter(Boolean);

  if (host === "gist.github.com") {
    const id = segs[segs.length - 1];
    if (id && /^[0-9a-f]{16,}$/i.test(id)) {
      return { fetchUrl: `https://api.github.com/gists/${id}`, kind: "gist-api" };
    }
  }
  if (host === "pastebin.com" || host === "www.pastebin.com") {
    if (segs[0] && segs[0] !== "raw") {
      return { fetchUrl: `https://pastebin.com/raw/${segs[0]}`, kind: "raw" };
    }
  }
  return { fetchUrl: u.toString(), kind: "raw" };
}

async function fetchShareContent(rawUrl: string): Promise<{ finalUrl: string; text: string; note: string }> {
  const { fetchUrl, kind } = normalizeShareUrl(rawUrl);
  const resp = await safeFetchText(fetchUrl);
  if (kind === "gist-api" && resp.status === 200) {
    try {
      const json = JSON.parse(resp.text) as { files?: Record<string, { filename?: string; content?: string }> };
      const files = json.files ?? {};
      const parts = Object.values(files).map((f) => `# ${f.filename ?? "file"}\n${f.content ?? ""}`);
      return {
        finalUrl: resp.finalUrl,
        text: parts.join("\n\n"),
        note: `GitHub gist API — ${Object.keys(files).length} file(s)`,
      };
    } catch {
      /* fall through to raw */
    }
  }
  return {
    finalUrl: resp.finalUrl,
    text: resp.text,
    note: `fetched ${resp.text.length} chars (HTTP ${resp.status})`,
  };
}

// ── Detection ─────────────────────────────────────────────────────────────

type SecretType = "api_key" | "private_key" | "wallet" | "wallet_address" | "connection_string" | "token";

interface Detector {
  id: string;
  provider: string;
  label: string;
  type: SecretType;
  regex: RegExp;
  /** Only count a match if a keyword appears within 80 chars (reduces FPs). */
  requireContext?: RegExp;
}

const DETECTORS: Detector[] = [
  { id: "anthropic", provider: "Anthropic", label: "Anthropic API key", type: "api_key", regex: /sk-ant-[A-Za-z0-9_-]{20,}/g },
  { id: "openai", provider: "OpenAI", label: "OpenAI API key", type: "api_key", regex: /sk-(?:proj-)?[A-Za-z0-9]{20,}/g },
  { id: "aws_akid", provider: "AWS", label: "AWS access key ID", type: "api_key", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "github", provider: "GitHub", label: "GitHub token", type: "token", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b/g },
  { id: "github_pat", provider: "GitHub", label: "GitHub fine-grained PAT", type: "token", regex: /\bgithub_pat_[A-Za-z0-9_]{60,}\b/g },
  { id: "gitlab", provider: "GitLab", label: "GitLab personal access token", type: "token", regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { id: "slack", provider: "Slack", label: "Slack token", type: "token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { id: "stripe", provider: "Stripe", label: "Stripe secret key", type: "api_key", regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g },
  { id: "google_api", provider: "Google", label: "Google API key", type: "api_key", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "sendgrid", provider: "SendGrid", label: "SendGrid API key", type: "api_key", regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g },
  { id: "twilio", provider: "Twilio", label: "Twilio API key SID", type: "api_key", regex: /\bSK[0-9a-fA-F]{32}\b/g },
  { id: "discord", provider: "Discord", label: "Discord bot token", type: "token", regex: /\b(?:mfa\.[A-Za-z0-9_-]{80,}|[MN][A-Za-z0-9]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27})\b/g },
  { id: "digitalocean", provider: "DigitalOcean", label: "DigitalOcean API token", type: "token", regex: /\bdop_v1_[a-f0-9]{64}\b/g },
  { id: "mailgun", provider: "Mailgun", label: "Mailgun API key", type: "api_key", regex: /\bkey-[a-f0-9]{32}\b/g },
  {
    id: "cloudflare",
    provider: "Cloudflare",
    label: "Cloudflare API token",
    type: "token",
    regex: /\b[A-Za-z0-9_-]{40}\b/g,
    requireContext: /cloudflare|cf[_-]?api|CF_API_TOKEN/i,
  },
  { id: "npm", provider: "npm", label: "npm access token", type: "token", regex: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { id: "huggingface", provider: "Hugging Face", label: "Hugging Face token", type: "token", regex: /\bhf_[A-Za-z0-9]{30,}\b/g },
  { id: "jwt", provider: "JWT", label: "JSON Web Token", type: "token", regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  { id: "pem", provider: "PEM", label: "PEM private key", type: "private_key", regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g },
  {
    id: "keystore",
    provider: "Keystore",
    label: "Encrypted keystore JSON (password required)",
    type: "wallet",
    regex: /\{[\s\S]{0,4000}?"crypto"\s*:\s*\{[\s\S]{0,4000}?"cipher"\s*:\s*"[^"]+"[\s\S]{0,4000}?\}/g,
  },
  {
    id: "eth_key",
    provider: "Ethereum",
    label: "Ethereum private key",
    type: "wallet",
    regex: /\b0x[0-9a-fA-F]{64}\b/g,
    requireContext: /priv|secret|wallet|mnemonic|seed|key/i,
  },
  {
    id: "btc_wif",
    provider: "Bitcoin",
    label: "Bitcoin WIF private key",
    type: "wallet",
    regex: /\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b/g,
    requireContext: /bitcoin|btc|wif|private|wallet/i,
  },
  {
    id: "solana_key",
    provider: "Solana",
    label: "Solana private key",
    type: "wallet",
    regex: /\b[1-9A-HJ-NP-Za-km-z]{87,88}\b/g,
    requireContext: /solana|sol\b|phantom|private|wallet/i,
  },
  {
    id: "xprv",
    provider: "HD wallet",
    label: "Extended private key (xprv)",
    type: "wallet",
    regex: /\bxprv[1-9A-HJ-NP-Za-km-z]{70,120}\b/g,
  },
  {
    id: "mnemonic",
    provider: "Wallet",
    label: "BIP39 mnemonic seed phrase",
    type: "wallet",
    regex: /\b(?:[a-z]{3,8}\s+){11}[a-z]{3,8}\b/g,
    requireContext: /mnemonic|seed|recovery|wallet|phrase/i,
  },
  {
    id: "evm_address",
    provider: "EVM",
    label: "EVM wallet address",
    type: "wallet_address",
    regex: /\b0x[0-9a-fA-F]{40}\b/g,
  },
  {
    id: "conn",
    provider: "Database",
    label: "Database connection string (with credentials)",
    type: "connection_string",
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:@/]+:[^\s:@/]+@[^\s/"']+/g,
  },
];

export interface DetectedSecret {
  detectorId: string;
  provider: string;
  label: string;
  type: SecretType;
  secret: string; // raw — used only for validation, never persisted
  masked: string;
  index: number;
}

function mask(secret: string): string {
  const s = secret.replace(/\s+/g, " ").trim();
  if (s.length <= 12) return `${s.slice(0, 2)}…${s.slice(-2)}`;
  return `${s.slice(0, 8)}…${s.slice(-4)} (${s.length} chars)`;
}

export function detectSecrets(text: string): DetectedSecret[] {
  const out: DetectedSecret[] = [];
  const seen = new Set<string>();

  for (const d of DETECTORS) {
    let count = 0;
    for (const m of text.matchAll(d.regex)) {
      if (count >= MAX_MATCHES_PER_DETECTOR) break;
      const secret = m[0];
      const index = m.index ?? 0;

      // Anthropic keys also match the OpenAI `sk-` prefix — skip those here.
      if (d.id === "openai" && secret.startsWith("sk-ant-")) continue;

      if (d.requireContext) {
        const around = text.slice(Math.max(0, index - 80), index + secret.length + 80);
        if (!d.requireContext.test(around)) continue;
      }

      const dedupeKey = `${d.id}:${secret}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      out.push({
        detectorId: d.id,
        provider: d.provider,
        label: d.label,
        type: d.type,
        secret,
        masked: d.type === "private_key" ? "-----BEGIN PRIVATE KEY----- (redacted)" : mask(secret),
        index,
      });
      count++;
    }
  }

  // BIP39-style mnemonic / seed phrase (keyword-anchored to avoid false positives).
  for (const m of text.matchAll(/(?:mnemonic|seed phrase|recovery phrase|seed words)[^A-Za-z0-9]{0,20}((?:[a-z]{3,8}\s+){11,23}[a-z]{3,8})/gi)) {
    const phrase = m[1]?.trim();
    if (!phrase) continue;
    const words = phrase.split(/\s+/);
    if (words.length !== 12 && words.length !== 24) continue;
    const dedupeKey = `mnemonic:${phrase}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    out.push({
      detectorId: "mnemonic",
      provider: "Crypto wallet",
      label: "BIP39 wallet seed phrase",
      type: "wallet",
      secret: phrase,
      masked: `${words.length}-word seed phrase (${words[0]} … ${words[words.length - 1]})`,
      index: m.index ?? 0,
    });
  }

  return out;
}

// ── Read-only validation ─────────────────────────────────────────────────

type ValStatus = "active" | "inactive" | "unknown" | "skipped";

async function httpStatus(url: string, init: RequestInit): Promise<{ status: number; body?: string } | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), VALIDATION_TIMEOUT_MS);
  try {
    const res = await fetch(url, { ...init, signal: controller.signal, redirect: "manual" });
    let body: string | undefined;
    if (res.status === 200) body = (await res.text()).slice(0, 500);
    return { status: res.status, body };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function classify(status: number | null): ValStatus {
  if (status === null) return "unknown";
  if (status === 200) return "active";
  if (status === 401 || status === 403) return "inactive";
  return "unknown";
}

/** READ-ONLY liveness check. Never mutates provider state; never moves funds. */
export async function validateSecret(d: DetectedSecret): Promise<{ status: ValStatus; detail: string }> {
  const key = d.secret;
  switch (d.detectorId) {
    case "openai": {
      const r = await httpStatus("https://api.openai.com/v1/models", { headers: { Authorization: `Bearer ${key}` } });
      return { status: classify(r?.status ?? null), detail: "GET /v1/models" };
    }
    case "anthropic": {
      const r = await httpStatus("https://api.anthropic.com/v1/models", {
        headers: { "x-api-key": key, "anthropic-version": "2023-06-01" },
      });
      return { status: classify(r?.status ?? null), detail: "GET /v1/models" };
    }
    case "github":
    case "github_pat": {
      const r = await httpStatus("https://api.github.com/rate_limit", {
        headers: { Authorization: `Bearer ${key}`, "User-Agent": UA, Accept: "application/vnd.github+json" },
      });
      return { status: classify(r?.status ?? null), detail: "GET /rate_limit" };
    }
    case "gitlab": {
      const r = await httpStatus("https://gitlab.com/api/v4/user", { headers: { "PRIVATE-TOKEN": key } });
      return { status: classify(r?.status ?? null), detail: "GET /api/v4/user" };
    }
    case "stripe": {
      const r = await httpStatus("https://api.stripe.com/v1/balance", {
        headers: { Authorization: `Basic ${Buffer.from(`${key}:`).toString("base64")}` },
      });
      return { status: classify(r?.status ?? null), detail: "GET /v1/balance" };
    }
    case "sendgrid": {
      const r = await httpStatus("https://api.sendgrid.com/v3/scopes", { headers: { Authorization: `Bearer ${key}` } });
      return { status: classify(r?.status ?? null), detail: "GET /v3/scopes" };
    }
    case "google_api": {
      const r = await httpStatus(
        `https://www.googleapis.com/discovery/v1/apis?key=${encodeURIComponent(key)}`,
        {}
      );
      if (!r) return { status: "unknown", detail: "GET /discovery/v1/apis unreachable" };
      if (r.status === 200) return { status: "active", detail: "GET /discovery/v1/apis" };
      if (r.status === 400 || r.status === 403) return { status: "inactive", detail: `GET /discovery/v1/apis -> HTTP ${r.status}` };
      return { status: "unknown", detail: `GET /discovery/v1/apis -> HTTP ${r.status}` };
    }
    case "discord": {
      const r = await httpStatus("https://discord.com/api/v10/users/@me", {
        headers: { Authorization: `Bot ${key}`, "User-Agent": UA },
      });
      return { status: classify(r?.status ?? null), detail: "GET /api/v10/users/@me" };
    }
    case "cloudflare": {
      const r = await httpStatus("https://api.cloudflare.com/client/v4/user/tokens/verify", {
        headers: { Authorization: `Bearer ${key}`, "User-Agent": UA },
      });
      if (!r) return { status: "unknown", detail: "GET /user/tokens/verify unreachable" };
      if (r.status === 200) {
        return (r.body ?? "").includes('"success":true')
          ? { status: "active", detail: "GET /user/tokens/verify" }
          : { status: "inactive", detail: "GET /user/tokens/verify returned success=false" };
      }
      return { status: classify(r.status), detail: `GET /user/tokens/verify -> HTTP ${r.status}` };
    }
    case "digitalocean": {
      const r = await httpStatus("https://api.digitalocean.com/v2/account", {
        headers: { Authorization: `Bearer ${key}`, "User-Agent": UA },
      });
      return { status: classify(r?.status ?? null), detail: "GET /v2/account" };
    }
    case "mailgun": {
      const r = await httpStatus("https://api.mailgun.net/v3/domains", {
        headers: { Authorization: `Basic ${Buffer.from(`api:${key}`).toString("base64")}`, "User-Agent": UA },
      });
      return { status: classify(r?.status ?? null), detail: "GET /v3/domains" };
    }
    case "huggingface": {
      const r = await httpStatus("https://huggingface.co/api/whoami-v2", { headers: { Authorization: `Bearer ${key}` } });
      return { status: classify(r?.status ?? null), detail: "GET /api/whoami-v2" };
    }
    case "npm": {
      const r = await httpStatus("https://registry.npmjs.org/-/whoami", { headers: { Authorization: `Bearer ${key}` } });
      return { status: classify(r?.status ?? null), detail: "GET /-/whoami" };
    }
    case "slack": {
      const r = await httpStatus(`https://slack.com/api/auth.test`, {
        method: "POST",
        headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/x-www-form-urlencoded" },
      });
      if (!r) return { status: "unknown", detail: "auth.test unreachable" };
      const ok = (r.body ?? "").includes('"ok":true');
      return { status: ok ? "active" : "inactive", detail: "POST auth.test" };
    }
    case "aws_akid":
      return { status: "skipped", detail: "AWS key IDs cannot be verified read-only without the secret — assume compromised." };
    default:
      return { status: "skipped", detail: "No safe read-only validator for this secret type." };
  }
}

// ── Findings ────────────────────────────────────────────────────────────

const ROTATION: Record<string, { how: string; ref: string }> = {
  openai: { how: "Revoke the key at platform.openai.com/api-keys and issue a new one.", ref: "https://platform.openai.com/api-keys" },
  anthropic: { how: "Revoke the key in the Anthropic Console and rotate.", ref: "https://console.anthropic.com/settings/keys" },
  aws_akid: { how: "Deactivate/delete the access key in IAM and rotate; review CloudTrail for misuse.", ref: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html" },
  github: { how: "Revoke the token in GitHub Developer settings and rotate.", ref: "https://github.com/settings/tokens" },
  github_pat: { how: "Revoke the fine-grained PAT in GitHub settings and rotate.", ref: "https://github.com/settings/tokens" },
  gitlab: { how: "Revoke the PAT under Access Tokens and rotate.", ref: "https://gitlab.com/-/profile/personal_access_tokens" },
  slack: { how: "Revoke the token / rotate the app credentials in the Slack app config.", ref: "https://api.slack.com/authentication/best-practices" },
  stripe: { how: "Roll the secret key in the Stripe Dashboard immediately.", ref: "https://dashboard.stripe.com/apikeys" },
  google_api: { how: "Regenerate/restrict the key in Google Cloud Console credentials.", ref: "https://console.cloud.google.com/apis/credentials" },
  discord: { how: "Regenerate the bot token in the Discord Developer Portal and update deployments.", ref: "https://discord.com/developers/applications" },
  cloudflare: { how: "Roll the API token in Cloudflare and scope it to the minimum permissions.", ref: "https://dash.cloudflare.com/profile/api-tokens" },
  digitalocean: { how: "Revoke the token in the DigitalOcean control panel and create a scoped replacement.", ref: "https://cloud.digitalocean.com/account/api/tokens" },
  mailgun: { how: "Rotate the Mailgun API key and restrict it to the required sending domain.", ref: "https://app.mailgun.com/settings/api_security" },
  sendgrid: { how: "Delete the API key in SendGrid settings and create a scoped replacement.", ref: "https://app.sendgrid.com/settings/api_keys" },
  twilio: { how: "Delete the API key in the Twilio Console and rotate.", ref: "https://www.twilio.com/docs/iam/api-keys" },
  npm: { how: "Revoke the token with `npm token revoke` and rotate.", ref: "https://docs.npmjs.com/revoking-access-tokens" },
  huggingface: { how: "Revoke the token in HF settings and rotate.", ref: "https://huggingface.co/settings/tokens" },
  jwt: { how: "Invalidate the session / rotate the signing secret if this is a long-lived token.", ref: "https://cwe.mitre.org/data/definitions/522.html" },
  pem: { how: "Treat the private key as compromised: revoke associated certs/keys and regenerate.", ref: "https://cwe.mitre.org/data/definitions/321.html" },
  eth_key: { how: "Immediately move any funds to a NEW wallet from a clean device — the key is fully compromised.", ref: "https://ethereum.org/en/security/" },
  btc_wif: { how: "Sweep funds from a clean Bitcoin wallet immediately, then rotate the address.", ref: "https://bitcoin.org/en/secure-your-wallet" },
  solana_key: { how: "Move SOL/tokens from a clean wallet immediately; private key is compromised.", ref: "https://solana.com/developers/guides/wallets" },
  xprv: { how: "Treat all derived addresses as compromised and move funds from a clean HD wallet.", ref: "https://learnmeabitcoin.com/technical/keys/hd-wallets/extended-keys/" },
  evm_address: { how: "Address exposure is informational; verify whether the corresponding private key is also exposed.", ref: "https://ethereum.org/en/security/" },
  mnemonic: { how: "Immediately move any funds to a NEW wallet generated on a clean device — the seed phrase is fully compromised.", ref: "https://ethereum.org/en/security/" },
  conn: { how: "Rotate the database credentials and restrict network access.", ref: "https://cwe.mitre.org/data/definitions/798.html" },
};

function severityFor(d: DetectedSecret, val: ValStatus): Severity {
  if (d.type === "private_key" || d.type === "wallet") return "CRITICAL";
  if (d.type === "wallet_address") return "LOW";
  if (d.type === "connection_string") return "HIGH";
  if (d.detectorId === "jwt") return val === "active" ? "HIGH" : "MEDIUM";
  // api_key / token
  if (val === "active") return "CRITICAL";
  if (val === "inactive") return "LOW";
  return "HIGH";
}

function buildFinding(d: DetectedSecret, val: ValStatus, valDetail: string, finalUrl: string): FindingInput {
  const severity = severityFor(d, val);
  const rot = ROTATION[d.detectorId] ?? { how: "Rotate/revoke this credential and audit for misuse.", ref: "https://cwe.mitre.org/data/definitions/798.html" };
  const valLine =
    val === "active"
      ? "Live validation: ACTIVE (the credential currently authenticates)."
      : val === "inactive"
        ? "Live validation: inactive/revoked (rejected by the provider)."
        : val === "skipped"
          ? `Live validation: not performed (${valDetail}).`
          : "Live validation: inconclusive (provider unreachable or ambiguous).";

  return {
    title: `${d.label} exposed in shared content${val === "active" ? " — ACTIVE" : ""}`,
    severity,
    category: "Secret Exposure",
    description:
      `A ${d.label} (${d.provider}) was found in the shared content at offset ~${d.index}. ` +
      `${valLine} Leaked credentials in public transcripts/pastes can be scraped within minutes and abused.`,
    evidence: `Redacted match: ${d.masked}\nProvider: ${d.provider}\nValidation: ${val}${valDetail ? ` (${valDetail})` : ""}\nSource: ${finalUrl}`,
    remediation: rot.how,
    references: [rot.ref],
  };
}

// ── Orchestration ─────────────────────────────────────────────────────────

export async function scanSecrets(input: SecretScanInput): Promise<AnalysisResult> {
  const { url, validate = false } = input;

  const { finalUrl, text, note } = await fetchShareContent(url);
  const detected = detectSecrets(text);

  // Opt-in, capped, read-only validation.
  const validation = new Map<DetectedSecret, { status: ValStatus; detail: string }>();
  if (validate && detected.length > 0) {
    let used = 0;
    for (const d of detected) {
      if (used >= MAX_VALIDATIONS) {
        validation.set(d, { status: "skipped", detail: "validation cap reached" });
        continue;
      }
      const result = await validateSecret(d);
      validation.set(d, result);
      if (result.status !== "skipped") used++;
    }
  }

  const findings: FindingInput[] = detected.map((d) => {
    const v = validation.get(d) ?? { status: "skipped" as ValStatus, detail: validate ? "not validated" : "validation disabled" };
    return buildFinding(d, v.status, v.detail, finalUrl);
  });

  const counts = findings.reduce<Record<string, number>>((acc, f) => {
    acc[f.severity] = (acc[f.severity] ?? 0) + 1;
    return acc;
  }, {});
  const activeCount = [...validation.values()].filter((v) => v.status === "active").length;

  // Redacted evidence — safe to persist and to send to the model.
  const evidenceLines = [
    `Secret-leak scan of shared content`,
    `Source: ${finalUrl}`,
    `Fetch: ${note}`,
    `Live validation: ${validate ? "ENABLED (read-only)" : "disabled"}`,
    `Secrets detected: ${detected.length}${activeCount ? ` (validated ACTIVE: ${activeCount})` : ""}`,
    ``,
    ...detected.map((d, i) => {
      const v = validation.get(d);
      return `  [${i + 1}] ${d.provider} · ${d.label} · ${d.masked} · validation=${v?.status ?? (validate ? "unknown" : "disabled")}`;
    }),
  ];
  const evidence = evidenceLines.join("\n").slice(0, 90_000);

  const fallbackSummary =
    detected.length === 0
      ? `No secrets detected in the shared content at ${finalUrl}.`
      : `Found ${detected.length} exposed secret(s) in shared content at ${finalUrl}` +
        (activeCount ? `, ${activeCount} confirmed ACTIVE via read-only validation` : "") +
        `. Severity breakdown: ${Object.entries(counts).map(([s, n]) => `${n} ${s}`).join(", ") || "none"}. ` +
        `Owners should rotate/revoke affected credentials immediately.`;

  let summary = fallbackSummary;
  if (detected.length > 0) {
    try {
      const ai = await analyze({
        task:
          "Summarize this leaked-secret scan of a shared AI-tool transcript/paste. The evidence lists already-detected, REDACTED secrets with provider and read-only validation status. Write a concise executive summary emphasizing which secrets are confirmed active and the urgency of rotation. Do not invent secrets beyond the evidence.",
        evidence,
        maxTokens: 1024,
      });
      if (ai.summary?.trim()) summary = ai.summary.trim();
    } catch {
      // No API key / model error — deterministic summary is fine.
    }
  }

  return {
    summary,
    riskScore: computeRiskScore(findings.map((f) => ({ severity: f.severity as Severity }))),
    findings: findings.slice(0, MAX_FINDINGS),
    evidence,
  };
}
