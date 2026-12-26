/**
 * HTTP client for the cracker sidecar (docker/cracker). Mirrors the async
 * job model of scanners/external-tools: start returns instantly, polling is
 * a short request, and the sidecar's runtime budget governs the hashcat run.
 */
const DEFAULT_CRACKER_URL = "http://parasiite-cracker:8091";
const REQ_TIMEOUT_MS = 20_000;

export type CrackerCracked = { id: string; plaintext: string };

export type CrackerJob = {
  job_id?: string;
  status: "queued" | "running" | "done" | "error" | "cancelled";
  detail?: string;
  result?: {
    cracked: CrackerCracked[];
    exitCode: number | null;
    note?: string;
  };
};

export type CrackerStartInput = {
  mode: number;
  attack: string;
  hashes: Array<{ id: string; hash: string }>;
  rule?: string;
  mask?: string;
  wordlist?: string;
  budgetSeconds: number;
};

/** True when CRACKER_URL is configured. Unset = cracking is disabled (no fake runs). */
export function crackerConfigured(): boolean {
  return !!process.env.CRACKER_URL?.trim();
}

function baseUrl(): string {
  return (process.env.CRACKER_URL?.trim() || DEFAULT_CRACKER_URL).replace(/\/$/, "");
}

function serviceHeaders(init?: HeadersInit): Headers {
  const headers = new Headers(init);
  const token = process.env.SCANNER_TOOLS_TOKEN?.trim();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  return headers;
}

async function crackerFetch(path: string, init: RequestInit = {}, timeoutMs = REQ_TIMEOUT_MS): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(`${baseUrl()}${path}`, {
      ...init,
      headers: serviceHeaders(init.headers),
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

function detailOf(data: unknown, fallback: string): string {
  if (data && typeof data === "object" && "detail" in data && typeof (data as { detail?: unknown }).detail === "string") {
    return (data as { detail: string }).detail.slice(0, 400);
  }
  return fallback;
}

export async function crackerHealth(): Promise<{ ok: boolean; hashcat: boolean }> {
  try {
    const res = await crackerFetch("/health", { method: "GET" }, 8_000);
    if (!res.ok) return { ok: false, hashcat: false };
    const data = (await res.json()) as { ok?: boolean; hashcat?: boolean };
    return { ok: !!data.ok, hashcat: !!data.hashcat };
  } catch {
    return { ok: false, hashcat: false };
  }
}

export async function startCrackJob(input: CrackerStartInput): Promise<{ jobId: string }> {
  let res: Response;
  try {
    res = await crackerFetch("/crack/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(input),
    });
  } catch {
    throw new Error("Cracker service is unreachable; no hashcat job was started.");
  }
  const data: unknown = await res.json().catch(() => ({}));
  const jobId = data && typeof data === "object" && typeof (data as { job_id?: unknown }).job_id === "string"
    ? (data as { job_id: string }).job_id
    : null;
  if (!res.ok || !jobId) throw new Error(detailOf(data, "Cracker rejected the job."));
  return { jobId };
}

export async function getCrackJob(jobId: string): Promise<CrackerJob> {
  let res: Response;
  try {
    res = await crackerFetch(`/job/${encodeURIComponent(jobId)}`);
  } catch {
    throw new Error("Cracker service is unreachable while polling.");
  }
  const data: unknown = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(detailOf(data, "Cracker job poll failed."));
  return data as CrackerJob;
}

export async function cancelCrackJob(jobId: string): Promise<void> {
  try {
    await crackerFetch(`/job/${encodeURIComponent(jobId)}`, { method: "DELETE" }, 8_000);
  } catch {
    /* best effort; the local cancellation flag is authoritative */
  }
}
