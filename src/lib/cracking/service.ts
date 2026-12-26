/**
 * Hash cracking service: queue jobs from hash-typed credentials or manual
 * hashes, run them on the cracker sidecar (hashcat), record results in the
 * vault, and feed cracked plaintext back to the credential inventory.
 *
 * The unit of work is CrackItem (one hash). Raw hashes/plaintexts stay
 * vault-encrypted; list responses only expose masks until an explicit reveal.
 */
import { prisma } from "../db";
import { accessFingerprint, openSecret, sealSecret } from "../campaigns/vault";
import { maskCredential } from "../loot/credentials";
import {
  CRACK_ATTACKS,
  CRACK_BATCH_MAX,
  CRACK_BUDGET_MAX,
  CRACK_BUDGET_MIN,
  CRACK_FORMAT_BY_ID,
  CRACK_FORMATS,
  CRACK_RULES,
  detectHashFormat,
  maskHash,
  type CrackAttack,
  type CrackRule,
} from "./detect";
import {
  cancelCrackJob as cancelSidecarJob,
  crackerHealth,
  crackerConfigured,
  getCrackJob,
  startCrackJob,
  type CrackerCracked,
} from "./cracker";

const ACTIVE_STATUSES = ["QUEUED", "RUNNING"];
const POLL_MS = 2_000;

export type CrackStrategyInput = {
  rule?: string;
  mask?: string;
  wordlist?: string;
};

function readBudget(raw?: number): number {
  const n = Number.isFinite(Number(raw)) ? Math.round(Number(raw)) : 120;
  return Math.min(CRACK_BUDGET_MAX, Math.max(CRACK_BUDGET_MIN, n));
}

function readAttack(raw?: string): CrackAttack {
  return CRACK_ATTACKS.includes(raw as CrackAttack) ? (raw as CrackAttack) : "DICT_RULES";
}

function readStrategy(input: CrackStrategyInput): CrackStrategyInput {
  const out: CrackStrategyInput = {};
  if (input.rule && CRACK_RULES.includes(input.rule as CrackRule)) out.rule = input.rule;
  if (input.mask) {
    const mask = input.mask.trim();
    if (!/^[?a-zA-Z0-9_,.\-]{1,64}$/.test(mask)) throw new Error("Invalid mask (allowed: ?l?u?d?s plus letters/digits/,_.-).");
    out.mask = mask;
  }
  return out;
}

function parseStrategy(json: string): CrackStrategyInput {
  try {
    const parsed = JSON.parse(json) as CrackStrategyInput;
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function releaseQueuedCredentials(userId: string, credentialIds: Array<string | null>) {
  const ids = credentialIds.filter((id): id is string => !!id);
  if (!ids.length) return;
  await prisma.lootCredential.updateMany({
    where: { userId, id: { in: ids }, crackStatus: "QUEUED" },
    data: { crackStatus: "NONE" },
  }).catch(() => null);
}

/** Queue a job for selected hash-typed credentials of one format. */
export async function queueCredentialCrackJob(
  userId: string,
  input: { credentialIds?: string[]; attack?: string; rule?: string; mask?: string; budgetSeconds?: number }
): Promise<{ jobId: string; itemCount: number }> {
  if (!crackerConfigured()) throw new Error("Cracker service is not configured (CRACKER_URL); no job was queued.");
  const ids = [...new Set((input.credentialIds ?? []).filter((id) => typeof id === "string" && id.length > 0 && id.length <= 64))].slice(0, CRACK_BATCH_MAX);
  if (!ids.length) throw new Error("Select at least one hash-typed credential.");
  const creds = await prisma.lootCredential.findMany({
    where: { userId, id: { in: ids }, hashType: { not: null } },
    select: { id: true, login: true, label: true, provider: true, secretCipher: true, hashType: true, crackStatus: true },
  });
  if (!creds.length) throw new Error("No hash-typed credentials were found for this selection.");
  const types = new Set(creds.map((c) => c.hashType));
  if (types.size !== 1) throw new Error("Select hashes of a single type per job.");
  const hashType = [...types][0]!;
  const format = CRACK_FORMAT_BY_ID.get(hashType);
  if (!format) throw new Error("Selected credentials are not tagged with a supported hash type.");

  const attack = readAttack(input.attack);
  const strategy = readStrategy({ rule: input.rule, mask: input.mask });
  if (attack === "MASK" && !strategy.mask) strategy.mask = "?l?l?l?l?l?l?d?d";
  if (attack === "HYBRID" && !strategy.mask) strategy.mask = "?d?d";
  const budgetSeconds = readBudget(input.budgetSeconds);

  const items: Array<{ credentialId: string; label: string; raw: string; fingerprint: string }> = [];
  const seen = new Set<string>();
  for (const cred of creds) {
    if (items.length >= CRACK_BATCH_MAX) break;
    if (cred.crackStatus === "QUEUED") continue;
    let raw: string;
    try {
      raw = openSecret(cred.secretCipher).trim();
    } catch {
      continue;
    }
    if (!format.pattern.test(raw)) continue;
    if (format.check && !format.check(raw)) continue;
    const fingerprint = accessFingerprint(`crack:${format.id}`, "", raw);
    if (seen.has(fingerprint)) continue;
    seen.add(fingerprint);
    items.push({
      credentialId: cred.id,
      label: (cred.login ? `${cred.login} · ${cred.provider}` : `${cred.label} · ${cred.provider}`).slice(0, 200),
      raw,
      fingerprint,
    });
  }
  if (!items.length) throw new Error("None of the selected credentials matched the hash format or they are already queued.");

  const job = await prisma.crackJob.create({
    data: {
      userId,
      source: "CREDENTIAL",
      mode: format.mode,
      hashType: format.id,
      attack,
      strategyJson: JSON.stringify(strategy),
      status: "QUEUED",
      itemCount: items.length,
      budgetSeconds,
      items: {
        create: items.map((item) => ({
          userId,
          credentialId: item.credentialId,
          label: item.label,
          hashType: format.id,
          hashCipher: sealSecret(item.raw),
          hashMasked: maskHash(item.raw),
          fingerprint: item.fingerprint,
        })),
      },
    },
    select: { id: true },
  });
  await prisma.lootCredential.updateMany({
    where: { userId, id: { in: items.map((item) => item.credentialId) } },
    data: { crackStatus: "QUEUED" },
  });
  void runCrackJob(job.id).catch((error) => console.error(`[crack] job ${job.id}:`, (error as Error).message));
  return { jobId: job.id, itemCount: items.length };
}

/** Queue a job for manually supplied hashes of one explicit type. */
export async function queueManualCrackJob(
  userId: string,
  input: { hashes?: string[]; hashType?: string; attack?: string; rule?: string; mask?: string; budgetSeconds?: number }
): Promise<{ jobId: string; itemCount: number; skipped: number }> {
  if (!crackerConfigured()) throw new Error("Cracker service is not configured (CRACKER_URL); no job was queued.");
  const format = CRACK_FORMAT_BY_ID.get(String(input.hashType ?? ""));
  if (!format) throw new Error("Choose a supported hash type.");
  const attack = readAttack(input.attack);
  const strategy = readStrategy({ rule: input.rule, mask: input.mask });
  if (attack === "MASK" && !strategy.mask) strategy.mask = "?l?l?l?l?l?l?d?d";
  if (attack === "HYBRID" && !strategy.mask) strategy.mask = "?d?d";
  const budgetSeconds = readBudget(input.budgetSeconds);

  const rawLines = (input.hashes ?? []).flatMap((value) => String(value).split(/\r?\n/)).map((line) => line.trim()).filter(Boolean);
  if (!rawLines.length) throw new Error("Paste at least one hash.");
  if (rawLines.length > CRACK_BATCH_MAX * 2) throw new Error(`At most ${CRACK_BATCH_MAX} hashes per job.`);
  const valid: Array<{ raw: string; fingerprint: string }> = [];
  const seen = new Set<string>();
  let skipped = 0;
  for (const raw of rawLines) {
    if (raw.length > 4096 || !format.pattern.test(raw) || (format.check && !format.check(raw))) {
      skipped++;
      continue;
    }
    const fingerprint = accessFingerprint(`crack:${format.id}`, "", raw);
    if (seen.has(fingerprint)) continue;
    seen.add(fingerprint);
    valid.push({ raw, fingerprint });
    if (valid.length >= CRACK_BATCH_MAX) break;
  }
  if (!valid.length) throw new Error(`None of the pasted values look like ${format.label}.`);

  const job = await prisma.crackJob.create({
    data: {
      userId,
      source: "MANUAL",
      mode: format.mode,
      hashType: format.id,
      attack,
      strategyJson: JSON.stringify(strategy),
      status: "QUEUED",
      itemCount: valid.length,
      budgetSeconds,
      items: {
        create: valid.map((item, index) => ({
          userId,
          label: `manual #${index + 1}`,
          hashType: format.id,
          hashCipher: sealSecret(item.raw),
          hashMasked: maskHash(item.raw),
          fingerprint: item.fingerprint,
        })),
      },
    },
    select: { id: true },
  });
  void runCrackJob(job.id).catch((error) => console.error(`[crack] job ${job.id}:`, (error as Error).message));
  return { jobId: job.id, itemCount: valid.length, skipped };
}

async function failCrackJob(jobId: string, userId: string, message: string): Promise<void> {
  const items = await prisma.crackItem.findMany({ where: { jobId }, select: { credentialId: true, status: true } });
  await prisma.crackItem.updateMany({ where: { jobId, status: "PENDING" }, data: { status: "ERROR", error: message.slice(0, 300) } }).catch(() => null);
  await prisma.crackJob.update({
    where: { id: jobId },
    data: { status: "ERROR", error: message.slice(0, 1000), finishedAt: new Date() },
  }).catch(() => null);
  await releaseQueuedCredentials(userId, items.filter((item) => item.status === "PENDING").map((item) => item.credentialId));
}

/** Claim and dispatch one QUEUED job to the cracker sidecar (then poll in background). */
export async function runCrackJob(jobId: string): Promise<void> {
  const claimed = await prisma.crackJob.updateMany({ where: { id: jobId, status: "QUEUED" }, data: { status: "RUNNING", startedAt: new Date() } });
  if (claimed.count !== 1) return;
  const job = await prisma.crackJob.findUnique({ where: { id: jobId }, include: { items: true } });
  if (!job) return;
  try {
    if (!crackerConfigured()) throw new Error("Cracker service is not configured (CRACKER_URL).");
    const strategy = parseStrategy(job.strategyJson);
    const hashes = job.items.map((item) => ({ id: item.id, hash: openSecret(item.hashCipher).trim() }));
    const started = await startCrackJob({
      mode: job.mode,
      attack: job.attack,
      hashes,
      ...(strategy.rule ? { rule: strategy.rule } : {}),
      ...(strategy.mask ? { mask: strategy.mask } : {}),
      budgetSeconds: job.budgetSeconds,
    });
    await prisma.crackJob.update({ where: { id: jobId }, data: { sidecarJobId: started.jobId } });
    void monitorCrackJob(jobId, job.userId, started.jobId, job.budgetSeconds).catch(async (error) => {
      await failCrackJob(jobId, job.userId, (error as Error).message || "Cracker monitor failed.");
    });
  } catch (error) {
    await failCrackJob(jobId, job.userId, (error as Error).message || "Cracker job could not start.");
  }
}

async function monitorCrackJob(jobId: string, userId: string, sidecarJobId: string, budgetSeconds: number): Promise<void> {
  const deadline = Date.now() + budgetSeconds * 1000 + 90_000;
  let pollErrors = 0;
  while (Date.now() < deadline) {
    await sleep(POLL_MS);
    const current = await prisma.crackJob.findUnique({ where: { id: jobId }, select: { status: true } });
    if (!current) return;
    if (current.status === "CANCELLED") {
      await cancelSidecarJob(sidecarJobId);
      return;
    }
    let state;
    try {
      state = await getCrackJob(sidecarJobId);
      pollErrors = 0;
    } catch (error) {
      pollErrors++;
      if (pollErrors >= 5) throw error;
      continue;
    }
    if (state.status === "done") {
      await finishCrackJob(jobId, userId, state.result?.cracked ?? [], state.result?.exitCode ?? null, state.result?.note ?? "");
      return;
    }
    if (state.status === "error") {
      await failCrackJob(jobId, userId, state.detail ?? "Cracker job failed.");
      return;
    }
    if (state.status === "cancelled") return;
    await prisma.crackJob.update({ where: { id: jobId }, data: { progressJson: JSON.stringify({ phase: state.status }) } }).catch(() => null);
  }
  await cancelSidecarJob(sidecarJobId);
  await failCrackJob(jobId, userId, "Cracker job exceeded its time budget.");
}

async function finishCrackJob(jobId: string, userId: string, cracked: CrackerCracked[], exitCode: number | null, note: string): Promise<void> {
  const items = await prisma.crackItem.findMany({
    where: { jobId },
    select: { id: true, credentialId: true, status: true },
  });
  const crackedById = new Map(cracked.map((entry) => [entry.id, entry]));
  const crackedItems = items.filter((item) => item.status === "PENDING" && crackedById.has(item.id));

  for (const item of crackedItems) {
    const plaintext = crackedById.get(item.id)?.plaintext ?? "";
    const masked = maskCredential(plaintext) || "****";
    await prisma.crackItem.update({
      where: { id: item.id },
      data: { status: "CRACKED", plaintextCipher: sealSecret(plaintext), plaintextMasked: masked, crackedAt: new Date(), error: null },
    });
    if (item.credentialId) {
      await prisma.lootCredential.update({
        where: { id: item.credentialId },
        data: { crackStatus: "CRACKED", crackedMasked: masked },
      }).catch(() => null);
    }
  }

  const crackedIds = new Set(crackedItems.map((item) => item.id));
  const remaining = items.filter((item) => item.status === "PENDING" && !crackedIds.has(item.id));
  if (remaining.length) {
    await prisma.crackItem.updateMany({ where: { id: { in: remaining.map((item) => item.id) } }, data: { status: "EXHAUSTED" } });
    const remainingCredIds = remaining.map((item) => item.credentialId).filter((id): id is string => !!id);
    if (remainingCredIds.length) {
      await prisma.lootCredential.updateMany({
        where: { userId, id: { in: remainingCredIds }, crackStatus: "QUEUED" },
        data: { crackStatus: "EXHAUSTED" },
      });
    }
  }

  const failedToRun = crackedItems.length === 0 && exitCode !== null && exitCode !== 0 && exitCode !== 1;
  await prisma.crackJob.update({
    where: { id: jobId },
    data: {
      status: failedToRun ? "ERROR" : "DONE",
      crackedCount: crackedItems.length,
      progressJson: JSON.stringify({ phase: "done", exitCode }),
      ...(failedToRun ? { error: (note || `hashcat exited with code ${exitCode}`).slice(0, 1000) } : { error: null }),
      finishedAt: new Date(),
    },
  });
}

/** Cancel a queued/running job; the sidecar hashcat process is terminated cooperatively. */
export async function cancelCrackJobById(userId: string, jobId: string): Promise<void> {
  const job = await prisma.crackJob.findFirst({ where: { id: jobId, userId }, select: { id: true, status: true, sidecarJobId: true } });
  if (!job) throw new Error("Crack job not found.");
  if (!ACTIVE_STATUSES.includes(job.status)) throw new Error("Only a queued or running job can be cancelled.");
  await prisma.crackJob.update({ where: { id: jobId }, data: { status: "CANCELLED", finishedAt: new Date() } });
  if (job.sidecarJobId) await cancelSidecarJob(job.sidecarJobId);
  const items = await prisma.crackItem.findMany({ where: { jobId, status: "PENDING" }, select: { credentialId: true } });
  await releaseQueuedCredentials(userId, items.map((item) => item.credentialId));
}

export async function listCrackJobs(userId: string) {
  const [jobs, hashCreds, health] = await Promise.all([
    prisma.crackJob.findMany({ where: { userId }, orderBy: { createdAt: "desc" }, take: 25 }),
    prisma.lootCredential.findMany({
      where: { userId, hashType: { not: null } },
      orderBy: { lastSeenAt: "desc" },
      take: 200,
      select: {
        id: true, login: true, label: true, provider: true, sourceUrl: true, sourceKind: true,
        hashType: true, crackStatus: true, crackedMasked: true, masked: true, kind: true,
      },
    }),
    crackerConfigured() ? crackerHealth() : Promise.resolve({ ok: false, hashcat: false }),
  ]);
  const summary = new Map<string, number>();
  for (const cred of hashCreds) if (cred.hashType) summary.set(cred.hashType, (summary.get(cred.hashType) ?? 0) + 1);
  return {
    jobs: jobs.map((job) => ({
      ...job,
      strategyJson: undefined,
      strategy: parseStrategy(job.strategyJson),
      progress: job.progressJson ? (() => { try { return JSON.parse(job.progressJson!); } catch { return null; } })() : null,
      progressJson: undefined,
    })),
    hashCredentials: hashCreds,
    hashSummary: [...summary.entries()].map(([hashType, count]) => ({ hashType, count })),
    formats: CRACK_FORMATS.map((format) => ({ id: format.id, label: format.label, mode: format.mode, cost: format.cost })),
    cracker: { configured: crackerConfigured(), ...health },
  };
}

export async function getCrackJobDetail(userId: string, jobId: string) {
  const job = await prisma.crackJob.findFirst({
    where: { id: jobId, userId },
    include: {
      items: {
        orderBy: { createdAt: "asc" },
        select: {
          id: true, credentialId: true, label: true, hashType: true, hashMasked: true,
          status: true, plaintextMasked: true, crackedAt: true, error: true,
        },
      },
    },
  });
  if (!job) throw new Error("Crack job not found.");
  return {
    ...job,
    strategyJson: undefined,
    strategy: parseStrategy(job.strategyJson),
    progress: job.progressJson ? (() => { try { return JSON.parse(job.progressJson!); } catch { return null; } })() : null,
    progressJson: undefined,
  };
}

/** Explicit reveal of one cracked plaintext. */
export async function revealCrackedItem(userId: string, itemId: string): Promise<{ plaintext: string }> {
  const item = await prisma.crackItem.findFirst({
    where: { id: itemId, userId },
    select: { status: true, plaintextCipher: true },
  });
  if (!item || item.status !== "CRACKED" || !item.plaintextCipher) throw new Error("Cracked plaintext not found.");
  return { plaintext: openSecret(item.plaintextCipher) };
}

/** Tag existing credential rows whose secrets are self-describing hash formats. */
export async function backfillHashDetection(userId: string): Promise<{ scanned: number; tagged: number }> {
  const rows = await prisma.lootCredential.findMany({
    where: { userId, hashType: null },
    select: { id: true, secretCipher: true },
    orderBy: { lastSeenAt: "desc" },
    take: 1000,
  });
  let tagged = 0;
  for (const row of rows) {
    let raw: string;
    try {
      raw = openSecret(row.secretCipher);
    } catch {
      continue;
    }
    const format = detectHashFormat(raw);
    if (!format) continue;
    await prisma.lootCredential.update({ where: { id: row.id }, data: { hashType: format.id } }).catch(() => null);
    tagged++;
  }
  return { scanned: rows.length, tagged };
}

/** Boot recovery: process-bound jobs cannot resume; mark them interrupted (never replay). */
export async function reclaimInterruptedCrackJobs(): Promise<void> {
  const rows = await prisma.crackJob.findMany({
    where: { status: { in: ACTIVE_STATUSES } },
    select: { id: true, userId: true },
  });
  if (!rows.length) return;
  const ids = rows.map((row) => row.id);
  const items = await prisma.crackItem.findMany({
    where: { jobId: { in: ids }, status: "PENDING" },
    select: { credentialId: true },
  });
  await prisma.crackItem.updateMany({
    where: { jobId: { in: ids }, status: "PENDING" },
    data: { status: "ERROR", error: "Interrupted by an application restart." },
  });
  await prisma.crackJob.updateMany({
    where: { id: { in: ids }, status: { in: ACTIVE_STATUSES } },
    data: { status: "ERROR", error: "Interrupted by an application restart; no automatic replay.", finishedAt: new Date() },
  });
  const credIds = items.map((item) => item.credentialId).filter((id): id is string => !!id);
  if (credIds.length) {
    await prisma.lootCredential.updateMany({
      where: { id: { in: credIds }, crackStatus: "QUEUED" },
      data: { crackStatus: "NONE" },
    }).catch(() => null);
  }
}
