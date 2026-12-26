import { after } from "next/server";
import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { runScan, executeExistingScan, type RunScanInput } from "@/lib/scan-service";
import { SCAN_TYPES } from "@/lib/types";
import { isAuthUser, requireUserApi } from "@/lib/auth/guards";
import {
  sanitizeFilename,
  sanitizeText,
  validateUploadFilename,
  validateUploadSize,
} from "@/lib/upload-policy";

export const maxDuration = 300;

export async function GET() {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const scans = await prisma.scan.findMany({
    where: { target: { userId: user.userId } },
    orderBy: { createdAt: "desc" },
    take: 25,
    include: {
      target: { select: { name: true } },
      _count: { select: { findings: true } },
    },
  });
  return NextResponse.json(scans);
}

const runSchema = z
  .object({
    type: z.enum(SCAN_TYPES),
    name: z.string().min(1).max(120).optional(),
    targetId: z.string().optional(),
    code: z.string().max(200_000).optional(),
    filename: z.string().max(200).optional(),
    language: z.string().max(40).optional(),
    url: z.string().max(2000).optional(),
    authorized: z.boolean().optional(),
    activeTests: z.boolean().optional(),
    aggressive: z.boolean().optional(),
    maxPages: z.number().int().min(5).max(80).optional(),
    maxDepth: z.number().int().min(1).max(5).optional(),
    manifestContent: z.string().max(500_000).optional(),
    manifest: z.enum(["package.json", "package-lock.json", "requirements.txt", "auto"]).optional(),
    password: z.string().max(500).optional(),
    passwords: z.array(z.string().max(500)).max(20).optional(),
    passwordLabels: z.array(z.string().max(80)).max(20).optional(),
    host: z.string().max(500).optional(),
    ports: z.array(z.number().int().min(1).max(65535)).max(40).optional(),
    /** SECRETS: opt-in read-only liveness validation of detected keys. */
    validate: z.boolean().optional(),
    /** Add the target to the monitored list (re-scanned on demand from Alerts). */
    monitoringEnabled: z.boolean().optional(),
    /** Advanced request options: custom headers, rate limit, proxies. */
    customHeader: z.string().max(4000).optional(),
    rateLimit: z.boolean().optional(),
    proxies: z.string().max(20_000).optional(),
  })
  .refine((d) => d.targetId || d.name, { message: "Provide a target name or an existing targetId." });

function referenceFor(data: z.infer<typeof runSchema>): string | null {
  switch (data.type) {
    case "WEBSITE":
    case "SECRETS":
    case "LLM":
    case "STORAGE":
      return data.url ?? null;
    case "CODE":
      return data.filename ?? null;
    case "DEPENDENCY":
      return data.manifest ?? null;
    case "PASSWORD":
      return `${(data.passwords?.length || (data.password ? 1 : 0))} password(s)`;
    case "NETWORK":
    case "AIINFRA":
      return data.host ?? null;
    default:
      return null;
  }
}

function validateScanPayload(data: z.infer<typeof runSchema>): string | null {
  if (data.name) {
    data.name = sanitizeText(data.name, 120);
    if (!data.name) return "Invalid target name.";
  }
  if (data.filename) {
    data.filename = sanitizeFilename(data.filename);
  }
  if (data.language) {
    data.language = sanitizeText(data.language, 40);
  }
  if (data.host) {
    data.host = sanitizeText(data.host, 500);
  }
  if (data.url) {
    data.url = sanitizeText(data.url, 2000);
    try {
      const u = new URL(data.url);
      if (u.protocol !== "http:" && u.protocol !== "https:") {
        return "URL must be http or https.";
      }
    } catch {
      return "Invalid URL.";
    }
  }

  if (data.type === "CODE") {
    if (!data.code?.trim()) return "No code provided.";
    const size = validateUploadSize(Buffer.byteLength(data.code, "utf8"), "code");
    if (!size.ok) return size.error;
    if (data.filename) {
      const file = validateUploadFilename(data.filename, "code");
      if (!file.ok) return file.error;
      data.filename = file.filename;
    }
  }

  if (data.type === "DEPENDENCY") {
    if (!data.manifestContent?.trim()) return "No manifest content provided.";
    const size = validateUploadSize(Buffer.byteLength(data.manifestContent, "utf8"), "manifest");
    if (!size.ok) return size.error;
    if (data.filename) {
      const file = validateUploadFilename(data.filename, "manifest");
      if (!file.ok) return file.error;
      data.filename = file.filename;
    }
  }

  if (data.type === "SECRETS") {
    if (!data.url?.trim()) return "Provide a public share URL (Claude/ChatGPT share link, gist, or paste).";
  }

  if (data.type === "LLM") {
    if (!data.url?.trim()) return "Provide the site URL or the chat/assistant endpoint to scan.";
    if (!data.authorized) return "You must confirm you are authorized to scan this target.";
  }

  if (data.type === "STORAGE") {
    if (!data.url?.trim()) return "Provide an S3, GCS or Azure Blob bucket/container URL.";
    if (!data.authorized) return "You must confirm you are authorized to check this bucket.";
  }

  return null;
}

export async function POST(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const body = await req.json().catch(() => null);
  const parsed = runSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request", details: parsed.error.flatten() }, { status: 400 });
  }
  const data = parsed.data;

  const validationError = validateScanPayload(data);
  if (validationError) {
    return NextResponse.json({ error: validationError }, { status: 400 });
  }

  const scanConfig = JSON.stringify({
    type: data.type,
    code: data.code,
    filename: data.filename,
    language: data.language,
    url: data.url,
    authorized: data.authorized,
    activeTests: data.activeTests,
    aggressive: data.aggressive,
    maxPages: data.maxPages,
    maxDepth: data.maxDepth,
    manifestContent: data.manifestContent,
    manifest: data.manifest,
    host: data.host,
    ports: data.ports,
    validate: data.validate,
    customHeader: data.customHeader,
    rateLimit: data.rateLimit,
    proxies: data.proxies,
  });

  let targetId = data.targetId;
  if (!targetId) {
    const target = await prisma.target.create({
      data: {
        userId: user.userId,
        name: data.name!,
        type: data.type,
        reference: referenceFor(data),
        scanConfig: data.type === "PASSWORD" ? null : scanConfig,
        monitoringEnabled: data.type === "PASSWORD" ? false : (data.monitoringEnabled ?? false),
      },
    });
    targetId = target.id;
  } else {
    const owned = await prisma.target.findFirst({
      where: { id: targetId, userId: user.userId },
      select: { id: true },
    });
    if (!owned) {
      return NextResponse.json({ error: "Target not found" }, { status: 404 });
    }
    await prisma.target.update({
      where: { id: targetId },
      data: {
        ...(data.type !== "PASSWORD" ? { scanConfig } : {}),
        ...(data.monitoringEnabled !== undefined && data.type !== "PASSWORD"
          ? { monitoringEnabled: data.monitoringEnabled }
          : {}),
      },
    });
  }

  // Deep website / secrets scans (crawl + Nuclei + SQLMap) can run for several
  // minutes — longer than the HTTP request timeout. Run them in the background
  // and let the scan detail page poll.
  const isLongRunning = data.type === "WEBSITE" || data.type === "SECRETS" || data.type === "LLM";
  if (isLongRunning) {
    const scan = await prisma.scan.create({
      data: {
        targetId,
        type: data.type,
        status: "RUNNING",
        summary:
          data.type === "SECRETS"
            ? "Scan running — fetching shared content and scanning for leaked secrets…"
            : "Scan running — crawl, probes, Nuclei and SQLMap in progress…",
      },
    });
    const jobInput: RunScanInput = { ...(data as RunScanInput) };
    const jobTargetId = targetId;
    let gate: Promise<void> | null = null;
    const runJob = () => {
      if (gate) return gate;
      gate = executeExistingScan(scan.id, jobTargetId, jobInput)
        .then(() =>
          prisma.target.update({ where: { id: jobTargetId }, data: { lastScannedAt: new Date() } })
        )
        .then(() => undefined)
        .catch((e) => console.error(`[scan] ${scan.id}: ${(e as Error).message}`));
      return gate;
    };
    after(() => {
      void runJob();
    });
    setTimeout(() => {
      void runJob();
    }, 50);
    return NextResponse.json({ id: scan.id, status: "RUNNING" }, { status: 201 });
  }

  try {
    const scanId = await runScan(targetId, data);
    await prisma.target.update({ where: { id: targetId }, data: { lastScannedAt: new Date() } });
    const scan = await prisma.scan.findUnique({
      where: { id: scanId },
      include: { _count: { select: { findings: true } } },
    });
    return NextResponse.json(scan, { status: 201 });
  } catch (e) {
    return NextResponse.json({ error: (e as Error).message }, { status: 500 });
  }
}
