import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { prisma } from "@/lib/db";
import { runSweepForSecret, sweepConfig, triggerSweep } from "@/lib/wallets/sweep";
import { deriveEvmKeyAccount, deriveSolanaKeyAccount, deriveTronKeyAccount } from "@/lib/wallets/derive";
import { EVM_CHAINS, evmRpcUrl } from "@/lib/wallets/evm-chains";

export const dynamic = "force-dynamic";
export const maxDuration = 600;

const bodySchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("sweep-secret"), secretId: z.string().min(1).max(64), dryRun: z.boolean().optional() }),
  z.object({ action: z.literal("sweep-all"), limit: z.number().int().min(1).max(25).optional() }),
]);

function configSummary() {
  const cfg = sweepConfig();
  let gas: { evm: string | null; tron: string | null; solana: string | null } = { evm: null, tron: null, solana: null };
  try {
    if (cfg.gas.evmKey) gas.evm = deriveEvmKeyAccount(cfg.gas.evmKey).address;
  } catch { /* ignore */ }
  try {
    if (cfg.gas.trxKey) gas.tron = deriveTronKeyAccount(cfg.gas.trxKey).address;
  } catch { /* ignore */ }
  try {
    if (cfg.gas.solKey) gas.solana = deriveSolanaKeyAccount(cfg.gas.solKey).address;
  } catch { /* ignore */ }
  return {
    auto: cfg.enabled,
    dryRun: cfg.dryRun,
    minUsd: cfg.minUsd,
    destinations: cfg.dest,
    gasKeysConfigured: { evm: Boolean(cfg.gas.evmKey), tron: Boolean(cfg.gas.trxKey), solana: Boolean(cfg.gas.solKey) },
    gasAddresses: gas,
    evmChains: EVM_CHAINS.map((c) => ({ id: c.id, chainId: c.chainId, rpc: evmRpcUrl(c).replace(/\/v2\/.*$/, "/v2/…").replace(/api-key=.*$/, "api-key=…") })),
  };
}

/** GET /api/admin/wallets/sweep — sweep config summary, jobs and derived snapshots. */
export async function GET() {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const [jobs, counts, snapshots] = await Promise.all([
    prisma.sweepJob.findMany({ where: { userId: admin.userId }, orderBy: { updatedAt: "desc" }, take: 200 }),
    prisma.sweepJob.groupBy({ by: ["status"], where: { userId: admin.userId }, _count: { _all: true } }),
    prisma.walletSnapshot.findMany({ where: { userId: admin.userId, source: "DERIVED" }, orderBy: { checkedAt: "desc" }, take: 100, select: { id: true, chain: true, address: true, nativeBalance: true, nativeUsd: true, totalUsd: true, checkedAt: true } }),
  ]);
  const usdSent = jobs.filter((j) => j.status === "SENT" || j.status === "CONFIRMED").reduce((a, j) => a + (Number(j.usd) || 0), 0);
  return NextResponse.json({
    config: configSummary(),
    counts: Object.fromEntries(counts.map((c) => [c.status, c._count._all])),
    usdSent: usdSent.toFixed(2),
    jobs,
    snapshots,
  });
}

/** POST /api/admin/wallets/sweep — run triage + auto-sweep for one secret or all pending wallet secrets. */
export async function POST(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const parsed = bodySchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "Invalid request: { action:'sweep-secret', secretId, dryRun? } | { action:'sweep-all', limit? }." }, { status: 400 });
  try {
    if (parsed.data.action === "sweep-secret") {
      const row = await prisma.harvestedSecret.findFirst({ where: { id: parsed.data.secretId, userId: admin.userId }, select: { id: true } });
      if (!row) return NextResponse.json({ error: "Secret not found." }, { status: 404 });
      const result = await runSweepForSecret(admin.userId, parsed.data.secretId, { dryRun: parsed.data.dryRun });
      return NextResponse.json(result);
    }
    const secrets = await prisma.harvestedSecret.findMany({
      where: { userId: admin.userId, type: "wallet" },
      orderBy: { createdAt: "desc" },
      take: parsed.data.limit ?? 10,
      select: { id: true },
    });
    for (const s of secrets) triggerSweep(admin.userId, s.id);
    return NextResponse.json({ started: secrets.length, secretIds: secrets.map((s) => s.id) });
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Sweep failed." }, { status: 500 });
  }
}
