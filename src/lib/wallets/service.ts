/**
 * Wallet enrichment service: validates an address, calls the read-only
 * enrichment library, and upserts one snapshot per (user, chain, address).
 */
import { prisma } from "../db";
import { enrichWallet, isValidAddress, parseSnapshot, type WalletChain } from "./enrich";

export const WALLET_CHAINS: WalletChain[] = ["evm", "solana", "btc", "tron"];

export function parseChain(raw: unknown): WalletChain {
  if (typeof raw === "string" && (WALLET_CHAINS as string[]).includes(raw)) return raw as WalletChain;
  throw new Error("Unsupported chain (use evm, solana, btc or tron).");
}

export async function checkAndStoreWallet(
  userId: string,
  input: { chain: string; address: string; source?: string; sourceId?: string },
) {
  const chain = parseChain(input.chain);
  const address = String(input.address ?? "").trim();
  if (!isValidAddress(chain, address)) throw new Error(`Enter a valid ${chain.toUpperCase()} address.`);
  const enrichment = await enrichWallet(chain, address);
  const source = input.source === "SECRET" || input.source === "DERIVED" ? input.source : "MANUAL";
  const data = {
    nativeBalance: enrichment.nativeBalance,
    nativeUsd: enrichment.nativeUsd,
    tokensJson: JSON.stringify(enrichment.tokens),
    totalUsd: enrichment.totalUsd,
    delegatedTo: enrichment.delegatedTo,
    approvalsJson: enrichment.approvals ? JSON.stringify(enrichment.approvals) : null,
    approvalsNote: enrichment.approvalsNote,
    notesJson: JSON.stringify(enrichment.notes),
    checkedAt: new Date(enrichment.checkedAt),
    source,
    sourceId: input.sourceId ?? null,
  };
  const row = await prisma.walletSnapshot.upsert({
    where: { userId_chain_address: { userId, chain, address } },
    create: { userId, chain, address, ...data },
    update: data,
    select: { id: true },
  });
  return { id: row.id, ...enrichment };
}

export async function listWalletSnapshots(userId: string) {
  const rows = await prisma.walletSnapshot.findMany({
    where: { userId },
    orderBy: { checkedAt: "desc" },
    take: 100,
  });
  return rows.map((row) => {
    const parsed = parseSnapshot(row);
    let notes: string[] = [];
    try {
      const value = JSON.parse(row.notesJson) as unknown;
      if (Array.isArray(value)) notes = value.map(String).slice(0, 10);
    } catch {
      /* ignore malformed notes */
    }
    return {
      id: row.id,
      chain: row.chain,
      address: row.address,
      nativeBalance: row.nativeBalance,
      nativeUsd: row.nativeUsd,
      totalUsd: row.totalUsd,
      delegatedTo: row.delegatedTo,
      approvals: parsed.approvals,
      approvalsNote: row.approvalsNote,
      tokens: parsed.tokens,
      notes,
      checkedAt: row.checkedAt,
      source: row.source,
      sourceId: row.sourceId,
    };
  });
}

export async function deleteWalletSnapshot(userId: string, id: string): Promise<boolean> {
  const result = await prisma.walletSnapshot.deleteMany({ where: { id, userId } });
  return result.count > 0;
}
