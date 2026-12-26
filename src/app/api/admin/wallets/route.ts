import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { checkAndStoreWallet, listWalletSnapshots, WALLET_CHAINS } from "@/lib/wallets/service";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

const schema = z.object({
  chain: z.enum(["evm", "solana", "btc", "tron"]),
  address: z.string().min(1).max(128),
  source: z.enum(["MANUAL", "SECRET", "DERIVED"]).optional(),
  sourceId: z.string().max(64).optional(),
});

export async function GET() {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  try {
    return NextResponse.json({ snapshots: await listWalletSnapshots(maybe.userId), chains: WALLET_CHAINS });
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Wallet listing failed." }, { status: 500 });
  }
}

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "Provide chain and address." }, { status: 400 });
  try {
    const result = await checkAndStoreWallet(maybe.userId, parsed.data);
    return NextResponse.json({ ok: true, snapshot: result });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Wallet enrichment failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
