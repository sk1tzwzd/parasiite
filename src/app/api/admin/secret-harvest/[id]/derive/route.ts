import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { openSecret } from "@/lib/campaigns/vault";
import { evmBalance } from "@/lib/campaigns/harvest";
import { solanaBalance } from "@/lib/wallets/solana-balance";
import {
  deriveEvmAddressFromKey,
  deriveExtendedKeyAddresses,
  deriveMnemonicAddresses,
  looksLikeKeystore,
} from "@/lib/wallets/derive";

export const maxDuration = 60;

export async function POST(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const { id } = await params;
  const row = await prisma.harvestedSecret.findFirst({ where: { id, userId: maybe.userId } });
  if (!row) return NextResponse.json({ error: "Secret not found." }, { status: 404 });
  try {
    const secret = openSecret(row.ciphertext);
    if (looksLikeKeystore(secret)) {
      return NextResponse.json({
        kind: "keystore",
        addresses: [],
        note: "Encrypted keystore JSON detected. A password is required; no decryption or signing is attempted.",
      });
    }

    let addresses;
    if (row.detectorId === "mnemonic") {
      addresses = deriveMnemonicAddresses(secret, 3).map((entry) => ({ ...entry, balance: null as string | null }));
    } else if (row.detectorId === "xprv") {
      addresses = deriveExtendedKeyAddresses(secret, 3).map((entry) => ({ ...entry, balance: null as string | null }));
    } else if (row.detectorId === "eth_key") {
      addresses = [{ chain: "evm" as const, path: "private-key", address: deriveEvmAddressFromKey(secret), balance: null as string | null }];
    } else {
      return NextResponse.json({
        kind: row.detectorId,
        addresses: [],
        note: "No derivation path for this wallet type yet. Supported: BIP39 mnemonic, xprv, EVM private key. Mnemonics also derive BTC, TRON and Solana.",
      });
    }

    const evm = addresses.filter((entry) => entry.chain === "evm").slice(0, 3);
    await Promise.all(
      evm.map(async (entry) => {
        entry.balance = await evmBalance(entry.address).catch(() => null);
      }),
    );
    const solana = addresses.filter((entry) => entry.chain === "solana").slice(0, 3);
    await Promise.all(
      solana.map(async (entry) => {
        entry.balance = await solanaBalance(entry.address).catch(() => null);
      }),
    );
    const first = addresses.find((entry) => entry.chain === "evm");
    if (first) {
      await prisma.harvestedSecret.update({
        where: { id: row.id },
        data: { chain: "evm", address: first.address, balance: first.balance, balanceCheckedAt: new Date() },
      });
    }
    return NextResponse.json({
      kind: row.detectorId,
      addresses,
      note: "Addresses are derived read-only. Balances are RPC lookups; no signing or transfer occurs.",
    });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Derivation failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
