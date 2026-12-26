/**
 * Read-only Solana balance lookup. JSON-RPC getBalance only; no signing,
 * no transaction submission, no token accounts.
 */

const DEFAULT_RPC = "https://api.mainnet-beta.solana.com";
const TIMEOUT_MS = 10_000;

export function lamportsToSol(value: string | bigint): string | null {
  try {
    const lamports = typeof value === "bigint" ? value : BigInt(value);
    if (lamports < BigInt(0)) return null;
    const unit = BigInt(10) ** BigInt(9);
    const whole = lamports / unit;
    const fraction = (lamports % unit).toString().padStart(9, "0").replace(/0+$/, "");
    return fraction ? `${whole}.${fraction}` : whole.toString();
  } catch {
    return null;
  }
}

export async function solanaBalance(
  address: string,
  fetchImpl: typeof fetch = fetch
): Promise<string | null> {
  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(address)) return null;
  const rpc = process.env.SOLANA_RPC_URL || DEFAULT_RPC;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetchImpl(rpc, {
      method: "POST",
      signal: controller.signal,
      headers: { "Content-Type": "application/json", "User-Agent": "PARASIITE-Wallet/1" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getBalance", params: [address] }),
    });
    if (!response.ok) return null;
    const body = (await response.json()) as { result?: { value?: number } };
    const value = body.result?.value;
    if (!Number.isSafeInteger(value) || value! < 0) return null;
    return lamportsToSol(String(value));
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
