/**
 * Read-only wallet enrichment:
 *   - EVM: native balance, top-token balances (whitelist via eth_call), EIP-7702
 *     delegation detection (eth_getCode 0xef0100 prefix), approvals via an
 *     optional Moralis key (explicit "not checked" otherwise).
 *   - Solana: native SOL + SPL token accounts (getTokenAccountsByOwner).
 *   - Bitcoin: Blockstream address stats.
 *   - TRON: TronGrid account balance (native TRX only).
 * Prices come from DefiLlama's free coins API (5-minute in-memory cache).
 * Nothing here signs, transfers or mutates chain state.
 */

export type WalletChain = "evm" | "solana" | "btc" | "tron";

export type TokenHolding = {
  symbol: string;
  contract: string;
  amount: string;
  decimals: number;
  usd: string | null;
};

export type WalletEnrichment = {
  chain: WalletChain;
  address: string;
  nativeSymbol: string;
  nativeBalance: string | null;
  nativeUsd: string | null;
  tokens: TokenHolding[];
  totalUsd: string | null;
  delegatedTo: string | null;
  approvals: unknown[] | null;
  approvalsNote: string;
  notes: string[];
  checkedAt: string;
};

const TIMEOUT_MS = 10_000;

export const CHAIN_NATIVE: Record<WalletChain, { symbol: string; priceId: string }> = {
  evm: { symbol: "ETH", priceId: "coingecko:ethereum" },
  solana: { symbol: "SOL", priceId: "coingecko:solana" },
  btc: { symbol: "BTC", priceId: "coingecko:bitcoin" },
  tron: { symbol: "TRX", priceId: "coingecko:tron" },
};

/** Ethereum mainnet top tokens checked without any API key (eth_call balanceOf). */
export const EVM_TOKENS: Array<{ symbol: string; address: string; decimals: number }> = [
  { symbol: "USDT", address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", decimals: 6 },
  { symbol: "USDC", address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6 },
  { symbol: "WETH", address: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", decimals: 18 },
  { symbol: "WBTC", address: "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599", decimals: 8 },
  { symbol: "DAI", address: "0x6B175474E89094C44Da98b954EedeAC495271d0F", decimals: 18 },
  { symbol: "LINK", address: "0x514910771AF9Ca656af840dff83E8264EcF986CA", decimals: 18 },
  { symbol: "UNI", address: "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984", decimals: 18 },
  { symbol: "SHIB", address: "0x95aD61b0a150d79219dCF64E1E6Cc01f0B64C4cE", decimals: 18 },
  { symbol: "PEPE", address: "0x6982508145454Ce325dDbE47a25d4ec3d2311933", decimals: 18 },
  { symbol: "AAVE", address: "0x7Fc66500c84A76Ad7e9c93437bFc5Ac33E2dDaE9", decimals: 18 },
  { symbol: "MKR", address: "0x9f8F72aA9304c8B593d555F12eF6589cC3A579A2", decimals: 18 },
  { symbol: "LDO", address: "0x5A98FcBEA516Cf06857215779Fd812CA3beF1B32", decimals: 18 },
];

function evmRpc(): string {
  return process.env.EVM_RPC_URL || "https://ethereum-rpc.publicnode.com";
}

function solanaRpc(): string {
  return process.env.SOLANA_RPC_URL || "https://api.mainnet-beta.solana.com";
}

export function isValidAddress(chain: WalletChain, address: string): boolean {
  const a = address.trim();
  if (chain === "evm") return /^0x[0-9a-fA-F]{40}$/.test(a);
  if (chain === "solana") return /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a);
  if (chain === "btc") return /^(?:bc1[a-z0-9]{8,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(a);
  if (chain === "tron") return /^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(a);
  return false;
}

export function formatUnits(raw: bigint, decimals: number): string {
  if (raw <= BigInt(0)) return "0";
  const unit = BigInt(10) ** BigInt(decimals);
  const whole = raw / unit;
  const fraction = (raw % unit).toString().padStart(decimals, "0").replace(/0+$/, "").slice(0, 8);
  return fraction ? `${whole}.${fraction}` : whole.toString();
}

function hexToBigInt(value: unknown): bigint | null {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]+$/.test(value)) return null;
  try {
    return BigInt(value);
  } catch {
    return null;
  }
}

function usdString(value: number | null): string | null {
  if (value === null || !Number.isFinite(value)) return null;
  if (value > 0 && value < 0.01) return "<0.01";
  return value.toFixed(2);
}

function decimalToNumber(value: string | null): number {
  if (!value) return 0;
  const n = Number(value);
  return Number.isFinite(n) ? n : 0;
}

// ---------- prices (DefiLlama, cached) ----------
const PRICE_TTL_MS = 5 * 60_000;
const priceCache = new Map<string, { price: number; at: number }>();

async function fetchPrices(ids: string[]): Promise<Record<string, number>> {
  const now = Date.now();
  const missing = ids.filter((id) => {
    const cached = priceCache.get(id);
    return !cached || now - cached.at > PRICE_TTL_MS;
  });
  if (missing.length) {
    try {
      const res = await fetch(`https://coins.llama.fi/prices/current/${missing.join(",")}`, {
        signal: AbortSignal.timeout(TIMEOUT_MS),
        headers: { Accept: "application/json", "User-Agent": "PARASIITE-Wallet/1" },
      });
      if (res.ok) {
        const data = (await res.json()) as { coins?: Record<string, { price?: number }> };
        for (const [key, value] of Object.entries(data.coins ?? {})) {
          if (typeof value?.price === "number" && Number.isFinite(value.price)) {
            priceCache.set(key, { price: value.price, at: now });
          }
        }
      }
    } catch {
      /* prices unavailable; USD fields stay null */
    }
  }
  const out: Record<string, number> = {};
  for (const id of ids) {
    const cached = priceCache.get(id);
    if (cached) out[id] = cached.price;
  }
  return out;
}

// ---------- JSON-RPC ----------
async function rpcCall(url: string, method: string, params: unknown[]): Promise<unknown> {
  const res = await fetch(url, {
    method: "POST",
    signal: AbortSignal.timeout(TIMEOUT_MS),
    headers: { "Content-Type": "application/json", "User-Agent": "PARASIITE-Wallet/1" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
  const body = (await res.json()) as { result?: unknown; error?: unknown };
  if (body.error) throw new Error("RPC returned an error");
  return body.result;
}

async function evmTokenBalance(address: string, token: string): Promise<bigint> {
  // balanceOf(address): 0x70a08231 + 32-byte left-padded address
  const data = `0x70a08231${address.toLowerCase().replace(/^0x/, "").padStart(64, "0")}`;
  const result = await rpcCall(evmRpc(), "eth_call", [{ to: token, data }, "latest"]);
  return hexToBigInt(result) ?? BigInt(0);
}

async function fetchApprovals(address: string): Promise<{ approvals: unknown[] | null; note: string }> {
  const key = process.env.MORALIS_API_KEY?.trim();
  if (!key) return { approvals: null, note: "Approvals not checked: MORALIS_API_KEY is not configured." };
  try {
    const res = await fetch(`https://deep-index.moralis.io/api/v2.2/${address}/erc20/approvals?chain=eth&limit=25`, {
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { "X-API-Key": key, Accept: "application/json" },
    });
    if (!res.ok) return { approvals: null, note: `Approvals lookup failed (HTTP ${res.status}).` };
    const body = (await res.json()) as unknown;
    const list = Array.isArray(body)
      ? body
      : body && typeof body === "object" && Array.isArray((body as { result?: unknown }).result)
        ? ((body as { result: unknown[] }).result)
        : null;
    if (!list) return { approvals: null, note: "Approvals lookup returned no list." };
    return { approvals: list.slice(0, 25), note: `Approvals checked (${list.length} row(s) returned, capped at 25).` };
  } catch {
    return { approvals: null, note: "Approvals lookup failed (network/provider error)." };
  }
}

async function enrichEvm(address: string): Promise<WalletEnrichment> {
  const notes: string[] = [];
  const [balanceRaw, codeRaw] = await Promise.allSettled([
    rpcCall(evmRpc(), "eth_getBalance", [address, "latest"]),
    rpcCall(evmRpc(), "eth_getCode", [address, "latest"]),
  ]);
  const wei = balanceRaw.status === "fulfilled" ? hexToBigInt(balanceRaw.value) ?? BigInt(0) : BigInt(0);
  if (balanceRaw.status === "rejected") notes.push("Native balance lookup failed on the configured EVM RPC.");
  const nativeBalance = formatUnits(wei, 18);
  let delegatedTo: string | null = null;
  if (codeRaw.status === "fulfilled" && typeof codeRaw.value === "string") {
    const code = codeRaw.value.toLowerCase();
    // EIP-7702 delegation designator: 0xef0100 || 20-byte delegate address.
    if (code.startsWith("0xef0100") && code.length >= 48) delegatedTo = `0x${code.slice(8, 48)}`;
  }

  const held: Array<{ symbol: string; contract: string; decimals: number; amountRaw: bigint }> = [];
  const tokenResults = await Promise.allSettled(
    EVM_TOKENS.map(async (token) => ({ token, amountRaw: await evmTokenBalance(address, token.address) }))
  );
  for (const entry of tokenResults) {
    if (entry.status === "fulfilled" && entry.value.amountRaw > BigInt(0)) {
      held.push({
        symbol: entry.value.token.symbol,
        contract: entry.value.token.address,
        decimals: entry.value.token.decimals,
        amountRaw: entry.value.amountRaw,
      });
    }
  }
  if (tokenResults.some((entry) => entry.status === "rejected")) notes.push("Some token balance calls failed; holdings may be incomplete.");

  const priceIds = [CHAIN_NATIVE.evm.priceId, ...held.map((t) => `ethereum:${t.contract.toLowerCase()}`)];
  const prices = await fetchPrices(priceIds);
  const ethPrice = prices[CHAIN_NATIVE.evm.priceId] ?? null;
  const nativeUsdNum = ethPrice !== null ? decimalToNumber(nativeBalance) * ethPrice : null;
  let totalUsdNum = nativeUsdNum ?? 0;

  const tokens: TokenHolding[] = held.map((t) => {
    const amount = formatUnits(t.amountRaw, t.decimals);
    const price = prices[`ethereum:${t.contract.toLowerCase()}`] ?? null;
    const usdNum = price !== null ? decimalToNumber(amount) * price : null;
    if (usdNum !== null) totalUsdNum += usdNum;
    return { symbol: t.symbol, contract: t.contract, amount, decimals: t.decimals, usd: usdString(usdNum) };
  });
  tokens.sort((a, b) => {
    const av = a.usd && a.usd !== "<0.01" ? Number(a.usd) : 0;
    const bv = b.usd && b.usd !== "<0.01" ? Number(b.usd) : 0;
    return bv - av;
  });

  const approvals = await fetchApprovals(address);
  if (held.length === EVM_TOKENS.length) notes.push("All whitelist tokens have a balance; other ERC-20 tokens may exist outside the whitelist.");

  return {
    chain: "evm",
    address,
    nativeSymbol: CHAIN_NATIVE.evm.symbol,
    nativeBalance,
    nativeUsd: usdString(nativeUsdNum),
    tokens,
    totalUsd: usdString(totalUsdNum),
    delegatedTo,
    approvals: approvals.approvals,
    approvalsNote: approvals.note,
    notes,
    checkedAt: new Date().toISOString(),
  };
}

async function enrichSolana(address: string): Promise<WalletEnrichment> {
  const notes: string[] = [];
  const rpc = solanaRpc();
  const [balanceRaw, tokenRaw] = await Promise.allSettled([
    rpcCall(rpc, "getBalance", [address]),
    rpcCall(rpc, "getTokenAccountsByOwner", [
      address,
      { programId: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA" },
      { encoding: "jsonParsed" },
    ]),
  ]);
  let nativeBalance: string | null = null;
  if (balanceRaw.status === "fulfilled") {
    const value = (balanceRaw.value as { value?: unknown } | null)?.value;
    if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) {
      nativeBalance = formatUnits(BigInt(value), 9);
    }
  }
  if (nativeBalance === null) notes.push("SOL balance lookup failed on the configured Solana RPC.");

  const held: Array<{ mint: string; amount: string; decimals: number }> = [];
  if (tokenRaw.status === "fulfilled") {
    const accounts = (tokenRaw.value as { value?: unknown } | null)?.value;
    if (Array.isArray(accounts)) {
      for (const entry of accounts) {
        const info = (entry as { account?: { data?: { parsed?: { info?: { mint?: unknown; tokenAmount?: { uiAmountString?: unknown; decimals?: unknown } } } } } })
          ?.account?.data?.parsed?.info;
        if (!info || typeof info.mint !== "string") continue;
        const amount = typeof info.tokenAmount?.uiAmountString === "string" ? info.tokenAmount.uiAmountString : "0";
        const decimals = typeof info.tokenAmount?.decimals === "number" ? info.tokenAmount.decimals : 0;
        if (decimalToNumber(amount) <= 0) continue;
        held.push({ mint: info.mint, amount, decimals });
        if (held.length >= 20) break;
      }
    }
  } else {
    notes.push("SPL token accounts lookup failed.");
  }

  const prices = await fetchPrices([CHAIN_NATIVE.solana.priceId, ...held.map((t) => `solana:${t.mint}`)]);
  const solPrice = prices[CHAIN_NATIVE.solana.priceId] ?? null;
  const solNum = decimalToNumber(nativeBalance);
  const nativeUsdNum = solPrice !== null ? solNum * solPrice : null;
  let totalUsdNum = nativeUsdNum ?? 0;
  const tokens: TokenHolding[] = held.map((t) => {
    const price = prices[`solana:${t.mint}`] ?? null;
    const usdNum = price !== null ? decimalToNumber(t.amount) * price : null;
    if (usdNum !== null) totalUsdNum += usdNum;
    return { symbol: t.mint.slice(0, 4) + "…" + t.mint.slice(-4), contract: t.mint, amount: t.amount, decimals: t.decimals, usd: usdString(usdNum) };
  });
  return {
    chain: "solana",
    address,
    nativeSymbol: CHAIN_NATIVE.solana.symbol,
    nativeBalance,
    nativeUsd: usdString(nativeUsdNum),
    tokens,
    totalUsd: usdString(totalUsdNum),
    delegatedTo: null,
    approvals: null,
    approvalsNote: "Approvals: not checked on Solana (SPL token approvals are not queried).",
    notes,
    checkedAt: new Date().toISOString(),
  };
}

async function enrichBtc(address: string): Promise<WalletEnrichment> {
  const notes: string[] = [];
  let nativeBalance: string | null = null;
  try {
    const res = await fetch(`https://blockstream.info/api/address/${address}`, {
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { Accept: "application/json", "User-Agent": "PARASIITE-Wallet/1" },
    });
    if (res.ok) {
      const data = (await res.json()) as { chain_stats?: { funded_txo_sum?: number; spent_txo_sum?: number } };
      const funded = data.chain_stats?.funded_txo_sum;
      const spent = data.chain_stats?.spent_txo_sum;
      if (typeof funded === "number" && typeof spent === "number") {
        const sats = BigInt(funded) - BigInt(spent);
        nativeBalance = sats > BigInt(0) ? formatUnits(sats, 8) : "0";
      }
    }
  } catch {
    /* handled below */
  }
  if (nativeBalance === null) notes.push("BTC address lookup failed (Blockstream API unavailable).");
  const prices = await fetchPrices([CHAIN_NATIVE.btc.priceId]);
  const price = prices[CHAIN_NATIVE.btc.priceId] ?? null;
  const nativeUsdNum = price !== null ? decimalToNumber(nativeBalance) * price : null;
  return {
    chain: "btc",
    address,
    nativeSymbol: CHAIN_NATIVE.btc.symbol,
    nativeBalance,
    nativeUsd: usdString(nativeUsdNum),
    tokens: [],
    totalUsd: usdString(nativeUsdNum),
    delegatedTo: null,
    approvals: null,
    approvalsNote: "Approvals: not applicable to Bitcoin.",
    notes,
    checkedAt: new Date().toISOString(),
  };
}

async function enrichTron(address: string): Promise<WalletEnrichment> {
  const notes: string[] = [];
  let nativeBalance: string | null = null;
  try {
    const res = await fetch(`https://api.trongrid.io/v1/accounts/${address}`, {
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { Accept: "application/json", "User-Agent": "PARASIITE-Wallet/1" },
    });
    if (res.ok) {
      const data = (await res.json()) as { data?: Array<{ balance?: number }> };
      const sun = data.data?.[0]?.balance;
      nativeBalance = typeof sun === "number" && sun >= 0 ? formatUnits(BigInt(sun), 6) : "0";
    }
  } catch {
    /* handled below */
  }
  if (nativeBalance === null) notes.push("TRON account lookup failed (TronGrid unavailable).");
  const prices = await fetchPrices([CHAIN_NATIVE.tron.priceId]);
  const price = prices[CHAIN_NATIVE.tron.priceId] ?? null;
  const nativeUsdNum = price !== null ? decimalToNumber(nativeBalance) * price : null;
  return {
    chain: "tron",
    address,
    nativeSymbol: CHAIN_NATIVE.tron.symbol,
    nativeBalance,
    nativeUsd: usdString(nativeUsdNum),
    tokens: [],
    totalUsd: usdString(nativeUsdNum),
    delegatedTo: null,
    approvals: null,
    approvalsNote: "Approvals: TRC-20 approvals are not queried in this version.",
    notes,
    checkedAt: new Date().toISOString(),
  };
}

/** Read-only enrichment for one address. Throws only on invalid input. */
export async function enrichWallet(chain: WalletChain, address: string): Promise<WalletEnrichment> {
  const normalized = address.trim();
  if (!isValidAddress(chain, normalized)) throw new Error(`Invalid ${chain} address.`);
  if (chain === "evm") return enrichEvm(normalized);
  if (chain === "solana") return enrichSolana(normalized);
  if (chain === "btc") return enrichBtc(normalized);
  return enrichTron(normalized);
}

/** Parse stored snapshot JSON fields into API-friendly shapes. */
export function parseSnapshot(row: {
  tokensJson: string;
  approvalsJson: string | null;
}): { tokens: TokenHolding[]; approvals: unknown[] | null } {
  let tokens: TokenHolding[] = [];
  let approvals: unknown[] | null = null;
  try {
    const parsed = JSON.parse(row.tokensJson) as unknown;
    if (Array.isArray(parsed)) tokens = parsed as TokenHolding[];
  } catch {
    /* empty */
  }
  if (row.approvalsJson) {
    try {
      const parsed = JSON.parse(row.approvalsJson) as unknown;
      if (Array.isArray(parsed)) approvals = parsed;
    } catch {
      /* empty */
    }
  }
  return { tokens, approvals };
}
