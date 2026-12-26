/**
 * Multi-chain EVM configuration for wallet auto-check and auto-sweep.
 * RPC endpoints are overridable with EVM_RPC_URL (ethereum) and
 * EVM_RPC_URL_<CHAIN> (e.g. EVM_RPC_URL_BSC).
 */

export type EvmToken = { symbol: string; address: string; decimals: number };

export type EvmChainConfig = {
  id: string;
  name: string;
  chainId: number;
  /** DefiLlama price slug for `slug:contract` token ids. */
  priceSlug: string;
  /** DefiLlama / CoinGecko price id for the native asset. */
  nativePriceId: string;
  nativeSymbol: string;
  rpcEnv: string;
  rpcDefault: string;
  explorer: string;
  tokens: EvmToken[];
};

const STABLES: Record<string, number> = { USDT: 1, USDC: 1, DAI: 1, BUSD: 1, FDUSD: 1 };

export const EVM_CHAINS: EvmChainConfig[] = [
  {
    id: "ethereum",
    name: "Ethereum",
    chainId: 1,
    priceSlug: "ethereum",
    nativePriceId: "coingecko:ethereum",
    nativeSymbol: "ETH",
    rpcEnv: "EVM_RPC_URL",
    rpcDefault: "https://ethereum-rpc.publicnode.com",
    explorer: "https://etherscan.io/tx/",
    tokens: [
      { symbol: "USDT", address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", decimals: 6 },
      { symbol: "USDC", address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6 },
      { symbol: "WETH", address: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", decimals: 18 },
      { symbol: "WBTC", address: "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599", decimals: 8 },
      { symbol: "DAI", address: "0x6B175474E89094C44Da98b954EedeAC495271d0F", decimals: 18 },
      { symbol: "LINK", address: "0x514910771AF9Ca656af840dff83E8264EcF986CA", decimals: 18 },
    ],
  },
  {
    id: "bsc",
    name: "BNB Smart Chain",
    chainId: 56,
    priceSlug: "bsc",
    nativePriceId: "coingecko:binancecoin",
    nativeSymbol: "BNB",
    rpcEnv: "EVM_RPC_URL_BSC",
    rpcDefault: "https://bsc-dataseed.binance.org",
    explorer: "https://bscscan.com/tx/",
    tokens: [
      { symbol: "USDT", address: "0x55d398326f99059fF775485246999027B3197955", decimals: 18 },
      { symbol: "USDC", address: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d", decimals: 18 },
      { symbol: "WBNB", address: "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c", decimals: 18 },
      { symbol: "ETH", address: "0x2170Ed0880ac9A755fd29B2688956BD959F933F8", decimals: 18 },
      { symbol: "FDUSD", address: "0xc5f0f7b66764F6ec8C8Dff7BA683102295E16409", decimals: 18 },
    ],
  },
  {
    id: "polygon",
    name: "Polygon",
    chainId: 137,
    priceSlug: "polygon",
    nativePriceId: "coingecko:polygon-ecosystem-token",
    nativeSymbol: "POL",
    rpcEnv: "EVM_RPC_URL_POLYGON",
    rpcDefault: "https://polygon-bor-rpc.publicnode.com",
    explorer: "https://polygonscan.com/tx/",
    tokens: [
      { symbol: "USDT", address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", decimals: 6 },
      { symbol: "USDC", address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", decimals: 6 },
      { symbol: "USDC.e", address: "0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174", decimals: 6 },
      { symbol: "WETH", address: "0x7ceB23fD6bC0adD59E62ac25578270cFf1b9f619", decimals: 18 },
      { symbol: "WMATIC", address: "0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270", decimals: 18 },
    ],
  },
  {
    id: "arbitrum",
    name: "Arbitrum One",
    chainId: 42161,
    priceSlug: "arbitrum",
    nativePriceId: "coingecko:ethereum",
    nativeSymbol: "ETH",
    rpcEnv: "EVM_RPC_URL_ARBITRUM",
    rpcDefault: "https://arbitrum-one-rpc.publicnode.com",
    explorer: "https://arbiscan.io/tx/",
    tokens: [
      { symbol: "USDT", address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", decimals: 6 },
      { symbol: "USDC", address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", decimals: 6 },
      { symbol: "USDC.e", address: "0xFF970A61A04b1cA14834A43f5dE4533eBDDB5CC8", decimals: 6 },
      { symbol: "WETH", address: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1", decimals: 18 },
      { symbol: "ARB", address: "0x912CE59144191C1204E64559FE8253a0e49E6548", decimals: 18 },
    ],
  },
  {
    id: "base",
    name: "Base",
    chainId: 8453,
    priceSlug: "base",
    nativePriceId: "coingecko:ethereum",
    nativeSymbol: "ETH",
    rpcEnv: "EVM_RPC_URL_BASE",
    rpcDefault: "https://base-rpc.publicnode.com",
    explorer: "https://basescan.org/tx/",
    tokens: [
      { symbol: "USDC", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6 },
      { symbol: "WETH", address: "0x4200000000000000000000000000000000000006", decimals: 18 },
      { symbol: "cbBTC", address: "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf", decimals: 8 },
    ],
  },
  {
    id: "optimism",
    name: "Optimism",
    chainId: 10,
    priceSlug: "optimism",
    nativePriceId: "coingecko:ethereum",
    nativeSymbol: "ETH",
    rpcEnv: "EVM_RPC_URL_OPTIMISM",
    rpcDefault: "https://optimism-rpc.publicnode.com",
    explorer: "https://optimistic.etherscan.io/tx/",
    tokens: [
      { symbol: "USDC", address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", decimals: 6 },
      { symbol: "USDC.e", address: "0x7F5c764cBc14f9669B88837ca1490cCa17c31607", decimals: 6 },
      { symbol: "USDT", address: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", decimals: 6 },
      { symbol: "WETH", address: "0x4200000000000000000000000000000000000006", decimals: 18 },
    ],
  },
  {
    id: "avalanche",
    name: "Avalanche C-Chain",
    chainId: 43114,
    priceSlug: "avax",
    nativePriceId: "coingecko:avalanche-2",
    nativeSymbol: "AVAX",
    rpcEnv: "EVM_RPC_URL_AVALANCHE",
    rpcDefault: "https://avalanche-c-chain-rpc.publicnode.com",
    explorer: "https://snowtrace.io/tx/",
    tokens: [
      { symbol: "USDC", address: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E", decimals: 6 },
      { symbol: "USDT", address: "0x9702230A8Ea53601f5cD2dc00fDBc13d4dF4A8c7", decimals: 6 },
      { symbol: "WAVAX", address: "0xB31f66AA3C1e785363F0875A1B74E27b85FD66c7", decimals: 18 },
    ],
  },
];

export function evmChain(id: string): EvmChainConfig | null {
  return EVM_CHAINS.find((c) => c.id === id) ?? null;
}

export function evmRpcUrl(chain: EvmChainConfig): string {
  return process.env[chain.rpcEnv]?.trim() || (chain.id === "ethereum" ? process.env.EVM_RPC_URL?.trim() : "") || chain.rpcDefault;
}

export function isStable(symbol: string): boolean {
  return symbol in STABLES || /^USDC|^USDT/.test(symbol);
}
