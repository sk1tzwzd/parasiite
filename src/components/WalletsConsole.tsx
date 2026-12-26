"use client";

import { useCallback, useEffect, useState } from "react";
import { Copy, Loader2, Wallet } from "lucide-react";

type Token = { symbol: string; contract: string; amount: string; decimals: number; usd: string | null };

type Snapshot = {
  id: string;
  chain: string;
  address: string;
  nativeBalance: string | null;
  nativeUsd: string | null;
  totalUsd: string | null;
  delegatedTo: string | null;
  approvals: unknown[] | null;
  approvalsNote: string | null;
  tokens: Token[];
  notes: string[];
  checkedAt: string;
  source: string;
  sourceId?: string | null;
};

const CHAINS = [
  { id: "evm", label: "Ethereum (EVM)" },
  { id: "solana", label: "Solana" },
  { id: "btc", label: "Bitcoin" },
  { id: "tron", label: "TRON" },
];

function shortAddress(value: string): string {
  return value.length > 18 ? `${value.slice(0, 8)}…${value.slice(-6)}` : value;
}

export function WalletsConsole() {
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [chain, setChain] = useState("evm");
  const [address, setAddress] = useState("");
  const [loading, setLoading] = useState(true);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/admin/wallets", { cache: "no-store" });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(String(body.error || "Could not load wallet snapshots."));
        return;
      }
      setSnapshots(Array.isArray(body.snapshots) ? body.snapshots : []);
      setError(null);
    } catch {
      setError("Could not load wallet snapshots.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const initial = window.setTimeout(() => void load(), 0);
    return () => window.clearTimeout(initial);
  }, [load]);

  async function check() {
    if (!address.trim()) return;
    setChecking(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch("/api/admin/wallets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ chain, address: address.trim() }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(String(body.error || "Wallet check failed."));
        return;
      }
      const snap = body.snapshot as Snapshot;
      setNotice(`Checked ${shortAddress(snap.address)}: ${snap.nativeBalance ?? "?"} ${chain === "evm" ? "ETH" : chain === "solana" ? "SOL" : chain === "btc" ? "BTC" : "TRX"}${snap.totalUsd ? ` · total ≈ $${snap.totalUsd}` : ""}.`);
      await load();
    } finally {
      setChecking(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <Wallet size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">Wallet check</h1>
          <p className="text-sm text-[var(--muted)]">
            Read-only on-chain enrichment: native + token balances, USD value, EIP-7702 delegation. No signing or transfers.
          </p>
        </div>
      </div>

      <div className="card space-y-3 p-5">
        <div className="grid gap-3 sm:grid-cols-[180px_1fr_auto]">
          <label className="block space-y-1">
            <span className="label">Chain</span>
            <select className="input" value={chain} onChange={(event) => setChain(event.target.value)}>
              {CHAINS.map((entry) => (
                <option key={entry.id} value={entry.id}>{entry.label}</option>
              ))}
            </select>
          </label>
          <label className="block space-y-1">
            <span className="label">Address</span>
            <input
              className="input font-mono text-xs"
              value={address}
              onChange={(event) => setAddress(event.target.value)}
              placeholder={chain === "evm" ? "0x…" : chain === "solana" ? "Base58 address" : chain === "btc" ? "bc1… / 1… / 3…" : "T…"}
              maxLength={128}
            />
          </label>
          <div className="flex items-end">
            <button className="btn btn-primary btn-sm" onClick={() => void check()} disabled={!address.trim() || checking}>
              {checking ? <Loader2 size={14} className="animate-spin" /> : null}
              Check address
            </button>
          </div>
        </div>
        <p className="text-xs text-[var(--muted)]">
          EVM: native ETH, 12 whitelisted ERC-20 tokens, EIP-7702 delegation (0xef0100 code prefix), approvals only when MORALIS_API_KEY is set.
          Solana: SOL + SPL token accounts. BTC: Blockstream address stats. TRON: native TRX. Prices: DefiLlama (5-minute cache).
        </p>
      </div>

      {error && <p className="rounded-md border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">{error}</p>}
      {notice && <p className="rounded-md border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 text-sm">{notice}</p>}

      <div className="card space-y-3 p-5">
        <h2 className="text-sm font-semibold">Snapshots</h2>
        {loading ? (
          <p className="flex items-center gap-2 text-sm text-[var(--muted)]"><Loader2 size={14} className="animate-spin" /> Loading…</p>
        ) : snapshots.length === 0 ? (
          <p className="text-sm text-[var(--muted)]">No wallet snapshots yet. Check an address above.</p>
        ) : (
          <div className="space-y-2">
            {snapshots.map((snap) => {
              const isOpen = expanded === snap.id;
              return (
                <div key={snap.id} className="rounded-md border">
                  <div className="flex flex-wrap items-center gap-2 px-3 py-2 text-xs">
                    <span className="badge">{snap.chain.toUpperCase()}</span>
                    <span className="font-mono" title={snap.address}>{shortAddress(snap.address)}</span>
                    <button
                      className="btn btn-ghost btn-sm !p-1"
                      title="Copy address"
                      onClick={() => void navigator.clipboard?.writeText(snap.address).catch(() => null)}
                    >
                      <Copy size={12} />
                    </button>
                    <span className="font-medium">
                      {snap.nativeBalance ?? "?"} {snap.chain === "evm" ? "ETH" : snap.chain === "solana" ? "SOL" : snap.chain === "btc" ? "BTC" : "TRX"}
                      {snap.nativeUsd ? ` ($${snap.nativeUsd})` : ""}
                    </span>
                    {snap.totalUsd && <span className="badge badge-accent">total ≈ ${snap.totalUsd}</span>}
                    {snap.delegatedTo && <span className="badge badge-warning" title={snap.delegatedTo}>EIP-7702 delegated → {shortAddress(snap.delegatedTo)}</span>}
                    <span className="ml-auto text-[var(--muted)]">{new Date(snap.checkedAt).toLocaleString()}</span>
                    <button className="btn btn-secondary btn-sm" onClick={() => setExpanded(isOpen ? null : snap.id)}>
                      {isOpen ? "Hide" : `Details (${snap.tokens.length} token${snap.tokens.length === 1 ? "" : "s"})`}
                    </button>
                  </div>
                  {isOpen && (
                    <div className="space-y-2 border-t px-3 py-2 text-xs">
                      {snap.notes.length > 0 && (
                        <ul className="list-disc space-y-0.5 pl-4 text-amber-700">
                          {snap.notes.map((line, index) => <li key={index}>{line}</li>)}
                        </ul>
                      )}
                      {snap.tokens.length > 0 ? (
                        <table className="w-full text-left text-xs">
                          <thead className="text-[var(--muted)]">
                            <tr>
                              <th className="p-1">Token</th>
                              <th className="p-1">Contract</th>
                              <th className="p-1">Balance</th>
                              <th className="p-1">USD</th>
                            </tr>
                          </thead>
                          <tbody>
                            {snap.tokens.map((token) => (
                              <tr key={token.contract} className="border-t">
                                <td className="p-1 font-medium">{token.symbol}</td>
                                <td className="p-1 font-mono" title={token.contract}>{shortAddress(token.contract)}</td>
                                <td className="p-1">{token.amount}</td>
                                <td className="p-1">{token.usd ? `$${token.usd}` : "—"}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      ) : (
                        <p className="text-[var(--muted)]">No whitelisted token balances found.</p>
                      )}
                      <p className="text-[var(--muted)]">Approvals: {snap.approvalsNote || "not checked"}{snap.approvals ? ` (${snap.approvals.length} row(s))` : ""}</p>
                      <p className="text-[var(--muted)]">Source: {snap.source}{snap.sourceId ? ` · ${snap.sourceId}` : ""}</p>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
