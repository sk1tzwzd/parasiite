"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import { Copy, Check, Link2, Loader2, Lock, RefreshCw, Trash2 } from "lucide-react";

type ShareState = {
  active: boolean;
  url?: string;
  password?: string;
  expiresAt?: string | null;
  createdAt?: string;
};

export function ShareScanButton({ scanId, disabled }: { scanId: string; disabled?: boolean }) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [share, setShare] = useState<ShareState | null>(null);
  const [copied, setCopied] = useState<"url" | "password" | "both" | null>(null);
  const [expiresInDays, setExpiresInDays] = useState(30);

  const load = useCallback(async () => {
    const res = await fetch(`/api/scans/${scanId}/share`, { cache: "no-store" });
    if (!res.ok) return;
    const data = await res.json();
    setShare({
      active: !!data.active,
      url: data.url,
      expiresAt: data.expiresAt,
      createdAt: data.createdAt,
    });
  }, [scanId]);

  useEffect(() => {
    if (open) void load();
  }, [open, load]);

  async function generate(e?: FormEvent) {
    e?.preventDefault();
    setBusy(true);
    setError(null);
    setCopied(null);
    try {
      const res = await fetch(`/api/scans/${scanId}/share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ expiresInDays }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Could not create share link.");
        return;
      }
      setShare({
        active: true,
        url: data.url,
        password: data.password,
        expiresAt: data.expiresAt,
        createdAt: data.createdAt,
      });
    } catch {
      setError("Could not create share link.");
    } finally {
      setBusy(false);
    }
  }

  async function revoke() {
    if (!confirm("Revoke this customer link? They will no longer be able to open it.")) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`/api/scans/${scanId}/share`, { method: "DELETE" });
      if (!res.ok) {
        setError("Could not revoke link.");
        return;
      }
      setShare({ active: false });
    } catch {
      setError("Could not revoke link.");
    } finally {
      setBusy(false);
    }
  }

  async function copy(kind: "url" | "password" | "both") {
    if (!share?.url) return;
    const text =
      kind === "url"
        ? share.url
        : kind === "password"
          ? share.password || ""
          : `PARASIITE scan results\nLink: ${share.url}\nPassword: ${share.password || "(already shared — ask the sender)"}\n`;
    if (!text.trim()) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(kind);
      setTimeout(() => setCopied(null), 2000);
    } catch {
      setError("Clipboard copy failed — select the text manually.");
    }
  }

  return (
    <div className="relative">
      <button type="button" disabled={disabled} onClick={() => setOpen((v) => !v)} className="btn-secondary btn-sm">
        <Lock size={13} /> Share with customer
      </button>

      {open && (
        <div className="card absolute right-0 z-30 mt-2 w-[min(100vw-2rem,380px)] p-4 shadow-lg">
          <div className="flex items-start justify-between gap-2">
            <div>
              <p className="text-sm font-semibold">Customer share link</p>
              <p className="mt-1 text-xs text-[var(--muted)]">
                Generates a password-protected results page. Send the link and password to your customer.
              </p>
            </div>
            <button type="button" onClick={() => setOpen(false)} className="btn-ghost btn-sm">
              Close
            </button>
          </div>

          {error && <p className="mt-3 text-xs text-[var(--danger)]">{error}</p>}

          {share?.active && share.url ? (
            <div className="mt-3 space-y-3">
              <div>
                <label className="label">Link</label>
                <div className="mt-1 flex gap-1">
                  <input readOnly value={share.url} className="input min-w-0 flex-1 font-mono !text-xs" />
                  <button type="button" onClick={() => copy("url")} className="btn-secondary btn-sm" title="Copy link">
                    {copied === "url" ? <Check size={14} /> : <Copy size={14} />}
                  </button>
                </div>
              </div>

              {share.password ? (
                <div>
                  <label className="label">Password (shown once — copy it now)</label>
                  <div className="mt-1 flex gap-1">
                    <input
                      readOnly
                      value={share.password}
                      className="input min-w-0 flex-1 font-mono !text-sm text-[var(--accent)]"
                    />
                    <button
                      type="button"
                      onClick={() => copy("password")}
                      className="btn-secondary btn-sm"
                      title="Copy password"
                    >
                      {copied === "password" ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                  </div>
                </div>
              ) : (
                <p className="text-xs text-[var(--muted)]">
                  Link is active. The password was shown when it was created — regenerate to mint a new one.
                </p>
              )}

              {share.expiresAt && (
                <p className="text-xs text-[var(--muted)]">Expires {new Date(share.expiresAt).toLocaleString()}</p>
              )}

              <div className="flex flex-wrap gap-2">
                {share.password && (
                  <button type="button" onClick={() => copy("both")} className="btn-primary btn-sm">
                    {copied === "both" ? <Check size={13} /> : <Link2 size={13} />}
                    Copy link + password
                  </button>
                )}
                <button type="button" disabled={busy} onClick={() => generate()} className="btn-secondary btn-sm">
                  {busy ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
                  Regenerate
                </button>
                <button type="button" disabled={busy} onClick={revoke} className="btn-danger btn-sm">
                  <Trash2 size={13} /> Revoke
                </button>
              </div>
            </div>
          ) : (
            <form onSubmit={generate} className="mt-3 space-y-3">
              <label className="block">
                <span className="label">Link expires in</span>
                <select
                  value={expiresInDays}
                  onChange={(e) => setExpiresInDays(Number(e.target.value))}
                  className="input mt-1"
                >
                  <option value={7}>7 days</option>
                  <option value={14}>14 days</option>
                  <option value={30}>30 days</option>
                  <option value={90}>90 days</option>
                </select>
              </label>
              <button type="submit" disabled={busy} className="btn-primary w-full">
                {busy ? <Loader2 size={14} className="animate-spin" /> : <Lock size={14} />}
                Generate secure link + password
              </button>
            </form>
          )}
        </div>
      )}
    </div>
  );
}
