"use client";

import { FormEvent, useState } from "react";
import { Loader2, Lock } from "lucide-react";

export function ShareUnlockForm({ token }: { token: string }) {
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`/api/share/${token}/unlock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Incorrect password.");
        setBusy(false);
        return;
      }
      // Cookie set — reload to show results
      window.location.reload();
    } catch {
      setError("Could not unlock. Try again.");
      setBusy(false);
    }
  }

  return (
    <form onSubmit={onSubmit} className="card mx-auto w-full max-w-md space-y-4 p-6">
      <div className="flex items-center gap-2">
        <span className="grid h-9 w-9 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <Lock size={18} />
        </span>
        <h1 className="text-lg font-semibold">Password required</h1>
      </div>
      <p className="text-sm text-[var(--muted)]">Enter the password you were given to view this PARASIITE scan report.</p>
      <input
        type="password"
        autoFocus
        autoComplete="off"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        placeholder="XXXX-XXXX-XXXX"
        className="input font-mono"
      />
      {error && <p className="text-sm text-[var(--danger)]">{error}</p>}
      <button type="submit" disabled={busy || !password.trim()} className="btn-primary w-full">
        {busy ? <Loader2 size={16} className="animate-spin" /> : <Lock size={16} />}
        Unlock report
      </button>
    </form>
  );
}
