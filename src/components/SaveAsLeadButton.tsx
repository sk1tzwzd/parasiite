"use client";

import { useState } from "react";
import { Briefcase, Check, Loader2 } from "lucide-react";

type SaveAsLeadProps = {
  source?: "SCAN" | "MANUAL";
  company?: string | null;
  name?: string | null;
  email?: string | null;
  phone?: string | null;
  website?: string | null;
  notes?: string | null;
  scanId?: string | null;
  targetId?: string | null;
  className?: string;
};

export function SaveAsLeadButton({
  source = "SCAN",
  company,
  name,
  email,
  phone,
  website,
  notes,
  scanId,
  targetId,
  className,
}: SaveAsLeadProps) {
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save() {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/leads/business", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          source,
          company: company || null,
          name: name || null,
          email: email || null,
          phone: phone || null,
          website: website || null,
          notes: notes || null,
          scanId: scanId || null,
          targetId: targetId || null,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.status === 403) {
        setError("Agency plan required");
        return;
      }
      if (!res.ok) {
        setError(data.error || "Save failed");
        return;
      }
      setDone(true);
    } catch {
      setError("Save failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className={className}>
      <button type="button" disabled={busy || done} onClick={save} className="btn-secondary btn-sm">
        {busy ? (
          <Loader2 size={14} className="animate-spin" />
        ) : done ? (
          <Check size={14} className="text-[var(--success)]" />
        ) : (
          <Briefcase size={14} />
        )}
        {done ? "Saved to Leads" : "Save as lead"}
      </button>
      {error && <p className="mt-1 text-xs text-[var(--danger)]">{error}</p>}
    </div>
  );
}
