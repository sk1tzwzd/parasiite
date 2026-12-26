"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { Loader2, Play, Power } from "lucide-react";

/**
 * Per-target monitoring controls. "Monitoring on" only marks the target as
 * included when the user clicks "Check for new alerts" — nothing runs on a
 * schedule. "Re-scan now" queues a background re-scan of this one target.
 */
export function MonitorControls({
  targetId,
  enabled,
  canMonitor,
}: {
  targetId: string;
  enabled: boolean;
  canMonitor: boolean;
}) {
  const router = useRouter();
  const [on, setOn] = useState(enabled);
  const [busy, setBusy] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  useEffect(() => {
    if (!note) return;
    const t = setTimeout(() => setNote(null), 4000);
    return () => clearTimeout(t);
  }, [note]);

  async function toggle() {
    const next = !on;
    setOn(next);
    setBusy(true);
    try {
      await fetch(`/api/targets/${targetId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ monitoringEnabled: next }),
      });
      router.refresh();
    } finally {
      setBusy(false);
    }
  }

  async function scanNow() {
    setScanning(true);
    setNote(null);
    try {
      const res = await fetch(`/api/monitor/run?targetId=${targetId}`, { method: "POST" });
      const data = await res.json().catch(() => ({}));
      if (res.status === 409) setNote("A check is already running.");
      else if (!res.ok) setNote(data.error || "Could not start the re-scan.");
      else setNote("Queued — results appear under Scans and Alerts.");
      router.refresh();
    } finally {
      setScanning(false);
    }
  }

  if (!canMonitor) {
    return <span className="text-xs text-[var(--muted)]">Run this target once to enable monitoring</span>;
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <button
        type="button"
        onClick={toggle}
        disabled={busy}
        title="Included when you click “Check for new alerts” on the Alerts page"
        className={`chip ${on ? "chip-active" : ""}`}
      >
        {busy ? <Loader2 size={13} className="animate-spin" /> : <Power size={13} />}
        {on ? "Monitoring on" : "Monitoring off"}
      </button>
      <button type="button" onClick={scanNow} disabled={scanning} className="btn-secondary btn-sm">
        {scanning ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
        Re-scan now
      </button>
      {note && <span className="text-xs text-[var(--muted)]">{note}</span>}
    </div>
  );
}
