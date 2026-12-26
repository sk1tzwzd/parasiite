"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { Loader2 } from "lucide-react";

/**
 * While a scan is RUNNING, poll status and refresh the page when it finishes
 * so background scans land on results like a normal sync scan.
 */
export function ScanRunningPoller({
  scanId,
  status,
}: {
  scanId: string;
  status: string;
}) {
  const router = useRouter();

  useEffect(() => {
    if (status !== "RUNNING" && status !== "PENDING") return;

    let cancelled = false;
    const poll = async () => {
      try {
        const res = await fetch(`/api/scans/${scanId}`, { cache: "no-store" });
        if (!res.ok || cancelled) return;
        const data = await res.json();
        if (data.status && data.status !== "RUNNING" && data.status !== "PENDING") {
          router.refresh();
        }
      } catch {
        /* ignore transient errors */
      }
    };

    const id = setInterval(poll, 4000);
    void poll();
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [scanId, status, router]);

  if (status !== "RUNNING" && status !== "PENDING") return null;

  return (
    <div className="card flex items-start gap-3 p-4">
      <Loader2 size={18} className="mt-0.5 shrink-0 animate-spin text-[var(--accent)]" />
      <div>
        <p className="font-semibold">Scan in progress</p>
        <p className="mt-1 text-sm text-[var(--muted)]">
          Deep crawl, Nuclei and SQLMap usually finish within ~15–20 minutes. This page updates automatically
          when results are ready.
        </p>
      </div>
    </div>
  );
}
