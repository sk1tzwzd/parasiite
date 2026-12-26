"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";

/** Auto-refresh the scans list while any scan is still running. */
export function ScansListPoller({ hasRunning }: { hasRunning: boolean }) {
  const router = useRouter();

  useEffect(() => {
    if (!hasRunning) return;
    const id = setInterval(() => router.refresh(), 5000);
    return () => clearInterval(id);
  }, [hasRunning, router]);

  return null;
}
