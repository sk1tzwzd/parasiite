"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Loader2, Trash2 } from "lucide-react";

export function DeleteButton({
  url,
  redirectTo,
  confirmMessage,
  label,
}: {
  url: string;
  redirectTo?: string;
  confirmMessage: string;
  label?: string;
}) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);

  async function handle() {
    if (!window.confirm(confirmMessage)) return;
    setBusy(true);
    try {
      await fetch(url, { method: "DELETE" });
      if (redirectTo) router.push(redirectTo);
      else router.refresh();
    } finally {
      setBusy(false);
    }
  }

  return (
    <button
      onClick={handle}
      disabled={busy}
      className="btn-danger btn-sm"
      title={label ?? "Delete"}
    >
      {busy ? <Loader2 size={13} className="animate-spin" /> : <Trash2 size={13} />}
      {label && <span>{label}</span>}
    </button>
  );
}
