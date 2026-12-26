"use client";

import { FormEvent, useEffect, useState } from "react";
import { Loader2, Send } from "lucide-react";

export function QuoteForm() {
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [phone, setPhone] = useState("");
  const [company, setCompany] = useState("");
  const [kind, setKind] = useState<"AUDIT" | "QUOTE">("AUDIT");
  const [message, setMessage] = useState("");
  const [newsletterOptIn, setNewsletterOptIn] = useState(false);
  const [honeypot, setHoneypot] = useState("");
  const [csrf, setCsrf] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch("/api/csrf", { credentials: "same-origin" });
        const data = await res.json().catch(() => ({}));
        if (!cancelled && data.csrf) setCsrf(String(data.csrf));
      } catch {
        /* submit will fail closed if token missing */
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setDone(null);
    setBusy(true);
    try {
      let token = csrf;
      if (!token) {
        const res = await fetch("/api/csrf", { credentials: "same-origin" });
        const data = await res.json().catch(() => ({}));
        token = data.csrf ? String(data.csrf) : "";
        setCsrf(token);
      }
      const res = await fetch("/api/leads", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({
          name,
          email,
          phone: phone || null,
          company: company || null,
          kind,
          message: message || null,
          newsletterOptIn,
          website: honeypot || null,
          csrf: token || null,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Could not send. Try again.");
        return;
      }
      setDone(data.message || "Request received.");
      setName("");
      setEmail("");
      setPhone("");
      setCompany("");
      setMessage("");
      setNewsletterOptIn(false);
    } catch {
      setError("Could not send. Try again.");
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <div className="rounded-lg border border-[color-mix(in_srgb,var(--success)_30%,transparent)] bg-[var(--success-soft)] p-6 text-sm text-[var(--success)]">
        {done}
      </div>
    );
  }

  return (
    <form onSubmit={onSubmit} className="space-y-4">
      {/* Synchronizer CSRF token — validated server-side against httpOnly cookie */}
      <input type="hidden" name="csrf" value={csrf} readOnly />

      <div className="flex flex-wrap gap-2">
        {(
          [
            ["AUDIT", "Security audit"],
            ["QUOTE", "Platform quote"],
          ] as const
        ).map(([value, label]) => (
          <button
            key={value}
            type="button"
            onClick={() => setKind(value)}
            className={`chip ${kind === value ? "chip-active" : ""}`}
          >
            {label}
          </button>
        ))}
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <label className="block space-y-1.5 sm:col-span-1">
          <span className="label">Name *</span>
          <input required value={name} onChange={(e) => setName(e.target.value)} className="input" />
        </label>
        <label className="block space-y-1.5">
          <span className="label">Work email *</span>
          <input
            type="email"
            required
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="input"
          />
        </label>
        <label className="block space-y-1.5">
          <span className="label">Phone</span>
          <input type="tel" autoComplete="tel" value={phone} onChange={(e) => setPhone(e.target.value)} className="input" />
        </label>
        <label className="block space-y-1.5">
          <span className="label">Company</span>
          <input value={company} onChange={(e) => setCompany(e.target.value)} className="input" />
        </label>
      </div>

      <label className="block space-y-1.5">
        <span className="label">What do you need?</span>
        <textarea
          rows={4}
          value={message}
          onChange={(e) => setMessage(e.target.value)}
          placeholder="Scope, timelines, stack, or anything we should know…"
          className="input"
        />
      </label>

      {/* Honeypot */}
      <label className="absolute left-[-9999px] h-0 w-0 overflow-hidden" aria-hidden="true">
        Website
        <input tabIndex={-1} autoComplete="off" value={honeypot} onChange={(e) => setHoneypot(e.target.value)} />
      </label>

      <label className="flex items-start gap-2 text-sm text-[var(--muted)]">
        <input
          type="checkbox"
          checked={newsletterOptIn}
          onChange={(e) => setNewsletterOptIn(e.target.checked)}
          className="mt-1"
        />
        <span>Email me product updates and security tips (newsletter). You can unsubscribe anytime.</span>
      </label>

      {error && <p className="text-sm text-[var(--danger)]">{error}</p>}

      <button type="submit" disabled={busy} className="btn-primary px-5 py-2.5">
        {busy ? <Loader2 size={16} className="animate-spin" /> : <Send size={16} />}
        Request {kind === "AUDIT" ? "audit" : "quote"}
      </button>
    </form>
  );
}
