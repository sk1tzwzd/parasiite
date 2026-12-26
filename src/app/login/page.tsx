"use client";

import { FormEvent, Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Loader2, Lock, KeyRound } from "lucide-react";
import { ParasiiteLogo } from "@/components/ParasiiteLogo";

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const invite = searchParams.get("invite");
  const resetToken = searchParams.get("reset");
  const billingSuccess = searchParams.get("billing") === "success";
  const prefillEmail = searchParams.get("email") || "";
  const next = searchParams.get("next") || "/app";

  const [mode, setMode] = useState<"login" | "forgot" | "reset">(resetToken ? "reset" : "login");
  const [email, setEmail] = useState(prefillEmail);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(
    billingSuccess ? "Payment received. Check your email for a temporary password, then sign in here." : null
  );
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (resetToken) setMode("reset");
  }, [resetToken]);

  async function onLogin(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password, invite: invite || undefined }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Sign in failed.");
        return;
      }
      router.replace(next.startsWith("/") ? next : "/app");
      router.refresh();
    } catch {
      setError("Sign in failed. Try again.");
    } finally {
      setLoading(false);
    }
  }

  async function onForgot(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNote(null);
    setLoading(true);
    try {
      const res = await fetch("/api/auth/forgot", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Request failed.");
        return;
      }
      setNote(data.message || "If that email has an account, a reset link is on its way.");
      setMode("login");
    } catch {
      setError("Request failed.");
    } finally {
      setLoading(false);
    }
  }

  async function onReset(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNote(null);
    if (password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }
    if (password !== confirm) {
      setError("Passwords do not match.");
      return;
    }
    if (!resetToken) {
      setError("Missing reset token.");
      return;
    }
    setLoading(true);
    try {
      const res = await fetch("/api/auth/reset", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: resetToken, password }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Reset failed.");
        return;
      }
      setNote(data.message || "Password updated. Sign in.");
      setMode("login");
      setPassword("");
      setConfirm("");
    } catch {
      setError("Reset failed.");
    } finally {
      setLoading(false);
    }
  }

  const title = mode === "forgot" ? "Reset your password" : mode === "reset" ? "Choose a new password" : "Sign in to PARASIITE";

  return (
    <form
      onSubmit={mode === "forgot" ? onForgot : mode === "reset" ? onReset : onLogin}
      className="card w-full max-w-md space-y-5 p-8"
    >
      <div className="flex items-center gap-3">
        <ParasiiteLogo size={40} />
        <div>
          <h1 className="text-lg font-semibold">{title}</h1>
          <p className="text-xs text-[var(--muted)]">Security console</p>
        </div>
      </div>

      {mode === "login" && (
        <p className="text-sm text-[var(--muted)]">
          PARASIITE is free and self-hosted —{" "}
          <Link href="/docs#getting-started" className="font-medium text-[var(--accent)] hover:underline">
            install it on your server
          </Link>{" "}
          and sign in with your admin account.
        </p>
      )}

      {error && (
        <div className="rounded-md border border-[color-mix(in_srgb,var(--danger)_30%,transparent)] bg-[var(--danger-soft)] px-3 py-2 text-sm text-[var(--danger)]">
          {error}
        </div>
      )}
      {note && (
        <div className="rounded-md border border-[color-mix(in_srgb,var(--accent)_30%,transparent)] bg-[var(--accent-soft)] px-3 py-2 text-sm text-[var(--accent)]">
          {note}
        </div>
      )}

      {mode !== "reset" && (
        <label className="block space-y-1.5">
          <span className="label">{mode === "forgot" ? "Email" : "Username or email"}</span>
          <input
            type={mode === "forgot" ? "email" : "text"}
            required
            autoComplete={mode === "forgot" ? "email" : "username"}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="input"
          />
        </label>
      )}

      {mode === "login" && (
        <label className="block space-y-1.5">
          <span className="label">Password</span>
          <input
            type="password"
            required
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="input"
          />
        </label>
      )}

      {mode === "reset" && (
        <>
          <label className="block space-y-1.5">
            <span className="label">New password</span>
            <input
              type="password"
              required
              minLength={8}
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="input"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Confirm password</span>
            <input
              type="password"
              required
              minLength={8}
              autoComplete="new-password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              className="input"
            />
          </label>
        </>
      )}

      <button type="submit" disabled={loading} className="btn-primary w-full py-2.5">
        {loading ? <Loader2 size={16} className="animate-spin" /> : mode === "forgot" ? <KeyRound size={16} /> : <Lock size={16} />}
        {mode === "forgot" ? "Send reset link" : mode === "reset" ? "Update password" : "Sign in"}
      </button>

      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--muted)]">
        {mode === "login" ? (
          <button
            type="button"
            className="hover:text-[var(--accent)]"
            onClick={() => {
              setMode("forgot");
              setError(null);
            }}
          >
            Forgot password?
          </button>
        ) : (
          <button
            type="button"
            className="hover:text-[var(--accent)]"
            onClick={() => {
              setMode("login");
              setError(null);
            }}
          >
            Back to sign in
          </button>
        )}
        <Link href="/" className="hover:text-[var(--accent)]">
          Back to parasiite.local
        </Link>
      </div>
    </form>
  );
}

export default function LoginPage() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-[var(--background)] px-5 py-12">
      <Suspense fallback={<div className="text-sm text-[var(--muted)]">Loading…</div>}>
        <LoginForm />
      </Suspense>
    </div>
  );
}
