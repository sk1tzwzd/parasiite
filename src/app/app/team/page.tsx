"use client";

import { useEffect, useState } from "react";
import { Users, Loader2, UserPlus } from "lucide-react";

export default function TeamPage() {
  const [team, setTeam] = useState<{
    id: string;
    name: string;
    members: Array<{ id: string; email: string; name: string | null; plan: string }>;
    invites: Array<{ id: string; email: string; token: string }>;
  } | null>(null);
  const [isOwner, setIsOwner] = useState(false);
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function load() {
    const res = await fetch("/api/team", { cache: "no-store" });
    const data = await res.json();
    setTeam(data.team);
    setIsOwner(!!data.isOwner);
  }

  useEffect(() => {
    load();
  }, []);

  async function createTeam() {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/team", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "create", name }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Failed");
      setNote("Team created.");
      await load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function invite() {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/team", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "invite", email }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Failed");
      setNote(data.invite?.link ? `Invite link: ${data.invite.link}` : "Invite sent.");
      setEmail("");
      await load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Team</h1>
        <p className="mt-1 text-sm text-[var(--muted)]">Invite seats under your organisation. An admin still provisions passwords.</p>
      </div>

      {error && <p className="text-sm text-[var(--danger)]">{error}</p>}
      {note && <p className="break-all text-sm text-[var(--success)]">{note}</p>}

      {!team ? (
        <div className="card space-y-4 p-5">
          <span className="grid h-9 w-9 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
            <Users size={18} />
          </span>
          <p className="text-sm text-[var(--muted)]">Create a team to invite colleagues.</p>
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Team name" className="input" />
          <button type="button" disabled={busy || name.length < 2} onClick={createTeam} className="btn-primary">
            {busy ? <Loader2 className="animate-spin" size={16} /> : "Create team"}
          </button>
        </div>
      ) : (
        <>
          <div className="card p-5">
            <h2 className="text-sm font-semibold">{team.name}</h2>
            <ul className="mt-3 divide-y text-sm">
              {team.members.map((m) => (
                <li key={m.id} className="flex items-center justify-between py-2">
                  <span>{m.name ? `${m.name} · ${m.email}` : m.email}</span>
                  <span className="badge">{m.plan === "AGENCY" ? "Agency" : "Ops"}</span>
                </li>
              ))}
            </ul>
          </div>
          {isOwner && (
            <div className="card space-y-3 p-5">
              <div className="flex items-center gap-2 text-sm font-medium">
                <UserPlus size={16} className="text-[var(--accent)]" /> Invite by email
              </div>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="colleague@company.com"
                className="input"
              />
              <button type="button" disabled={busy || !email} onClick={invite} className="btn-primary">
                Send invite
              </button>
              {team.invites?.length > 0 && (
                <ul className="mt-2 space-y-1 text-xs text-[var(--muted)]">
                  {team.invites.map((i) => (
                    <li key={i.id}>Pending: {i.email}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
