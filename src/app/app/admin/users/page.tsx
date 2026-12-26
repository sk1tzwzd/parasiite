"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import { Loader2, Ticket, UserPlus } from "lucide-react";

type UserRow = {
  id: string;
  email: string;
  username?: string | null;
  name: string | null;
  role: string;
  plan?: string;
  planExpiresAt?: string | null;
  vouchNote?: string | null;
  isVouch?: boolean;
  vouchExpired?: boolean;
  features?: { core: boolean; leads: boolean };
  status: string;
  createdAt: string;
  _count: { targets: number };
};

type PlanValue = "OPS" | "AGENCY";

export default function AdminUsersPage() {
  const [users, setUsers] = useState<UserRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const [email, setEmail] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState<"USER" | "ADMIN">("USER");
  const [plan, setPlan] = useState<PlanValue>("OPS");

  const [vUsername, setVUsername] = useState("");
  const [vEmail, setVEmail] = useState("");
  const [vName, setVName] = useState("");
  const [vPassword, setVPassword] = useState("");
  const [vDays, setVDays] = useState(14);
  const [vLeads, setVLeads] = useState(false);
  const [vNote, setVNote] = useState("");
  const [extendingId, setExtendingId] = useState<string | null>(null);
  const [extendDays, setExtendDays] = useState(7);
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [editName, setEditName] = useState("");
  const [editUsername, setEditUsername] = useState("");

  const load = useCallback(async () => {
    setError(null);
    const res = await fetch("/api/admin/users", { cache: "no-store" });
    if (!res.ok) {
      setError(res.status === 403 ? "Admin access required." : "Failed to load users.");
      setLoading(false);
      return;
    }
    const data = await res.json();
    setUsers(data.users ?? []);
    setLoading(false);
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function onCreate(e: FormEvent) {
    e.preventDefault();
    if (!username.trim() && !email.trim()) {
      setError("Enter a username or email.");
      return;
    }
    setSaving(true);
    setNote(null);
    setError(null);
    try {
      const res = await fetch("/api/admin/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: username || undefined,
          email: email || undefined,
          password,
          name: name || undefined,
          role,
          plan,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Could not create user.");
        return;
      }
      setNote(`Created ${data.loginAs || data.user.username || data.user.email} (${data.user.plan || plan})`);
      setEmail("");
      setUsername("");
      setPassword("");
      setName("");
      setRole("USER");
      setPlan("OPS");
      await load();
    } catch {
      setError("Could not create user.");
    } finally {
      setSaving(false);
    }
  }

  async function onCreateVouch(e: FormEvent) {
    e.preventDefault();
    if (!vUsername.trim() && !vEmail.trim()) {
      setError("Enter a username or email for the vouch account.");
      return;
    }
    setSaving(true);
    setNote(null);
    setError(null);
    try {
      const res = await fetch("/api/admin/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: vUsername || undefined,
          email: vEmail || undefined,
          name: vName || undefined,
          password: vPassword || undefined,
          generatePassword: !vPassword,
          vouch: true,
          days: vDays,
          features: { leads: vLeads },
          vouchNote: vNote || undefined,
          role: "USER",
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Could not create vouch account.");
        return;
      }
      const login = data.loginAs || data.user?.username || data.user?.email;
      const pwd = data.temporaryPassword ? ` Password: ${data.temporaryPassword}` : vPassword ? " (password you set)" : "";
      const until = data.user?.planExpiresAt ? new Date(data.user.planExpiresAt).toLocaleString() : `${vDays} days`;
      setNote(`Vouch created. Login: ${login} · until ${until}.${pwd}`);
      setVEmail("");
      setVUsername("");
      setVName("");
      setVPassword("");
      setVNote("");
      setVDays(14);
      setVLeads(false);
      await load();
    } catch {
      setError("Could not create vouch account.");
    } finally {
      setSaving(false);
    }
  }

  async function patchUser(id: string, body: Record<string, unknown>) {
    setError(null);
    setNote(null);
    const res = await fetch("/api/admin/users", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id, ...body }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setError(data.error || "Update failed.");
      return;
    }
    setNote(`Updated ${data.user.name || data.user.username || data.user.email}`);
    setExtendingId(null);
    setRenamingId(null);
    await load();
  }

  function startRename(u: UserRow) {
    setRenamingId(renamingId === u.id ? null : u.id);
    setEditName(u.name || "");
    setEditUsername(u.username || "");
    setExtendingId(null);
  }

  async function saveRename(id: string) {
    await patchUser(id, {
      name: editName.trim() || null,
      username: editUsername.trim() || null,
    });
  }

  function featureLabel(u: UserRow) {
    const f = u.features;
    if (!f) return u.plan === "AGENCY" ? "Core · Leads" : "Core";
    return f.leads ? "Core · Leads" : "Core";
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Users</h1>
        <p className="mt-1 text-sm text-[var(--muted)]">
          Create permanent or vouch accounts by username and/or email. Expired vouch accounts are locked out entirely.
        </p>
      </div>

      <form onSubmit={onCreateVouch} className="card space-y-4 p-5">
        <div className="flex items-center gap-2">
          <Ticket size={16} className="text-[var(--accent)]" />
          <h2 className="text-base font-semibold">Create vouch account</h2>
        </div>
        <p className="text-sm text-[var(--muted)]">
          Temporary access. When the days run out the <span className="text-[var(--foreground)]">whole account expires</span>{" "}
          — they cannot sign in until you extend or re-enable them.
        </p>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block space-y-1.5">
            <span className="label">Username</span>
            <input value={vUsername} onChange={(e) => setVUsername(e.target.value)} placeholder="e.g. partner_trial" className="input" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Email (optional)</span>
            <input type="email" value={vEmail} onChange={(e) => setVEmail(e.target.value)} placeholder="optional" className="input" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Name</span>
            <input value={vName} onChange={(e) => setVName(e.target.value)} className="input" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Password (blank = auto-generate)</span>
            <input
              type="text"
              minLength={8}
              value={vPassword}
              onChange={(e) => setVPassword(e.target.value)}
              placeholder="Leave blank to generate"
              className="input"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Access length (days)</span>
            <input
              required
              type="number"
              min={1}
              max={3650}
              value={vDays}
              onChange={(e) => setVDays(Number(e.target.value) || 1)}
              className="input"
            />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Note (optional)</span>
            <input value={vNote} onChange={(e) => setVNote(e.target.value)} placeholder="e.g. Partner trial — Acme" className="input" />
          </label>
        </div>
        <div className="space-y-2 text-sm">
          <p className="label">Features while active</p>
          <label className="flex items-center gap-2 text-[var(--muted)]">
            <input type="checkbox" checked disabled />
            <span>
              Core scanning <span className="text-[var(--foreground)]">(included)</span>
            </span>
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={vLeads} onChange={(e) => setVLeads(e.target.checked)} />
            <span>Leads CRM + lead finder (Agency)</span>
          </label>
        </div>
        <button type="submit" disabled={saving} className="btn-primary">
          {saving ? <Loader2 size={15} className="animate-spin" /> : <Ticket size={15} />}
          Create vouch account
        </button>
      </form>

      <form onSubmit={onCreate} className="card space-y-4 p-5">
        <div className="flex items-center gap-2">
          <UserPlus size={16} className="text-[var(--accent)]" />
          <h2 className="text-base font-semibold">Create permanent account</h2>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="block space-y-1.5">
            <span className="label">Username</span>
            <input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="e.g. acme_ops" className="input" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Email (optional)</span>
            <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} className="input" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Password</span>
            <input required type="password" minLength={8} value={password} onChange={(e) => setPassword(e.target.value)} className="input" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Name</span>
            <input value={name} onChange={(e) => setName(e.target.value)} className="input" />
          </label>
          <label className="block space-y-1.5">
            <span className="label">Role</span>
            <select value={role} onChange={(e) => setRole(e.target.value as "USER" | "ADMIN")} className="input">
              <option value="USER">Member</option>
              <option value="ADMIN">Admin</option>
            </select>
          </label>
          <label className="block space-y-1.5">
            <span className="label">Plan</span>
            <select value={plan} onChange={(e) => setPlan(e.target.value as PlanValue)} className="input">
              <option value="OPS">Ops</option>
              <option value="AGENCY">Agency (leads CRM)</option>
            </select>
          </label>
        </div>
        <button type="submit" disabled={saving} className="btn-primary">
          {saving ? <Loader2 size={15} className="animate-spin" /> : <UserPlus size={15} />}
          Create user
        </button>
      </form>

      {error && <div className="card px-4 py-2.5 text-sm text-[var(--danger)]">{error}</div>}
      {note && <div className="card whitespace-pre-wrap px-4 py-2.5 text-sm text-[var(--success)]">{note}</div>}

      {loading ? (
        <div className="card grid place-items-center py-14 text-[var(--muted)]">
          <Loader2 className="animate-spin" />
        </div>
      ) : (
        <div className="card overflow-x-auto">
          <table className="table">
            <thead>
              <tr>
                <th>Login</th>
                <th>Role</th>
                <th>Features</th>
                <th>Access</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id}>
                  <td>
                    <p className="font-medium">{u.name || u.username || u.email}</p>
                    {(u.name || u.username) && (
                      <p className="text-xs text-[var(--muted)]">
                        {[u.username ? `@${u.username}` : null, u.email.endsWith("@users.parasiite.local") ? null : u.email]
                          .filter(Boolean)
                          .join(" · ")}
                      </p>
                    )}
                    {u.vouchNote && <p className="text-xs text-[var(--muted)]">{u.vouchNote}</p>}
                  </td>
                  <td>
                    <span className={u.role === "ADMIN" ? "badge badge-accent" : "badge"}>{u.role === "ADMIN" ? "Admin" : "Member"}</span>
                  </td>
                  <td>
                    <p>{featureLabel(u)}</p>
                    <p className="text-xs text-[var(--muted)]">{u.plan === "AGENCY" ? "Agency" : "Ops"}</p>
                  </td>
                  <td>
                    {u.planExpiresAt ? (
                      <p className={u.vouchExpired ? "text-[var(--danger)]" : ""}>
                        {u.vouchExpired ? "Expired" : "Vouch until"} {new Date(u.planExpiresAt).toLocaleDateString()}
                      </p>
                    ) : (
                      <span className="text-[var(--muted)]">Permanent</span>
                    )}
                  </td>
                  <td>
                    {u.vouchExpired || u.status === "EXPIRED" ? (
                      <span className="badge badge-danger">Expired</span>
                    ) : u.status === "ACTIVE" ? (
                      <span className="badge badge-success">Active</span>
                    ) : (
                      <span className="badge">{u.status}</span>
                    )}
                  </td>
                  <td>
                    <div className="flex flex-col gap-2">
                      <div className="flex flex-wrap gap-1.5">
                        {u.status === "ACTIVE" && !u.vouchExpired ? (
                          <button type="button" onClick={() => patchUser(u.id, { status: "DISABLED" })} className="btn-secondary btn-sm">
                            Disable
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() =>
                              patchUser(u.id, {
                                status: "ACTIVE",
                                ...(u.vouchExpired ? { days: extendDays || 7 } : {}),
                              })
                            }
                            className="btn-secondary btn-sm"
                          >
                            {u.vouchExpired ? "Reactivate + extend" : "Enable"}
                          </button>
                        )}
                        <button type="button" onClick={() => startRename(u)} className="btn-secondary btn-sm">
                          Rename
                        </button>
                        <button type="button" onClick={() => setExtendingId(extendingId === u.id ? null : u.id)} className="btn-secondary btn-sm">
                          Extend
                        </button>
                        {u.planExpiresAt && (
                          <button type="button" onClick={() => patchUser(u.id, { days: null, status: "ACTIVE" })} className="btn-secondary btn-sm">
                            Make permanent
                          </button>
                        )}
                      </div>
                      {renamingId === u.id && (
                        <div className="space-y-2 rounded-md border bg-[var(--surface-2)] p-2">
                          <p className="text-xs text-[var(--muted)]">Display name is shown in the app header (hides email during demos)</p>
                          <div className="flex flex-wrap gap-2">
                            <input
                              value={editName}
                              onChange={(e) => setEditName(e.target.value)}
                              placeholder="Display name"
                              maxLength={120}
                              className="input min-w-[10rem] flex-1 !py-1 !text-xs"
                            />
                            <input
                              value={editUsername}
                              onChange={(e) => setEditUsername(e.target.value)}
                              placeholder="Username (login)"
                              maxLength={40}
                              className="input min-w-[8rem] flex-1 !py-1 !text-xs"
                            />
                            <button type="button" onClick={() => saveRename(u.id)} className="btn-primary btn-sm">
                              Save
                            </button>
                            <button type="button" onClick={() => setRenamingId(null)} className="btn-ghost btn-sm">
                              Cancel
                            </button>
                          </div>
                        </div>
                      )}
                      {extendingId === u.id && (
                        <div className="flex flex-wrap items-center gap-2">
                          <input
                            type="number"
                            min={1}
                            max={3650}
                            value={extendDays}
                            onChange={(e) => setExtendDays(Number(e.target.value) || 1)}
                            className="input w-20 !py-1 !text-xs"
                          />
                          <span className="text-xs text-[var(--muted)]">days from now</span>
                          <button type="button" onClick={() => patchUser(u.id, { days: extendDays, status: "ACTIVE" })} className="btn-primary btn-sm">
                            Apply
                          </button>
                        </div>
                      )}
                      <div className="flex flex-wrap gap-1.5">
                        <button type="button" onClick={() => patchUser(u.id, { features: { leads: false } })} className="btn-secondary btn-sm">
                          Ops (core only)
                        </button>
                        <button type="button" onClick={() => patchUser(u.id, { features: { leads: true } })} className="btn-secondary btn-sm">
                          Agency (+ leads)
                        </button>
                      </div>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
