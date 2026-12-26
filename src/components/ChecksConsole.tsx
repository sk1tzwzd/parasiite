"use client";

import { useState } from "react";
import { Loader2, ShieldCheck } from "lucide-react";

type Identity = { label: string; cookie: string; authorization: string };
type IdorResult = {
  controlPassed: boolean;
  potential: boolean;
  crossSame: number;
  crossDifferent: number;
  blocked: number;
  requests: number;
  identities: Array<{ label: string; hasCookie: boolean; hasAuthorization: boolean; extraHeaders: string[] }>;
  objects: Array<{ id: string; owner: 0 | 1; verdict: string; otherStatus: number }>;
  note: string;
};

const VERDICT_CLASS: Record<string, string> = {
  CROSS_SAME_BODY: "badge badge-danger",
  CROSS_DIFFERENT_BODY: "badge badge-warning",
  BLOCKED: "badge",
  OWNER_BLOCKED: "badge",
};

export function ChecksConsole() {
  const [template, setTemplate] = useState("");
  const [identity0, setIdentity0] = useState<Identity>({ label: "User A", cookie: "", authorization: "" });
  const [identity1, setIdentity1] = useState<Identity>({ label: "User B", cookie: "", authorization: "" });
  const [objects, setObjects] = useState([
    { id: "", owner: 0 as 0 | 1 },
    { id: "", owner: 1 as 0 | 1 },
  ]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<IdorResult | null>(null);

  async function run() {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const res = await fetch("/api/admin/idor-check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          template: template.trim(),
          identities: [
            {
              label: identity0.label,
              ...(identity0.cookie.trim() ? { cookie: identity0.cookie.trim() } : {}),
              ...(identity0.authorization.trim() ? { authorization: identity0.authorization.trim() } : {}),
            },
            {
              label: identity1.label,
              ...(identity1.cookie.trim() ? { cookie: identity1.cookie.trim() } : {}),
              ...(identity1.authorization.trim() ? { authorization: identity1.authorization.trim() } : {}),
            },
          ],
          objects: objects
            .filter((o) => o.id.trim())
            .map((o) => ({ id: o.id.trim(), owner: o.owner })),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "IDOR check failed.");
        return;
      }
      setResult(data);
    } finally {
      setBusy(false);
    }
  }

  const canRun =
    template.includes("{id}") &&
    objects.filter((o) => o.id.trim()).length > 0 &&
    (identity0.cookie.trim() || identity0.authorization.trim()) &&
    (identity1.cookie.trim() || identity1.authorization.trim());

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <div className="grid h-10 w-10 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
          <ShieldCheck size={20} />
        </div>
        <div>
          <h1 className="text-xl font-semibold">Two-identity IDOR check</h1>
          <p className="text-sm text-[var(--muted)]">
            Explicit object IDs, two operator-provided sessions. Bodies are hashed; cookies and values are never
            stored or returned.
          </p>
        </div>
      </div>

      <div className="card space-y-4 p-5">
        <label className="block space-y-1.5">
          <span className="label">URL template containing {"{id}"}</span>
          <input
            className="input"
            value={template}
            onChange={(event) => setTemplate(event.target.value)}
            placeholder="https://app.example.com/api/orders/{id}"
          />
        </label>

        <div className="grid gap-4 md:grid-cols-2">
          {[
            [identity0, setIdentity0, "Identity A"],
            [identity1, setIdentity1, "Identity B"],
          ].map(([identity, set, title]) => {
            const setter = set as (value: Identity) => void;
            const value = identity as Identity;
            return (
              <div key={String(title)} className="space-y-2 rounded-md border p-3">
                <p className="text-sm font-medium">{String(title)}</p>
                <input
                  className="input"
                  value={value.label}
                  onChange={(event) => setter({ ...value, label: event.target.value })}
                  placeholder="User A"
                />
                <textarea
                  className="input min-h-[70px] font-mono text-xs"
                  value={value.cookie}
                  onChange={(event) => setter({ ...value, cookie: event.target.value })}
                  placeholder="Cookie: session=…"
                />
                <input
                  className="input font-mono text-xs"
                  value={value.authorization}
                  onChange={(event) => setter({ ...value, authorization: event.target.value })}
                  placeholder="Authorization: Bearer …"
                />
              </div>
            );
          })}
        </div>

        <div className="space-y-2">
          <p className="label">Explicit objects and expected owner</p>
          {objects.map((object, index) => (
            <div key={index} className="flex flex-wrap items-center gap-2">
              <input
                className="input max-w-xs font-mono text-xs"
                value={object.id}
                onChange={(event) =>
                  setObjects((rows) => rows.map((row, i) => (i === index ? { ...row, id: event.target.value } : row)))
                }
                placeholder={`object id ${index + 1}`}
              />
              <select
                className="input w-auto"
                value={object.owner}
                onChange={(event) =>
                  setObjects((rows) =>
                    rows.map((row, i) => (i === index ? { ...row, owner: Number(event.target.value) as 0 | 1 } : row))
                  )
                }
              >
                <option value={0}>Owned by A</option>
                <option value={1}>Owned by B</option>
              </select>
            </div>
          ))}
          {objects.length < 5 && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setObjects((rows) => [...rows, { id: "", owner: rows.length % 2 === 0 ? 0 : 1 }])}
            >
              Add object
            </button>
          )}
        </div>

        {error && <p className="text-sm text-[var(--danger)]">{error}</p>}
        <button className="btn-primary" onClick={() => void run()} disabled={busy || !canRun}>
          {busy ? <Loader2 size={15} className="animate-spin" /> : <ShieldCheck size={15} />}
          Run IDOR check
        </button>
        <p className="text-xs text-[var(--muted)]">
          Up to 10 requests. A cross-identity read with the same body hash is a candidate, not proof that the object is
          private; confirm the object is not intentionally public. An owner failing to read their own object means the
          control did not pass.
        </p>
      </div>

      {result && (
        <div className="card space-y-4 p-5">
          <div className="flex flex-wrap items-center gap-2">
            <span className={result.potential ? "badge badge-warning" : "badge"}>{result.potential ? "CANDIDATE" : "NO CANDIDATE"}</span>
            <span className="badge">{result.requests} requests</span>
            <span className="badge">{result.controlPassed ? "control passed" : "control failed"}</span>
            <span className="badge">{result.crossSame} same-body cross read(s)</span>
            <span className="badge">{result.crossDifferent} different-body cross read(s)</span>
            <span className="badge">{result.blocked} blocked</span>
          </div>
          <p className="text-sm text-[var(--muted)]">{result.note}</p>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left text-xs text-[var(--muted)]">
                  <th className="p-2">Object</th>
                  <th className="p-2">Owner</th>
                  <th className="p-2">Verdict</th>
                  <th className="p-2">Other status</th>
                </tr>
              </thead>
              <tbody>
                {result.objects.map((object, index) => (
                  <tr key={`${object.id}-${index}`} className="border-b last:border-0">
                    <td className="p-2 font-mono text-xs">{object.id}</td>
                    <td className="p-2">{object.owner === 0 ? "A" : "B"}</td>
                    <td className="p-2">
                      <span className={VERDICT_CLASS[object.verdict] ?? "badge"}>{object.verdict}</span>
                    </td>
                    <td className="p-2">{object.otherStatus}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="text-xs text-[var(--muted)]">
            Identities: {result.identities.map((identity) => identity.label).join(", ")}. Cookie/authorization values
            are not included in this result.
          </p>
        </div>
      )}
    </div>
  );
}
