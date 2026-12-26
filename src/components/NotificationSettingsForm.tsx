"use client";

import { FormEvent, useEffect, useState } from "react";
import { Loader2 } from "lucide-react";

export function NotificationSettingsForm() {
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState<{ text: string; ok: boolean } | null>(null);
  const [emailEnabled, setEmailEnabled] = useState(false);
  const [emailTo, setEmailTo] = useState("");
  const [slackEnabled, setSlackEnabled] = useState(false);
  const [slackWebhookUrl, setSlackWebhookUrl] = useState("");
  const [notifyFindings, setNotifyFindings] = useState(true);
  const [minSeverity, setMinSeverity] = useState("HIGH");
  const [digestEnabled, setDigestEnabled] = useState(false);
  const [digestHourUtc, setDigestHourUtc] = useState(8);
  const [telegramEnabled, setTelegramEnabled] = useState(false);
  const [telegramBotToken, setTelegramBotToken] = useState("");
  const [telegramChatId, setTelegramChatId] = useState("");
  const [resendConfigured, setResendConfigured] = useState(false);

  useEffect(() => {
    fetch("/api/notifications")
      .then((r) => r.json())
      .then((d) => {
        const s = d.settings || {};
        setEmailEnabled(!!s.emailEnabled);
        setEmailTo(s.emailTo || "");
        setSlackEnabled(!!s.slackEnabled);
        setSlackWebhookUrl(s.slackWebhookUrl || "");
        setNotifyFindings(s.notifyFindings !== false);
        setMinSeverity(s.minSeverity || "HIGH");
        setDigestEnabled(!!s.digestEnabled);
        setDigestHourUtc(Number(s.digestHourUtc ?? 8));
        setTelegramEnabled(!!s.telegramEnabled);
        setTelegramBotToken(s.telegramBotToken || "");
        setTelegramChatId(s.telegramChatId || "");
        setResendConfigured(!!d.resendConfigured);
      })
      .finally(() => setLoading(false));
  }, []);

  async function onSave(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setNote(null);
    try {
      const res = await fetch("/api/notifications", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          emailEnabled,
          emailTo: emailTo || null,
          slackEnabled,
          slackWebhookUrl: slackWebhookUrl || null,
          notifyFindings,
          minSeverity,
          digestEnabled,
          digestHourUtc,
          telegramEnabled,
          ...(telegramBotToken.trim() ? { telegramBotToken: telegramBotToken.trim() } : {}),
          ...(telegramChatId.trim() ? { telegramChatId: telegramChatId.trim() } : {}),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Save failed");
      setNote({ text: "Notification settings saved.", ok: true });
    } catch (err) {
      setNote({ text: (err as Error).message, ok: false });
    } finally {
      setSaving(false);
    }
  }

  if (loading) return <p className="text-sm text-[var(--muted)]">Loading notifications…</p>;

  return (
    <form onSubmit={onSave} className="card space-y-4 p-5 text-sm">
      <div>
        <h2 className="text-base font-semibold">Email &amp; Slack notifications</h2>
        <p className="mt-1 text-[var(--muted)]">
          Get notified when a re-scan finds new issues or the risk score rises.
          {!resendConfigured && " Set RESEND_API_KEY on the server to enable email."}
        </p>
      </div>
      <label className="flex items-center gap-2">
        <input type="checkbox" checked={emailEnabled} onChange={(e) => setEmailEnabled(e.target.checked)} />
        Email alerts
      </label>
      <input
        type="email"
        value={emailTo}
        onChange={(e) => setEmailTo(e.target.value)}
        placeholder="you@company.com"
        className="input"
      />
      <label className="flex items-center gap-2">
        <input type="checkbox" checked={slackEnabled} onChange={(e) => setSlackEnabled(e.target.checked)} />
        Slack webhook
      </label>
      <input
        value={slackWebhookUrl}
        onChange={(e) => setSlackWebhookUrl(e.target.value)}
        placeholder="https://hooks.slack.com/services/…"
        className="input"
      />
      <label className="flex items-center gap-2">
        <input type="checkbox" checked={notifyFindings} onChange={(e) => setNotifyFindings(e.target.checked)} />
        Notify on new findings and risk increases
      </label>
      <label className="block space-y-1">
        <span className="label">Minimum severity</span>
        <select value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)} className="input">
          {["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"].map((s) => (
            <option key={s} value={s}>
              {s[0] + s.slice(1).toLowerCase()}
            </option>
          ))}
        </select>
      </label>

      <div className="space-y-3 border-t pt-4">
        <div>
          <h3 className="text-sm font-semibold">Daily high-signal digest</h3>
          <p className="mt-1 text-xs text-[var(--muted)]">
            Verified reads, new dumps, wallet balances and failed runs only. Links, no secrets. Delivery uses the
            channels above plus Telegram when configured.
          </p>
        </div>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={digestEnabled} onChange={(e) => setDigestEnabled(e.target.checked)} />
          Enable daily digest
        </label>
        <label className="block space-y-1">
          <span className="label">Send at UTC hour</span>
          <select value={digestHourUtc} onChange={(e) => setDigestHourUtc(Number(e.target.value))} className="input">
            {Array.from({ length: 24 }, (_, hour) => (
              <option key={hour} value={hour}>
                {String(hour).padStart(2, "0")}:00 UTC
              </option>
            ))}
          </select>
        </label>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={telegramEnabled} onChange={(e) => setTelegramEnabled(e.target.checked)} />
          Telegram
        </label>
        <input
          value={telegramBotToken}
          onChange={(e) => setTelegramBotToken(e.target.value)}
          placeholder="Bot token (leave blank to keep existing)"
          className="input"
        />
        <input
          value={telegramChatId}
          onChange={(e) => setTelegramChatId(e.target.value)}
          placeholder="Chat ID"
          className="input"
        />
      </div>
      {note && <p className={note.ok ? "text-[var(--success)]" : "text-[var(--danger)]"}>{note.text}</p>}
      <button type="submit" disabled={saving} className="btn-primary">
        {saving ? <Loader2 size={14} className="animate-spin" /> : null}
        Save notifications
      </button>
    </form>
  );
}
