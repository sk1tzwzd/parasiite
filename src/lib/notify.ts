import { SITE_URL } from "@/lib/site";
import { outcomeLabel } from "@/lib/exploits/types";

const SEV_RANK: Record<string, number> = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

export async function notifyUserAlert(opts: {
  userId: string;
  kind: string;
  severity: string;
  title: string;
  message: string;
  link?: string;
}) {
  const { prisma } = await import("@/lib/db");
  const settings = await prisma.notificationSettings.findUnique({
    where: { userId: opts.userId },
  });
  if (!settings) return;

  const min = SEV_RANK[settings.minSeverity] ?? 3;
  const sev = SEV_RANK[opts.severity] ?? 0;
  if (!settings.notifyFindings) return;
  if (sev < min) return;

  const link = opts.link || `${SITE_URL}/app/alerts`;
  const text = `*${opts.title}*\n${opts.message}\n${link}`;

  if (settings.slackEnabled && settings.slackWebhookUrl) {
    try {
      await fetch(settings.slackWebhookUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: `[PARASIITE] ${opts.title}`,
          blocks: [
            {
              type: "section",
              text: { type: "mrkdwn", text },
            },
          ],
        }),
      });
    } catch {
      // ignore delivery errors
    }
  }

  if (settings.emailEnabled && settings.emailTo) {
    await sendEmail({
      to: settings.emailTo,
      subject: `[PARASIITE] ${opts.title}`,
      text: `${opts.message}\n\n${link}`,
      html: `<p><strong>${escapeHtml(opts.title)}</strong></p><p>${escapeHtml(opts.message)}</p><p><a href="${link}">Open PARASIITE</a></p>`,
    });
  }
}

function escapeHtml(s: string) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

/**
 * Notify the operator that an armed exploit crossed a boundary: creates an
 * Alert row (alerts page/bell) and reuses the user's email/Slack settings.
 */
export async function notifyExploitSuccess(opts: {
  userId: string;
  scanId: string;
  kind: string;
  target: string;
  notes: string;
  /** Evidence-backed outcome; never "success" by itself. */
  outcome: string;
}) {
  const { prisma } = await import("@/lib/db");
  const label = outcomeLabel(opts.outcome);
  const title = `Exploit ${label.toLowerCase()} — ${opts.kind} on ${opts.target}`;
  const message = `An armed ${opts.kind} exploit run reported "${label}" against ${opts.target}. ${opts.notes}`;
  const link = `${SITE_URL}/app/scans/${opts.scanId}`;

  // Always record an alert row so it surfaces in the alerts page / bell.
  await prisma.alert
    .create({
      data: {
        userId: opts.userId,
        severity: "CRITICAL",
        kind: "NEW_FINDING",
        title,
        message,
      },
    })
    .catch(() => null);

  // Email/Slack per the user's notification settings (severity CRITICAL
  // passes the default HIGH threshold; users can still opt out).
  await notifyUserAlert({
    userId: opts.userId,
    kind: "NEW_FINDING",
    severity: "CRITICAL",
    title,
    message,
    link,
  }).catch(() => null);
}

export async function sendEmail(opts: { to: string; subject: string; text: string; html: string }) {
  const key = process.env.RESEND_API_KEY?.trim();
  const from = process.env.EMAIL_FROM?.trim() || "PARASIITE <alerts@parasiite.local>";
  if (!key) return { ok: false, error: "RESEND_API_KEY not configured" as const };

  try {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${key}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from,
        to: [opts.to],
        subject: opts.subject,
        text: opts.text,
        html: opts.html,
      }),
    });
    if (!res.ok) return { ok: false as const, error: await res.text() };
    return { ok: true as const };
  } catch (e) {
    return { ok: false as const, error: e instanceof Error ? e.message : "email failed" };
  }
}

/**
 * Optional Telegram alerts for high-signal events (env-gated, best-effort).
 * Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID to enable.
 */
export async function notifyTelegram(text: string): Promise<void> {
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
  const chat = process.env.TELEGRAM_CHAT_ID?.trim();
  if (!token || !chat) return;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6_000);
  try {
    await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: chat, text: text.slice(0, 3900), disable_web_page_preview: true }),
      signal: controller.signal,
    });
  } catch {
    /* notifications are best-effort */
  } finally {
    clearTimeout(timer);
  }
}
