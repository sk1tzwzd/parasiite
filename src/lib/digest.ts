/**
 * High-signal daily digest.
 *
 * Only verified data reads, new dumps, wallet balances and failed runs are
 * included. Links and masked metadata only; no credential values.
 */

import { prisma } from "./db";
import { SITE_URL } from "./site";
import { sendEmail } from "./notify";

const MAX_ITEMS = 10;
const DIGEST_WINDOW_MS = 24 * 60 * 60_000;
const MAX_WINDOW_MS = 7 * 24 * 60 * 60_000;

type DigestData = {
  since: Date;
  reads: Array<{ id: string; kind: string; target: string; outcome: string; scanId: string }>;
  dumps: Array<{ id: string; kind: string; profile: string; target: string; status: string; totalRows: number; credentialRows: number; scanId: string | null }>;
  wallets: Array<{ provider: string; address: string | null; balance: string }>;
  failures: Array<{ id: string; kind: string; target: string; scanId: string }>;
};

function absolute(path: string): string {
  return `${SITE_URL}${path}`;
}

export async function buildHighSignalDigest(userId: string, since: Date): Promise<DigestData> {
  const [reads, dumps, wallets, failures] = await Promise.all([
    prisma.exploitRun.findMany({
      where: {
        userId,
        success: true,
        outcome: { in: ["DATA_ACCESSED", "CODE_EXECUTED", "PERSISTED"] },
        createdAt: { gte: since },
      },
      orderBy: { createdAt: "desc" },
      take: MAX_ITEMS,
      select: { id: true, kind: true, target: true, outcome: true, scanId: true },
    }),
    prisma.sqlDump.findMany({
      where: { userId, status: { in: ["DONE", "PARTIAL"] }, createdAt: { gte: since } },
      orderBy: { createdAt: "desc" },
      take: MAX_ITEMS,
      select: {
        id: true,
        kind: true,
        profile: true,
        target: true,
        status: true,
        totalRows: true,
        credentialRows: true,
        scanId: true,
      },
    }),
    prisma.harvestedSecret.findMany({
      where: { userId, balance: { not: null }, balanceCheckedAt: { gte: since } },
      orderBy: { balanceCheckedAt: "desc" },
      take: MAX_ITEMS,
      select: { provider: true, address: true, balance: true },
    }),
    prisma.exploitRun.findMany({
      where: { userId, success: false, status: "ERROR", createdAt: { gte: since } },
      orderBy: { createdAt: "desc" },
      take: MAX_ITEMS,
      select: { id: true, kind: true, target: true, scanId: true },
    }),
  ]);
  return {
    since,
    reads,
    dumps,
    wallets: wallets.map((wallet) => ({ provider: wallet.provider, address: wallet.address, balance: wallet.balance ?? "0" })),
    failures,
  };
}

export function digestText(data: DigestData): string {
  const lines = [`PARASIITE high-signal digest`, `Window: ${data.since.toISOString()} to now`, ""];
  if (data.reads.length) {
    lines.push(`Verified data/code reads (${data.reads.length}):`);
    for (const read of data.reads) {
      lines.push(`- ${read.kind} ${read.outcome} on ${read.target} — ${absolute(`/app/scans/${read.scanId}`)}`);
    }
    lines.push("");
  }
  if (data.dumps.length) {
    lines.push(`New dumps (${data.dumps.length}):`);
    for (const dump of data.dumps) {
      lines.push(
        `- ${dump.kind}/${dump.profile} ${dump.status} on ${dump.target}: ${dump.totalRows} rows, ${dump.credentialRows} credential rows — ${absolute("/app/loot")}`
      );
    }
    lines.push("");
  }
  if (data.wallets.length) {
    lines.push(`Wallet balances (${data.wallets.length}):`);
    for (const wallet of data.wallets) {
      lines.push(`- ${wallet.provider} ${wallet.address ?? "(no address)"}: ${wallet.balance} — ${absolute("/app/admin/secrets")}`);
    }
    lines.push("");
  }
  if (data.failures.length) {
    lines.push(`Failed runs (${data.failures.length}):`);
    for (const failure of data.failures) {
      lines.push(`- ${failure.kind} failed on ${failure.target} — ${absolute(`/app/scans/${failure.scanId}`)}`);
    }
  }
  if (!data.reads.length && !data.dumps.length && !data.wallets.length && !data.failures.length) {
    lines.push("No high-signal changes in this window.");
  }
  return lines.join("\n");
}

function escapeHtml(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

async function sendTelegram(botToken: string, chatId: string, text: string): Promise<boolean> {
  try {
    const res = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: chatId, text: text.slice(0, 4000), disable_web_page_preview: true }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function sendDigest(
  userId: string,
  opts: { force?: boolean; now?: Date } = {}
): Promise<{ sent: boolean; reason: string; counts?: Record<string, number>; channels?: string[] }> {
  const settings = await prisma.notificationSettings.findUnique({ where: { userId } });
  if (!settings) return { sent: false, reason: "No notification settings." };
  if (!settings.digestEnabled && !opts.force) return { sent: false, reason: "Digest is disabled." };

  const now = opts.now ?? new Date();
  const since = new Date(
    Math.max(
      now.getTime() - MAX_WINDOW_MS,
      settings.lastDigestAt?.getTime() ?? now.getTime() - DIGEST_WINDOW_MS
    )
  );
  const data = await buildHighSignalDigest(userId, since);
  const total = data.reads.length + data.dumps.length + data.wallets.length + data.failures.length;
  const channels: string[] = [];
  if (settings.emailEnabled && settings.emailTo) channels.push("email");
  if (settings.slackEnabled && settings.slackWebhookUrl) channels.push("slack");
  if (settings.telegramEnabled && settings.telegramBotToken && settings.telegramChatId) channels.push("telegram");
  if (!channels.length) return { sent: false, reason: "No delivery channel is enabled." };
  if (!total) {
    await prisma.notificationSettings.update({ where: { userId }, data: { lastDigestAt: now } }).catch(() => null);
    return { sent: false, reason: "No high-signal events in this window." };
  }

  const text = digestText(data);
  const html = `<pre style="white-space:pre-wrap;font-family:ui-monospace,monospace">${escapeHtml(text)}</pre>`;
  let delivered = 0;
  if (settings.emailEnabled && settings.emailTo) {
    if ((await sendEmail({ to: settings.emailTo, subject: "[PARASIITE] High-signal digest", text, html })).ok) delivered++;
  }
  if (settings.slackEnabled && settings.slackWebhookUrl) {
    try {
      const res = await fetch(settings.slackWebhookUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, mrkdwn: true }),
      });
      if (res.ok) delivered++;
    } catch {
      /* channel failure is reported in counts below */
    }
  }
  if (settings.telegramEnabled && settings.telegramBotToken && settings.telegramChatId) {
    if (await sendTelegram(settings.telegramBotToken, settings.telegramChatId, text)) delivered++;
  }
  if (!delivered) return { sent: false, reason: "All configured channels failed." };
  await prisma.notificationSettings.update({ where: { userId }, data: { lastDigestAt: now } }).catch(() => null);
  return {
    sent: true,
    reason: `Delivered to ${delivered}/${channels.length} channel(s).`,
    channels,
    counts: {
      reads: data.reads.length,
      dumps: data.dumps.length,
      wallets: data.wallets.length,
      failures: data.failures.length,
    },
  };
}

/** Check once per ten minutes for users whose UTC digest hour is now. */
export function startDigestScheduler(): void {
  const scope = globalThis as { __parasiiteDigest?: boolean };
  if (scope.__parasiiteDigest) return;
  scope.__parasiiteDigest = true;
  const tick = async () => {
    const now = new Date();
    const dayStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    const due = await prisma.notificationSettings.findMany({
      where: {
        digestEnabled: true,
        digestHourUtc: now.getUTCHours(),
        OR: [{ lastDigestAt: null }, { lastDigestAt: { lt: dayStart } }],
      },
      take: 50,
      select: { userId: true },
    }).catch(() => []);
    for (const row of due) {
      await sendDigest(row.userId, { now }).catch((error) =>
        console.error(`[digest] user ${row.userId}:`, (error as Error).message)
      );
    }
  };
  const timer = setInterval(() => void tick().catch(() => null), 10 * 60_000);
  timer.unref?.();
  void tick().catch(() => null);
  console.log("[digest] worker started");
}
