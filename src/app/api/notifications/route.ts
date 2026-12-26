import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireUserApi } from "@/lib/auth/guards";

export const dynamic = "force-dynamic";

export async function GET() {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;
  const settings = await prisma.notificationSettings.findUnique({ where: { userId: user.userId } });
  return NextResponse.json({
    settings: settings || {
      emailEnabled: false,
      emailTo: user.email,
      slackEnabled: false,
      slackWebhookUrl: "",
      notifyFindings: true,
      minSeverity: "HIGH",
      digestEnabled: false,
      digestHourUtc: 8,
      telegramEnabled: false,
      telegramBotToken: "",
      telegramChatId: "",
    },
    resendConfigured: !!process.env.RESEND_API_KEY?.trim(),
  });
}

const schema = z.object({
  emailEnabled: z.boolean().optional(),
  emailTo: z.string().email().optional().nullable(),
  slackEnabled: z.boolean().optional(),
  slackWebhookUrl: z.string().url().optional().nullable().or(z.literal("")),
  notifyFindings: z.boolean().optional(),
  minSeverity: z.enum(["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]).optional(),
  digestEnabled: z.boolean().optional(),
  digestHourUtc: z.coerce.number().int().min(0).max(23).optional(),
  telegramEnabled: z.boolean().optional(),
  telegramBotToken: z.string().max(300).optional().nullable(),
  telegramChatId: z.string().max(200).optional().nullable(),
});

export async function PATCH(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;
  const body = await req.json().catch(() => null);
  const parsed = schema.safeParse(body);
  if (!parsed.success) return NextResponse.json({ error: "Invalid settings" }, { status: 400 });

  const data = {
    ...parsed.data,
    slackWebhookUrl: parsed.data.slackWebhookUrl || null,
    emailTo: parsed.data.emailTo || user.email,
    telegramBotToken: parsed.data.telegramBotToken || null,
    telegramChatId: parsed.data.telegramChatId || null,
    updatedAt: new Date(),
  };

  const settings = await prisma.notificationSettings.upsert({
    where: { userId: user.userId },
    create: { userId: user.userId, ...data },
    update: data,
  });
  return NextResponse.json({ settings });
}
