import { NextResponse } from "next/server";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { ensureSeoSchedule, updateSeoSchedule } from "@/lib/seo/schedule";
import { scheduleSettingsSchema } from "@/lib/seo/types";

export const dynamic = "force-dynamic";

export async function GET() {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  return NextResponse.json({ schedule: await ensureSeoSchedule(admin.userId) });
}

export async function PATCH(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const parsed = scheduleSettingsSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.issues[0]?.message ?? "Invalid schedule." }, { status: 400 });
  }
  const schedule = await updateSeoSchedule(admin.userId, parsed.data);
  return NextResponse.json({ ok: true, schedule });
}
