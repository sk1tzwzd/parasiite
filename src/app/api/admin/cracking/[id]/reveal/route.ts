import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { revealCrackedItem } from "@/lib/cracking/service";

export const dynamic = "force-dynamic";

const schema = z.object({ itemId: z.string().min(1).max(64) });

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Provide one cracked item id." }, { status: 400 });
  try {
    return NextResponse.json(await revealCrackedItem(maybe.userId, parsed.data.itemId));
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Reveal failed." }, { status: 404 });
  }
}
