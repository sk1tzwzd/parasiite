import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { checkCors } from "@/lib/web/cors";

const schema = z.object({ url: z.string().url().max(2000) });

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Provide one URL." }, { status: 400 });
  try {
    return NextResponse.json(await checkCors(parsed.data.url));
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "CORS check failed." }, { status: isExecutionDenied(error) ? 403 : 409 });
  }
}
