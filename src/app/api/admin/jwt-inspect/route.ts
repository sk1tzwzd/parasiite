import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { inspectJwt } from "@/lib/web/jwt";

const schema = z.object({ token: z.string().min(8).max(16_384) });

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Provide one compact JWT." }, { status: 400 });
  try {
    return NextResponse.json(inspectJwt(parsed.data.token));
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "JWT inspection failed." }, { status: isExecutionDenied(error) ? 403 : 409 });
  }
}
