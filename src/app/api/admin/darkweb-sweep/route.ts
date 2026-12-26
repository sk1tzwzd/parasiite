import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { sweepDarkWeb } from "@/lib/campaigns/darkweb";

export const maxDuration = 300;

const schema = z.object({
  query: z.string().min(2).max(100),
  pages: z.number().int().min(0).max(4).optional(),
});

export async function POST(req: Request) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Enter a domain, brand or email (2-100 characters)." }, { status: 400 });
  try {
    return NextResponse.json(await sweepDarkWeb(user.userId, parsed.data));
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Dark-web sweep failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
