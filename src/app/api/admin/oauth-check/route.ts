import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { checkOAuthRedirect } from "@/lib/web/oauth";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

const schema = z.object({
  authorizeUrl: z.string().url().max(2000),
  redirectUri: z.string().url().max(2000).optional(),
});

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Provide an authorize URL (with redirect_uri) and optional redirectUri." }, { status: 400 });
  try {
    return NextResponse.json(await checkOAuthRedirect(parsed.data.authorizeUrl, parsed.data.redirectUri));
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "OAuth check failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
