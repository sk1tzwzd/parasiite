import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { startFileGrab } from "@/lib/exploits/file-grab";

export const maxDuration = 300;

const schema = z.object({ url: z.string().url().max(2000) });

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Provide one http(s) URL." }, { status: 400 });
  try {
    const dump = await startFileGrab({ userId: maybe.userId, url: parsed.data.url });
    return NextResponse.json({ dump }, { status: 202 });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "File grab could not start." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
