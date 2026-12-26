import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { validateCredential } from "@/lib/loot/validate";

export const maxDuration = 60;

const schema = z.object({ force: z.boolean().optional() });

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Invalid validation request." }, { status: 400 });
  const { id } = await params;
  try {
    const result = await validateCredential({ userId: maybe.userId, id, force: parsed.data.force });
    if (!result) return NextResponse.json({ error: "Credential not found." }, { status: 404 });
    return NextResponse.json(result);
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Validation failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
