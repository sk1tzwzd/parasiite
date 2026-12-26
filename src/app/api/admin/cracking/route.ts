import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { listCrackJobs, queueCredentialCrackJob, queueManualCrackJob } from "@/lib/cracking/service";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

const schema = z.object({
  credentialIds: z.array(z.string().min(1).max(64)).max(200).optional(),
  hashes: z.union([z.array(z.string().max(4096)).max(400), z.string().max(200_000)]).optional(),
  hashType: z.string().min(1).max(40).optional(),
  attack: z.enum(["DICT", "DICT_RULES", "MASK", "HYBRID"]).optional(),
  rule: z.string().min(1).max(40).optional(),
  mask: z.string().min(1).max(64).optional(),
  budgetSeconds: z.number().int().min(30).max(1800).optional(),
});

export async function GET() {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  try {
    return NextResponse.json(await listCrackJobs(maybe.userId));
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Crack listing failed." }, { status: 500 });
  }
}

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "Invalid crack request." }, { status: 400 });
  const input = parsed.data;
  try {
    if (input.credentialIds?.length) {
      const result = await queueCredentialCrackJob(maybe.userId, input);
      return NextResponse.json({ ok: true, ...result }, { status: 202 });
    }
    const hashes = Array.isArray(input.hashes) ? input.hashes : typeof input.hashes === "string" ? input.hashes.split(/\r?\n/) : [];
    if (!hashes.length || !input.hashType) {
      return NextResponse.json({ error: "Provide credentialIds, or hashes with an explicit hashType." }, { status: 400 });
    }
    const result = await queueManualCrackJob(maybe.userId, { ...input, hashes });
    return NextResponse.json({ ok: true, ...result }, { status: 202 });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Crack job could not be queued." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
