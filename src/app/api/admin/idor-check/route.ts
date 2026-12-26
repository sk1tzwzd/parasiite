import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { checkIdentityIdor, checkNumericIds } from "@/lib/web/idor";

const identitySchema = z.object({
  label: z.string().trim().min(1).max(40),
  cookie: z.string().max(4000).optional(),
  authorization: z.string().max(4000).optional(),
  headers: z
    .array(z.object({ name: z.string().max(60), value: z.string().max(4000) }))
    .max(10)
    .optional(),
});

const objectSchema = z.object({
  id: z.string().regex(/^[A-Za-z0-9._~-]{1,100}$/),
  owner: z.union([z.literal(0), z.literal(1)]),
});

const schema = z.object({
  template: z.string().url().max(2000),
  identities: z.array(identitySchema).length(2).optional(),
  objects: z.array(objectSchema).min(1).max(5).optional(),
});

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Provide one URL containing {id}." }, { status: 400 });
  try {
    if (parsed.data.identities || parsed.data.objects) {
      if (!parsed.data.identities || !parsed.data.objects) {
        return NextResponse.json(
          { error: "Two identities and 1-5 explicit objects are required together." },
          { status: 400 }
        );
      }
      return NextResponse.json(
        await checkIdentityIdor(
          parsed.data.template,
          [parsed.data.identities[0]!, parsed.data.identities[1]!],
          parsed.data.objects
        )
      );
    }
    return NextResponse.json(await checkNumericIds(parsed.data.template));
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "IDOR check failed." }, { status: isExecutionDenied(error) ? 403 : 409 });
  }
}
