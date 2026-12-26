import { NextResponse } from "next/server";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { burnAccessArtifact, getAccessArtifact } from "@/lib/campaigns/access-artifacts";

function failure(error: unknown): NextResponse {
  return NextResponse.json(
    { error: error instanceof Error ? error.message : "Access artifact operation failed." },
    { status: isExecutionDenied(error) ? 403 : /not found/i.test(String(error)) ? 404 : 409 },
  );
}

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  try {
    const { id } = await params;
    const reveal = new URL(req.url).searchParams.get("reveal") === "1";
    return NextResponse.json({ artifact: await getAccessArtifact(user.userId, id, reveal) }, {
      headers: { "Cache-Control": "no-store" },
    });
  } catch (error) {
    return failure(error);
  }
}

export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  try {
    const { id } = await params;
    await burnAccessArtifact(user.userId, id);
    return NextResponse.json({ ok: true, status: "BURNED" });
  } catch (error) {
    return failure(error);
  }
}
