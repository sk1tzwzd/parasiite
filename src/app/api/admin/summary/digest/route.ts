import { NextResponse } from "next/server";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { sendDigest } from "@/lib/digest";

export const dynamic = "force-dynamic";

export async function POST() {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  try {
    const result = await sendDigest(admin.userId, { force: true });
    return NextResponse.json(result, { status: result.sent ? 200 : 409 });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Digest delivery failed." },
      { status: 500 }
    );
  }
}
