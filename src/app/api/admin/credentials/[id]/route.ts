import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { openSecret } from "@/lib/campaigns/vault";

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const { id } = await params;
  const row = await prisma.lootCredential.findFirst({ where: { id, userId: maybe.userId } });
  if (!row) return NextResponse.json({ error: "Credential not found." }, { status: 404 });
  const reveal = new URL(req.url).searchParams.get("reveal") === "1";
  if (!reveal) {
    const { secretCipher: _cipher, ...rest } = row;
    return NextResponse.json({ credential: rest });
  }
  let secret = "";
  try {
    secret = openSecret(row.secretCipher);
  } catch {
    return NextResponse.json({ error: "The vault key cannot decrypt this credential." }, { status: 409 });
  }
  const { secretCipher: _cipher, ...rest } = row;
  return NextResponse.json({ credential: rest, secret });
}

export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const { id } = await params;
  const deleted = await prisma.lootCredential.deleteMany({ where: { id, userId: maybe.userId } });
  if (!deleted.count) return NextResponse.json({ error: "Credential not found." }, { status: 404 });
  return NextResponse.json({ ok: true });
}
