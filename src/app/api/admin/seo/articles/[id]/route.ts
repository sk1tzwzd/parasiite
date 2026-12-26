import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { getAdminArticle, saveArticleRevision } from "@/lib/seo/editor";
import { publishArticle, unpublishArticle } from "@/lib/seo/publish";
import { articleBlockSchema, sourceSchema } from "@/lib/seo/types";

export const dynamic = "force-dynamic";

const saveSchema = z.object({
  action: z.literal("save"),
  title: z.string().trim().min(24).max(120),
  description: z.string().trim().min(70).max(240),
  directAnswer: z.string().trim().min(120).max(900),
  primaryKeyword: z.string().trim().min(3).max(100),
  keywords: z.array(z.string().trim().min(2).max(80)).min(1).max(12),
  blocks: z.array(articleBlockSchema).min(6).max(40),
  sources: z.array(sourceSchema).min(2).max(10),
  claims: z.array(z.object({
    text: z.string().min(8).max(600),
    sourceUrl: z.string().url().refine((value) => /^https?:\/\//i.test(value), "Claim URL must use http or https."),
  })).max(20).default([]),
});

const bodySchema = z.union([
  saveSchema,
  z.object({ action: z.literal("publish") }),
  z.object({ action: z.literal("unpublish") }),
]);

export async function GET(_req: Request, ctx: { params: Promise<{ id: string }> }) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const { id } = await ctx.params;
  const result = await getAdminArticle(admin.userId, id);
  if (!result) return NextResponse.json({ error: "Article not found." }, { status: 404 });
  return NextResponse.json(result);
}

export async function PATCH(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const parsed = bodySchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.issues[0]?.message ?? "Invalid article update." }, { status: 400 });
  }
  const { id } = await ctx.params;
  try {
    if (parsed.data.action === "save") {
      const result = await saveArticleRevision(admin.userId, id, parsed.data);
      return NextResponse.json({ ok: true, ...result });
    }
    if (parsed.data.action === "publish") {
      const result = await publishArticle(admin.userId, id);
      return NextResponse.json({ ok: result.published, ...result }, { status: result.published ? 200 : 409 });
    }
    const ok = await unpublishArticle(admin.userId, id);
    return NextResponse.json({ ok }, { status: ok ? 200 : 404 });
  } catch (error) {
    return NextResponse.json({ error: (error as Error).message }, { status: 400 });
  }
}

export async function DELETE(_req: Request, ctx: { params: Promise<{ id: string }> }) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const { id } = await ctx.params;
  const article = await prisma.seoArticle.findFirst({
    where: { id, creatorId: admin.userId },
    select: { id: true, status: true, slug: true },
  });
  if (!article) return NextResponse.json({ error: "Article not found." }, { status: 404 });
  if (article.status === "PUBLISHED") {
    return NextResponse.json({ error: "Unpublish the article before deleting it." }, { status: 409 });
  }
  await prisma.seoArticle.delete({ where: { id: article.id } });
  await prisma.seoAuditEvent.create({
    data: { actorId: admin.userId, action: "DELETED", detail: article.slug },
  });
  return NextResponse.json({ ok: true });
}
