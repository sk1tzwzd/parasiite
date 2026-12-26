import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { maskCredential } from "@/lib/loot/credentials";
import {
  LeakRadarError,
  importLeakRadarLeaks,
  leakradarAdvancedSearch,
  leakradarApplicationLeaks,
  leakradarConfigured,
  leakradarDomainLeaks,
  leakradarDomainReport,
  leakradarSearchEmail,
  leakradarUnlockAdvanced,
  leakradarUnlockApplication,
  leakradarUnlockDomain,
  leakradarUnlockEmail,
  leakradarUsage,
  type LeakRadarCategory,
  type LeakRadarLeak,
} from "@/lib/loot/leakradar";

export const dynamic = "force-dynamic";
export const maxDuration = 120;

function fail(error: unknown) {
  if (error instanceof LeakRadarError) {
    const status = error.status >= 400 && error.status < 600 ? error.status : 502;
    return NextResponse.json({ error: error.message }, { status });
  }
  return NextResponse.json({ error: error instanceof Error ? error.message : "LeakRadar request failed." }, { status: 502 });
}

function summarize(leaks: LeakRadarLeak[]) {
  return leaks.slice(0, 100).map((leak) => ({
    id: leak.id,
    url: leak.url,
    username: leak.username,
    usernameMasked: leak.usernameMasked,
    masked: leak.password ? maskCredential(leak.password) : null,
    passwordStrength: leak.passwordStrength,
    unlocked: leak.unlocked,
    addedAt: leak.addedAt,
    category: leak.category,
  }));
}

const categoryEnum = z.enum(["customers", "employees", "third_parties", "all"]);
const unlockCategoryEnum = z.enum(["customers", "employees", "third_parties"]);

const bodySchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("domain"),
    domain: z.string().min(3).max(253),
    category: categoryEnum.optional(),
    page: z.number().int().min(1).max(1000).optional(),
    pageSize: z.number().int().min(1).max(100).optional(),
  }),
  z.object({
    action: z.literal("unlock-domain"),
    domain: z.string().min(3).max(253),
    category: unlockCategoryEnum.optional(),
    max: z.number().int().min(1).max(500).optional(),
    import: z.boolean().optional(),
  }),
  z.object({
    action: z.literal("search"),
    email: z.string().min(3).max(254),
    pageSize: z.number().int().min(1).max(100).optional(),
  }),
  z.object({
    action: z.literal("unlock-email"),
    email: z.string().min(3).max(254),
    max: z.number().int().min(1).max(500).optional(),
    import: z.boolean().optional(),
  }),
  z.object({
    action: z.literal("advanced"),
    urlContains: z.array(z.string().min(2).max(100)).max(10).optional(),
    urlTld: z.array(z.string().min(2).max(10)).max(10).optional(),
    emailTld: z.array(z.string().min(2).max(20)).max(10).optional(),
    isEmail: z.boolean().optional(),
    addedFrom: z.string().max(40).optional(),
    addedTo: z.string().max(40).optional(),
    page: z.number().int().min(1).max(1000).optional(),
    pageSize: z.number().int().min(1).max(100).optional(),
  }),
  z.object({
    action: z.literal("unlock-advanced"),
    urlContains: z.array(z.string().min(2).max(100)).max(10).optional(),
    urlTld: z.array(z.string().min(2).max(10)).max(10).optional(),
    emailTld: z.array(z.string().min(2).max(20)).max(10).optional(),
    isEmail: z.boolean().optional(),
    addedFrom: z.string().max(40).optional(),
    addedTo: z.string().max(40).optional(),
    max: z.number().int().min(1).max(500).optional(),
    import: z.boolean().optional(),
  }),
  z.object({
    action: z.literal("application"),
    package: z.string().min(3).max(120),
    isEmail: z.boolean().optional(),
    search: z.string().max(128).optional(),
    page: z.number().int().min(1).max(1000).optional(),
    pageSize: z.number().int().min(1).max(100).optional(),
  }),
  z.object({
    action: z.literal("unlock-application"),
    package: z.string().min(3).max(120),
    isEmail: z.boolean().optional(),
    search: z.string().max(128).optional(),
    max: z.number().int().min(1).max(500).optional(),
    import: z.boolean().optional(),
  }),
]);

/**
 * GET /api/admin/darkweb/leakradar — key/usage status.
 * GET /api/admin/darkweb/leakradar?domain=jvzoo.com[&category=customers&pageSize=25] — domain report + masked page.
 * No points are spent by GET.
 */
export async function GET(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const url = new URL(req.url);
  const domain = (url.searchParams.get("domain") ?? "").trim();
  const categoryParam = url.searchParams.get("category");
  const category = (categoryParam && ["customers", "employees", "third_parties", "all"].includes(categoryParam)
    ? categoryParam
    : "customers") as LeakRadarCategory;
  const pageSize = Math.min(Math.max(Number(url.searchParams.get("pageSize") ?? 25) || 25, 1), 100);

  if (!leakradarConfigured()) return NextResponse.json({ configured: false });
  try {
    if (!domain) {
      const usage = await leakradarUsage();
      return NextResponse.json({ configured: true, usage });
    }
    const [report, leaks, usage] = await Promise.all([
      leakradarDomainReport(domain),
      leakradarDomainLeaks(domain, { category, pageSize }),
      leakradarUsage().catch(() => null),
    ]);
    return NextResponse.json({ configured: true, report, preview: { ...leaks, items: summarize(leaks.items.map((item) => ({ ...item, password: null }))) }, usage });
  } catch (error) {
    return fail(error);
  }
}

/**
 * POST /api/admin/darkweb/leakradar
 *   { action: "domain", domain, category?, page?, pageSize? }              read-only masked page
 *   { action: "search", email, pageSize? }                                  read-only email/username lookup
 *   { action: "unlock-domain", domain, category?, max?, import? }           spends points (1/record), imports unlocked logins as DARKWEB loot
 *   { action: "unlock-email", email, max?, import? }                        spends points (1/record), imports unlocked logins as DARKWEB loot
 */
export async function POST(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const parsed = bodySchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request. action must be domain | search | unlock-domain | unlock-email." }, { status: 400 });
  }
  const body = parsed.data;
  try {
    if (body.action === "domain") {
      const [report, leaks, usage] = await Promise.all([
        leakradarDomainReport(body.domain),
        leakradarDomainLeaks(body.domain, {
          category: (body.category ?? "customers") as LeakRadarCategory,
          page: body.page,
          pageSize: body.pageSize ?? 25,
        }),
        leakradarUsage().catch(() => null),
      ]);
      return NextResponse.json({
        report,
        preview: { ...leaks, items: summarize(leaks.items.map((item) => ({ ...item, password: null }))) },
        usage,
      });
    }
    if (body.action === "search") {
      const leaks = await leakradarSearchEmail(body.email, { pageSize: body.pageSize ?? 25 });
      return NextResponse.json({
        preview: { ...leaks, items: summarize(leaks.items.map((item) => ({ ...item, password: null }))) },
        usage: await leakradarUsage().catch(() => null),
      });
    }
    if (body.action === "unlock-domain") {
      const unlocked = await leakradarUnlockDomain(body.domain, body.category ?? "customers", body.max ?? 25);
      const imported = body.import === false ? null : await importLeakRadarLeaks(admin.userId, unlocked);
      return NextResponse.json({
        unlocked: unlocked.length,
        imported,
        leaks: summarize(unlocked),
        usage: await leakradarUsage().catch(() => null),
      });
    }
    if (body.action === "advanced") {
      if (!body.urlContains?.length && !body.urlTld?.length) {
        return NextResponse.json({ error: "Provide urlContains or urlTld." }, { status: 400 });
      }
      const [leaks, usage] = await Promise.all([
        leakradarAdvancedSearch(
          { url: body.urlContains, urlTld: body.urlTld, emailTld: body.emailTld, isEmail: body.isEmail, addedFrom: body.addedFrom, addedTo: body.addedTo },
          { page: body.page, pageSize: body.pageSize ?? 25 },
        ),
        leakradarUsage().catch(() => null),
      ]);
      return NextResponse.json({
        preview: { ...leaks, items: summarize(leaks.items.map((item) => ({ ...item, password: null }))) },
        usage,
      });
    }
    if (body.action === "unlock-advanced") {
      if (!body.urlContains?.length && !body.urlTld?.length) {
        return NextResponse.json({ error: "Provide urlContains or urlTld." }, { status: 400 });
      }
      const unlocked = await leakradarUnlockAdvanced(
        { url: body.urlContains, urlTld: body.urlTld, emailTld: body.emailTld, isEmail: body.isEmail, addedFrom: body.addedFrom, addedTo: body.addedTo },
        body.max ?? 25,
      );
      const imported = body.import === false ? null : await importLeakRadarLeaks(admin.userId, unlocked);
      return NextResponse.json({
        unlocked: unlocked.length,
        imported,
        leaks: summarize(unlocked),
        usage: await leakradarUsage().catch(() => null),
      });
    }
    if (body.action === "application") {
      const [leaks, usage] = await Promise.all([
        leakradarApplicationLeaks(body.package, { isEmail: body.isEmail, search: body.search, page: body.page, pageSize: body.pageSize ?? 25 }),
        leakradarUsage().catch(() => null),
      ]);
      return NextResponse.json({
        preview: { ...leaks, items: summarize(leaks.items.map((item) => ({ ...item, password: null }))) },
        usage,
      });
    }
    if (body.action === "unlock-application") {
      const unlocked = await leakradarUnlockApplication(body.package, {
        isEmail: body.isEmail,
        search: body.search,
        max: body.max ?? 25,
      });
      const imported = body.import === false ? null : await importLeakRadarLeaks(admin.userId, unlocked);
      return NextResponse.json({
        unlocked: unlocked.length,
        imported,
        leaks: summarize(unlocked),
        usage: await leakradarUsage().catch(() => null),
      });
    }
    const unlocked = await leakradarUnlockEmail(body.email, body.max ?? 25);
    const imported = body.import === false ? null : await importLeakRadarLeaks(admin.userId, unlocked);
    return NextResponse.json({
      unlocked: unlocked.length,
      imported,
      leaks: summarize(unlocked),
      usage: await leakradarUsage().catch(() => null),
    });
  } catch (error) {
    return fail(error);
  }
}
