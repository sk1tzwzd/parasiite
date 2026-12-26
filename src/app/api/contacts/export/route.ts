import { prisma } from "@/lib/db";
import { isAuthUser, requireUserApi } from "@/lib/auth/guards";

/** CSV export of the user's contact leads (filterable like the list endpoint). */

function csvCell(v: string | null | undefined): string {
  const s = (v ?? "").replace(/"/g, '""');
  return /[",\n]/.test(s) ? `"${s}"` : s;
}

export async function GET(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const url = new URL(req.url);
  const q = url.searchParams.get("q")?.trim().toLowerCase() ?? "";
  const source = url.searchParams.get("source") ?? "";
  const huntId = url.searchParams.get("huntId") ?? "";

  const leads = await prisma.contactLead.findMany({
    where: {
      userId: user.userId,
      ...(huntId ? { huntId } : {}),
      ...(source ? { source } : {}),
      ...(q
        ? {
            OR: [
              { orgName: { contains: q } },
              { value: { contains: q } },
              { niche: { contains: q } },
              { personName: { contains: q } },
            ],
          }
        : {}),
    },
    orderBy: { createdAt: "desc" },
    take: 5000,
  });

  const header = ["org_name", "org_url", "niche", "contact_type", "value", "person_name", "source", "evidence", "created_at"];
  const rows = leads.map((l) =>
    [l.orgName, l.orgUrl, l.niche, l.contactType, l.value, l.personName, l.source, l.evidence, l.createdAt.toISOString()]
      .map(csvCell)
      .join(",")
  );
  const csv = [header.join(","), ...rows].join("\r\n");

  return new Response(csv, {
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": `attachment; filename="parasiite-contacts-${new Date().toISOString().slice(0, 10)}.csv"`,
    },
  });
}
