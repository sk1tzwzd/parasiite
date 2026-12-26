import { NextResponse } from "next/server";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { fetchDarkwebOsint } from "@/lib/loot/darkweb-osint";

/** GET /api/admin/darkweb?domain=example.com — infostealer-log OSINT for a domain. */
export async function GET(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;
  const domain = new URL(req.url).searchParams.get("domain") ?? "";
  if (!domain) return NextResponse.json({ error: "Provide ?domain=" }, { status: 400 });
  const osint = await fetchDarkwebOsint(domain);
  if (!osint) return NextResponse.json({ error: "OSINT lookup failed or domain invalid." }, { status: 502 });
  return NextResponse.json(osint);
}
