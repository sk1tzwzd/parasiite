import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { approveCampaign, CampaignError, listCampaigns, prepareCampaign } from "@/lib/campaigns/service";

function actionStatus(error: unknown): number {
  return error instanceof CampaignError ? error.status : isExecutionDenied(error) ? 403 : 500;
}

export const dynamic = "force-dynamic";
export const maxDuration = 900;

const schema = z.object({
  findingId: z.string().min(1).max(64),
  connector: z.enum(["SQLI_DATA", "SQLI_RCE", "WORDPRESS_ADMIN", "MYSQL_READ", "RAY_EXEC", "JUPYTER_EXEC", "DOCKER_EXEC", "OLLAMA_HOST", "POSTGRES_READ", "MONGO_READ", "REDIS_READ", "ELASTIC_READ", "LFI_READ", "SSH_EXEC", "SSTI_ECHO", "CRLF_HEADER", "OPEN_REDIRECT", "HOST_HEADER", "XXE_READ", "JWT_FORGE", "REQ_SMUGGLE", "NEMESIIS_RCE", "REACT2SHELL_RCE", "WPMCP_ADMIN", "WSUS_RCE", "GRAV_SSTI", "ETERNALBLUE_RCE", "G4F_EXEC", "MCP_PY_EXEC", "ROLLER_OGNL_RCE", "WEBMIN_PAM_RCE", "DAPTIN_OLRIC_CACHE", "PANEL_ADMIN"]),
  storeSecrets: z.boolean().optional(),
  autoReport: z.boolean().optional(),
  persistence: z.boolean().optional(),
  autoDump: z.boolean().optional(),
  credential: z.object({
    username: z.string().max(128),
    password: z.string().max(4096),
    database: z.string().max(64).optional(),
    table: z.string().max(64).optional(),
  }).optional(),
  resource: z.object({ database: z.string().max(64), table: z.string().max(64) }).optional(),
  accessArtifactId: z.string().min(1).max(128).optional(),
  model: z.string().min(1).max(160).optional(),
  file: z.string().min(1).max(200).optional(),
  privateKey: z.string().max(16384).optional(),
  usernames: z.array(z.string().regex(/^[a-zA-Z0-9_.-]{1,32}$/)).max(2).optional(),
  canary: z.string().min(1).max(2000).optional(),
  token: z.string().min(1).max(8192).optional(),
  via: z.object({ kind: z.enum(["header", "cookie", "param"]), name: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/) }).optional(),
  visitorScript: z.object({
    url: z.string().min(1).max(2000),
    skipLoggedIn: z.boolean().optional(),
  }).optional(),
});

export async function GET() {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  try {
    return NextResponse.json({ campaigns: await listCampaigns(user.userId) });
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Campaign listing failed." }, { status: 500 });
  }
}

export async function POST(req: Request) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  const parsed = schema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "Invalid campaign proposal." }, { status: 400 });
  try {
    const campaign = await prepareCampaign(user.userId, parsed.data);
    return NextResponse.json({
      ok: true,
      campaign: {
        id: campaign.id,
        status: campaign.status,
        connector: campaign.connector,
        target: campaign.target,
        planHash: campaign.planHash,
        plan: JSON.parse(campaign.planJson),
        operationBudget: campaign.operationBudget,
        expiresAt: campaign.expiresAt,
      },
    }, { status: 201 });
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Campaign preparation failed." }, { status: actionStatus(error) });
  }
}

const approvalSchema = z.object({ campaignId: z.string().min(1).max(64), planHash: z.string().regex(/^[a-f0-9]{64}$/) });

export async function PUT(req: Request) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  const parsed = approvalSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "Campaign ID and exact plan hash are required." }, { status: 400 });
  try {
    await approveCampaign(user.userId, parsed.data.campaignId, parsed.data.planHash);
    const { after } = await import("next/server");
    after(() => import("@/lib/campaigns/service").then((m) => m.drainCampaigns()).catch(() => null));
    return NextResponse.json({ ok: true, status: "QUEUED" }, { status: 202 });
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "Approval failed." }, { status: actionStatus(error) });
  }
}
