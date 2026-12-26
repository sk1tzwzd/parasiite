import { prisma } from "../db";
import { assertActiveAdmin } from "./access-control";
import { CampaignError, executeOpenedStep } from "./service";

export const COMMAND_MAX = 200;
const COMMAND_LIMIT = 5;

export function validateCommand(raw: unknown): string {
  if (typeof raw !== "string") throw new CampaignError("Command is required.", 400);
  const command = raw.trim();
  if (!command || command.length > COMMAND_MAX) throw new CampaignError(`Command must be 1-${COMMAND_MAX} characters.`, 400);
  if (!/^[\x20-\x7e]+$/.test(command)) throw new CampaignError("Command must be single-line printable ASCII.", 400);
  return command;
}

/**
 * Open and execute one follow-up command under an already proven campaign.
 * The original exact target/plan remains the authorization boundary.
 */
export async function issueCampaignCommand(userId: string, campaignId: string, raw: unknown) {
  await assertActiveAdmin(userId);
  const command = validateCommand(raw);
  const campaign = await prisma.exploitCampaign.findFirst({
    where: { id: campaignId, creatorId: userId },
    include: { steps: { include: { proof: true } } },
  });
  if (!campaign) throw new CampaignError("Campaign not found.", 404);
  if (campaign.status !== "DONE") throw new CampaignError("A command requires a campaign in DONE state.", 409);
  if (!["SQLI_RCE", "RAY_EXEC", "JUPYTER_EXEC", "DOCKER_EXEC", "SSH_EXEC", "G4F_EXEC", "MCP_PY_EXEC", "WEBMIN_PAM_RCE"].includes(campaign.connector)) throw new CampaignError("This connector has no follow-up command mode.", 409);
  if (campaign.commandsUsed >= Math.min(campaign.commandBudget, COMMAND_LIMIT)) throw new CampaignError("Command allowance is exhausted.", 409);
  if (!campaign.steps.some((step) => step.proof?.accessClass === "HOST_EXECUTION")) {
    throw new CampaignError("No proven host-execution step exists for this campaign.", 409);
  }

  // Claim first: a second request cannot open a concurrent command.
  const claimed = await prisma.exploitCampaign.updateMany({
    where: { id: campaignId, creatorId: userId, status: "DONE", commandsUsed: { lt: Math.min(campaign.commandBudget, COMMAND_LIMIT) } },
    data: { status: "COMMAND_RUNNING", commandsUsed: { increment: 1 }, error: null, leaseUntil: new Date(Date.now() + 2 * 60_000) },
  });
  if (claimed.count !== 1) throw new CampaignError("Campaign changed before command dispatch; refresh and retry.", 409);

  const step = await prisma.campaignStep.create({
    data: { campaignId, command, status: "DISPATCHED", startedAt: new Date() },
  });
  await prisma.campaignAuditEvent.create({
    data: { campaignId, actorUserId: userId, action: "COMMAND_OPENED", detail: `${step.id}; ${command}` },
  });

  await executeOpenedStep(campaignId, step.id);
  const current = await prisma.exploitCampaign.findUniqueOrThrow({
    where: { id: campaignId },
    include: { steps: { include: { proof: true }, orderBy: { createdAt: "asc" } } },
  });
  const completed = current.steps.find((row) => row.id === step.id);
  return {
    campaignStatus: current.status,
    commandBudget: Math.min(current.commandBudget, COMMAND_LIMIT),
    commandsUsed: current.commandsUsed,
    step: completed,
  };
}
