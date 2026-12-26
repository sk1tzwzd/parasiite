import { NextResponse } from "next/server";
import { z } from "zod";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { createAgent, deleteAgent, getAgent, listAgents, listTasks, recentTasks } from "@/lib/agents/store";
import { pingAgent, runAgentAction, stealDatabaseFromAgent } from "@/lib/agents/client";

export const dynamic = "force-dynamic";

export async function GET(req: Request) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  const url = new URL(req.url);
  const agentId = url.searchParams.get("agentId");
  if (agentId) {
    const agent = await getAgent(agentId);
    if (!agent) return NextResponse.json({ error: "Agent not found." }, { status: 404 });
    return NextResponse.json({ agent, tasks: await listTasks(agentId, 15) });
  }
  return NextResponse.json({ agents: await listAgents(), tasks: await recentTasks(20) });
}

const postSchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("ping"), agentId: z.string().min(1) }),
  z.object({ action: z.literal("exec"), agentId: z.string().min(1), command: z.string().min(1).max(4000) }),
  z.object({ action: z.literal("read"), agentId: z.string().min(1), path: z.string().min(1).max(1000) }),
  z.object({ action: z.literal("ls"), agentId: z.string().min(1), path: z.string().max(1000).optional() }),
  z.object({ action: z.literal("steal"), agentId: z.string().min(1) }),
  z.object({ action: z.literal("register"), url: z.string().url().max(2000), token: z.string().min(6).max(200) }),
  z.object({ action: z.literal("delete"), agentId: z.string().min(1) }),
]);

export async function POST(req: Request) {
  const user = await requireHiddenAdminApi();
  if (!isAuthUser(user)) return user;
  const json = await req.json().catch(() => null);
  const parsed = postSchema.safeParse(json);
  if (!parsed.success) return NextResponse.json({ error: "Invalid agent action." }, { status: 400 });
  const input = parsed.data;

  if (input.action === "register") {
    const temp = await createAgent({ url: input.url, token: input.token });
    const p = await pingAgent(temp);
    const agent = await getAgent(temp.id);
    if (!p.ok) {
      await deleteAgent(temp.id).catch(() => null);
      return NextResponse.json({ error: `Agent did not answer the ping: ${p.error ?? "no reply"}`, status: 400 }, { status: 400 });
    }
    return NextResponse.json({ ok: true, agent });
  }
  if (input.action === "delete") {
    await deleteAgent(input.agentId);
    return NextResponse.json({ ok: true });
  }

  const agent = await getAgent(input.agentId);
  if (!agent) return NextResponse.json({ error: "Agent not found." }, { status: 404 });

  if (input.action === "ping") {
    const r = await pingAgent(agent);
    return NextResponse.json({ ok: r.ok, error: r.error });
  }
  if (input.action === "exec") {
    const r = await runAgentAction(agent, "EXEC", { command: input.command });
    return NextResponse.json(r);
  }
  if (input.action === "read") {
    const r = await runAgentAction(agent, "READ", { path: input.path });
    return NextResponse.json(r);
  }
  if (input.action === "ls") {
    const r = await runAgentAction(agent, "LS", { path: input.path });
    return NextResponse.json(r);
  }
  if (input.action === "steal") {
    const r = await stealDatabaseFromAgent(agent, {
      userId: user.userId,
      scanId: agent.scanId,
      runId: agent.runId,
    });
    return NextResponse.json(r);
  }
  return NextResponse.json({ error: "Unhandled action." }, { status: 400 });
}
