import { assertActiveAdmin } from "./access-control";
import { prisma } from "../db";
import { readAccessArtifact } from "./vault";

const VERIFY_TIMEOUT_MS = 15_000;
const MAX_BODY = 65_536;

async function boundedText(response: Response): Promise<string> {
  const text = await response.text();
  if (Buffer.byteLength(text, "utf8") > MAX_BODY) throw new Error("Verification response exceeded its bound.");
  return text;
}

export async function getAccessArtifact(userId: string, artifactId: string, reveal: boolean) {
  await assertActiveAdmin(userId);
  const row = await prisma.accessArtifact.findFirst({ where: { id: artifactId, userId } });
  if (!row) throw new Error("Access artifact not found.");
  const currentStatus = row.expiresAt && row.expiresAt <= new Date() && row.status === "ACTIVE" ? "EXPIRED" : row.status;
  if (currentStatus !== row.status) {
    await prisma.accessArtifact.update({ where: { id: row.id }, data: { status: currentStatus } });
  }
  const artifact = reveal && currentStatus === "ACTIVE" ? await readAccessArtifact({ id: artifactId, userId }) : null;
  return {
    id: row.id,
    campaignId: row.campaignId,
    sourceRunId: row.sourceRunId,
    provider: row.provider,
    target: row.target,
    label: row.label,
    fingerprint: row.fingerprint,
    status: currentStatus,
    expiresAt: row.expiresAt,
    lastVerifiedAt: row.lastVerifiedAt,
    metadata: row.metadataJson ? JSON.parse(row.metadataJson) : null,
    secret: artifact?.secret ?? null,
  };
}

/** Revalidate a WordPress session artifact against its exact protected origin. */
export async function verifyAccessArtifact(userId: string, artifactId: string) {
  await assertActiveAdmin(userId);
  const artifact = await prisma.accessArtifact.findFirst({ where: { id: artifactId, userId } });
  if (!artifact) throw new Error("Access artifact not found.");
  if (artifact.provider !== "wordpress_session") throw new Error("Only WordPress sessions have a live verifier.");
  if (artifact.status === "BURNED") throw new Error("Artifact is burned.");
  if (artifact.expiresAt && artifact.expiresAt <= new Date()) {
    await prisma.accessArtifact.update({ where: { id: artifact.id }, data: { status: "EXPIRED" } });
    throw new Error("Artifact has expired.");
  }
  const { secret: cookie } = await readAccessArtifact({ id: artifactId, userId });
  if (!/^[\x20-\x7e]{1,16384}$/.test(cookie)) throw new Error("Stored session cookie is malformed.");

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), VERIFY_TIMEOUT_MS);
  try {
    const base = new URL(artifact.target);
    const nonceResponse = await fetch(new URL("/wp-admin/admin-ajax.php?action=rest-nonce", base), {
      redirect: "manual",
      signal: controller.signal,
      headers: { Cookie: cookie, Accept: "text/plain", "User-Agent": "PARASIITE-Access-Verifier/1" },
    });
    const nonce = (await boundedText(nonceResponse)).trim();
    if (nonceResponse.status !== 200 || !/^[A-Za-z0-9]{6,64}$/.test(nonce)) {
      // A logged-out wp-admin-ajax nonce endpoint commonly returns 200 with
      // body `0`, so HTTP status alone cannot distinguish it from expiry.
      const status = nonceResponse.status === 200 ? "EXPIRED" : "EXPIRED";
      await prisma.accessArtifact.update({ where: { id: artifact.id }, data: { status } });
      throw new Error(`WordPress nonce endpoint returned HTTP ${nonceResponse.status}; session is ${status.toLowerCase()}.`);
    }
    const me = await fetch(new URL("/wp-json/wp/v2/users/me?context=edit", base), {
      redirect: "manual",
      signal: controller.signal,
      headers: { Cookie: cookie, "X-WP-Nonce": nonce, Accept: "application/json", "User-Agent": "PARASIITE-Access-Verifier/1" },
    });
    const body = await boundedText(me);
    if (me.status !== 200) {
      const status = me.status === 401 || me.status === 403 ? "EXPIRED" : "ACTIVE";
      await prisma.accessArtifact.update({ where: { id: artifact.id }, data: { status } });
      throw new Error(`Protected identity returned HTTP ${me.status}; session is ${status.toLowerCase()}.`);
    }
    const identity = JSON.parse(body) as { id?: unknown; roles?: unknown };
    if (!Number.isSafeInteger(identity.id) || !Array.isArray(identity.roles) || !identity.roles.includes("administrator")) {
      throw new Error("Protected identity did not assert an administrator.");
    }
    await prisma.accessArtifact.update({ where: { id: artifact.id }, data: { status: "ACTIVE", lastVerifiedAt: new Date() } });
    return { verified: true, wordpressUserId: identity.id, roles: identity.roles, observedAt: new Date() };
  } finally {
    clearTimeout(timer);
  }
}

export async function burnAccessArtifact(userId: string, artifactId: string): Promise<void> {
  await assertActiveAdmin(userId);
  const row = await prisma.accessArtifact.findFirst({ where: { id: artifactId, userId }, select: { id: true } });
  if (!row) throw new Error("Access artifact not found.");
  await prisma.accessArtifact.update({ where: { id: row.id }, data: { status: "BURNED" } });
}
