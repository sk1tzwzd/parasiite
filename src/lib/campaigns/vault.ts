import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { prisma } from "../db";

function configuredKey(): Buffer {
  const encoded = process.env.PARASIITE_VAULT_KEY?.trim();
  if (!encoded) throw new Error("Credential vault is not configured. Set PARASIITE_VAULT_KEY to 32 random bytes encoded as base64.");
  const key = Buffer.from(encoded, "base64");
  if (key.length !== 32 || key.toString("base64").replace(/=+$/, "") !== encoded.replace(/=+$/, "")) {
    throw new Error("PARASIITE_VAULT_KEY must encode exactly 32 bytes.");
  }
  return key;
}

export function sealSecret(plaintext: string, key = configuredKey()): string {
  if (!plaintext || plaintext.length > 16_384) throw new Error("Credential is empty or exceeds the vault size limit.");
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return JSON.stringify({ v: 1, iv: iv.toString("base64"), tag: cipher.getAuthTag().toString("base64"), data: ciphertext.toString("base64") });
}

export function openSecret(envelope: string, key = configuredKey()): string {
  let raw: { v?: unknown; iv?: unknown; tag?: unknown; data?: unknown };
  try { raw = JSON.parse(envelope); } catch { throw new Error("Credential envelope is invalid."); }
  if (raw.v !== 1 || typeof raw.iv !== "string" || typeof raw.tag !== "string" || typeof raw.data !== "string") throw new Error("Credential envelope is unsupported.");
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(raw.iv, "base64"));
    decipher.setAuthTag(Buffer.from(raw.tag, "base64"));
    const value = Buffer.concat([decipher.update(Buffer.from(raw.data, "base64")), decipher.final()]).toString("utf8");
    if (!value || value.length > 16_384) throw new Error("invalid length");
    return value;
  } catch {
    throw new Error("Credential envelope cannot be decrypted.");
  }
}

/** Vault-seal an arbitrarily large text payload (stealer artifacts). */
export function sealBlob(plaintext: string): string {
  if (!plaintext) throw new Error("Blob is empty.");
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", configuredKey(), iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return JSON.stringify({ v: 1, iv: iv.toString("base64"), tag: cipher.getAuthTag().toString("base64"), data: ciphertext.toString("base64") });
}

/** Open a blob sealed by sealBlob (no 16 KB cap). */
export function openBlob(envelope: string): string {
  let raw: { v?: unknown; iv?: unknown; tag?: unknown; data?: unknown };
  try { raw = JSON.parse(envelope); } catch { throw new Error("Blob envelope is invalid."); }
  if (raw.v !== 1 || typeof raw.iv !== "string" || typeof raw.tag !== "string" || typeof raw.data !== "string") throw new Error("Blob envelope is unsupported.");
  const decipher = createDecipheriv("aes-256-gcm", configuredKey(), Buffer.from(raw.iv, "base64"));
  decipher.setAuthTag(Buffer.from(raw.tag, "base64"));
  return Buffer.concat([decipher.update(Buffer.from(raw.data, "base64")), decipher.final()]).toString("utf8");
}

export function secretFingerprint(provider: string, username: string, secret: string): string {
  // Fingerprints are not vault keys and are unsuitable for credential recovery.
  return createHash("sha256").update(provider).update("\0").update(username).update("\0").update(secret).digest("hex").slice(0, 24);
}

export function accessFingerprint(provider: string, target: string, secret: string): string {
  return createHash("sha256").update(provider).update("\0").update(target).update("\0").update(secret).digest("hex").slice(0, 24);
}

export async function storeAccessArtifact(input: {
  userId: string;
  campaignId: string;
  sourceRunId: string;
  sourceProofId: string;
  provider: string;
  target: string;
  label: string;
  secret: string;
  metadata?: Record<string, unknown>;
  expiresAt?: Date | null;
}): Promise<{ id: string; fingerprint: string }> {
  const ciphertext = sealSecret(input.secret);
  const fingerprint = accessFingerprint(input.provider, input.target, input.secret);
  const artifact = await prisma.accessArtifact.create({
    data: {
      userId: input.userId,
      campaignId: input.campaignId,
      sourceRunId: input.sourceRunId,
      sourceProofId: input.sourceProofId,
      provider: input.provider,
      target: input.target,
      label: input.label,
      ciphertext,
      fingerprint,
      metadataJson: input.metadata ? JSON.stringify(input.metadata).slice(0, 4000) : null,
      expiresAt: input.expiresAt ?? null,
    },
    select: { id: true, fingerprint: true },
  });
  return artifact;
}

export async function readAccessArtifact(input: { id: string; userId: string }): Promise<{
  id: string; campaignId: string; sourceRunId: string; provider: string; target: string;
  label: string; secret: string; fingerprint: string; status: string; expiresAt: Date | null;
}> {
  const artifact = await prisma.accessArtifact.findFirst({
    where: { id: input.id, userId: input.userId },
  });
  if (!artifact) throw new Error("Access artifact not found.");
  return {
    id: artifact.id,
    campaignId: artifact.campaignId,
    sourceRunId: artifact.sourceRunId,
    provider: artifact.provider,
    target: artifact.target,
    label: artifact.label,
    secret: openSecret(artifact.ciphertext),
    fingerprint: artifact.fingerprint,
    status: artifact.status,
    expiresAt: artifact.expiresAt,
  };
}

export async function storeCredential(input: { campaignId: string; userId: string; provider: string; username: string; secret: string }): Promise<{ id: string; fingerprint: string }> {
  const envelope = sealSecret(input.secret);
  const fingerprint = secretFingerprint(input.provider, input.username, input.secret);
  const artifact = await prisma.secretArtifact.create({
    data: { campaignId: input.campaignId, userId: input.userId, provider: input.provider, fingerprint, ciphertext: envelope },
    select: { id: true, fingerprint: true },
  });
  return artifact;
}

export async function consumeCredential(input: { id: string; campaignId: string; userId: string; provider: string }): Promise<{ username: string; secret: string; fingerprint: string }> {
  // campaignId + userId + provider are all required possession checks; the
  // artifact ID alone never authorizes cross-campaign credential replay.
  const artifact = await prisma.secretArtifact.findFirst({
    where: { id: input.id, campaignId: input.campaignId, userId: input.userId, provider: input.provider },
  });
  if (!artifact) throw new Error("Approved credential artifact is unavailable.");
  const plaintext = openSecret(artifact.ciphertext);
  const separator = plaintext.indexOf("\0");
  if (separator < 1) throw new Error("Credential envelope has no identity.");
  await prisma.secretArtifact.update({ where: { id: artifact.id }, data: { consumedAt: new Date() } });
  return { username: plaintext.slice(0, separator), secret: plaintext.slice(separator + 1), fingerprint: artifact.fingerprint };
}

export function packCredential(username: string, secret: string): string {
  return `${username}\0${secret}`;
}
