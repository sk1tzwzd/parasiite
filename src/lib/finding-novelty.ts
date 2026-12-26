/**
 * Finding novelty — the "0day candidate" signal.
 *
 * A finding is NOVEL when its identity signature has never appeared in any
 * other scan of the same target. Known vulnerability classes re-appear on
 * every scan; a signature that shows up for the first time means the target's
 * surface changed (new endpoint, new component, new misconfiguration) — that
 * is where unpatched / zero-day-class issues live.
 *
 * The signature is class-level on purpose: category plus a digit-normalized,
 * whitespace-normalized title. Cosmetic title changes ("3 exposed secrets" ->
 * "5 exposed secrets") do not read as novel; a genuinely new class does.
 *
 * Server-side only (uses Prisma). Never import from client components.
 */

import { prisma } from "./db";

/** Class-level identity signature of a finding. */
export function findingSignature(f: { category: string; title: string }): string {
  const normalizedTitle = f.title
    .toLowerCase()
    .replace(/\d+/g, "#")
    .replace(/\s+/g, " ")
    .trim();
  return `${f.category}|${normalizedTitle}`;
}

/**
 * IDs of the given scan's findings whose signature never appeared in any other
 * scan of the same target. The current scan's own findings are excluded from
 * the comparison set, so a finding novel to this scan stays novel.
 *
 * When the target has no earlier scan there is no novelty baseline, so nothing
 * is flagged (every finding would be "new", which carries no signal).
 */
export async function computeNovelFindingIds(scanId: string, targetId: string): Promise<Set<string>> {
  const priorScans = await prisma.scan.count({ where: { targetId, id: { not: scanId } } });
  if (priorScans === 0) return new Set();
  const [current, previous] = await Promise.all([
    prisma.finding.findMany({
      where: { scanId },
      select: { id: true, category: true, title: true },
    }),
    prisma.finding.findMany({
      where: { scan: { targetId }, scanId: { not: scanId } },
      select: { category: true, title: true },
    }),
  ]);
  const seen = new Set(previous.map(findingSignature));
  const novel = new Set<string>();
  for (const f of current) {
    if (!seen.has(findingSignature(f))) novel.add(f.id);
  }
  return novel;
}
