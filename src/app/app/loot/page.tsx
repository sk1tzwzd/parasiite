import { LootWorkspace } from "@/components/LootWorkspace";

export const dynamic = "force-dynamic";

export default async function LootPage({
  searchParams,
}: {
  searchParams: Promise<{ tab?: string }>;
}) {
  const { tab } = await searchParams;
  return <LootWorkspace initialTab={tab} />;
}
