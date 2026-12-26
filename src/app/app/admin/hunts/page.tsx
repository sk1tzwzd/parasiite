import { HuntWorkspace } from "@/components/HuntWorkspace";

export const dynamic = "force-dynamic";

export default async function AdminHuntsPage({
  searchParams,
}: {
  searchParams: Promise<{ tab?: string; findingId?: string }>;
}) {
  const { tab, findingId } = await searchParams;
  return <HuntWorkspace initialTab={tab} findingId={findingId ?? ""} />;
}
