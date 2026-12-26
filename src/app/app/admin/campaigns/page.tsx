import { HuntWorkspace } from "@/components/HuntWorkspace";

export const dynamic = "force-dynamic";

export default async function AdminCampaignsPage({
  searchParams,
}: {
  searchParams: Promise<{ findingId?: string }>;
}) {
  const { findingId } = await searchParams;
  return <HuntWorkspace initialTab="exploits" findingId={findingId ?? ""} />;
}
