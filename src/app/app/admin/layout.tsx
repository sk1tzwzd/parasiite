import { requireHiddenAdmin } from "@/lib/auth/guards";

export default async function AdminUsersLayout({ children }: { children: React.ReactNode }) {
  // 404 for non-admins so the admin surface stays undiscoverable.
  await requireHiddenAdmin();
  return children;
}
