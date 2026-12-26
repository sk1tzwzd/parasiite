import type { Metadata } from "next";
import { AppShell } from "@/components/AppShell";
import { requireUser } from "@/lib/auth/guards";

export const metadata: Metadata = {
  robots: {
    index: false,
    follow: false,
    nocache: true,
  },
};

export default async function AppLayout({ children }: { children: React.ReactNode }) {
  const user = await requireUser();
  return (
    <AppShell
      user={{
        email: user.email,
        username: user.username,
        name: user.name,
        role: user.role,
        plan: user.plan,
        planExpiresAt: user.planExpiresAt,
        vouchExpired: user.vouchExpired,
      }}
      soloMode={process.env.SOLO_MODE === "1"}
    >
      {children}
    </AppShell>
  );
}
