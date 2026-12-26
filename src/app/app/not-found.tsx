import Link from "next/link";
import { ShieldQuestion } from "lucide-react";

export default function NotFound() {
  return (
    <div className="mx-auto max-w-md py-24 text-center">
      <ShieldQuestion size={44} className="mx-auto text-[var(--muted)]" />
      <h1 className="mt-4 text-2xl font-semibold tracking-tight">Page not found</h1>
      <p className="mt-2 text-sm text-[var(--muted)]">
        The page or scan you are looking for does not exist or may have been deleted.
      </p>
      <Link href="/app" className="btn-primary mt-5 inline-flex">
        Back to dashboard
      </Link>
    </div>
  );
}
