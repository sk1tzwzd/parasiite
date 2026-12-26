import Link from "next/link";
import { ShieldQuestion } from "lucide-react";

export default function NotFound() {
  return (
    <div className="mx-auto max-w-md py-24 text-center">
      <ShieldQuestion size={44} className="mx-auto text-[var(--muted)]" />
      <h1 className="mt-4 text-2xl font-semibold tracking-tight">Page not found</h1>
      <p className="mt-2 text-sm text-[var(--muted)]">That page does not exist.</p>
      <div className="mt-5 flex justify-center gap-3">
        <Link href="/" className="btn-primary">
          Home
        </Link>
        <Link href="/login" className="btn-secondary">
          Sign in
        </Link>
      </div>
    </div>
  );
}
