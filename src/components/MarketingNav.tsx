"use client";

import Link from "next/link";
import { useState } from "react";
import { Menu, X, Star } from "lucide-react";
import { ParasiiteLogo } from "@/components/ParasiiteLogo";

const LINKS = [
  { href: "/#capabilities", label: "Capabilities" },
  { href: "/docs/exploits", label: "Exploits" },
  { href: "/#how-it-works", label: "How it works" },
  { href: "/docs", label: "Docs" },
  { href: "/blog", label: "Blog" },
  { href: "/#faq", label: "FAQ" },
];

const GITHUB = "https://github.com/sk1tzwzd/parasiite";

export function MarketingNav() {
  const [open, setOpen] = useState(false);

  return (
    <header className="sticky top-0 z-40 border-b bg-[var(--surface)]/90 backdrop-blur">
      <div className="mx-auto flex max-w-6xl items-center justify-between px-5 py-3">
        <Link href="/" className="flex items-center gap-2.5">
          <ParasiiteLogo size={32} />
          <span className="text-base font-semibold text-[var(--foreground)]">PARASIITE</span>
        </Link>

        <nav className="hidden items-center gap-6 md:flex" aria-label="Primary">
          {LINKS.map((l) => (
            <a
              key={l.href}
              href={l.href}
              className="text-sm text-[var(--foreground-2)] transition-colors hover:text-[var(--foreground)]"
            >
              {l.label}
            </a>
          ))}
        </nav>

        <div className="hidden items-center gap-2 md:flex">
          <a href={GITHUB} target="_blank" rel="noopener" className="btn-ghost" aria-label="GitHub">
            <Star size={15} /> GitHub
          </a>
          <Link href="/login" className="btn-primary">
            Sign in
          </Link>
        </div>

        <button
          type="button"
          className="btn-ghost h-9 w-9 !p-0 md:hidden"
          onClick={() => setOpen((v) => !v)}
          aria-label={open ? "Close menu" : "Open menu"}
          aria-expanded={open}
        >
          {open ? <X size={18} /> : <Menu size={18} />}
        </button>
      </div>

      {open && (
        <div className="border-t px-5 py-4 md:hidden">
          <div className="flex flex-col gap-3">
            {LINKS.map((l) => (
              <a
                key={l.href}
                href={l.href}
                onClick={() => setOpen(false)}
                className="text-sm text-[var(--foreground-2)]"
              >
                {l.label}
              </a>
            ))}
            <a href={GITHUB} target="_blank" rel="noopener" className="text-sm text-[var(--foreground-2)]">
              GitHub
            </a>
            <Link href="/login" className="text-sm font-medium text-[var(--accent)]" onClick={() => setOpen(false)}>
              Sign in
            </Link>
          </div>
        </div>
      )}
    </header>
  );
}
