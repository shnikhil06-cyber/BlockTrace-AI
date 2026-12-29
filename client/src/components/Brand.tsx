import { Moon, ShieldAlert, Sun } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useLocation } from "wouter";

export function Wordmark({ breadcrumb }: { breadcrumb?: string }) {
  return (
    <div className="flex items-center gap-2.5">
      <Link href="/" className="group flex items-center gap-2.5 no-underline">
        <span className="flex h-8 w-8 items-center justify-center rounded-md bg-[hsl(var(--ink))] text-[hsl(var(--surface))] shadow-xs transition-transform group-hover:scale-105">
          <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="2.1">
            <path d="M5 7h5l2 5-2 5H5" />
            <circle cx="17" cy="7" r="2.2" fill="hsl(var(--accent))" stroke="none" />
            <circle cx="17" cy="17" r="2.2" fill="currentColor" stroke="none" />
            <path d="M12 12h3.5" />
          </svg>
        </span>
        <span className="font-display text-base font-bold tracking-tight text-[hsl(var(--ink))]">
          BlockTrace <span className="text-[hsl(var(--accent))]">AI</span>
        </span>
      </Link>
      {breadcrumb ? (
        <span className="hidden items-center gap-2 text-sm text-[hsl(var(--ink-muted))] sm:flex">
          <span>/</span>
          <span className="max-w-[260px] truncate font-medium text-[hsl(var(--ink))]">{breadcrumb}</span>
        </span>
      ) : null}
    </div>
  );
}

export function TopNav({ breadcrumb }: { breadcrumb?: string }) {
  const [location] = useLocation();
  const [dark, setDark] = useState(() => {
    if (typeof window === "undefined") return false;
    return localStorage.getItem("bt-theme") === "dark";
  });

  useEffect(() => {
    const root = document.documentElement;
    if (dark) {
      root.classList.add("dark");
      localStorage.setItem("bt-theme", "dark");
    } else {
      root.classList.remove("dark");
      localStorage.setItem("bt-theme", "light");
    }
  }, [dark]);

  const navLink = (href: string, label: string) => {
    const active = location === href || (href === "/cases" && location.startsWith("/cases"));
    return (
      <Link
        href={href}
        className={`rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
          active
            ? "bg-[hsl(var(--surface-muted))] text-[hsl(var(--ink))]"
            : "text-[hsl(var(--ink-muted))] hover:bg-[hsl(var(--surface-muted))] hover:text-[hsl(var(--ink))]"
        }`}
      >
        {label}
      </Link>
    );
  };

  return (
    <header className="sticky top-0 z-30 border-b border-[hsl(var(--border))] bg-[hsl(var(--bg)/0.92)] backdrop-blur-md">
      <div className="mx-auto flex h-14 max-w-[1380px] items-center justify-between gap-4 px-4 md:px-8">
        <Wordmark breadcrumb={breadcrumb} />
        <nav className="flex items-center gap-1.5 sm:gap-2">
          {navLink("/cases", "Cases")}
          {navLink("/demo", "Demo")}
          <button
            type="button"
            onClick={() => setDark((d) => !d)}
            title={dark ? "Switch to Editorial Light mode" : "Switch to Cyber Dark mode"}
            className="flex h-8 w-8 items-center justify-center rounded-md border border-[hsl(var(--border))] bg-[hsl(var(--surface))] text-[hsl(var(--ink-muted))] transition-colors hover:text-[hsl(var(--ink))]"
          >
            {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
          <span className="hidden items-center gap-1.5 rounded-full border border-[hsl(var(--border))] bg-[hsl(var(--surface))] px-2.5 py-1 text-xs font-medium text-[hsl(var(--ink-muted))] md:inline-flex">
            <ShieldAlert className="h-3.5 w-3.5 text-[hsl(var(--accent))]" />
            Local Analyst Node
          </span>
        </nav>
      </div>
    </header>
  );
}
