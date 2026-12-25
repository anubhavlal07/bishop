"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";

import { api } from "@/lib/api";
import { loadCredentials, type StoredCredentials } from "@/lib/credentials";
import type { Health } from "@/lib/types";

const LINKS = [
  { href: "/", label: "Alerts" },
  { href: "/triage", label: "Triage yours" },
  { href: "/coverage", label: "Coverage" },
  { href: "/detectors", label: "Detectors" },
  { href: "/scorecard", label: "Scorecard" },
];

export function Nav() {
  const pathname = usePathname();
  const [health, setHealth] = useState<Health | null>(null);
  const [down, setDown] = useState(false);
  const [credentials, setCredentials] = useState<StoredCredentials | null>(
    null,
  );

  useEffect(() => {
    const read = () => setCredentials(loadCredentials());
    read();
    window.addEventListener("bishop:credentials", read);
    return () => window.removeEventListener("bishop:credentials", read);
  }, []);

  useEffect(() => {
    let cancelled = false;
    const check = async () => {
      try {
        const result = await api.health();
        if (!cancelled) {
          setHealth(result);
          setDown(false);
        }
      } catch {
        if (!cancelled) setDown(true);
      }
    };
    void check();
    const timer = setInterval(check, 15_000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);

  return (
    <header className="border-b" style={{ borderColor: "var(--edge)" }}>
      <div className="mx-auto flex max-w-[1600px] items-center gap-6 px-6">
        <Link href="/" className="flex items-baseline gap-2">
          <span className="text-base font-semibold tracking-tight">Bishop</span>
        </Link>

        <nav className="flex gap-1">
          {LINKS.map((link) => {
            const active = pathname === link.href;
            return (
              <Link
                key={link.href}
                href={link.href}
                className="px-3 py-4 text-sm"
                style={{
                  background: "transparent",
                  color: active ? "var(--text)" : "var(--muted)",
                  boxShadow: active ? "inset 0 -2px 0 var(--text)" : "none",
                  borderRadius: 0,
                }}
              >
                {link.label}
              </Link>
            );
          })}
        </nav>

        <div className="ml-auto text-xs">
          {down ? (
            <span style={{ color: "var(--color-tp)" }}>
              API unreachable — start it with <code>just api</code>
            </span>
          ) : health ? (
            <span className="muted flex items-center gap-2">
              {health.deployment?.environment === "production" ? (
                <span>production</span>
              ) : (
                <span title="Laptop defaults: auth optional, CORS open, SQLite.">
                  development
                </span>
              )}
              <span>·</span>
              <button
                onClick={() =>
                  window.dispatchEvent(new Event("bishop:open-model-setup"))
                }
                className="underline decoration-dotted underline-offset-2"
                title="Change the model, or clear your key"
              >
                {credentials && credentials.provider !== "mock" ? (
                  <span>{credentials.modelId || credentials.provider}</span>
                ) : health.offline ? (
                  <span title="Detectors, ATT&CK validation, injection scanning and the audit chain are the same code either way. The deterministic model replaces judgement, not detection.">
                    deterministic model
                  </span>
                ) : (
                  <span>{health.model}</span>
                )}
              </button>
              {health.deployment && !health.deployment.auth_required && (
                <>
                  <span>·</span>
                  <span title="No API keys configured.">unauthenticated</span>
                </>
              )}
              <span>·</span>
              <span>v{health.version}</span>
            </span>
          ) : (
            <span className="muted">checking…</span>
          )}
        </div>
      </div>
    </header>
  );
}
