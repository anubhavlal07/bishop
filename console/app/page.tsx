"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

import { api } from "@/lib/api";
import type { AlertSummary } from "@/lib/types";
import { ApiDown, Panel, VerdictPill } from "@/components/primitives";

export default function AlertsPage() {
  const router = useRouter();
  const [alerts, setAlerts] = useState<AlertSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      try {
        setAlerts((await api.alerts()).alerts);
      } catch (cause) {
        setError(cause instanceof Error ? cause.message : String(cause));
      }
    })();
  }, []);

  const start = async (alertId: string) => {
    setStarting(alertId);
    try {
      const { run_id } = await api.startRun(alertId);
      router.push(`/runs?id=${run_id}`);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
      setStarting(null);
    }
  };

  if (error) return <ApiDown message={error} />;

  return (
    <div className="space-y-4">
      <Panel
        title="Alert queue"
        subtitle={alerts ? `${alerts.length} labelled alerts` : "loading…"}
      >
        <p className="muted mb-5 max-w-3xl text-xs leading-relaxed">
          Synthetic, hand-labelled alerts with known ground truth. The
          thresholds were tuned on this set, so it flatters; the held-out set in{" "}
          <code>fixtures/holdout/</code> is the honest number. The expected
          verdict is shown for reading the demo; Bishop never sees it.
        </p>

        {!alerts ? (
          <p className="muted text-xs">Loading the corpus…</p>
        ) : (
          <>
            <div className="grid grid-cols-[auto_16rem_1fr_9rem_11rem_4.5rem] gap-4 px-1 pb-2 text-[11px] uppercase tracking-wider muted max-md:hidden">
              <span className="w-14">Severity</span>
              <span>Alert</span>
              <span>Rule</span>
              <span>Asset</span>
              <span>Expected</span>
              <span />
            </div>
            <ul className="divide-y" style={{ borderColor: "var(--edge)" }}>
              {alerts.map((alert) => (
                <li key={alert.alert_id}>
                  <button
                    type="button"
                    disabled={starting !== null}
                    onClick={() => void start(alert.alert_id)}
                    className="grid w-full grid-cols-[auto_16rem_1fr_9rem_11rem_4.5rem] items-center gap-4 px-1 py-2.5 text-left hover:bg-[var(--edge)] disabled:opacity-40 max-md:grid-cols-[auto_1fr_auto]"
                  >
                    <span className="muted w-14 text-[11px] capitalize">
                      {alert.severity}
                    </span>
                    <span className="mono muted truncate text-xs max-md:hidden">
                      {alert.alert_id}
                    </span>
                    <span className="truncate text-sm">{alert.rule_name}</span>
                    <span className="muted truncate text-xs max-md:hidden">
                      {alert.host ?? alert.user ?? alert.source}
                    </span>
                    <VerdictPill label={alert.expected_verdict} />
                    <span className="muted text-right text-[11px] max-md:hidden">
                      {starting === alert.alert_id ? "starting…" : "triage →"}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </>
        )}
      </Panel>
    </div>
  );
}
