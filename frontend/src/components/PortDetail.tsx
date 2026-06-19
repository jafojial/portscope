import type { PortResult } from "../types";
import { StateBadge, RiskBadge } from "./Badges";

interface PortDetailProps {
  port: PortResult | null;
}

export function PortDetail({ port: r }: PortDetailProps) {
  if (!r) {
    return (
      <div className="flex flex-col items-center justify-center h-full py-12 text-gray-400 text-center px-6">
        <svg className="w-9 h-9 mb-3 opacity-30" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5}
            d="M15 15l-6-6m0 0l6-6m-6 6h12" />
        </svg>
        <p className="text-[12px] font-sans leading-relaxed">
          Sélectionnez un port<br />pour voir ses détails
        </p>
      </div>
    );
  }

  return (
    <div className="p-4 overflow-auto h-full font-sans">
      {/* Port number + service */}
      <div className="mb-4">
        <p className="text-3xl font-medium tracking-tight text-gray-900 dark:text-gray-100 mb-0.5">
          {r.port}
        </p>
        <p className="text-sm font-medium text-gray-800 dark:text-gray-200">
          {r.service}{" "}
          <span className="text-gray-400 font-normal text-xs">{r.proto}</span>
        </p>
        <p className="text-xs text-gray-500 dark:text-gray-400 mt-1 leading-relaxed">
          {r.desc}
        </p>
      </div>

      {/* Status & risk */}
      <div className="flex gap-2 mb-4">
        <StateBadge state={r.state} />
        <RiskBadge risk={r.risk} />
      </div>

      {/* Detail rows */}
      <div className="border-t border-gray-100 dark:border-gray-700 mb-4">
        {r.cve && (
          <Row label="CVE notable">
            <span className="text-red-600 dark:text-red-400 text-[11px]">{r.cve}</span>
          </Row>
        )}
        {r.banner && (
          <Row label="Bannière">
            <span className="text-[10px] font-mono text-gray-600 dark:text-gray-300 break-all">
              {r.banner.slice(0, 120)}
            </span>
          </Row>
        )}
      </div>

      {/* Processes */}
      <div className="bg-gray-50 dark:bg-gray-800 rounded-lg p-3">
        <p className="text-[10px] uppercase tracking-wider text-gray-400 dark:text-gray-500 mb-2">
          Processus associés
        </p>
        {r.processes.length === 0 ? (
          <p className="text-[12px] text-gray-400">Aucun processus détecté</p>
        ) : (
          r.processes.map((p) => (
            <div
              key={p.pid}
              className="flex items-center gap-2.5 py-1.5 border-b border-gray-100 dark:border-gray-700 last:border-0"
            >
              <div className="w-6 h-6 rounded bg-slate-800 dark:bg-slate-700 flex items-center justify-center flex-shrink-0">
                <svg className="w-3 h-3 text-sky-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                    d="M8 9l3 3-3 3m5 0h3" />
                </svg>
              </div>
              <div className="flex-1 min-w-0">
                <p className="text-[12px] font-medium text-gray-800 dark:text-gray-200 font-mono truncate">
                  {p.name}
                </p>
                {p.cmdline && (
                  <p className="text-[10px] text-gray-400 font-mono truncate">{p.cmdline}</p>
                )}
              </div>
              <div className="text-right flex-shrink-0">
                <p className="text-[10px] text-gray-400">PID {p.pid}</p>
                {p.username && (
                  <p className="text-[10px] text-gray-400">{p.username}</p>
                )}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex justify-between items-start gap-3 py-2 border-b border-gray-100 dark:border-gray-700">
      <span className="text-[11px] text-gray-400 flex-shrink-0">{label}</span>
      <span className="text-right">{children}</span>
    </div>
  );
}
