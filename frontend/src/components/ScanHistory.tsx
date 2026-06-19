import { useState, useEffect, useCallback } from "react";
import { api } from "../utils/api";
import type { ScanHistoryItem, ScanReport } from "../types";
import { RiskBadge, StateBadge } from "./Badges";

interface ScanHistoryProps {
  /** Called when the user wants to re-view a full report from history. */
  onLoadReport: (report: ScanReport) => void;
}

const TOOL_LABELS: Record<string, string> = {
  auto:         "Auto",
  nmap_syn:     "Nmap SYN",
  nmap_tcp:     "Nmap TCP",
  nmap_udp:     "Nmap UDP",
  nmap_version: "Nmap +Ver",
  nmap_os:      "Nmap +OS",
  nmap_full:    "Nmap Full",
  python_tcp:   "Py TCP",
  python_syn:   "Py SYN",
  python_udp:   "Py UDP",
  python_full:  "Py Full",
};

function ToolPill({ tool }: { tool: string }) {
  const label = TOOL_LABELS[tool] ?? tool;
  const py    = tool.startsWith("python_");
  return (
    <span className={`inline-flex items-center text-[10px] font-medium px-2 py-0.5 rounded-full font-sans ${
      py ? "bg-violet-50 text-violet-700 dark:bg-violet-900/40 dark:text-violet-300"
         : "bg-sky-50 text-sky-700 dark:bg-sky-900/40 dark:text-sky-300"
    }`}>
      {label}
    </span>
  );
}

export function ScanHistory({ onLoadReport }: ScanHistoryProps) {
  const [items,   setItems]   = useState<ScanHistoryItem[]>([]);
  const [total,   setTotal]   = useState(0);
  const [offset,  setOffset]  = useState(0);
  const [loading, setLoading] = useState(false);
  const [error,   setError]   = useState<string | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);
  const [loadingId, setLoadingId] = useState<string | null>(null);

  const LIMIT = 20;

  const load = useCallback(async (off: number) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.history(LIMIT, off);
      setItems(res.scans);
      setTotal(res.total);
      setOffset(off);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Erreur de chargement");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(0); }, [load]);

  async function handleDelete(scanId: string) {
    setDeleting(scanId);
    try {
      await api.deleteHistoryScan(scanId);
      await load(offset);
    } catch {
      /* ignore */
    } finally {
      setDeleting(null);
    }
  }

  async function handleLoad(scanId: string) {
    setLoadingId(scanId);
    try {
      const report = await api.getHistoryScan(scanId);
      onLoadReport(report);
    } catch {
      /* ignore */
    } finally {
      setLoadingId(null);
    }
  }

  const pages    = Math.ceil(total / LIMIT);
  const currPage = Math.floor(offset / LIMIT) + 1;

  if (loading && items.length === 0) {
    return (
      <div className="flex items-center justify-center py-20 text-gray-400 text-sm font-sans">
        <svg className="w-4 h-4 animate-spin mr-2" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
            d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
        </svg>
        Chargement de l'historique…
      </div>
    );
  }

  if (error) {
    return (
      <div className="px-4 py-3 m-4 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg text-[13px] text-red-700 dark:text-red-400 font-sans">
        {error}
        <button onClick={() => load(0)} className="ml-3 underline">Réessayer</button>
      </div>
    );
  }

  if (items.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center py-20 text-gray-400">
        <svg className="w-12 h-12 mb-4 opacity-30" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1}
            d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
        </svg>
        <p className="text-sm font-sans">Aucun scan enregistré</p>
        <p className="text-xs text-gray-300 dark:text-gray-600 mt-1 font-sans">
          Lancez un scan pour commencer à construire l'historique
        </p>
      </div>
    );
  }

  return (
    <div>
      {/* Header row */}
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-gray-100 dark:border-gray-800">
        <span className="text-[11px] uppercase tracking-wider text-gray-400 font-sans font-medium">
          {total} scan{total !== 1 ? "s" : ""} enregistrés
        </span>
        <button
          onClick={() => load(offset)}
          disabled={loading}
          className="text-[11px] text-gray-400 hover:text-gray-600 dark:hover:text-gray-200 font-sans flex items-center gap-1"
        >
          <svg className={`w-3 h-3 ${loading ? "animate-spin" : ""}`} fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
              d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9" />
          </svg>
          Actualiser
        </button>
      </div>

      {/* Table */}
      <div className="overflow-auto">
        <table className="w-full text-[12px] font-mono border-collapse">
          <thead>
            <tr className="border-b border-gray-100 dark:border-gray-700">
              {["Date", "Cible", "IP Source", "Profil", "Moteur", "Ouverts", "Risques", "Durée", ""].map((h) => (
                <th key={h} className="text-left px-3.5 py-2 text-[10px] uppercase tracking-wide text-gray-400 dark:text-gray-500 font-sans font-medium whitespace-nowrap">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <tr
                key={item.scan_id}
                className="border-b border-gray-50 dark:border-gray-800 hover:bg-gray-50 dark:hover:bg-gray-800/50 transition-colors"
              >
                <td className="px-3.5 py-2 text-gray-500 dark:text-gray-400 whitespace-nowrap">
                  {new Date(item.started_at).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" })}
                </td>
                <td className="px-3.5 py-2 font-semibold text-gray-900 dark:text-gray-100">
                  {item.target}
                  {item.target !== item.resolved_ip && (
                    <span className="text-gray-400 font-normal ml-1">({item.resolved_ip})</span>
                  )}
                </td>
                <td className="px-3.5 py-2 text-gray-500 dark:text-gray-400 font-mono text-[11px]">
                  {item.source_ip}
                </td>
                <td className="px-3.5 py-2 text-gray-500 dark:text-gray-400">{item.profile}</td>
                <td className="px-3.5 py-2"><ToolPill tool={item.scan_tool} /></td>
                <td className="px-3.5 py-2">
                  <span className={`font-semibold ${item.open_count > 0 ? "text-cyan-700 dark:text-cyan-400" : "text-gray-400"}`}>
                    {item.open_count}
                  </span>
                  <span className="text-gray-300 dark:text-gray-600"> / {item.total_scanned}</span>
                </td>
                <td className="px-3.5 py-2">
                  {item.high_risk_count > 0
                    ? <span className="text-red-600 dark:text-red-400 font-semibold">{item.high_risk_count}</span>
                    : <span className="text-gray-300 dark:text-gray-600">0</span>
                  }
                </td>
                <td className="px-3.5 py-2 text-gray-400 dark:text-gray-500">
                  {(item.duration_ms / 1000).toFixed(1)}s
                </td>
                <td className="px-3.5 py-2 whitespace-nowrap">
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => handleLoad(item.scan_id)}
                      disabled={loadingId === item.scan_id}
                      title="Voir le rapport"
                      className="text-[11px] text-sky-600 dark:text-sky-400 hover:underline font-sans disabled:opacity-50"
                    >
                      {loadingId === item.scan_id ? "…" : "Voir"}
                    </button>
                    <button
                      onClick={() => handleDelete(item.scan_id)}
                      disabled={deleting === item.scan_id}
                      title="Supprimer"
                      className="text-[11px] text-red-400 dark:text-red-500 hover:text-red-600 font-sans disabled:opacity-50"
                    >
                      {deleting === item.scan_id ? "…" : "✕"}
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {pages > 1 && (
        <div className="flex items-center justify-center gap-2 px-4 py-3 border-t border-gray-100 dark:border-gray-800">
          <button
            onClick={() => load(Math.max(0, offset - LIMIT))}
            disabled={offset === 0 || loading}
            className="text-[12px] px-2.5 py-1 rounded border border-gray-200 dark:border-gray-700 text-gray-500 dark:text-gray-400 disabled:opacity-40 hover:bg-gray-50 dark:hover:bg-gray-800 font-sans"
          >
            ‹ Préc
          </button>
          <span className="text-[11px] text-gray-400 font-sans">{currPage} / {pages}</span>
          <button
            onClick={() => load(offset + LIMIT)}
            disabled={offset + LIMIT >= total || loading}
            className="text-[12px] px-2.5 py-1 rounded border border-gray-200 dark:border-gray-700 text-gray-500 dark:text-gray-400 disabled:opacity-40 hover:bg-gray-50 dark:hover:bg-gray-800 font-sans"
          >
            Suiv ›
          </button>
        </div>
      )}
    </div>
  );
}
