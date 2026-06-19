import type { PortResult, FilterType } from "../types";
import { StateBadge, RiskBadge } from "./Badges";

interface PortTableProps {
  results: PortResult[];
  filter: FilterType;
  selectedPort: number | null;
  onSelect: (port: number) => void;
}

function applyFilter(results: PortResult[], filter: FilterType): PortResult[] {
  switch (filter) {
    case "open":     return results.filter((r) => r.state === "open");
    case "filtered": return results.filter((r) => r.state === "filtered");
    case "high":     return results.filter((r) => r.state === "open" && r.risk === "high");
    default:         return results;
  }
}

export function PortTable({ results, filter, selectedPort, onSelect }: PortTableProps) {
  const rows = applyFilter(results, filter);

  if (rows.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center py-16 text-gray-400">
        <svg className="w-10 h-10 mb-3 opacity-40" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M3 4a1 1 0 011-1h16a1 1 0 010 2H4a1 1 0 01-1-1zm0 8a1 1 0 011-1h10a1 1 0 010 2H4a1 1 0 01-1-1zm0 8a1 1 0 011-1h6a1 1 0 010 2H4a1 1 0 01-1-1z" />
        </svg>
        <p className="text-sm font-sans">Aucun résultat pour ce filtre</p>
      </div>
    );
  }

  return (
    <div className="overflow-auto">
      <table className="w-full text-[12px] font-mono border-collapse">
        <thead>
          <tr className="border-b border-gray-100 dark:border-gray-700">
            {["Port", "Proto", "Service", "État", "Risque", "Processus"].map((h) => (
              <th
                key={h}
                className="text-left px-3.5 py-2 text-[10px] uppercase tracking-wide text-gray-400 dark:text-gray-500 font-sans font-medium"
              >
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const selected = r.port === selectedPort;
            return (
              <tr
                key={r.port}
                onClick={() => onSelect(r.port)}
                className={`border-b border-gray-50 dark:border-gray-800 cursor-pointer transition-colors ${
                  selected
                    ? "bg-sky-50 dark:bg-sky-900/20"
                    : "hover:bg-gray-50 dark:hover:bg-gray-800/50"
                }`}
              >
                <td className="px-3.5 py-2 font-semibold text-gray-900 dark:text-gray-100">
                  {r.port}
                </td>
                <td className="px-3.5 py-2 text-gray-500 dark:text-gray-400">{r.proto}</td>
                <td className="px-3.5 py-2 text-gray-800 dark:text-gray-200">{r.service}</td>
                <td className="px-3.5 py-2"><StateBadge state={r.state} /></td>
                <td className="px-3.5 py-2"><RiskBadge risk={r.risk} /></td>
                <td className="px-3.5 py-2 text-gray-400 dark:text-gray-500 max-w-[130px] truncate">
                  {r.processes.length > 0 ? r.processes[0].name : "—"}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
