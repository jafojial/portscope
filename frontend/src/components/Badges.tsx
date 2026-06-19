import type { RiskLevel, PortState } from "../types";

// ── State badge ──────────────────────────────────────────────────────────────

const stateConfig: Record<PortState, { label: string; dot: string; badge: string }> = {
  open:           { label: "Ouvert",          dot: "bg-cyan-500",   badge: "bg-cyan-50   text-cyan-800  dark:bg-cyan-900/40  dark:text-cyan-300"  },
  filtered:       { label: "Filtré",          dot: "bg-amber-500",  badge: "bg-amber-50  text-amber-800 dark:bg-amber-900/40 dark:text-amber-300" },
  closed:         { label: "Fermé",           dot: "bg-gray-400",   badge: "bg-gray-100  text-gray-500  dark:bg-gray-700    dark:text-gray-400"  },
  "open|filtered":{ label: "Ouvert/Filtré",   dot: "bg-teal-500",   badge: "bg-teal-50   text-teal-800  dark:bg-teal-900/40  dark:text-teal-300"  },
};

export function StateBadge({ state }: { state: PortState }) {
  const cfg = stateConfig[state];
  return (
    <span className={`inline-flex items-center gap-1.5 text-[10px] font-medium px-2 py-0.5 rounded-full font-sans ${cfg.badge}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${cfg.dot}`} />
      {cfg.label}
    </span>
  );
}

// ── Risk badge ───────────────────────────────────────────────────────────────

const riskConfig: Record<RiskLevel, { label: string; badge: string }> = {
  high: { label: "Élevé",      badge: "bg-red-50    text-red-800    dark:bg-red-900/40    dark:text-red-300" },
  med:  { label: "Moyen",      badge: "bg-amber-50  text-amber-800  dark:bg-amber-900/40  dark:text-amber-300" },
  low:  { label: "Faible",     badge: "bg-emerald-50 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-300" },
  info: { label: "Informatif", badge: "bg-sky-50    text-sky-800    dark:bg-sky-900/40    dark:text-sky-300" },
};

export function RiskBadge({ risk }: { risk: RiskLevel }) {
  const cfg = riskConfig[risk];
  return (
    <span className={`inline-flex items-center text-[10px] font-medium px-2 py-0.5 rounded-full font-sans ${cfg.badge}`}>
      {cfg.label}
    </span>
  );
}
