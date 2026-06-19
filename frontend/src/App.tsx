import { useState, useEffect } from "react";
import { useScan } from "./hooks/useScan";
import { MetricCard } from "./components/MetricCard";
import { PortTable } from "./components/PortTable";
import { PortDetail } from "./components/PortDetail";
import { ScanHistory } from "./components/ScanHistory";
import { downloadCSV } from "./utils/csv";
import { api } from "./utils/api";
import type { FilterType, PortResult, ScanProfile, ScanTool, ScanReport, ViewTab } from "./types";

// ── Static label maps ──────────────────────────────────────────────────────

const PROFILES: { value: ScanProfile; label: string }[] = [
  { value: "common",  label: "Ports courants" },
  { value: "web",     label: "Services web" },
  { value: "db",      label: "Bases de données" },
  { value: "devops",  label: "DevOps / Infra" },
  { value: "tcp",     label: "TCP 1-1024" },
  { value: "full",    label: "Scan complet" },
];

const FILTERS: { value: FilterType; label: string }[] = [
  { value: "all",      label: "Tous" },
  { value: "open",     label: "Ouverts" },
  { value: "filtered", label: "Filtrés" },
  { value: "high",     label: "Risque élevé" },
];

const TOOL_GROUPS: { group: string; tools: { value: ScanTool; label: string }[] }[] = [
  {
    group: "Nmap",
    tools: [
      { value: "auto",         label: "Auto (recommandé)" },
      { value: "nmap_syn",     label: "Nmap SYN (-sS)" },
      { value: "nmap_tcp",     label: "Nmap TCP (-sT)" },
      { value: "nmap_udp",     label: "Nmap UDP (-sU)" },
      { value: "nmap_version", label: "Nmap + version" },
      { value: "nmap_os",      label: "Nmap + OS" },
      { value: "nmap_full",    label: "Nmap complet" },
    ],
  },
  {
    group: "Python",
    tools: [
      { value: "python_tcp",  label: "Python TCP" },
      { value: "python_syn",  label: "Python SYN" },
      { value: "python_udp",  label: "Python UDP" },
      { value: "python_full", label: "Python full" },
    ],
  },
];

// ── Component ──────────────────────────────────────────────────────────────

export default function App() {
  const { report, loading, error, progress, scan } = useScan();

  const [target,    setTarget]    = useState("localhost");
  const [profile,   setProfile]   = useState<ScanProfile>("common");
  const [portRange, setPortRange] = useState("");
  const [tool,      setTool]      = useState<ScanTool>("auto");
  const [filter,   setFilter]   = useState<FilterType>("all");
  const [selected, setSelected] = useState<PortResult | null>(null);
  const [tab,      setTab]      = useState<ViewTab>("scan");
  const [activeReport, setActiveReport] = useState<ScanReport | null>(null);
  const [toolDesc, setToolDesc] = useState<string>("");

  // Fetch tool descriptions once
  useEffect(() => {
    api.tools().then((desc) => {
      if (desc[tool]) setToolDesc(desc[tool]);
    }).catch(() => {});
  }, [tool]);

  const displayReport = activeReport ?? report;

  function handleScan() {
    setSelected(null);
    setFilter("all");
    setActiveReport(null);
    const req = portRange.trim()
      ? { target, profile, scan_tool: tool, port_range: portRange.trim() }
      : { target, profile, scan_tool: tool };
    scan(req);
    setTab("scan");
  }

  const portRangeActive = portRange.trim().length > 0;

  function handleSelectPort(port: number) {
    const r = displayReport?.results.find((r) => r.port === port) ?? null;
    setSelected(r);
  }

  function handleLoadFromHistory(r: ScanReport) {
    setActiveReport(r);
    setSelected(null);
    setFilter("all");
    setTab("scan");
  }

  const hasReport = !!displayReport;

  return (
    <div className="min-h-screen bg-white dark:bg-gray-950 text-gray-900 dark:text-gray-100">
      <div className="max-w-7xl mx-auto px-6 py-6">

        {/* ── Header ─────────────────────────────────────────── */}
        <header className="flex items-center justify-between gap-4 mb-5 pb-4 border-b border-gray-100 dark:border-gray-800">
          <div className="flex items-center gap-4">
            <div className="w-9 h-9 rounded-lg bg-slate-900 dark:bg-slate-700 flex items-center justify-center flex-shrink-0">
              <svg className="w-5 h-5 text-sky-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5}
                  d="M8.111 16.404a5.5 5.5 0 017.778 0M12 20h.01m-7.08-7.071c3.904-3.905 10.236-3.905 14.14 0M1.394 9.393c5.857-5.857 15.355-5.857 21.213 0" />
              </svg>
            </div>
            <div>
              <h1 className="text-[17px] font-medium tracking-tight">PortScope</h1>
              <p className="text-[12px] text-gray-400">
                Analyse des ports · Processus · Risques · Historique
              </p>
            </div>
          </div>

          {/* Tab switcher */}
          <div className="flex gap-1 bg-gray-100 dark:bg-gray-800 rounded-lg p-1">
            {(["scan", "history"] as ViewTab[]).map((t) => (
              <button
                key={t}
                onClick={() => setTab(t)}
                className={`px-4 py-1.5 text-[12px] font-medium rounded-md transition-colors font-sans ${
                  tab === t
                    ? "bg-white dark:bg-gray-700 text-gray-900 dark:text-gray-100 shadow-sm"
                    : "text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-200"
                }`}
              >
                {t === "scan" ? "Scan" : "Historique"}
              </button>
            ))}
          </div>
        </header>

        {/* ── Scan bar (always visible) ─────────────────────── */}
        <div className="flex gap-2 mb-1 flex-wrap">
          {/* Target input */}
          <input
            type="text"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && !loading && handleScan()}
            placeholder="Cible : IP, hostname ou CIDR"
            className="flex-1 min-w-[180px] h-10 px-3 text-[13px] font-mono bg-gray-50 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg focus:outline-none focus:border-gray-400 dark:focus:border-gray-500 text-gray-900 dark:text-gray-100 placeholder-gray-400"
          />

          {/* Profile — dimmed when a custom range is active */}
          <select
            value={profile}
            onChange={(e) => setProfile(e.target.value as ScanProfile)}
            disabled={portRangeActive}
            title={portRangeActive ? "Désactivé : une plage de ports personnalisée est active" : undefined}
            className={`h-10 px-3 text-[13px] bg-gray-50 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg focus:outline-none focus:border-gray-400 cursor-pointer min-w-[150px] transition-opacity ${
              portRangeActive ? "opacity-40 cursor-not-allowed" : ""
            } text-gray-600 dark:text-gray-300`}
          >
            {PROFILES.map((p) => (
              <option key={p.value} value={p.value}>{p.label}</option>
            ))}
          </select>

          {/* Custom port range */}
          <div className="relative h-10 flex items-center">
            <input
              type="text"
              value={portRange}
              onChange={(e) => setPortRange(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && !loading && handleScan()}
              placeholder="Plage : 1-1024, 80, 8000-8100"
              className={`h-10 px-3 pr-7 text-[13px] font-mono bg-gray-50 dark:bg-gray-800 border rounded-lg focus:outline-none text-gray-900 dark:text-gray-100 placeholder-gray-400 min-w-[220px] transition-colors ${
                portRangeActive
                  ? "border-sky-400 dark:border-sky-500 focus:border-sky-500"
                  : "border-gray-200 dark:border-gray-700 focus:border-gray-400"
              }`}
            />
            {portRangeActive && (
              <button
                onClick={() => setPortRange("")}
                title="Effacer la plage"
                className="absolute right-2 text-gray-400 hover:text-gray-600 dark:hover:text-gray-200 text-[14px] leading-none"
              >
                ✕
              </button>
            )}
          </div>

          {/* Scan tool */}
          <select
            value={tool}
            onChange={(e) => setTool(e.target.value as ScanTool)}
            className="h-10 px-3 text-[13px] bg-gray-50 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 rounded-lg text-gray-600 dark:text-gray-300 focus:outline-none focus:border-gray-400 cursor-pointer min-w-[160px]"
            title={toolDesc}
          >
            {TOOL_GROUPS.map((g) => (
              <optgroup key={g.group} label={`── ${g.group}`}>
                {g.tools.map((t) => (
                  <option key={t.value} value={t.value}>{t.label}</option>
                ))}
              </optgroup>
            ))}
          </select>

          {/* Run button */}
          <button
            onClick={handleScan}
            disabled={loading}
            className="h-10 px-5 text-[13px] font-medium bg-slate-900 dark:bg-slate-700 text-white rounded-lg flex items-center gap-2 disabled:opacity-60 disabled:cursor-wait hover:bg-slate-800 dark:hover:bg-slate-600 transition-colors whitespace-nowrap"
          >
            <svg className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} fill="none" viewBox="0 0 24 24" stroke="currentColor">
              {loading
                ? <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
                : <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M8.111 16.404a5.5 5.5 0 017.778 0M12 20h.01m-7.08-7.071c3.904-3.905 10.236-3.905 14.14 0M1.394 9.393c5.857-5.857 15.355-5.857 21.213 0" />
              }
            </svg>
            {loading ? "Scan en cours…" : "Lancer le scan"}
          </button>
        </div>

        {/* Tool description hint */}
        {toolDesc && (
          <p className="text-[11px] text-gray-400 font-sans mb-3 ml-0.5">{toolDesc}</p>
        )}

        {/* ── Progress ─────────────────────────────────────────── */}
        {loading && (
          <div className="w-full h-0.5 bg-gray-100 dark:bg-gray-800 rounded-full overflow-hidden mb-4 mt-3">
            <div
              className="h-full bg-sky-500 transition-all duration-300 rounded-full"
              style={{ width: `${progress}%` }}
            />
          </div>
        )}

        {/* ── Error ────────────────────────────────────────────── */}
        {error && (
          <div className="mb-4 px-4 py-3 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg text-[13px] text-red-700 dark:text-red-400 font-sans">
            <strong>Erreur :</strong> {error}
          </div>
        )}

        {/* ── HISTORY TAB ──────────────────────────────────────── */}
        {tab === "history" && (
          <div className="border border-gray-100 dark:border-gray-800 rounded-xl overflow-hidden mt-2">
            <ScanHistory onLoadReport={handleLoadFromHistory} />
          </div>
        )}

        {/* ── SCAN TAB ─────────────────────────────────────────── */}
        {tab === "scan" && (
          <>
            {/* Banner when viewing a historical report */}
            {activeReport && (
              <div className="mb-3 px-4 py-2.5 bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-700 rounded-lg text-[12px] text-amber-700 dark:text-amber-300 font-sans flex items-center justify-between">
                <span>
                  Rapport historique — {activeReport.target} ·{" "}
                  {new Date(activeReport.started_at).toLocaleString("fr-FR")}
                </span>
                <button
                  onClick={() => { setActiveReport(null); setSelected(null); }}
                  className="text-amber-500 hover:text-amber-700 dark:hover:text-amber-200"
                >
                  ✕ Fermer
                </button>
              </div>
            )}

            {/* Metrics */}
            <div className="grid grid-cols-4 gap-3 mb-4 mt-2">
              <MetricCard
                label="Ports scannés"
                value={hasReport ? displayReport.total_scanned : "—"}
                sub={hasReport ? `${(displayReport.duration_ms / 1000).toFixed(1)}s` : "—"}
              />
              <MetricCard
                label="Ouverts"
                value={hasReport ? displayReport.open_count : "—"}
                sub={hasReport ? `sur ${displayReport.total_scanned} ports` : "—"}
                variant="open"
              />
              <MetricCard
                label="Filtrés"
                value={hasReport ? displayReport.filtered_count : "—"}
                sub="Pare-feu détecté"
                variant="filtered"
              />
              <MetricCard
                label="Risques élevés"
                value={hasReport ? displayReport.high_risk_count : "—"}
                sub={hasReport ? (displayReport.high_risk_count > 0 ? "Attention requise" : "OK") : "—"}
                variant="risk"
              />
            </div>

            {/* Main panel */}
            <div className="grid grid-cols-[1fr_320px] gap-3">

              {/* Port table */}
              <div className="border border-gray-100 dark:border-gray-800 rounded-xl overflow-hidden">
                <div className="flex items-center justify-between px-4 py-2.5 bg-gray-50 dark:bg-gray-800/50 border-b border-gray-100 dark:border-gray-800">
                  <span className="text-[11px] uppercase tracking-wider text-gray-400 font-sans font-medium">
                    Résultats
                  </span>
                  <div className="flex gap-1.5">
                    {FILTERS.map((f) => (
                      <button
                        key={f.value}
                        onClick={() => setFilter(f.value)}
                        className={`text-[11px] px-2.5 py-1 rounded-full border transition-colors font-sans ${
                          filter === f.value
                            ? "bg-slate-900 dark:bg-slate-700 text-white border-transparent"
                            : "border-gray-200 dark:border-gray-700 text-gray-500 dark:text-gray-400 hover:bg-gray-100 dark:hover:bg-gray-700"
                        }`}
                      >
                        {f.label}
                      </button>
                    ))}
                  </div>
                </div>

                {!hasReport && !loading ? (
                  <div className="flex flex-col items-center justify-center py-20 text-gray-400">
                    <svg className="w-12 h-12 mb-4 opacity-30" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1}
                        d="M8.111 16.404a5.5 5.5 0 017.778 0M12 20h.01m-7.08-7.071c3.904-3.905 10.236-3.905 14.14 0M1.394 9.393c5.857-5.857 15.355-5.857 21.213 0" />
                    </svg>
                    <p className="text-sm font-sans">Aucun scan lancé</p>
                    <p className="text-xs text-gray-300 dark:text-gray-600 mt-1 font-sans">
                      Saisissez une cible et cliquez sur « Lancer le scan »
                    </p>
                  </div>
                ) : (
                  <PortTable
                    results={displayReport?.results ?? []}
                    filter={filter}
                    selectedPort={selected?.port ?? null}
                    onSelect={handleSelectPort}
                  />
                )}
              </div>

              {/* Detail panel */}
              <div className="border border-gray-100 dark:border-gray-800 rounded-xl overflow-hidden flex flex-col">
                <div className="px-4 py-2.5 bg-gray-50 dark:bg-gray-800/50 border-b border-gray-100 dark:border-gray-800">
                  <span className="text-[11px] uppercase tracking-wider text-gray-400 font-sans font-medium">
                    Détail du port
                  </span>
                </div>
                <div className="flex-1 overflow-auto">
                  <PortDetail port={selected} />
                </div>
              </div>
            </div>

            {/* Footer bar */}
            {hasReport && (
              <div className="flex items-center justify-between mt-3">
                <div className="text-[11px] text-gray-400 font-sans space-x-3">
                  <span>
                    Cible: <span className="text-gray-600 dark:text-gray-300">{displayReport.resolved_ip}</span>
                  </span>
                  <span>
                    Moteur: <span className="text-gray-600 dark:text-gray-300">{displayReport.scan_tool}</span>
                  </span>
                  <span>
                    Ports: <span className="text-gray-600 dark:text-gray-300">{displayReport.profile}</span>
                  </span>
                  <span>
                    Source IP: <span className="font-mono text-gray-600 dark:text-gray-300">{displayReport.source_ip}</span>
                  </span>
                  <span>{new Date(displayReport.finished_at).toLocaleTimeString("fr-FR")}</span>
                </div>
                <div className="flex gap-2">
                  <button
                    onClick={() => downloadCSV(displayReport)}
                    className="flex items-center gap-1.5 h-8 px-3 text-[12px] font-sans border border-gray-200 dark:border-gray-700 rounded-lg text-gray-600 dark:text-gray-300 hover:bg-gray-50 dark:hover:bg-gray-800 transition-colors"
                  >
                    <svg className="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                        d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
                    </svg>
                    Export CSV
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
