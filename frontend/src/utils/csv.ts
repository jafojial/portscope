import type { ScanReport } from "../types";

/** Génère et télécharge un CSV depuis le rapport courant (côté client). */
export function downloadCSV(report: ScanReport): void {
  const rows: string[] = [
    "ScanID,SourceIP,Port,Protocole,Service,État,Risque,CVE,Processus,Description,Bannière,SSL,Serveur HTTP",
  ];

  for (const r of report.results) {
    const procs      = r.processes.map((p) => p.name).join(" | ");
    const banner     = (r.banner ?? "").replaceAll('"', "'");
    const stateLabel = ({ open: "Ouvert", filtered: "Filtré", closed: "Fermé", "open|filtered": "Ouvert/Filtré" } as Record<string, string>)[r.state] ?? r.state;
    const riskLabel  = ({ high: "Élevé", med: "Moyen", low: "Faible", info: "Informatif" } as Record<string, string>)[r.risk]  ?? r.risk;
    const ssl        = r.ssl_info?.cipher  ?? "";
    const httpSrv    = r.http_info?.server ?? "";
    rows.push(
      `${report.scan_id},${report.source_ip},` +
      `${r.port},${r.proto},${r.service},${stateLabel},${riskLabel},` +
      `"${r.cve ?? ""}","${procs}","${r.desc}","${banner}","${ssl}","${httpSrv}"`
    );
  }

  const blob = new Blob([rows.join("\n")], { type: "text/csv;charset=utf-8;" });
  const url  = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `portscope-${report.target}-${new Date().toISOString().slice(0, 10)}.csv`;
  link.click();
  URL.revokeObjectURL(url);
}
