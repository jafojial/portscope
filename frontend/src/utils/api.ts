import type {
  ScanReport, ScanRequest, SystemInfo, ListeningConnection, ScanHistoryItem,
} from "../types";

const BASE = import.meta.env.VITE_API_URL ?? "http://localhost:8000";

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body?.detail ?? `Erreur ${res.status}`);
  }
  return res.json();
}

export const api = {
  /** Lance un scan sur la cible */
  scan(req: ScanRequest): Promise<ScanReport> {
    return request<ScanReport>("/api/scan", {
      method: "POST",
      body: JSON.stringify(req),
    });
  },

  /** Scan rapide de la machine locale */
  scanLocal(profile = "common"): Promise<ScanReport> {
    return request<ScanReport>(`/api/scan/local?profile=${profile}`);
  },

  /** Liste des moteurs de scan disponibles */
  tools(): Promise<Record<string, string>> {
    return request<Record<string, string>>("/api/tools");
  },

  /** Historique paginé */
  history(limit = 50, offset = 0): Promise<{
    total: number; limit: number; offset: number; scans: ScanHistoryItem[];
  }> {
    return request(`/api/history?limit=${limit}&offset=${offset}`);
  },

  /** Rapport complet d'un scan de l'historique */
  getHistoryScan(scanId: string): Promise<ScanReport> {
    return request<ScanReport>(`/api/history/${encodeURIComponent(scanId)}`);
  },

  /** Supprime un scan de l'historique */
  async deleteHistoryScan(scanId: string): Promise<void> {
    const res = await fetch(`${BASE}/api/history/${encodeURIComponent(scanId)}`, {
      method: "DELETE",
    });
    if (!res.ok && res.status !== 204) {
      throw new Error(`Erreur ${res.status}`);
    }
  },

  /** Traceroute vers une cible */
  traceroute(target: string, maxHops = 20): Promise<{
    target: string; hops: { hop: string; ip: string; rtt_ms: string | null }[]; total: number;
  }> {
    return request(`/api/traceroute?target=${encodeURIComponent(target)}&max_hops=${maxHops}`);
  },

  /** Processus actifs en écoute */
  processes(): Promise<{ count: number; connections: ListeningConnection[] }> {
    return request("/api/processes");
  },

  /** Informations système */
  system(): Promise<SystemInfo> {
    return request<SystemInfo>("/api/system");
  },

  /** URL CSV */
  csvUrl(target: string, profile: string): string {
    return `${BASE}/api/report/csv?target=${encodeURIComponent(target)}&profile=${profile}`;
  },
};
