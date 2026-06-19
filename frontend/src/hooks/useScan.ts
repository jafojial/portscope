import { useState, useCallback } from "react";
import { api } from "../utils/api";
import type { ScanReport, ScanRequest, ScanTool } from "../types";

// Default scan_tool so older call-sites that omit it still work
const DEFAULT_TOOL: ScanTool = "auto";

interface UseScanState {
  report: ScanReport | null;
  loading: boolean;
  error: string | null;
  progress: number; // 0-100 fake progress
}

interface UseScanReturn extends UseScanState {
  scan: (req: ScanRequest) => Promise<void>;
  reset: () => void;
}

export function useScan(): UseScanReturn {
  const [state, setState] = useState<UseScanState>({
    report: null,
    loading: false,
    error: null,
    progress: 0,
  });

  const scan = useCallback(async (req: Omit<ScanRequest, "scan_tool"> & { scan_tool?: ScanTool }) => {
    const fullReq: ScanRequest = { ...req, scan_tool: req.scan_tool ?? DEFAULT_TOOL };
    setState({ report: null, loading: true, error: null, progress: 0 });

    // Fausse progression pendant le scan réseau
    let p = 0;
    const iv = setInterval(() => {
      p = Math.min(p + Math.random() * 10 + 2, 92);
      setState((s) => ({ ...s, progress: Math.round(p) }));
    }, 200);

    try {
      const report = await api.scan(fullReq);
      clearInterval(iv);
      setState({ report, loading: false, error: null, progress: 100 });
    } catch (err) {
      clearInterval(iv);
      setState({
        report: null,
        loading: false,
        error: err instanceof Error ? err.message : "Erreur inconnue",
        progress: 0,
      });
    }
  }, []);

  const reset = useCallback(() => {
    setState({ report: null, loading: false, error: null, progress: 0 });
  }, []);

  return { ...state, scan, reset };
}
