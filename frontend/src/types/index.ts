// Types partagés – PortScope Frontend v2

export type RiskLevel  = "high" | "med" | "low" | "info";
export type PortState  = "open" | "filtered" | "closed" | "open|filtered";
export type ScanProfile = "common" | "web" | "db" | "devops" | "tcp" | "full";
export type ScanTool   =
  | "auto"
  | "nmap_syn"  | "nmap_tcp"  | "nmap_udp" | "nmap_version" | "nmap_os" | "nmap_full"
  | "python_tcp"| "python_syn"| "python_udp"| "python_full";

export interface ProcessInfo {
  pid:      number;
  name:     string;
  cmdline:  string;
  username: string;
}

export interface SslInfo {
  subject?:    Record<string, string>;
  issuer?:     Record<string, string>;
  not_before?: string;
  not_after?:  string;
  version?:    number;
  cipher?:     string;
}

export interface HttpInfo {
  status?:           number;
  server?:           string;
  x_powered_by?:     string;
  content_type?:     string;
  security_headers?: Record<string, string>;
}

export interface PortResult {
  port:      number;
  proto:     string;
  service:   string;
  state:     PortState;
  risk:      RiskLevel;
  desc:      string;
  cve:       string | null;
  banner:    string | null;
  processes: ProcessInfo[];
  ssl_info?:  SslInfo  | null;
  http_info?: HttpInfo | null;
}

export interface ScanReport {
  scan_id:         string;
  source_ip:       string;
  scan_tool:       string;
  target:          string;
  resolved_ip:     string;
  profile:         string;
  started_at:      string;
  finished_at:     string;
  duration_ms:     number;
  total_scanned:   number;
  open_count:      number;
  filtered_count:  number;
  closed_count:    number;
  high_risk_count: number;
  results:         PortResult[];
}

export interface ScanRequest {
  target:      string;
  profile:     ScanProfile;
  ports?:      number[];
  port_range?: string;       // e.g. "1-1024", "80,443", "1-100,8080"
  timeout?:    number;
  scan_tool:   ScanTool;
}

export interface ScanHistoryItem {
  id:              number;
  scan_id:         string;
  source_ip:       string;
  target:          string;
  resolved_ip:     string;
  profile:         string;
  scan_tool:       string;
  started_at:      string;
  finished_at:     string;
  duration_ms:     number;
  total_scanned:   number;
  open_count:      number;
  filtered_count:  number;
  closed_count:    number;
  high_risk_count: number;
}

export interface SystemInfo {
  hostname:       string;
  os:             string;
  uptime_seconds: number;
  cpu_count:      number;
  memory_mb:      number;
  interfaces:     Record<string, { family: string; address: string }[]>;
}

export interface ListeningConnection {
  port:     number;
  protocol: "TCP" | "UDP";
  address:  string;
  status:   string;
  pid:      number | null;
  name:     string | null;
  cmdline:  string | null;
  username: string | null;
}

export type FilterType = "all" | "open" | "filtered" | "high";
export type ViewTab    = "scan" | "history";
