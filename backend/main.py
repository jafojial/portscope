"""
PortScope – Backend FastAPI  v2
Analyse des ports réseau avec :
  • Persistance SQLite (historique des scans + IP source)
  • Moteurs : nmap SYN/TCP/UDP/version/OS, Python TCP connect, Python SYN, Python UDP, Python full
  • Enrichissement : bannières, SSL/TLS, empreinte HTTP, processus locaux
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import socket
import ssl as ssl_module
import struct
import subprocess
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any, Optional

import aiosqlite
import nmap
import psutil
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel


# ─────────────────────────────────────────────────────────────────────────────
# Database
# ─────────────────────────────────────────────────────────────────────────────

DB_PATH = os.environ.get("DB_PATH", "/app/data/portscope.db")

_CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       TEXT    UNIQUE NOT NULL,
    source_ip     TEXT    NOT NULL,
    target        TEXT    NOT NULL,
    resolved_ip   TEXT    NOT NULL,
    profile       TEXT    NOT NULL,
    scan_tool     TEXT    NOT NULL,
    started_at    TEXT    NOT NULL,
    finished_at   TEXT    NOT NULL,
    duration_ms   INTEGER NOT NULL,
    total_scanned INTEGER NOT NULL,
    open_count    INTEGER NOT NULL,
    filtered_count INTEGER NOT NULL,
    closed_count  INTEGER NOT NULL,
    high_risk_count INTEGER NOT NULL,
    results_json  TEXT    NOT NULL
);
"""


async def init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(_CREATE_TABLE)
        await db.commit()


async def db_save_scan(report: "ScanReport") -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """INSERT OR REPLACE INTO scans
               (scan_id, source_ip, target, resolved_ip, profile, scan_tool,
                started_at, finished_at, duration_ms,
                total_scanned, open_count, filtered_count, closed_count, high_risk_count,
                results_json)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                report.scan_id, report.source_ip,
                report.target, report.resolved_ip, report.profile, report.scan_tool,
                report.started_at, report.finished_at, report.duration_ms,
                report.total_scanned, report.open_count, report.filtered_count,
                report.closed_count, report.high_risk_count,
                json.dumps([r.model_dump() for r in report.results]),
            ),
        )
        await db.commit()


async def db_list_scans(limit: int = 50, offset: int = 0) -> list[dict]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            """SELECT id, scan_id, source_ip, target, resolved_ip, profile, scan_tool,
                      started_at, finished_at, duration_ms,
                      total_scanned, open_count, filtered_count, closed_count, high_risk_count
               FROM scans ORDER BY id DESC LIMIT ? OFFSET ?""",
            (limit, offset),
        ) as cur:
            rows = await cur.fetchall()
    return [dict(r) for r in rows]


async def db_get_scan(scan_id: str) -> Optional[dict]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
        ) as cur:
            row = await cur.fetchone()
    return dict(row) if row else None


async def db_delete_scan(scan_id: str) -> bool:
    async with aiosqlite.connect(DB_PATH) as db:
        cur = await db.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
        await db.commit()
        return cur.rowcount > 0


async def db_count() -> int:
    async with aiosqlite.connect(DB_PATH) as db:
        async with db.execute("SELECT COUNT(*) FROM scans") as cur:
            row = await cur.fetchone()
    return row[0] if row else 0


# ─────────────────────────────────────────────────────────────────────────────
# App lifecycle
# ─────────────────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="PortScope API",
    description="Analyse de ports réseau – multi-moteurs avec historique",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─────────────────────────────────────────────────────────────────────────────
# Service / risk database
# ─────────────────────────────────────────────────────────────────────────────

SERVICE_DB: dict[int, dict] = {
    21:    {"service": "FTP",           "risk": "high", "cve": "CVE-2011-2523",             "desc": "File Transfer Protocol – transfert non chiffré"},
    22:    {"service": "SSH",           "risk": "info", "cve": None,                         "desc": "Secure Shell – accès distant chiffré"},
    23:    {"service": "Telnet",        "risk": "high", "cve": "CVE-2001-0554",              "desc": "Accès distant non chiffré – obsolète"},
    25:    {"service": "SMTP",          "risk": "med",  "cve": None,                         "desc": "Simple Mail Transfer Protocol"},
    53:    {"service": "DNS",           "risk": "info", "cve": None,                         "desc": "Domain Name System"},
    80:    {"service": "HTTP",          "risk": "low",  "cve": None,                         "desc": "HTTP non chiffré"},
    110:   {"service": "POP3",          "risk": "med",  "cve": None,                         "desc": "Post Office Protocol v3"},
    135:   {"service": "RPC",           "risk": "high", "cve": "CVE-2003-0352",              "desc": "Microsoft RPC – exposé sur réseau"},
    139:   {"service": "NetBIOS",       "risk": "high", "cve": None,                         "desc": "NetBIOS Session Service"},
    143:   {"service": "IMAP",          "risk": "low",  "cve": None,                         "desc": "Internet Message Access Protocol"},
    389:   {"service": "LDAP",          "risk": "med",  "cve": None,                         "desc": "Lightweight Directory Access Protocol"},
    443:   {"service": "HTTPS",         "risk": "low",  "cve": None,                         "desc": "HTTP chiffré TLS/SSL"},
    445:   {"service": "SMB",           "risk": "high", "cve": "CVE-2017-0144 (EternalBlue)","desc": "Server Message Block – partage Windows"},
    465:   {"service": "SMTPS",         "risk": "low",  "cve": None,                         "desc": "SMTP over TLS"},
    587:   {"service": "SMTP-Sub",      "risk": "low",  "cve": None,                         "desc": "SMTP Submission port"},
    631:   {"service": "IPP",           "risk": "med",  "cve": None,                         "desc": "Internet Printing Protocol"},
    993:   {"service": "IMAPS",         "risk": "low",  "cve": None,                         "desc": "IMAP over TLS"},
    995:   {"service": "POP3S",         "risk": "low",  "cve": None,                         "desc": "POP3 over TLS"},
    1194:  {"service": "OpenVPN",       "risk": "low",  "cve": None,                         "desc": "OpenVPN UDP/TCP"},
    1433:  {"service": "MSSQL",         "risk": "high", "cve": None,                         "desc": "Microsoft SQL Server"},
    1521:  {"service": "Oracle DB",     "risk": "high", "cve": None,                         "desc": "Oracle Database listener"},
    2049:  {"service": "NFS",           "risk": "med",  "cve": None,                         "desc": "Network File System"},
    2181:  {"service": "ZooKeeper",     "risk": "high", "cve": None,                         "desc": "Apache ZooKeeper – souvent sans auth"},
    2375:  {"service": "Docker API",    "risk": "high", "cve": "CVE-2019-5736",              "desc": "Docker remote API – non sécurisé"},
    2376:  {"service": "Docker TLS",    "risk": "med",  "cve": None,                         "desc": "Docker remote API over TLS"},
    3000:  {"service": "Dev Server",    "risk": "med",  "cve": None,                         "desc": "Serveur de développement (Node/React/Grafana)"},
    3306:  {"service": "MySQL",         "risk": "high", "cve": None,                         "desc": "MySQL / MariaDB – BD exposée"},
    3389:  {"service": "RDP",           "risk": "high", "cve": "CVE-2019-0708 (BlueKeep)",   "desc": "Remote Desktop Protocol"},
    4369:  {"service": "EPMD",          "risk": "med",  "cve": None,                         "desc": "Erlang Port Mapper (RabbitMQ)"},
    5000:  {"service": "Dev/Flask",     "risk": "med",  "cve": None,                         "desc": "Serveur Python Flask/Dev"},
    5432:  {"service": "PostgreSQL",    "risk": "med",  "cve": None,                         "desc": "PostgreSQL – à restreindre par IP"},
    5672:  {"service": "AMQP",          "risk": "med",  "cve": None,                         "desc": "RabbitMQ AMQP"},
    5900:  {"service": "VNC",           "risk": "high", "cve": None,                         "desc": "Virtual Network Computing – non chiffré"},
    6379:  {"service": "Redis",         "risk": "high", "cve": "CVE-2022-0543",              "desc": "Redis sans auth par défaut"},
    7474:  {"service": "Neo4j",         "risk": "high", "cve": None,                         "desc": "Neo4j HTTP API"},
    8080:  {"service": "HTTP-Alt",      "risk": "low",  "cve": None,                         "desc": "HTTP alternatif / Tomcat / Proxy"},
    8443:  {"service": "HTTPS-Alt",     "risk": "low",  "cve": None,                         "desc": "HTTPS alternatif – API / admin"},
    8888:  {"service": "Jupyter",       "risk": "high", "cve": None,                         "desc": "Jupyter Notebook – souvent sans auth"},
    9042:  {"service": "Cassandra",     "risk": "high", "cve": None,                         "desc": "Apache Cassandra CQL"},
    9090:  {"service": "Prometheus",    "risk": "med",  "cve": None,                         "desc": "Prometheus metrics – peut exposer des données"},
    9200:  {"service": "Elasticsearch", "risk": "high", "cve": None,                         "desc": "Elasticsearch API – pas d'auth par défaut"},
    9300:  {"service": "ES-Transport",  "risk": "high", "cve": None,                         "desc": "Elasticsearch transport inter-nœuds"},
    11211: {"service": "Memcached",     "risk": "high", "cve": "CVE-2018-1000115",           "desc": "Memcached – souvent sans auth"},
    15672: {"service": "RabbitMQ-Mgmt","risk": "med",  "cve": None,                         "desc": "RabbitMQ Management UI"},
    27017: {"service": "MongoDB",       "risk": "high", "cve": "CVE-2015-7882",              "desc": "MongoDB – souvent exposé sans auth"},
    50000: {"service": "Jenkins",       "risk": "high", "cve": None,                         "desc": "Jenkins CI/CD – vecteur d'attaque fréquent"},
}

SSL_PORTS  = {443, 465, 636, 993, 995, 8443}
HTTP_PORTS = {80, 8080, 8888, 9090, 15672}

PROFILES: dict[str, list[int]] = {
    "common":   [21, 22, 23, 25, 53, 80, 110, 143, 389, 443, 445, 3306, 3389, 5432, 8080],
    "web":      [80, 443, 3000, 5000, 8080, 8443, 8888, 9090],
    "db":       [1433, 1521, 3306, 5432, 6379, 9042, 9200, 11211, 27017],
    "devops":   [2375, 2376, 4369, 5672, 9090, 9300, 15672, 50000],
    "tcp":      list(range(1, 1025)),
    "full":     list(range(1, 65536)),   # all valid TCP ports
}

SCAN_TOOLS: dict[str, str] = {
    "auto":         "Automatique — nmap SYN, repli TCP connect",
    "nmap_syn":     "Nmap SYN scan (-sS) — root requis",
    "nmap_tcp":     "Nmap TCP connect (-sT)",
    "nmap_udp":     "Nmap UDP scan (-sU) — root requis",
    "nmap_version": "Nmap détection de version (-sS -sV)",
    "nmap_os":      "Nmap détection OS (-sS -O) — root requis",
    "nmap_full":    "Nmap complet (-sS -sV -O -A)",
    "python_tcp":   "Python TCP connect async — aucun privilège requis",
    "python_syn":   "Python SYN raw socket — CAP_NET_RAW requis",
    "python_udp":   "Python UDP scan",
    "python_full":  "Python scan complet (TCP + UDP + bannières + HTTP + SSL)",
}


# ─────────────────────────────────────────────────────────────────────────────
# Pydantic models
# ─────────────────────────────────────────────────────────────────────────────

class ScanRequest(BaseModel):
    target:     str                = "localhost"
    profile:    str                = "common"
    ports:      Optional[list[int]] = None
    port_range: Optional[str]      = None   # e.g. "1-1024", "80,443", "1-100,8080"
    timeout:    int                = 3
    scan_tool:  str                = "auto"


class ProcessInfo(BaseModel):
    pid:      int
    name:     str
    cmdline:  str
    username: str


class SslInfo(BaseModel):
    subject:    Optional[dict]  = None
    issuer:     Optional[dict]  = None
    not_before: Optional[str]   = None
    not_after:  Optional[str]   = None
    version:    Optional[int]   = None
    cipher:     Optional[str]   = None


class HttpInfo(BaseModel):
    status:           Optional[int]        = None
    server:           Optional[str]        = None
    x_powered_by:     Optional[str]        = None
    content_type:     Optional[str]        = None
    security_headers: dict[str, str]       = {}


class PortResult(BaseModel):
    port:      int
    proto:     str
    service:   str
    state:     str
    risk:      str
    desc:      str
    cve:       Optional[str]
    banner:    Optional[str]
    processes: list[ProcessInfo]
    ssl_info:  Optional[SslInfo]  = None
    http_info: Optional[HttpInfo] = None


class ScanReport(BaseModel):
    scan_id:        str
    source_ip:      str
    scan_tool:      str
    target:         str
    resolved_ip:    str
    profile:        str
    started_at:     str
    finished_at:    str
    duration_ms:    int
    total_scanned:  int
    open_count:     int
    filtered_count: int
    closed_count:   int
    high_risk_count: int
    results:        list[PortResult]


class ScanHistoryItem(BaseModel):
    id:             int
    scan_id:        str
    source_ip:      str
    target:         str
    resolved_ip:    str
    profile:        str
    scan_tool:      str
    started_at:     str
    finished_at:    str
    duration_ms:    int
    total_scanned:  int
    open_count:     int
    filtered_count: int
    closed_count:   int
    high_risk_count: int


# ─────────────────────────────────────────────────────────────────────────────
# Utilities – enrichment
# ─────────────────────────────────────────────────────────────────────────────

def _get_source_ip(request: Request) -> str:
    """Extract the real client IP, honouring common proxy headers."""
    for header in ("x-forwarded-for", "x-real-ip", "cf-connecting-ip"):
        val = request.headers.get(header)
        if val:
            return val.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def resolve_target(target: str) -> str:
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return target


def parse_port_range(expr: str) -> list[int]:
    """
    Parse a port-range expression into a sorted, de-duplicated list.
    Accepts: "80", "80,443", "1-1024", "1-100,443,8000-8100"
    """
    ports: set[int] = set()
    for part in expr.replace(" ", "").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, _, hi = part.partition("-")
            try:
                ports.update(range(max(1, int(lo)), min(65535, int(hi)) + 1))
            except ValueError:
                pass
        else:
            try:
                p = int(part)
                if 1 <= p <= 65535:
                    ports.add(p)
            except ValueError:
                pass
    return sorted(ports)


# ── Process map ──────────────────────────────────────────────────────────────

def _proc_info_from_pid(pid: int) -> ProcessInfo:
    """Build ProcessInfo from a PID, using psutil if possible."""
    try:
        p = psutil.Process(pid)
        return ProcessInfo(
            pid=pid,
            name=p.name(),
            cmdline=" ".join(p.cmdline()[:6]),
            username=p.username(),
        )
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    # Fallback: read directly from /proc
    try:
        name = open(f"/proc/{pid}/comm").read().strip()
        raw  = open(f"/proc/{pid}/cmdline").read()
        cmdline = raw.replace("\x00", " ").strip()[:120]
        try:
            import pwd
            uid  = int(next(l for l in open(f"/proc/{pid}/status") if l.startswith("Uid:")).split()[1])
            user = pwd.getpwuid(uid).pw_name
        except Exception:
            user = "unknown"
        return ProcessInfo(pid=pid, name=name, cmdline=cmdline, username=user)
    except Exception:
        return ProcessInfo(pid=pid, name="(accès refusé)", cmdline="", username="")


def _method_psutil() -> dict[int, list[ProcessInfo]]:
    """Strategy 1 — psutil net_connections (works as root; sees LISTEN + ESTABLISHED)."""
    port_map: dict[int, list[ProcessInfo]] = {}
    try:
        for conn in psutil.net_connections(kind="inet"):
            if not conn.laddr:
                continue
            port = conn.laddr.port
            pid  = conn.pid
            if not pid:
                continue
            existing = {p.pid for p in port_map.get(port, [])}
            if pid not in existing:
                port_map.setdefault(port, []).append(_proc_info_from_pid(pid))
    except psutil.AccessDenied:
        pass
    return port_map


def _method_proc_net_tcp() -> dict[int, list[ProcessInfo]]:
    """
    Strategy 2 — parse /proc/net/tcp{,6} then resolve inodes → PIDs via /proc/*/fd.
    Works in Linux containers without root for processes owned by the current user.
    States: 0A=LISTEN, 01=ESTABLISHED.
    """
    import glob

    inode_to_port: dict[str, int] = {}
    for tcp_file in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(tcp_file) as fh:
                for line in fh.readlines()[1:]:
                    cols = line.split()
                    if len(cols) < 10:
                        continue
                    state = cols[3]
                    if state not in ("0A", "01"):
                        continue
                    inode = cols[9]
                    port_hex = cols[1].split(":")[1]
                    inode_to_port[inode] = int(port_hex, 16)
        except (FileNotFoundError, PermissionError):
            continue

    if not inode_to_port:
        return {}

    port_map: dict[int, list[ProcessInfo]] = {}
    for proc_dir in glob.glob("/proc/[0-9]*"):
        pid_str = proc_dir.split("/")[-1]
        try:
            pid = int(pid_str)
        except ValueError:
            continue
        fd_dir = f"{proc_dir}/fd"
        try:
            for fd in os.listdir(fd_dir):
                try:
                    link = os.readlink(f"{fd_dir}/{fd}")
                    if not link.startswith("socket:["):
                        continue
                    inode = link[8:-1]
                    if inode not in inode_to_port:
                        continue
                    port = inode_to_port[inode]
                    existing = {p.pid for p in port_map.get(port, [])}
                    if pid not in existing:
                        port_map.setdefault(port, []).append(_proc_info_from_pid(pid))
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError):
            continue

    return port_map


def _method_ss() -> dict[int, list[ProcessInfo]]:
    """Strategy 3 — `ss -tlnp` / `ss -ulnp` subprocess (Linux). """
    import re
    port_map: dict[int, list[ProcessInfo]] = {}
    for flags in ("-tlnp", "-ulnp"):
        try:
            out = subprocess.check_output(
                ["ss", flags], text=True, timeout=5, stderr=subprocess.DEVNULL
            )
        except (FileNotFoundError, subprocess.SubprocessError):
            continue
        for line in out.splitlines()[1:]:
            cols = line.split()
            if len(cols) < 5:
                continue
            local = cols[3]
            proc_col = cols[5] if len(cols) > 5 else ""
            port_str = local.rsplit(":", 1)[-1]
            try:
                port = int(port_str)
            except ValueError:
                continue
            for pid_str, name in zip(
                re.findall(r"pid=(\d+)", proc_col),
                re.findall(r'"([^"]+)"', proc_col),
            ):
                pid = int(pid_str)
                existing = {p.pid for p in port_map.get(port, [])}
                if pid not in existing:
                    info = _proc_info_from_pid(pid)
                    if name:
                        info = ProcessInfo(pid=pid, name=name, cmdline=info.cmdline, username=info.username)
                    port_map.setdefault(port, []).append(info)
    return port_map


def build_process_map() -> dict[int, list[ProcessInfo]]:
    """
    Build a complete port → [ProcessInfo] map using three strategies in order:
      1. psutil net_connections  (most cross-platform, root helps)
      2. /proc/net/tcp inode walk (Linux, no root for own processes)
      3. ss -tlnp subprocess     (Linux fallback)
    Results from all successful strategies are merged.
    """
    port_map: dict[int, list[ProcessInfo]] = {}

    for strategy in (_method_psutil, _method_proc_net_tcp, _method_ss):
        try:
            partial = strategy()
            for port, procs in partial.items():
                existing_pids = {p.pid for p in port_map.get(port, [])}
                for proc in procs:
                    if proc.pid not in existing_pids:
                        port_map.setdefault(port, []).append(proc)
                        existing_pids.add(proc.pid)
        except Exception:
            continue

    return port_map


def grab_banner(host: str, port: int, timeout: float = 2.0) -> Optional[str]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                data = s.recv(256).decode("utf-8", errors="replace").strip()
                return data[:200] or None
            except (socket.timeout, OSError):
                return None
    except (ConnectionRefusedError, OSError, OverflowError):
        return None


def get_ssl_info(host: str, port: int, timeout: float = 3.0) -> Optional[SslInfo]:
    ctx = ssl_module.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl_module.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                cert   = s.getpeercert()
                cipher = s.cipher()
                return SslInfo(
                    subject=dict(x[0] for x in cert.get("subject",  []) if x) if cert else None,
                    issuer= dict(x[0] for x in cert.get("issuer",   []) if x) if cert else None,
                    not_before=cert.get("notBefore") if cert else None,
                    not_after= cert.get("notAfter")  if cert else None,
                    version=   cert.get("version")   if cert else None,
                    cipher=    f"{cipher[0]} / {cipher[1]}" if cipher else None,
                )
    except Exception:
        return None


def http_fingerprint(host: str, port: int, use_ssl: bool = False, timeout: float = 3.0) -> Optional[HttpInfo]:
    import urllib.request, urllib.error
    proto = "https" if use_ssl else "http"
    url   = f"{proto}://{host}:{port}/"
    try:
        req = urllib.request.Request(url, method="HEAD")
        req.add_header("User-Agent", "PortScope/2.0")
        ctx_ssl = ssl_module.create_default_context()
        ctx_ssl.check_hostname = False
        ctx_ssl.verify_mode    = ssl_module.CERT_NONE
        with urllib.request.urlopen(req, timeout=timeout, context=ctx_ssl if use_ssl else None) as resp:
            hdrs = dict(resp.headers)
            sec  = {k: v for k, v in hdrs.items() if k.lower() in (
                "strict-transport-security", "content-security-policy",
                "x-frame-options", "x-content-type-options",
                "x-xss-protection", "referrer-policy",
            )}
            return HttpInfo(
                status=resp.status,
                server=hdrs.get("Server"),
                x_powered_by=hdrs.get("X-Powered-By"),
                content_type=hdrs.get("Content-Type"),
                security_headers=sec,
            )
    except Exception:
        return None


def enrich_port(
    port: int, state: str, host: str,
    grab_banners: bool = True,
    deep: bool = False,
    process_map: Optional[dict[int, list[ProcessInfo]]] = None,
) -> PortResult:
    meta    = SERVICE_DB.get(port, {})
    service = meta.get("service", "Inconnu")
    risk    = meta.get("risk",    "info")
    desc    = meta.get("desc",    "Service non référencé")
    cve     = meta.get("cve",     None)

    banner:    Optional[str]      = None
    ssl_info:  Optional[SslInfo]  = None
    http_info: Optional[HttpInfo] = None
    procs:     list[ProcessInfo]  = []

    if state == "open":
        # Use the pre-built map so we call psutil/proc only once per scan
        procs = (process_map or {}).get(port, [])
        if grab_banners:
            banner = grab_banner(host, port)
        if deep:
            if port in SSL_PORTS:
                ssl_info = get_ssl_info(host, port)
            if port in HTTP_PORTS or (port in SSL_PORTS and port in (443, 8443)):
                http_info = http_fingerprint(host, port, use_ssl=(port in SSL_PORTS))

    return PortResult(
        port=port, proto="TCP", service=service, state=state,
        risk=risk, desc=desc, cve=cve, banner=banner,
        processes=procs, ssl_info=ssl_info, http_info=http_info,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Pure-Python scanner
# ─────────────────────────────────────────────────────────────────────────────

class PythonScanner:
    """
    Port scanner implemented entirely in Python — no dependency on nmap.
    Techniques available:
      • tcp_connect  – async TCP connect (no root)
      • syn_scan     – TCP SYN via raw socket (CAP_NET_RAW)
      • udp_scan     – UDP with ICMP detection
      • full_scan    – TCP + UDP + HTTP + SSL enrichment
    """

    MAX_CONCURRENCY = 512

    # Minimal probes for common UDP services
    _UDP_PROBES: dict[int, bytes] = {
        53:   b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
              b"\x07version\x04bind\x00\x00\x10\x00\x03",
        123:  b"\x1b" + b"\x00" * 47,
        161:  b"\x30\x26\x02\x01\x01\x04\x06public\xa1\x19"
              b"\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00"
              b"\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00",
        1900: (b"M-SEARCH * HTTP/1.1\r\n"
               b"HOST:239.255.255.250:1900\r\n"
               b"ST:ssdp:all\r\nMX:1\r\n"
               b'MAN:"ssdp:discover"\r\n\r\n'),
    }

    # ── helpers ──────────────────────────────────────────────────────────────

    @staticmethod
    def _local_ip(target: str) -> str:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((target, 80))
                return s.getsockname()[0]
        except Exception:
            return "127.0.0.1"

    @staticmethod
    def _checksum(data: bytes) -> int:
        s, n = 0, len(data)
        for i in range(0, n - 1, 2):
            s += (data[i] << 8) | data[i + 1]
        if n & 1:
            s += data[-1] << 8
        while s >> 16:
            s = (s & 0xffff) + (s >> 16)
        return ~s & 0xffff

    def _tcp_packet(self, src_ip: str, dst_ip: str,
                    src_port: int, dst_port: int,
                    seq: int, flags: int) -> bytes:
        """Build a raw TCP header (no IP header — socket handles it)."""
        tcp = struct.pack("!HHLLBBHHH",
                          src_port, dst_port, seq, 0,
                          0x50, flags, 0xffff, 0, 0)
        pseudo = (socket.inet_aton(src_ip) + socket.inet_aton(dst_ip)
                  + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(tcp)))
        chk = self._checksum(pseudo + tcp)
        return struct.pack("!HHLLBBHHH",
                           src_port, dst_port, seq, 0,
                           0x50, flags, 0xffff, chk, 0)

    # ── TCP connect ──────────────────────────────────────────────────────────

    async def tcp_connect(self, host: str, ports: list[int], timeout: float) -> dict[int, str]:
        """Async TCP connect scan — works without any special privileges."""
        results: dict[int, str] = {}
        sem = asyncio.Semaphore(self.MAX_CONCURRENCY)

        async def check(port: int) -> None:
            async with sem:
                try:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(host, port), timeout=timeout)
                    writer.close()
                    await writer.wait_closed()
                    results[port] = "open"
                except asyncio.TimeoutError:
                    results[port] = "filtered"
                except (ConnectionRefusedError, OSError):
                    results[port] = "closed"

        await asyncio.gather(*(check(p) for p in ports))
        return results

    # ── SYN scan (raw socket) ────────────────────────────────────────────────

    def syn_scan(self, host: str, ports: list[int], timeout: float) -> dict[int, str]:
        """
        Half-open TCP SYN scan using raw sockets.
        Requires CAP_NET_RAW (the container has it via cap_add).
        """
        src_ip   = self._local_ip(host)
        results  = {p: "filtered" for p in ports}
        answered = set()

        # Ephemeral source port per target port (avoids RST from kernel)
        src_ports = {p: random.randint(49152, 65534) for p in ports}
        # Reverse lookup: src_port → dst_port
        by_src = {v: k for k, v in src_ports.items()}

        try:
            send_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            recv_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            recv_sock.settimeout(0.1)
        except PermissionError:
            raise PermissionError("SYN scan requires CAP_NET_RAW")

        try:
            # Send all SYN packets
            for dst_port in ports:
                pkt = self._tcp_packet(
                    src_ip, host,
                    src_ports[dst_port], dst_port,
                    seq=random.randint(0, 0xFFFFFFFF),
                    flags=0x02,   # SYN
                )
                try:
                    send_sock.sendto(pkt, (host, 0))
                except Exception:
                    pass

            # Collect responses until all answered or timeout
            deadline = time.monotonic() + timeout + 0.5
            while time.monotonic() < deadline and len(answered) < len(ports):
                try:
                    data, addr = recv_sock.recvfrom(65535)
                    if addr[0] != host:
                        continue
                    ip_hdr_len = (data[0] & 0xF) * 4
                    if len(data) < ip_hdr_len + 14:
                        continue
                    tcp = data[ip_hdr_len:]
                    src_p  = (tcp[0] << 8) | tcp[1]
                    dst_p  = (tcp[2] << 8) | tcp[3]
                    flags  = tcp[13]

                    dst_port = by_src.get(dst_p)
                    if dst_port is None or src_p != dst_port:
                        continue

                    if (flags & 0x12) == 0x12:       # SYN-ACK → open
                        results[dst_port] = "open"
                        answered.add(dst_port)
                        # Send RST to cleanly close
                        ack = int.from_bytes(tcp[8:12], "big")
                        rst = self._tcp_packet(src_ip, host, dst_p, src_p, ack, 0x04)
                        try:
                            send_sock.sendto(rst, (host, 0))
                        except Exception:
                            pass
                    elif flags & 0x04:                # RST → closed
                        results[dst_port] = "closed"
                        answered.add(dst_port)
                except socket.timeout:
                    continue
                except Exception:
                    break
        finally:
            send_sock.close()
            recv_sock.close()

        return results

    # ── UDP scan ─────────────────────────────────────────────────────────────

    async def udp_scan(self, host: str, ports: list[int], timeout: float) -> dict[int, str]:
        """
        UDP scan: send probe and interpret response/ICMP-unreachable.
        Results use "open|filtered" when no ICMP unreachable received.
        """
        results: dict[int, str] = {}
        sem  = asyncio.Semaphore(64)
        loop = asyncio.get_event_loop()

        async def check(port: int) -> None:
            async with sem:
                def _probe() -> str:
                    probe = PythonScanner._UDP_PROBES.get(port, b"\x00")
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                        s.settimeout(timeout)
                        try:
                            s.sendto(probe, (host, port))
                            s.recvfrom(1024)
                            return "open"
                        except ConnectionRefusedError:
                            return "closed"
                        except socket.timeout:
                            return "open|filtered"
                        except Exception:
                            return "filtered"

                results[port] = await loop.run_in_executor(None, _probe)

        await asyncio.gather(*(check(p) for p in ports))
        return results

    # ── Full scan ─────────────────────────────────────────────────────────────

    async def full_scan(
        self, host: str, ports: list[int], timeout: float
    ) -> dict[int, str]:
        """
        Comprehensive Python scan:
          1. TCP connect on all ports
          2. UDP probe on the subset of known UDP services
        Returns TCP states; UDP results appended with proto prefix where relevant.
        """
        tcp_results = await self.tcp_connect(host, ports, timeout)

        # Add UDP probes for relevant ports that are in the requested list
        udp_ports = [p for p in PythonScanner._UDP_PROBES if p in ports]
        if udp_ports:
            udp_results = await self.udp_scan(host, udp_ports, timeout)
            # If UDP is open and TCP is closed/filtered, prefer UDP state
            for p, state in udp_results.items():
                if state in ("open", "open|filtered") and tcp_results.get(p) != "open":
                    tcp_results[p] = state   # propagate UDP "open"

        return tcp_results


_scanner = PythonScanner()


# ─────────────────────────────────────────────────────────────────────────────
# Nmap runners
# ─────────────────────────────────────────────────────────────────────────────

def _nmap_run(target: str, port_str: str, args: str) -> dict[int, str]:
    nm = nmap.PortScanner()
    nm.scan(hosts=target, ports=port_str, arguments=args)
    results: dict[int, str] = {}
    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            for p, data in nm[host][proto].items():
                results[p] = data["state"]
    return results


def _ports_to_nmap_str(ports: list[int]) -> str:
    """Convert a sorted port list to the most compact nmap port expression."""
    if not ports:
        return ""
    if ports == list(range(ports[0], ports[-1] + 1)):
        return f"{ports[0]}-{ports[-1]}"   # contiguous range → "1-65535"
    # Compress into runs
    parts: list[str] = []
    start = prev = ports[0]
    for p in ports[1:]:
        if p == prev + 1:
            prev = p
        else:
            parts.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = p
    parts.append(f"{start}-{prev}" if start != prev else str(start))
    return ",".join(parts)


def run_nmap_scan(
    target: str, ports: list[int], timeout: int, tool: str
) -> dict[int, str]:
    port_str = _ports_to_nmap_str(ports)
    timing   = f"-T4 --host-timeout {timeout}s"
    nm       = nmap.PortScanner()

    nmap_args: dict[str, str] = {
        "nmap_syn":     f"-sS {timing}",
        "nmap_tcp":     f"-sT {timing}",
        "nmap_udp":     f"-sU {timing}",
        "nmap_version": f"-sS -sV {timing}",
        "nmap_os":      f"-sS -O {timing}",
        "nmap_full":    f"-sS -sV -O -A {timing}",
        "auto":         f"-sS {timing}",
    }
    args = nmap_args.get(tool, f"-sS {timing}")

    try:
        return _nmap_run(target, port_str, args)
    except nmap.PortScannerError:
        # SYN failed (no root) → fallback TCP connect
        try:
            return _nmap_run(target, port_str, f"-sT {timing}")
        except Exception:
            return {}


# ─────────────────────────────────────────────────────────────────────────────
# Traceroute helper
# ─────────────────────────────────────────────────────────────────────────────

def run_traceroute(target: str, max_hops: int = 20) -> list[dict]:
    """Run traceroute/tracepath and return a list of hop dicts."""
    for cmd in (
        ["traceroute", "-m", str(max_hops), "-n", "-w", "1", target],
        ["tracepath",  "-m", str(max_hops), "-n",          target],
    ):
        try:
            out = subprocess.check_output(cmd, timeout=30, stderr=subprocess.DEVNULL, text=True)
            hops = []
            for line in out.splitlines()[1:]:
                parts = line.split()
                if not parts:
                    continue
                hop_n = parts[0].rstrip(".")
                ip    = next((p for p in parts[1:] if p.count(".") == 3 or p == "*"), "*")
                rtt   = next((p for p in parts if p.endswith("ms")), None)
                hops.append({"hop": hop_n, "ip": ip, "rtt_ms": rtt})
            return hops
        except (FileNotFoundError, subprocess.TimeoutExpired, subprocess.CalledProcessError):
            continue
    return []


# ─────────────────────────────────────────────────────────────────────────────
# Core scan dispatcher
# ─────────────────────────────────────────────────────────────────────────────

async def dispatch_scan(
    target: str, ports: list[int], timeout: int, tool: str
) -> dict[int, str]:
    """Select and run the appropriate scan engine."""
    deep = tool in ("python_full", "nmap_full", "nmap_version")

    if tool.startswith("python_"):
        if tool == "python_syn":
            loop = asyncio.get_event_loop()
            return await loop.run_in_executor(
                None, _scanner.syn_scan, target, ports, float(timeout)
            )
        if tool == "python_udp":
            return await _scanner.udp_scan(target, ports, float(timeout))
        if tool in ("python_tcp", "python_full"):
            return await _scanner.full_scan(target, ports, float(timeout))
        return await _scanner.tcp_connect(target, ports, float(timeout))

    # nmap-based tools
    loop = asyncio.get_event_loop()
    try:
        result = await loop.run_in_executor(
            None, run_nmap_scan, target, ports, timeout, tool
        )
        if result:
            return result
    except Exception:
        pass

    # Final fallback: pure-Python TCP connect
    return await _scanner.tcp_connect(target, ports, float(timeout))


# ─────────────────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/", tags=["health"])
def root():
    return {"status": "ok", "app": "PortScope API", "version": "2.0.0"}


@app.get("/api/profiles", tags=["scan"])
def get_profiles():
    return {
        name: {"count": len(ports), "sample": ports[:10]}
        for name, ports in PROFILES.items()
    }


@app.get("/api/tools", tags=["scan"])
def get_tools():
    return SCAN_TOOLS


@app.post("/api/scan", response_model=ScanReport, tags=["scan"])
async def scan_ports(req: ScanRequest, request: Request):
    """
    Scan a target with the chosen tool.
    Persists the report (including source IP) to the local SQLite history.
    """
    source_ip = _get_source_ip(request)
    started   = datetime.now()
    scan_id   = str(uuid.uuid4())

    resolved = resolve_target(req.target)

    # Port selection priority: port_range > explicit ports list > profile
    if req.port_range:
        ports = parse_port_range(req.port_range)
        if not ports:
            raise HTTPException(status_code=400, detail=f"Plage de ports invalide : '{req.port_range}'")
    elif req.ports:
        ports = sorted({p for p in req.ports if 1 <= p <= 65535})
    else:
        ports = PROFILES.get(req.profile, PROFILES["common"])

    if not ports:
        raise HTTPException(status_code=400, detail="Aucun port valide à scanner.")

    tool = req.scan_tool if req.scan_tool in SCAN_TOOLS else "auto"
    deep = tool in ("python_full", "nmap_full", "nmap_version")

    # Build process map once before scanning (three strategies, merged)
    loop = asyncio.get_event_loop()
    process_map = await loop.run_in_executor(None, build_process_map)

    try:
        port_states = await dispatch_scan(resolved, ports, req.timeout, tool)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except Exception:
        port_states = await _scanner.tcp_connect(resolved, ports, float(req.timeout))

    results = [
        enrich_port(port, state, resolved,
                    grab_banners=True, deep=deep, process_map=process_map)
        for port, state in port_states.items()
    ]
    results.sort(key=lambda r: r.port)

    finished    = datetime.now()
    duration_ms = int((finished - started).total_seconds() * 1000)
    open_r      = [r for r in results if r.state == "open"]
    filtered_r  = [r for r in results if r.state in ("filtered", "open|filtered")]
    closed_r    = [r for r in results if r.state == "closed"]
    high_r      = [r for r in open_r   if r.risk == "high"]

    report = ScanReport(
        scan_id=scan_id,
        source_ip=source_ip,
        scan_tool=tool,
        target=req.target,
        resolved_ip=resolved,
        profile=req.port_range or req.profile,   # show custom range in profile column
        started_at=started.isoformat(),
        finished_at=finished.isoformat(),
        duration_ms=duration_ms,
        total_scanned=len(results),
        open_count=len(open_r),
        filtered_count=len(filtered_r),
        closed_count=len(closed_r),
        high_risk_count=len(high_r),
        results=results,
    )

    await db_save_scan(report)
    return report


@app.get("/api/scan/local", response_model=ScanReport, tags=["scan"])
async def scan_local(profile: str = Query("common"), request: Request = None):
    req = ScanRequest(target="127.0.0.1", profile=profile)
    return await scan_ports(req, request)


# ── History ──────────────────────────────────────────────────────────────────

@app.get("/api/history", response_model=dict, tags=["history"])
async def list_history(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    rows  = await db_list_scans(limit=limit, offset=offset)
    total = await db_count()
    return {"total": total, "limit": limit, "offset": offset, "scans": rows}


@app.get("/api/history/{scan_id}", response_model=ScanReport, tags=["history"])
async def get_history_scan(scan_id: str):
    row = await db_get_scan(scan_id)
    if not row:
        raise HTTPException(status_code=404, detail="Scan introuvable.")
    data = dict(row)
    data["results"] = json.loads(data.pop("results_json"))
    # Remove SQLite-only field
    data.pop("id", None)
    return ScanReport(**data)


@app.delete("/api/history/{scan_id}", status_code=204, tags=["history"])
async def delete_history_scan(scan_id: str):
    deleted = await db_delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan introuvable.")


# ── Traceroute ───────────────────────────────────────────────────────────────

@app.get("/api/traceroute", tags=["tools"])
async def traceroute(target: str = Query("8.8.8.8"), max_hops: int = Query(20, ge=1, le=64)):
    loop = asyncio.get_event_loop()
    hops = await loop.run_in_executor(None, run_traceroute, target, max_hops)
    return {"target": target, "hops": hops, "total": len(hops)}


# ── System / Processes ───────────────────────────────────────────────────────

@app.get("/api/processes", tags=["system"])
def list_listening_processes():
    listening: list[dict] = []
    seen: set[tuple] = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status in ("LISTEN", "NONE") and conn.laddr:
                key = (conn.laddr.port, conn.pid or 0)
                if key in seen:
                    continue
                seen.add(key)
                info: dict[str, Any] = {
                    "port": conn.laddr.port,
                    "protocol": "UDP" if conn.type == socket.SOCK_DGRAM else "TCP",
                    "address": conn.laddr.ip,
                    "status": conn.status,
                    "pid": conn.pid,
                    "name": None,
                    "cmdline": None,
                    "username": None,
                }
                if conn.pid:
                    try:
                        p = psutil.Process(conn.pid)
                        info.update({
                            "name": p.name(),
                            "cmdline": " ".join(p.cmdline()[:4]),
                            "username": p.username(),
                        })
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
                listening.append(info)
    except psutil.AccessDenied:
        raise HTTPException(status_code=403, detail="Privilèges insuffisants.")
    listening.sort(key=lambda x: x["port"])
    return {"count": len(listening), "connections": listening}


@app.get("/api/system", tags=["system"])
def system_info():
    ifaces = {
        name: [{"family": str(a.family), "address": a.address} for a in addrs]
        for name, addrs in psutil.net_if_addrs().items()
    }
    return {
        "hostname": socket.gethostname(),
        "os": subprocess.getoutput("uname -a") or "N/A",
        "uptime_seconds": int(psutil.boot_time()),
        "cpu_count": psutil.cpu_count(),
        "memory_mb": psutil.virtual_memory().total // (1024 * 1024),
        "interfaces": ifaces,
    }


# ── CSV export ───────────────────────────────────────────────────────────────

@app.get("/api/report/csv", tags=["report"])
async def export_csv(
    target: str = "127.0.0.1",
    profile: str = "common",
    request: Request = None,
):
    req    = ScanRequest(target=target, profile=profile)
    report = await scan_ports(req, request)

    def generate():
        yield "ScanID,SourceIP,Port,Protocole,Service,État,Risque,CVE,Processus,Description,Bannière,SSL,HTTPServer\n"
        for r in report.results:
            procs  = " | ".join(p.name for p in r.processes) if r.processes else ""
            banner = (r.banner or "").replace('"', "'")
            ssl    = r.ssl_info.cipher if r.ssl_info else ""
            http_s = r.http_info.server if r.http_info else ""
            yield (
                f'{report.scan_id},{report.source_ip},'
                f'{r.port},{r.proto},{r.service},{r.state},{r.risk},'
                f'"{r.cve or ""}","{procs}","{r.desc}","{banner}","{ssl}","{http_s}"\n'
            )

    fname = f"portscope-{target}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.csv"
    return StreamingResponse(
        generate(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )
