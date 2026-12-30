#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""
pihole-edge-pulse — Zero-knowledge Pi-hole v6 aggregate telemetry exporter.

Authenticates against a local Pi-hole v6 FTL REST API, extracts strictly
numeric aggregate metrics and 24-hour 10-minute time-series buckets (never
reading or exporting domain strings, client hostnames, MACs, or IP addresses),
always closes its FTL session in a finally block, and pushes the sanitized
snapshot outbound over HTTPS to a Cloudflare Worker + KV endpoint (or writes
a local JSON file).
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

VERSION = "1.5.0"


class PiholeAPIError(RuntimeError):
    """Structured HTTP error raised by PiholeLocalClient."""

    def __init__(self, status: int, method: str, path: str, body_preview: str = "") -> None:
        self.status = int(status)
        self.method = method
        self.path = path
        self.body_preview = body_preview
        super().__init__(f"Pi-hole API {method} {path} HTTP {self.status}: {body_preview!r}")


def _assert_no_strings(obj: Any, path: str = "root") -> None:
    """Guarantee zero string values exist anywhere in the exported telemetry tree."""
    if isinstance(obj, str):
        raise AssertionError(f"Zero-knowledge violation: unexpected string at {path}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_strings(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _assert_no_strings(item, f"{path}[{idx}]")


def _int(val: Any, cap: int = 10**12) -> int:
    try:
        n = int(round(float(val)))
    except (TypeError, ValueError):
        return 0
    return max(0, min(n, cap))


def _float(val: Any, cap: float = 10**12, digits: int = 2) -> float:
    try:
        n = float(val)
    except (TypeError, ValueError):
        return 0.0
    if not (n >= 0.0):
        return 0.0
    return round(min(n, cap), digits)


def _parse_ver_ints(val: Any) -> list[int]:
    """Convert a semantic version string like 'v6.9.1' into a pure integer tuple [6, 9, 1]."""
    if not isinstance(val, str):
        return []
    m = re.search(r"(\d+(?:\.\d+){0,3})", val)
    if not m:
        return []
    return [_int(part, 9999) for part in m.group(1).split(".")[:4]]


class PiholeLocalClient:
    """Minimal stdlib HTTP/HTTPS client supporting loopback SNI verification."""

    def __init__(
        self,
        base_url: str,
        sni_host: str | None = None,
        ca_cert: str | None = None,
        insecure: bool = False,
        timeout: float = 10.0,
    ) -> None:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Unsupported PIHOLE_API_URL scheme: {parsed.scheme!r}")
        self.scheme = parsed.scheme
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.base_path = parsed.path.rstrip("/")
        self.sni_host = sni_host or self.host
        self.timeout = timeout
        self.ssl_ctx: ssl.SSLContext | None = None

        if self.scheme == "https":
            if insecure:
                ctx = ssl._create_unverified_context()
            else:
                ctx = ssl.create_default_context(cafile=ca_cert if ca_cert else None)
            self.ssl_ctx = ctx

    def request_json(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        full_path = f"{self.base_path}{path}"
        req_headers = {"Accept": "application/json", "Host": self.sni_host}
        if headers:
            req_headers.update(headers)
        payload: bytes | None = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"

        conn: http.client.HTTPConnection
        if self.scheme == "https":
            assert self.ssl_ctx is not None
            raw_sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            try:
                tls_sock = self.ssl_ctx.wrap_socket(raw_sock, server_hostname=self.sni_host)
            except Exception:
                raw_sock.close()
                raise
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            conn.sock = tls_sock
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

        try:
            conn.request(method, full_path, body=payload, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status >= 400:
                raise PiholeAPIError(resp.status, method, path, raw[:200].decode("utf-8", errors="replace"))
            if not raw:
                return {}
            return json.loads(raw.decode("utf-8"))
        finally:
            conn.close()


class PiholeSessionManager:
    """Manages ephemeral Pi-hole v6 FTL sessions with automatic 401 rotation and guaranteed logout."""

    def __init__(self, client: PiholeLocalClient, password: str) -> None:
        self.client = client
        self.password = password
        self.sid: str = ""
        self.csrf: str = ""
        self.rotations: int = 0
        self.logged_out_sids: list[str] = []

    def _auth_headers(self) -> dict[str, str]:
        hdrs = {"X-FTL-SID": self.sid}
        if self.csrf:
            hdrs["X-FTL-CSRF"] = self.csrf
        return hdrs

    def authenticate(self) -> str:
        auth = self.client.request_json("POST", "/api/auth", body={"password": self.password})
        session = auth.get("session") if isinstance(auth.get("session"), dict) else {}
        sid = str(session.get("sid") or auth.get("sid") or "").strip()
        if not sid:
            raise RuntimeError("Pi-hole API authentication failed (no session SID returned).")
        self.sid = sid
        self.csrf = str(session.get("csrf") or auth.get("csrf") or "").strip()
        return self.sid

    def logout(self) -> None:
        if not self.sid:
            return
        active_sid = self.sid
        hdrs = self._auth_headers()
        self.sid = ""
        self.csrf = ""
        try:
            self.client.request_json("DELETE", "/api/auth", headers=hdrs)
            self.logged_out_sids.append(active_sid)
        except Exception:
            pass

    def request_json(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self.sid:
            self.authenticate()
        try:
            return self.client.request_json(method, path, body=body, headers=self._auth_headers())
        except PiholeAPIError as exc:
            if exc.status != 401:
                raise
            # Session expired or rotated server-side: re-authenticate once and retry.
            self.sid = ""
            self.csrf = ""
            self.authenticate()
            self.rotations += 1
            return self.client.request_json(method, path, body=body, headers=self._auth_headers())

    def __enter__(self) -> "PiholeSessionManager":
        self.authenticate()
        return self

    def __exit__(self, *_exc: Any) -> bool:
        self.logout()
        return False


def scrape_pihole_metrics(
    client: PiholeLocalClient,
    password: str,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any]]:
    """Authenticate, scrape required + optional Pi-hole v6 endpoints (with 401 rotation), and always close session."""
    clients_hist_raw: dict[str, Any] | None = None
    upstreams_raw: dict[str, Any] | None = None
    system_raw: dict[str, Any] | None = None
    version_raw: dict[str, Any] | None = None
    optional_errors: list[str] = []

    with PiholeSessionManager(client, password) as sess:
        summary_raw = sess.request_json("GET", "/api/stats/summary")
        history_raw = sess.request_json("GET", "/api/history")
        for endpoint, target in (
            ("/api/history/clients", "clients"),
            ("/api/stats/upstreams", "upstreams"),
            ("/api/info/system", "system"),
            ("/api/info/version", "version"),
        ):
            try:
                res_obj = sess.request_json("GET", endpoint)
                if target == "clients":
                    clients_hist_raw = res_obj
                elif target == "upstreams":
                    upstreams_raw = res_obj
                elif target == "version":
                    version_raw = res_obj
                else:
                    system_raw = res_obj
            except Exception as exc:
                optional_errors.append(f"{endpoint}: {exc}")
        meta = {
            "rotations": sess.rotations,
            "optional_errors": optional_errors,
            "logged_out_sessions": len(sess.logged_out_sids),
        }
    meta["logged_out_sessions"] = len(sess.logged_out_sids)
    return summary_raw, history_raw, clients_hist_raw, upstreams_raw, system_raw, version_raw, meta


def collect_node_health(
    log_mount: str = "/var/log",
    system_raw: dict[str, Any] | None = None,
    ftl_api_ok: bool = False,
    doh_container: str = "pihole-doh",
) -> dict[str, Any]:
    def svc_active(unit: str) -> bool:
        try:
            r = subprocess.run(
                ["systemctl", "is-active", "--quiet", unit],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
                check=False,
            )
            return r.returncode == 0
        except Exception:
            return False

    def docker_running(container: str) -> bool:
        if not container:
            return False
        try:
            r = subprocess.run(
                ["docker", "inspect", "-f", "{{.State.Running}}", container],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=3,
                check=False,
            )
            return r.returncode == 0 and r.stdout.strip().lower() == "true"
        except Exception:
            return False

    cpu_temp_c = 0.0
    temp_candidates = ["/sys/class/thermal/thermal_zone0/temp"]
    try:
        hwmon_root = "/sys/class/hwmon"
        if os.path.isdir(hwmon_root):
            for entry in sorted(os.listdir(hwmon_root)):
                temp_candidates.append(os.path.join(hwmon_root, entry, "temp1_input"))
    except Exception:
        pass
    for tpath in temp_candidates:
        if os.path.exists(tpath):
            try:
                with open(tpath, "r", encoding="utf-8") as fh:
                    val = _float(float(fh.read().strip()) / 1000.0, 120.0, 1)
                if val > 5.0:
                    cpu_temp_c = val
                    break
            except Exception:
                pass

    uptime_sec = 0
    if os.path.exists("/proc/uptime"):
        try:
            with open("/proc/uptime", "r", encoding="utf-8") as fh:
                uptime_sec = _int(float(fh.read().split()[0]), 10**9)
        except Exception:
            pass

    load_1 = load_5 = load_15 = 0.0
    if os.path.exists("/proc/loadavg"):
        try:
            with open("/proc/loadavg", "r", encoding="utf-8") as fh:
                lparts = fh.read().split()
                if len(lparts) >= 3:
                    load_1 = _float(lparts[0], 999.0, 2)
                    load_5 = _float(lparts[1], 999.0, 2)
                    load_15 = _float(lparts[2], 999.0, 2)
        except Exception:
            pass

    nprocs = _int(os.cpu_count() or 4, 256)
    cpu_pct = 0.0
    procs = 0

    mem_used_pct = 0.0
    if os.path.exists("/proc/meminfo"):
        try:
            info: dict[str, int] = {}
            with open("/proc/meminfo", "r", encoding="utf-8") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) >= 2:
                        info[parts[0].rstrip(":")] = int(parts[1])
            total_kb = info.get("MemTotal", 0)
            avail_kb = info.get("MemAvailable", 0)
            if total_kb > 0 and avail_kb <= total_kb:
                mem_used_pct = _float(((total_kb - avail_kb) / total_kb) * 100.0, 100.0, 1)
        except Exception:
            pass

    if isinstance(system_raw, dict):
        sys_obj = system_raw.get("system") if isinstance(system_raw.get("system"), dict) else system_raw
        if isinstance(sys_obj, dict):
            procs = _int(sys_obj.get("procs"), 100000)
            sys_cpu = sys_obj.get("cpu") if isinstance(sys_obj.get("cpu"), dict) else {}
            if sys_cpu:
                cpu_pct = _float(sys_cpu.get("%cpu"), 100.0, 1)
                if sys_cpu.get("nprocs"):
                    nprocs = _int(sys_cpu.get("nprocs"), 256)
                load_obj = sys_cpu.get("load") if isinstance(sys_cpu.get("load"), dict) else {}
                lraw = load_obj.get("raw") if isinstance(load_obj.get("raw"), list) else []
                if len(lraw) >= 3:
                    load_1 = _float(lraw[0], 999.0, 2)
                    load_5 = _float(lraw[1], 999.0, 2)
                    load_15 = _float(lraw[2], 999.0, 2)
            sys_mem = sys_obj.get("memory") if isinstance(sys_obj.get("memory"), dict) else {}
            ram_obj = sys_mem.get("ram") if isinstance(sys_mem.get("ram"), dict) else {}
            if ram_obj.get("%used") is not None:
                ram_pct = _float(ram_obj.get("%used"), 100.0, 1)
                if ram_pct > 0.0:
                    mem_used_pct = ram_pct

    log_used_pct = 0.0
    if os.path.exists(log_mount):
        try:
            du = shutil.disk_usage(log_mount)
            if du.total > 0:
                log_used_pct = _float((du.used / du.total) * 100.0, 100.0, 1)
        except Exception:
            pass

    unbound_up = svc_active("unbound")
    doh_up = docker_running(doh_container)
    return {
        "ftl_up": bool(ftl_api_ok or svc_active("pihole-FTL")),
        "unbound_up": unbound_up,
        "doh_up": doh_up,
        "log2ram_up": svc_active("log2ram"),
        "dnssec_recursive": bool(unbound_up or doh_up),
        "cpu_temp_c": cpu_temp_c,
        "cpu_pct": cpu_pct,
        "nprocs": nprocs,
        "procs": procs,
        "load_1": load_1,
        "load_5": load_5,
        "load_15": load_15,
        "mem_used_pct": mem_used_pct,
        "log_used_pct": log_used_pct,
        "uptime_sec": uptime_sec,
    }


def build_sanitized_snapshot(
    summary_raw: dict[str, Any],
    history_raw: dict[str, Any],
    node_health: dict[str, Any],
    clients_hist_raw: dict[str, Any] | None = None,
    upstreams_raw: dict[str, Any] | None = None,
    version_raw: dict[str, Any] | None = None,
    now_ts: int | None = None,
    node_id: int = 1,
) -> dict[str, Any]:
    """Construct a strict zero-knowledge numeric snapshot (no strings from DNS traffic)."""
    q = summary_raw.get("queries") if isinstance(summary_raw.get("queries"), dict) else {}
    c = summary_raw.get("clients") if isinstance(summary_raw.get("clients"), dict) else {}
    g = summary_raw.get("gravity") if isinstance(summary_raw.get("gravity"), dict) else {}
    q_types = q.get("types") if isinstance(q.get("types"), dict) else {}
    q_replies = q.get("replies") if isinstance(q.get("replies"), dict) else {}

    known_types = ("A", "AAAA", "HTTPS", "SVCB", "PTR")
    other_types = 0
    for k, v in q_types.items():
        if k not in known_types:
            other_types += _int(v)

    known_replies = ("IP", "CNAME", "NODATA", "NXDOMAIN", "SERVFAIL")
    other_replies = 0
    for k, v in q_replies.items():
        if k not in known_replies:
            other_replies += _int(v)

    hist_in = history_raw.get("history") if isinstance(history_raw.get("history"), list) else []
    history = []
    for item in hist_in[-160:]:
        if not isinstance(item, dict):
            continue
        ts = _int(item.get("timestamp"), 4 * 10**9)
        if ts <= 10**9:
            continue
        history.append(
            {
                "t": ts,
                "total": _int(item.get("total"), 10**8),
                "blocked": _int(item.get("blocked"), 10**8),
                "cached": _int(item.get("cached"), 10**8),
                "forwarded": _int(item.get("forwarded"), 10**8),
            }
        )

    total_q = _int(q.get("total"))
    blocked_q = _int(q.get("blocked"))
    cached_q = _int(q.get("cached"))
    forwarded_q = _int(q.get("forwarded"))

    # Classify upstream counts locally and discard all upstream IPs/names
    upstreams = {"cache": 0, "blocklist": 0, "unbound": 0, "doh": 0, "lan_rev": 0, "other": 0}
    up_list = upstreams_raw.get("upstreams") if isinstance(upstreams_raw, dict) and isinstance(upstreams_raw.get("upstreams"), list) else []
    if up_list:
        for item in up_list:
            if not isinstance(item, dict):
                continue
            cnt = _int(item.get("count"))
            if cnt <= 0:
                continue
            ip_s = str(item.get("ip") or "").strip().lower()
            name_s = str(item.get("name") or "").strip().lower()
            try:
                port = int(item.get("port")) if item.get("port") is not None else -1
            except (TypeError, ValueError):
                port = -1
            if ip_s == "blocklist" or name_s == "blocklist":
                upstreams["blocklist"] += cnt
            elif ip_s == "cache" or name_s == "cache":
                upstreams["cache"] += cnt
            elif port == 5335:
                upstreams["unbound"] += cnt
            elif ip_s.startswith("172.") or "doh" in name_s or port in (5053, 5443):
                upstreams["doh"] += cnt
            elif port == 53:
                upstreams["lan_rev"] += cnt
            else:
                upstreams["other"] += cnt
    else:
        upstreams = {
            "cache": cached_q,
            "blocklist": blocked_q,
            "unbound": forwarded_q,
            "doh": 0,
            "lan_rev": 0,
            "other": max(0, total_q - blocked_q - cached_q - forwarded_q),
        }

    # Build anonymized per-client 10-minute integer activity vectors (zero IPs/hostnames)
    clients_history: list[list[int]] = []
    if history and isinstance(clients_hist_raw, dict) and isinstance(clients_hist_raw.get("history"), list):
        n_slots = len(history)
        ts_index = {h["t"]: idx for idx, h in enumerate(history)}
        per_client: dict[str, list[int]] = {}
        for slot in clients_hist_raw["history"]:
            if not isinstance(slot, dict):
                continue
            ts = _int(slot.get("timestamp"), 4 * 10**9)
            idx = ts_index.get(ts)
            if idx is None:
                continue
            data_map = slot.get("data")
            if not isinstance(data_map, dict):
                continue
            for client_key, cnt in data_map.items():
                val = _int(cnt, 10**8)
                if val <= 0:
                    continue
                vec = per_client.get(client_key)
                if vec is None:
                    vec = [0] * n_slots
                    per_client[client_key] = vec
                vec[idx] += val
        # Immediately discard all client_key strings; keep purely numeric vectors sorted by volume
        vecs = [v for v in per_client.values() if sum(v) > 0]
        vecs.sort(key=sum, reverse=True)
        if len(vecs) <= 10:
            clients_history = vecs
        else:
            other_vec = [0] * n_slots
            for v in vecs[10:]:
                for i in range(n_slots):
                    other_vec[i] += v[i]
            clients_history = vecs[:10] + ([other_vec] if sum(other_vec) > 0 else [])

    # Parse installed Pi-hole Core/FTL/Web semantic versions into pure integer arrays (zero strings)
    vroot = version_raw.get("version") if isinstance(version_raw, dict) and isinstance(version_raw.get("version"), dict) else {}
    versions: dict[str, Any] = {"core": [], "ftl": [], "web": [], "updates_available": 0}
    updates_avail = 0
    for comp in ("core", "ftl", "web"):
        cobj = vroot.get(comp) if isinstance(vroot.get(comp), dict) else {}
        loc_obj = cobj.get("local") if isinstance(cobj.get("local"), dict) else {}
        rem_obj = cobj.get("remote") if isinstance(cobj.get("remote"), dict) else {}
        loc_ints = _parse_ver_ints(loc_obj.get("version"))
        rem_ints = _parse_ver_ints(rem_obj.get("version"))
        versions[comp] = loc_ints
        if loc_ints and rem_ints and loc_ints != rem_ints:
            updates_avail += 1
    versions["updates_available"] = updates_avail

    snap = {
        "schema": 1,
        "node_id": max(1, min(_int(node_id, 4), 4)),
        "generated_at": _int(now_ts if now_ts is not None else time.time(), 4 * 10**9),
        "versions": versions,
        "summary": {
            "total": total_q,
            "blocked": blocked_q,
            "percent_blocked": _float(q.get("percent_blocked"), 100.0, 2),
            "cached": cached_q,
            "forwarded": forwarded_q,
            "unique_domains": _int(q.get("unique_domains")),
            "domains_being_blocked": _int(g.get("domains_being_blocked")),
            "active_clients": _int(c.get("active"), 10000),
            "frequency": _float(q.get("frequency"), 10**6, 2),
            "gravity_last_update": _int(g.get("last_update"), 4 * 10**9),
        },
        "types": {
            "A": _int(q_types.get("A")),
            "AAAA": _int(q_types.get("AAAA")),
            "HTTPS": _int(q_types.get("HTTPS")),
            "SVCB": _int(q_types.get("SVCB")),
            "PTR": _int(q_types.get("PTR")),
            "OTHER": other_types,
        },
        "replies": {
            "IP": _int(q_replies.get("IP")),
            "CNAME": _int(q_replies.get("CNAME")),
            "NODATA": _int(q_replies.get("NODATA")),
            "NXDOMAIN": _int(q_replies.get("NXDOMAIN")),
            "SERVFAIL": _int(q_replies.get("SERVFAIL")),
            "OTHER": other_replies,
        },
        "upstreams": upstreams,
        "node": node_health,
        "history": history,
        "clients_history": clients_history,
    }
    _assert_no_strings(snap)
    return snap


def compact_snapshot(snapshot: dict[str, Any], max_bytes: int = 92000) -> tuple[dict[str, Any], bytes]:
    """
    Validate zero-string invariant and compact snapshot JSON to fit within Cloudflare Worker's
    payload size cap (98,304 bytes). Progressively trims client vectors and oldest history buckets
    if needed while keeping history and clients_history slot lengths aligned.
    """
    _assert_no_strings(snapshot)
    data = json.dumps(snapshot, separators=(",", ":")).encode("utf-8")
    if len(data) <= max_bytes:
        return snapshot, data

    snap = json.loads(data.decode("utf-8"))
    # Phase 1: Fold lower-volume client rows into the trailing aggregate row
    ch = snap.get("clients_history") if isinstance(snap.get("clients_history"), list) else []
    while len(data) > max_bytes and len(ch) > 1:
        tail = ch.pop()
        if len(ch) >= 1 and isinstance(tail, list) and isinstance(ch[-1], list):
            for i in range(min(len(ch[-1]), len(tail))):
                ch[-1][i] += tail[i]
        snap["clients_history"] = ch
        data = json.dumps(snap, separators=(",", ":")).encode("utf-8")

    if len(data) > max_bytes and ch:
        snap["clients_history"] = []
        data = json.dumps(snap, separators=(",", ":")).encode("utf-8")

    # Phase 2: Trim oldest history buckets (keeping most recent slots; allow trimming down to 0 if needed for tight max_bytes)
    hist = snap.get("history") if isinstance(snap.get("history"), list) else []
    while len(data) > max_bytes and len(hist) > 0:
        drop = max(1, len(hist) // 5)
        hist = hist[drop:]
        snap["history"] = hist
        if snap.get("clients_history"):
            snap["clients_history"] = [row[drop:] for row in snap["clients_history"] if isinstance(row, list)]
        data = json.dumps(snap, separators=(",", ":")).encode("utf-8")

    _assert_no_strings(snap)
    return snap, data


def push_to_edge(
    push_url: str,
    push_token: str,
    snapshot: dict[str, Any],
    timeout: float = 15.0,
    retries: int = 2,
    backoff: float = 0.5,
    max_bytes: int = 98304,
) -> dict[str, Any]:
    _compacted, data = compact_snapshot(snapshot, max_bytes=max_bytes)
    if len(data) > max_bytes:
        raise ValueError(f"Compacted snapshot ({len(data)} bytes) exceeds max_bytes={max_bytes}")

    last_exc: Exception | None = None
    attempts = max(1, retries + 1)
    for attempt in range(attempts):
        req = urllib.request.Request(
            push_url,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {push_token}",
                "User-Agent": f"pihole-edge-pulse/{VERSION}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw) if raw else {"ok": True}
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code in (400, 401, 403, 404, 405, 413) or attempt + 1 >= attempts:
                raise
            exc.close()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt + 1 >= attempts:
                raise
        if backoff > 0:
            time.sleep(backoff * (2**attempt))
    assert last_exc is not None
    raise last_exc


def run_selftest() -> int:
    fake_summary = {
        "queries": {
            "total": 89236,
            "blocked": 18344,
            "percent_blocked": 20.5567,
            "unique_domains": 1557,
            "forwarded": 5644,
            "cached": 64681,
            "frequency": 1.43,
            "types": {"A": 49487, "AAAA": 37134, "HTTPS": 1704, "SVCB": 222, "PTR": 664, "TXT": 25},
            "replies": {"IP": 61470, "CNAME": 21977, "NODATA": 4698, "NXDOMAIN": 314, "SERVFAIL": 32, "BLOB": 170},
        },
        "clients": {"active": 29, "total": 29, "secret_hostname": "should-never-appear.local"},
        "gravity": {"domains_being_blocked": 1115730, "last_update": 1797151746},
        "leaked_domain": "private-bank.example.com",
    }
    fake_history = {
        "history": [
            {"timestamp": 1797173100, "total": 310, "blocked": 52, "cached": 240, "forwarded": 18, "domain": "leak.test"},
            {"timestamp": 1797173700, "total": 360, "blocked": 49, "cached": 289, "forwarded": 17},
        ]
    }
    fake_clients_hist = {
        "clients": {
            "192.0.2.99": {"name": "secret-laptop.home.arpa", "total": 420},
            "192.0.2.50": {"name": "pixel-phone.home.arpa", "total": 180},
        },
        "history": [
            {"timestamp": 1797173100, "data": {"192.0.2.99": 200, "192.0.2.50": 80}},
            {"timestamp": 1797173700, "data": {"192.0.2.99": 220, "192.0.2.50": 100}},
        ],
    }
    fake_upstreams = {
        "upstreams": [
            {"ip": "blocklist", "name": "blocklist", "port": -1, "count": 18344},
            {"ip": "cache", "name": "cache", "port": -1, "count": 64681},
            {"ip": "127.0.0.1", "name": "localhost", "port": 5335, "count": 5644},
            {"ip": "198.51.100.2", "name": "pihole-doh", "port": 5053, "count": 412},
            {"ip": "192.0.2.1", "name": "gateway.home.arpa", "port": 53, "count": 567},
        ]
    }
    fake_version = {
        "version": {
            "core": {"local": {"version": "v6.7", "branch": "master"}, "remote": {"version": "v6.7"}},
            "ftl": {"local": {"version": "v6.9.1", "branch": "master"}, "remote": {"version": "v6.9.1"}},
            "web": {"local": {"version": "v6.6.2", "branch": "master"}, "remote": {"version": "v6.6.2"}},
        }
    }
    snap = build_sanitized_snapshot(
        fake_summary,
        fake_history,
        {
            "ftl_up": True,
            "unbound_up": True,
            "doh_up": True,
            "log2ram_up": True,
            "dnssec_recursive": True,
            "cpu_temp_c": 44.2,
            "cpu_pct": 1.2,
            "nprocs": 4,
            "procs": 118,
            "load_1": 0.21,
            "load_5": 0.14,
            "load_15": 0.09,
            "mem_used_pct": 8.9,
            "log_used_pct": 5.5,
            "uptime_sec": 432100,
        },
        clients_hist_raw=fake_clients_hist,
        upstreams_raw=fake_upstreams,
        version_raw=fake_version,
        now_ts=1797173705,
        node_id=2,
    )
    _assert_no_strings(snap)
    encoded = json.dumps(snap)
    for forbidden in ("private-bank.example.com", "should-never-appear", "leak.test", "192.0.2.99", "secret-laptop", "pixel-phone", "127.0.0.1", "198.51.100.2", "pihole-doh", "gateway.home.arpa", "v6.7", "v6.9.1", "master"):
        assert forbidden not in encoded, f"Forbidden string leaked: {forbidden}"
    assert snap["node_id"] == 2
    assert snap["versions"] == {"core": [6, 7], "ftl": [6, 9, 1], "web": [6, 6, 2], "updates_available": 0}
    assert snap["summary"]["total"] == 89236
    assert snap["types"]["OTHER"] == 25
    assert snap["replies"]["OTHER"] == 170
    assert snap["upstreams"]["unbound"] == 5644
    assert snap["upstreams"]["doh"] == 412
    assert snap["upstreams"]["lan_rev"] == 567
    assert len(snap["history"]) == 2
    assert len(snap["clients_history"]) == 2
    assert snap["clients_history"][0] == [200, 220]
    print(f"pihole-edge-pulse v{VERSION} selftest: OK ({len(encoded)} bytes, zero string leaks)")
    return 0


def _parse_int_opt(raw: Any, min_v: int, max_v: int) -> tuple[int | None, str | None]:
    s = str(raw if raw is not None else "").strip()
    try:
        n = int(s)
    except (TypeError, ValueError):
        return None, f"must be an integer (got {raw!r})"
    if n < min_v or n > max_v:
        return None, f"value {n} out of supported range {min_v}..{max_v}"
    return n, None


def run_doctor(args: argparse.Namespace) -> int:
    """Run local read-only environment & configuration diagnostics (never leaks secrets or hits remote APIs)."""
    checks: list[dict[str, Any]] = []

    def add_check(name: str, status: str, detail: str) -> None:
        checks.append({"check": name, "status": status, "detail": detail})

    add_check(
        "python_runtime",
        "ok" if sys.version_info >= (3, 10) else "error",
        f"Python {sys.version.split()[0]}",
    )

    parsed_api = urllib.parse.urlparse(args.pihole_url or "")
    if parsed_api.scheme in ("http", "https") and parsed_api.hostname:
        add_check("pihole_api_url", "ok", f"{parsed_api.scheme}://{parsed_api.hostname}:{parsed_api.port or (443 if parsed_api.scheme == 'https' else 80)}")
    else:
        add_check("pihole_api_url", "error", f"Invalid PIHOLE_API_URL: {args.pihole_url!r}")

    if parsed_api.scheme == "https":
        if args.insecure:
            add_check("tls_ca_cert", "warn", "TLS verification disabled (--insecure)")
        elif args.ca_cert and os.path.exists(args.ca_cert):
            add_check("tls_ca_cert", "ok", f"CA bundle present at {args.ca_cert}")
        else:
            add_check("tls_ca_cert", "warn", f"CA cert not found at {args.ca_cert!r}; will use system trust store")

    add_check(
        "pihole_password",
        "ok" if bool(args.password) else "warn",
        "configured" if args.password else "unset (required for live Pi-hole scrape)",
    )

    node_id_val, node_id_err = _parse_int_opt(args.node_id, 1, 4)
    if node_id_val is not None:
        add_check("edge_node_id", "ok", f"node_id={node_id_val} (within Worker 1..4 HA range)")
    else:
        add_check("edge_node_id", "error", f"Invalid EDGE_NODE_ID/--node-id: {node_id_err}")

    if args.push_url:
        parsed_push = urllib.parse.urlparse(args.push_url)
        if parsed_push.scheme == "https" and parsed_push.hostname:
            add_check("edge_push_url", "ok", f"https://{parsed_push.hostname}{parsed_push.path}")
        elif parsed_push.scheme == "http" and parsed_push.hostname in ("127.0.0.1", "localhost", "::1"):
            add_check("edge_push_url", "warn", f"Local loopback HTTP push URL ({args.push_url})")
        else:
            add_check("edge_push_url", "error", f"EDGE_PUSH_URL must use https:// (got {args.push_url!r})")
        add_check(
            "edge_push_token",
            "ok" if bool(args.push_token) else "warn",
            "configured" if args.push_token else "unset (required when EDGE_PUSH_URL is set)",
        )
    else:
        add_check("edge_push_url", "warn", "unset (local print/output-file mode only)")

    proc_ok = os.path.exists("/proc/uptime") and os.path.exists("/proc/meminfo")
    add_check("host_proc_metrics", "ok" if proc_ok else "warn", "/proc/uptime and /proc/meminfo readable" if proc_ok else "limited host /proc metrics")
    add_check("systemctl_cli", "ok" if shutil.which("systemctl") else "warn", shutil.which("systemctl") or "not installed")
    add_check("docker_cli", "ok" if shutil.which("docker") else "warn", shutil.which("docker") or "not installed")

    # Verify zero-knowledge sanitizer self-check
    try:
        test_snap = build_sanitized_snapshot(
            {"queries": {"total": 10, "blocked": 2, "cached": 5, "forwarded": 3}},
            {"history": [{"timestamp": 1797173100, "total": 10, "blocked": 2, "cached": 5, "forwarded": 3}]},
            {"ftl_up": True, "unbound_up": True, "doh_up": False, "log2ram_up": False, "dnssec_recursive": True, "cpu_temp_c": 0.0, "cpu_pct": 0.0, "nprocs": 4, "procs": 1, "load_1": 0.0, "load_5": 0.0, "load_15": 0.0, "mem_used_pct": 0.0, "log_used_pct": 0.0, "uptime_sec": 1},
            now_ts=1797173105,
            node_id=node_id_val or 1,
        )
        _, enc = compact_snapshot(test_snap)
        add_check("zero_knowledge_guard", "ok", f"verified ({len(enc)} bytes sample payload, 0 string values)")
    except Exception as exc:
        add_check("zero_knowledge_guard", "error", str(exc))

    has_errors = any(c["status"] == "error" for c in checks)
    has_warnings = any(c["status"] == "warn" for c in checks)
    overall = "error" if has_errors else ("warn" if has_warnings else "ok")
    report = {
        "tool": "pihole-edge-pulse",
        "version": VERSION,
        "status": overall,
        "ok": not has_errors,
        "checks": checks,
    }
    if getattr(args, "json_out", False) or getattr(args, "print_json", False):
        print(json.dumps(report, indent=2))
    else:
        print(f"pihole-edge-pulse v{VERSION} doctor: {overall.upper()}")
        for c in checks:
            print(f"  [{c['status'].upper():5s}] {c['check']}: {c['detail']}")
    return 1 if has_errors else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-knowledge Pi-hole v6 aggregate telemetry exporter.")
    parser.add_argument("--pihole-url", default=os.environ.get("PIHOLE_API_URL", "https://127.0.0.1"))
    parser.add_argument("--sni-host", default=os.environ.get("PIHOLE_TLS_HOST", "pi.hole"))
    parser.add_argument("--ca-cert", default=os.environ.get("PIHOLE_CA_CERT", "/etc/pihole/tls_ca.crt"))
    parser.add_argument("--insecure", action="store_true", default=os.environ.get("PIHOLE_INSECURE", "") == "1")
    parser.add_argument("--password", default=os.environ.get("PIHOLE_PASSWORD", ""))
    parser.add_argument("--push-url", default=os.environ.get("EDGE_PUSH_URL", ""))
    parser.add_argument("--push-token", default=os.environ.get("EDGE_PUSH_TOKEN", ""))
    parser.add_argument("--node-id", default=(os.environ.get("EDGE_NODE_ID") or "1"))
    parser.add_argument("--doh-container", default=os.environ.get("PIHOLE_DOH_CONTAINER", "pihole-doh"))
    parser.add_argument("--output-file", default=os.environ.get("EDGE_OUTPUT_FILE", ""))
    parser.add_argument("--input-fixture", default="", help="Optional local JSON fixture bundle for offline --dry-run testing")
    parser.add_argument("--dry-run", action="store_true", help="Scrape/sanitize and validate payload without pushing to edge or writing output files")
    parser.add_argument("--doctor", action="store_true", help="Run read-only environment and configuration diagnostics and exit")
    parser.add_argument("--json", dest="json_out", action="store_true", help="Format --doctor or --dry-run output as JSON")
    parser.add_argument("--print-json", action="store_true", help="Print sanitized snapshot JSON to stdout")
    parser.add_argument("--selftest", action="store_true", help="Run zero-knowledge schema self-test and exit")
    parser.add_argument("--version", action="version", version=f"pihole-edge-pulse {VERSION}")
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest()

    if args.doctor:
        return run_doctor(args)

    node_id_val, node_id_err = _parse_int_opt(args.node_id, 1, 4)
    if node_id_val is None:
        msg = f"ERROR: Invalid --node-id / EDGE_NODE_ID: {node_id_err}"
        if args.json_out:
            print(json.dumps({"ok": False, "error": msg}))
        else:
            print(msg, file=sys.stderr)
        return 2
    args.node_id = node_id_val

    scrape_meta: dict[str, Any] = {"rotations": 0, "optional_errors": [], "logged_out_sessions": 0}
    if args.input_fixture:
        try:
            with open(args.input_fixture, "r", encoding="utf-8") as fh:
                fx = json.load(fh)
            if not isinstance(fx, dict):
                raise ValueError("Fixture root must be a JSON object")
        except Exception as exc:
            msg = f"ERROR: Failed to read --input-fixture {args.input_fixture!r}: {exc}"
            if args.json_out:
                print(json.dumps({"ok": False, "error": msg}))
            else:
                print(msg, file=sys.stderr)
            return 2
        summary_raw = fx.get("summary") if isinstance(fx.get("summary"), dict) else {}
        history_raw = fx.get("history") if isinstance(fx.get("history"), dict) else {}
        clients_hist_raw = fx.get("clients_history") if isinstance(fx.get("clients_history"), dict) else None
        upstreams_raw = fx.get("upstreams") if isinstance(fx.get("upstreams"), dict) else None
        system_raw = fx.get("system") if isinstance(fx.get("system"), dict) else None
        version_raw = fx.get("version") if isinstance(fx.get("version"), dict) else None
        node_health = (
            fx["node_health"]
            if isinstance(fx.get("node_health"), dict)
            else collect_node_health(system_raw=system_raw, ftl_api_ok=True, doh_container=args.doh_container)
        )
    else:
        if not args.password:
            msg = "ERROR: PIHOLE_PASSWORD (or --password) is required."
            if args.json_out:
                print(json.dumps({"ok": False, "error": msg}))
            else:
                print(msg, file=sys.stderr)
            return 2

        ca_cert = args.ca_cert if (args.ca_cert and os.path.exists(args.ca_cert)) else None
        client = PiholeLocalClient(
            base_url=args.pihole_url,
            sni_host=args.sni_host,
            ca_cert=ca_cert,
            insecure=args.insecure,
        )
        try:
            (
                summary_raw,
                history_raw,
                clients_hist_raw,
                upstreams_raw,
                system_raw,
                version_raw,
                scrape_meta,
            ) = scrape_pihole_metrics(client, args.password)
        except Exception as exc:
            msg = f"ERROR: {exc}"
            if args.json_out:
                print(json.dumps({"ok": False, "error": msg}))
            else:
                print(msg, file=sys.stderr)
            return 1
        node_health = collect_node_health(system_raw=system_raw, ftl_api_ok=True, doh_container=args.doh_container)

    snapshot = build_sanitized_snapshot(
        summary_raw,
        history_raw,
        node_health,
        clients_hist_raw=clients_hist_raw,
        upstreams_raw=upstreams_raw,
        version_raw=version_raw,
        node_id=args.node_id,
    )
    snapshot, compacted_bytes = compact_snapshot(snapshot)

    if args.dry_run:
        dry_report = {
            "ok": True,
            "dry_run": True,
            "version": VERSION,
            "node_id": snapshot["node_id"],
            "payload_bytes": len(compacted_bytes),
            "within_worker_limit": len(compacted_bytes) <= 98304,
            "zero_strings_verified": True,
            "buckets": len(snapshot["history"]),
            "client_vectors": len(snapshot["clients_history"]),
            "summary_total": snapshot["summary"]["total"],
            "summary_blocked": snapshot["summary"]["blocked"],
            "session_rotations": scrape_meta.get("rotations", 0),
            "push_skipped": True,
            "output_file_skipped": bool(args.output_file),
            "snapshot": snapshot if args.print_json else None,
        }
        if not args.print_json:
            dry_report.pop("snapshot", None)
        if args.json_out or args.print_json:
            print(json.dumps(dry_report if args.json_out else snapshot, indent=2))
        else:
            print(
                f"Dry-run OK (v{VERSION}): node={snapshot['node_id']} total={snapshot['summary']['total']} "
                f"blocked={snapshot['summary']['blocked']} buckets={len(snapshot['history'])} "
                f"payload={len(compacted_bytes)}B (push skipped)"
            )
        return 0

    if args.output_file:
        tmp_path = f"{args.output_file}.tmp.{os.getpid()}"
        try:
            with open(tmp_path, "wb") as fh:
                fh.write(compacted_bytes)
            os.replace(tmp_path, args.output_file)
        except Exception:
            try:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
            except OSError:
                pass
            raise

    if args.print_json or args.json_out:
        print(json.dumps(snapshot, indent=2))

    if args.push_url:
        if not args.push_token:
            msg = "ERROR: EDGE_PUSH_TOKEN (or --push-token) is required when --push-url is set."
            if args.json_out:
                print(json.dumps({"ok": False, "error": msg}))
            else:
                print(msg, file=sys.stderr)
            return 2
        try:
            res = push_to_edge(args.push_url, args.push_token, snapshot)
        except Exception as exc:
            msg = f"ERROR: Edge push failed: {exc}"
            if args.json_out:
                print(json.dumps({"ok": False, "error": msg}))
            else:
                print(msg, file=sys.stderr)
            return 1
        if not (args.print_json or args.json_out):
            print(
                f"Pushed sanitized snapshot: total={snapshot['summary']['total']} "
                f"blocked={snapshot['summary']['blocked']} buckets={len(snapshot['history'])} -> {res}"
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
