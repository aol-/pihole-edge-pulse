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
import urllib.parse
import urllib.request
from typing import Any

VERSION = "1.4.0"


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
            tls_sock = self.ssl_ctx.wrap_socket(raw_sock, server_hostname=self.sni_host)
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            conn.sock = tls_sock
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

        try:
            conn.request(method, full_path, body=payload, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status >= 400:
                raise RuntimeError(f"Pi-hole API {method} {path} HTTP {resp.status}: {raw[:200]!r}")
            if not raw:
                return {}
            return json.loads(raw.decode("utf-8"))
        finally:
            conn.close()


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
        "node_id": max(1, min(_int(node_id, 16), 16)),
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


def push_to_edge(push_url: str, push_token: str, snapshot: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
    data = json.dumps(snapshot, separators=(",", ":")).encode("utf-8")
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
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw else {"ok": True}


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
            "192.168.1.99": {"name": "secret-laptop.home.arpa", "total": 420},
            "192.168.1.50": {"name": "pixel-phone.home.arpa", "total": 180},
        },
        "history": [
            {"timestamp": 1797173100, "data": {"192.168.1.99": 200, "192.168.1.50": 80}},
            {"timestamp": 1797173700, "data": {"192.168.1.99": 220, "192.168.1.50": 100}},
        ],
    }
    fake_upstreams = {
        "upstreams": [
            {"ip": "blocklist", "name": "blocklist", "port": -1, "count": 18344},
            {"ip": "cache", "name": "cache", "port": -1, "count": 64681},
            {"ip": "127.0.0.1", "name": "localhost", "port": 5335, "count": 5644},
            {"ip": "172.30.53.2", "name": "pihole-doh", "port": 53, "count": 412},
            {"ip": "192.168.1.1", "name": "gateway.home.arpa", "port": 53, "count": 567},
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
    for forbidden in ("private-bank.example.com", "should-never-appear", "leak.test", "192.168.1.99", "secret-laptop", "pixel-phone", "127.0.0.1", "172.30.53.2", "pihole-doh", "gateway.home.arpa", "v6.7", "v6.9.1", "master"):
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


def main() -> int:
    parser = argparse.ArgumentParser(description="Zero-knowledge Pi-hole v6 aggregate telemetry exporter.")
    parser.add_argument("--pihole-url", default=os.environ.get("PIHOLE_API_URL", "https://127.0.0.1"))
    parser.add_argument("--sni-host", default=os.environ.get("PIHOLE_TLS_HOST", "pi.hole"))
    parser.add_argument("--ca-cert", default=os.environ.get("PIHOLE_CA_CERT", "/etc/pihole/tls_ca.crt"))
    parser.add_argument("--insecure", action="store_true", default=os.environ.get("PIHOLE_INSECURE", "") == "1")
    parser.add_argument("--password", default=os.environ.get("PIHOLE_PASSWORD", ""))
    parser.add_argument("--push-url", default=os.environ.get("EDGE_PUSH_URL", ""))
    parser.add_argument("--push-token", default=os.environ.get("EDGE_PUSH_TOKEN", ""))
    parser.add_argument("--node-id", type=int, default=int(os.environ.get("EDGE_NODE_ID", "1") or "1"))
    parser.add_argument("--doh-container", default=os.environ.get("PIHOLE_DOH_CONTAINER", "pihole-doh"))
    parser.add_argument("--output-file", default=os.environ.get("EDGE_OUTPUT_FILE", ""))
    parser.add_argument("--print-json", action="store_true", help="Print sanitized snapshot JSON to stdout")
    parser.add_argument("--selftest", action="store_true", help="Run zero-knowledge schema self-test and exit")
    parser.add_argument("--version", action="version", version=f"pihole-edge-pulse {VERSION}")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()

    if not args.password:
        print("ERROR: PIHOLE_PASSWORD (or --password) is required.", file=sys.stderr)
        return 2

    ca_cert = args.ca_cert if (args.ca_cert and os.path.exists(args.ca_cert)) else None
    client = PiholeLocalClient(
        base_url=args.pihole_url,
        sni_host=args.sni_host,
        ca_cert=ca_cert,
        insecure=args.insecure,
    )

    auth = client.request_json("POST", "/api/auth", body={"password": args.password})
    session = auth.get("session") if isinstance(auth.get("session"), dict) else {}
    sid = session.get("sid") or auth.get("sid")
    if not sid:
        print("ERROR: Pi-hole API authentication failed (no session SID returned).", file=sys.stderr)
        return 1

    clients_hist_raw: dict[str, Any] | None = None
    upstreams_raw: dict[str, Any] | None = None
    system_raw: dict[str, Any] | None = None
    version_raw: dict[str, Any] | None = None
    try:
        hdrs = {"X-FTL-SID": str(sid)}
        summary_raw = client.request_json("GET", "/api/stats/summary", headers=hdrs)
        history_raw = client.request_json("GET", "/api/history", headers=hdrs)
        for endpoint, target in (
            ("/api/history/clients", "clients"),
            ("/api/stats/upstreams", "upstreams"),
            ("/api/info/system", "system"),
            ("/api/info/version", "version"),
        ):
            try:
                res_obj = client.request_json("GET", endpoint, headers=hdrs)
                if target == "clients":
                    clients_hist_raw = res_obj
                elif target == "upstreams":
                    upstreams_raw = res_obj
                elif target == "version":
                    version_raw = res_obj
                else:
                    system_raw = res_obj
            except Exception:
                pass
    finally:
        try:
            client.request_json("DELETE", "/api/auth", headers={"X-FTL-SID": str(sid)})
        except Exception:
            pass

    snapshot = build_sanitized_snapshot(
        summary_raw,
        history_raw,
        collect_node_health(system_raw=system_raw, ftl_api_ok=True, doh_container=args.doh_container),
        clients_hist_raw=clients_hist_raw,
        upstreams_raw=upstreams_raw,
        version_raw=version_raw,
        node_id=args.node_id,
    )

    if args.output_file:
        tmp_path = f"{args.output_file}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(snapshot, fh, separators=(",", ":"))
        os.replace(tmp_path, args.output_file)

    if args.print_json:
        print(json.dumps(snapshot, indent=2))

    if args.push_url:
        if not args.push_token:
            print("ERROR: EDGE_PUSH_TOKEN (or --push-token) is required when --push-url is set.", file=sys.stderr)
            return 2
        res = push_to_edge(args.push_url, args.push_token, snapshot)
        if not args.print_json:
            print(
                f"Pushed sanitized snapshot: total={snapshot['summary']['total']} "
                f"blocked={snapshot['summary']['blocked']} buckets={len(snapshot['history'])} -> {res}"
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
