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
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from typing import Any

VERSION = "1.0.0"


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


def collect_node_health(log_mount: str = "/var/log") -> dict[str, Any]:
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

    cpu_temp_c = 0.0
    for tpath in ("/sys/class/thermal/thermal_zone0/temp",):
        if os.path.exists(tpath):
            try:
                with open(tpath, "r", encoding="utf-8") as fh:
                    cpu_temp_c = _float(float(fh.read().strip()) / 1000.0, 120.0, 1)
            except Exception:
                pass

    uptime_sec = 0
    if os.path.exists("/proc/uptime"):
        try:
            with open("/proc/uptime", "r", encoding="utf-8") as fh:
                uptime_sec = _int(float(fh.read().split()[0]), 10**9)
        except Exception:
            pass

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

    log_used_pct = 0.0
    if os.path.exists(log_mount):
        try:
            du = shutil.disk_usage(log_mount)
            if du.total > 0:
                log_used_pct = _float((du.used / du.total) * 100.0, 100.0, 1)
        except Exception:
            pass

    return {
        "ftl_up": svc_active("pihole-FTL"),
        "unbound_up": svc_active("unbound"),
        "log2ram_up": svc_active("log2ram"),
        "dnssec_recursive": True,
        "cpu_temp_c": cpu_temp_c,
        "mem_used_pct": mem_used_pct,
        "log_used_pct": log_used_pct,
        "uptime_sec": uptime_sec,
    }


def build_sanitized_snapshot(
    summary_raw: dict[str, Any],
    history_raw: dict[str, Any],
    node_health: dict[str, Any],
    now_ts: int | None = None,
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

    return {
        "schema": 1,
        "generated_at": _int(now_ts if now_ts is not None else time.time(), 4 * 10**9),
        "summary": {
            "total": _int(q.get("total")),
            "blocked": _int(q.get("blocked")),
            "percent_blocked": _float(q.get("percent_blocked"), 100.0, 2),
            "cached": _int(q.get("cached")),
            "forwarded": _int(q.get("forwarded")),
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
        "node": node_health,
        "history": history,
    }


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
    snap = build_sanitized_snapshot(
        fake_summary,
        fake_history,
        {
            "ftl_up": True,
            "unbound_up": True,
            "log2ram_up": True,
            "dnssec_recursive": True,
            "cpu_temp_c": 44.2,
            "mem_used_pct": 16.5,
            "log_used_pct": 5.5,
            "uptime_sec": 432100,
        },
        now_ts=1797173705,
    )
    encoded = json.dumps(snap)
    assert "private-bank.example.com" not in encoded
    assert "should-never-appear" not in encoded
    assert "leak.test" not in encoded
    assert snap["summary"]["total"] == 89236
    assert snap["types"]["OTHER"] == 25
    assert snap["replies"]["OTHER"] == 170
    assert len(snap["history"]) == 2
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

    try:
        hdrs = {"X-FTL-SID": str(sid)}
        summary_raw = client.request_json("GET", "/api/stats/summary", headers=hdrs)
        history_raw = client.request_json("GET", "/api/history", headers=hdrs)
    finally:
        try:
            client.request_json("DELETE", "/api/auth", headers={"X-FTL-SID": str(sid)})
        except Exception:
            pass

    snapshot = build_sanitized_snapshot(summary_raw, history_raw, collect_node_health())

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
