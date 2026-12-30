#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Comprehensive offline/mocked test suite for pihole-edge-pulse, pihole-ha-updater, and worker.js."""

from __future__ import annotations

import contextlib
import fcntl
import io
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import pihole_edge_pulse as pulse
import pihole_ha_updater as updater


def _sample_pihole_payloads() -> dict[str, dict]:
    return {
        "summary": {
            "queries": {
                "total": 45210,
                "blocked": 9123,
                "percent_blocked": 20.179,
                "unique_domains": 1204,
                "forwarded": 4110,
                "cached": 31977,
                "frequency": 1.18,
                "types": {"A": 25000, "AAAA": 18000, "HTTPS": 1200, "SVCB": 110, "PTR": 400, "TXT": 300, "MX": 200},
                "replies": {"IP": 32000, "CNAME": 9500, "NODATA": 2800, "NXDOMAIN": 600, "SERVFAIL": 10, "DNSSEC": 300},
            },
            "clients": {"active": 22, "total": 25, "leaked_host": "private-workstation.local"},
            "gravity": {"domains_being_blocked": 980450, "last_update": 1797150000},
            "top_domain": "secret.example.invalid",
        },
        "history": {
            "history": [
                {"timestamp": 1797173100, "total": 410, "blocked": 82, "cached": 290, "forwarded": 38, "domain": "nope.invalid"},
                {"timestamp": 1797173700, "total": 395, "blocked": 71, "cached": 280, "forwarded": 44},
            ]
        },
        "clients_history": {
            "clients": {
                "192.0.2.10": {"name": "laptop.internal", "total": 500},
                "192.0.2.11": {"name": "phone.internal", "total": 250},
            },
            "history": [
                {"timestamp": 1797173100, "data": {"192.0.2.10": 260, "192.0.2.11": 110}},
                {"timestamp": 1797173700, "data": {"192.0.2.10": 240, "192.0.2.11": 140}},
            ],
        },
        "upstreams": {
            "upstreams": [
                {"ip": "blocklist", "name": "blocklist", "port": -1, "count": 9123},
                {"ip": "cache", "name": "cache", "port": -1, "count": 31977},
                {"ip": "127.0.0.1", "name": "localhost", "port": 5335, "count": 3400},
                {"ip": "198.51.100.10", "name": "pihole-doh", "port": 5053, "count": 510},
                {"ip": "192.0.2.1", "name": "router.internal", "port": 53, "count": 150},
                {"ip": "203.0.113.5", "name": "custom-fwd", "port": 853, "count": 50},
            ]
        },
        "system": {
            "system": {
                "procs": 112,
                "cpu": {"%cpu": 4.2, "nprocs": 4, "load": {"raw": [0.32, 0.25, 0.18]}},
                "memory": {"ram": {"%used": 14.6}},
            }
        },
        "version": {
            "version": {
                "core": {"local": {"version": "v6.8"}, "remote": {"version": "v6.9"}},
                "ftl": {"local": {"version": "v6.9.2"}, "remote": {"version": "v6.9.2"}},
                "web": {"local": {"version": "v6.6.3"}, "remote": {"version": "v6.6.3"}},
            }
        },
    }


class _MockPiholeServer:
    """Ephemeral localhost mock Pi-hole v6 FTL API with configurable 401 session rotation."""

    def __init__(self, expected_password: str = "s3cr3t", rotate_on_path: str | None = None) -> None:
        self.expected_password = expected_password
        self.rotate_on_path = rotate_on_path
        self.rotated_once = False
        self.issued_sids: list[str] = []
        self.deleted_sids: list[str] = []
        self.active_sids: set[str] = set()
        self.payloads = _sample_pihole_payloads()
        self.server: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def __enter__(self) -> "_MockPiholeServer":
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args) -> None:
                pass

            def _send_json(self, code: int, obj: dict) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0") or "0")
                body = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
                if self.path == "/api/auth":
                    if body.get("password") != outer.expected_password:
                        self._send_json(401, {"error": "invalid_password"})
                        return
                    sid = f"sid_{len(outer.issued_sids) + 1}"
                    outer.issued_sids.append(sid)
                    outer.active_sids.add(sid)
                    self._send_json(200, {"session": {"sid": sid, "csrf": f"csrf_{sid}", "valid": True}})
                    return
                self._send_json(404, {"error": "not_found"})

            def do_DELETE(self) -> None:
                sid = self.headers.get("X-FTL-SID", "")
                if self.path == "/api/auth":
                    outer.deleted_sids.append(sid)
                    outer.active_sids.discard(sid)
                    self._send_json(204 if False else 200, {"ok": True})
                    return
                self._send_json(404, {"error": "not_found"})

            def do_GET(self) -> None:
                sid = self.headers.get("X-FTL-SID", "")
                if sid not in outer.active_sids:
                    self._send_json(401, {"error": "session_expired"})
                    return
                if outer.rotate_on_path and self.path == outer.rotate_on_path and not outer.rotated_once:
                    outer.rotated_once = True
                    outer.active_sids.discard(sid)
                    self._send_json(401, {"error": "session_rotated"})
                    return
                routes = {
                    "/api/stats/summary": outer.payloads["summary"],
                    "/api/history": outer.payloads["history"],
                    "/api/history/clients": outer.payloads["clients_history"],
                    "/api/stats/upstreams": outer.payloads["upstreams"],
                    "/api/info/system": outer.payloads["system"],
                    "/api/info/version": outer.payloads["version"],
                }
                if self.path in routes:
                    self._send_json(200, routes[self.path])
                    return
                self._send_json(404, {"error": "not_found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    @property
    def base_url(self) -> str:
        assert self.server is not None
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def __exit__(self, *_exc) -> bool:
        if self.server:
            self.server.shutdown()
            self.server.server_close()
        return False


class _MockUdpDnsServer:
    """Ephemeral localhost UDP DNS responder for HA peer-gate testing."""

    def __init__(self, mode: str = "ok") -> None:
        self.mode = mode  # "ok" | "servfail" | "bad_txid" | "silent"
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.requests_seen = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                pkt, addr = self.sock.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            self.requests_seen += 1
            if len(pkt) < 12 or self.mode == "silent":
                continue
            txid = struct.unpack("!H", pkt[:2])[0]
            if self.mode == "ok":
                reply = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + b"\x00"
            elif self.mode == "servfail":
                reply = struct.pack("!HHHHHH", txid, 0x8182, 1, 0, 0, 0) + b"\x00"
            else:  # bad_txid
                reply = struct.pack("!HHHHHH", (txid + 1) & 0xFFFF, 0x8180, 1, 1, 0, 0) + b"\x00"
            self.sock.sendto(reply, addr)

    def __enter__(self) -> "_MockUdpDnsServer":
        self.thread.start()
        return self

    def __exit__(self, *_exc) -> bool:
        self._stop.set()
        self.thread.join(timeout=2)
        self.sock.close()
        return False


class TestPiholeEdgePulse(unittest.TestCase):
    def test_session_auth_rotation_and_guaranteed_logout(self) -> None:
        # Simulate Pi-hole FTL expiring sid_1 right when /api/history is requested
        with _MockPiholeServer(expected_password="pw123", rotate_on_path="/api/history") as mock_srv:
            client = pulse.PiholeLocalClient(mock_srv.base_url)
            summary, history, clients_h, upstreams, sys_raw, ver_raw, meta = pulse.scrape_pihole_metrics(client, "pw123")

            self.assertEqual(mock_srv.issued_sids, ["sid_1", "sid_2"])
            self.assertEqual(mock_srv.deleted_sids, ["sid_2"])
            self.assertEqual(mock_srv.active_sids, set())
            self.assertEqual(meta["rotations"], 1)
            self.assertEqual(meta["logged_out_sessions"], 1)
            self.assertEqual(summary["queries"]["total"], 45210)
            self.assertEqual(len(history["history"]), 2)
            self.assertIsNotNone(clients_h)
            self.assertIsNotNone(upstreams)
            self.assertIsNotNone(sys_raw)
            self.assertIsNotNone(ver_raw)

    def test_session_logout_on_mid_scrape_error(self) -> None:
        with _MockPiholeServer(expected_password="pw123") as mock_srv:
            client = pulse.PiholeLocalClient(mock_srv.base_url)
            with self.assertRaises(pulse.PiholeAPIError):
                with pulse.PiholeSessionManager(client, "pw123") as sess:
                    sess.request_json("GET", "/api/does/not/exist")
            self.assertEqual(mock_srv.issued_sids, ["sid_1"])
            self.assertEqual(mock_srv.deleted_sids, ["sid_1"])
            self.assertEqual(mock_srv.active_sids, set())

    def test_zero_knowledge_sanitization_and_compaction(self) -> None:
        raw = _sample_pihole_payloads()
        # Generate 150 buckets and 14 clients to exercise top-10 + Other folding AND byte-budget compaction
        big_hist = []
        big_clients_hist = []
        base_ts = 1797100200
        for i in range(150):
            ts = base_ts + i * 600
            big_hist.append({"timestamp": ts, "total": 500 + i, "blocked": 100, "cached": 300, "forwarded": 100, "domain": f"leak{i}.internal"})
            slot_data = {f"192.0.2.{c + 1}": (20 - c) * 10 + (i % 7) for c in range(14)}
            big_clients_hist.append({"timestamp": ts, "data": slot_data})

        snap = pulse.build_sanitized_snapshot(
            raw["summary"],
            {"history": big_hist},
            {
                "ftl_up": True, "unbound_up": True, "doh_up": True, "log2ram_up": True,
                "dnssec_recursive": True, "cpu_temp_c": 41.2, "cpu_pct": 3.4, "nprocs": 4,
                "procs": 90, "load_1": 0.2, "load_5": 0.15, "load_15": 0.1,
                "mem_used_pct": 12.1, "log_used_pct": 4.5, "uptime_sec": 86400,
            },
            clients_hist_raw={"history": big_clients_hist},
            upstreams_raw=raw["upstreams"],
            version_raw=raw["version"],
            now_ts=1797190000,
            node_id=2,
        )
        pulse._assert_no_strings(snap)
        # 14 clients -> top 10 + 1 Other aggregate = 11 rows
        self.assertEqual(len(snap["clients_history"]), 11)
        self.assertEqual(snap["versions"], {"core": [6, 8], "ftl": [6, 9, 2], "web": [6, 6, 3], "updates_available": 1})
        self.assertEqual(snap["upstreams"]["unbound"], 3400)
        self.assertEqual(snap["upstreams"]["doh"], 510)
        self.assertEqual(snap["upstreams"]["lan_rev"], 150)
        self.assertEqual(snap["upstreams"]["other"], 50)

        # Compact aggressively to 6000 bytes and also verify tight budget trims below 12 buckets
        compacted, encoded = pulse.compact_snapshot(snap, max_bytes=6000)
        self.assertLessEqual(len(encoded), 6000)
        pulse._assert_no_strings(compacted)
        self.assertGreaterEqual(len(compacted["history"]), 12)
        tight_snap, tight_enc = pulse.compact_snapshot(snap, max_bytes=1200)
        self.assertLessEqual(len(tight_enc), 1200)
        self.assertLess(len(tight_snap["history"]), 12)
        pulse._assert_no_strings(tight_snap)
        for forbidden in ("secret.example.invalid", "private-workstation", "192.0.2.", "leak0.internal", "router.internal"):
            self.assertNotIn(forbidden, encoded.decode("utf-8"))

        # Verify _assert_no_strings catches injected strings
        bad = dict(snap)
        bad["evil"] = "domain.example"
        with self.assertRaises(AssertionError):
            pulse._assert_no_strings(bad)

    def test_push_to_edge_retry_and_auth_failfast(self) -> None:
        calls: list[dict] = []

        class EdgeHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args) -> None:
                pass

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(n)
                calls.append({"auth": self.headers.get("Authorization"), "bytes": len(body)})
                if self.headers.get("Authorization") != "Bearer good-token":
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b'{"error":"unauthorized"}')
                    return
                if len(calls) == 1:
                    self.send_response(503)
                    self.end_headers()
                    self.wfile.write(b'{"error":"transient"}')
                    return
                resp = json.dumps({"ok": True, "node_id": 1}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), EdgeHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/api/sinkhole"
            snap = pulse.build_sanitized_snapshot(
                {"queries": {"total": 10, "blocked": 2, "cached": 6, "forwarded": 2}},
                {"history": [{"timestamp": 1797173100, "total": 10, "blocked": 2, "cached": 6, "forwarded": 2}]},
                {"ftl_up": True, "unbound_up": True, "doh_up": False, "log2ram_up": False, "dnssec_recursive": True, "cpu_temp_c": 0.0, "cpu_pct": 0.0, "nprocs": 4, "procs": 1, "load_1": 0.0, "load_5": 0.0, "load_15": 0.0, "mem_used_pct": 0.0, "log_used_pct": 0.0, "uptime_sec": 1},
                now_ts=1797173105,
            )
            # First attempt returns 503, second succeeds with 200
            res = pulse.push_to_edge(url, "good-token", snap, retries=2, backoff=0.01)
            self.assertTrue(res["ok"])
            self.assertEqual(len(calls), 2)

            # 401 fails fast without retrying
            calls.clear()
            with self.assertRaises(pulse.urllib.error.HTTPError) as ctx:
                pulse.push_to_edge(url, "wrong-token", snap, retries=2, backoff=0.01)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()
            self.assertEqual(len(calls), 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cli_doctor_and_dry_run_modes(self) -> None:
        # 1. --doctor --json works offline without password and never leaks secrets
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = pulse.main(["--doctor", "--json", "--password", "SUPER_SECRET_PW", "--push-token", "SUPER_SECRET_TOK"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertNotIn("SUPER_SECRET_PW", out)
        self.assertNotIn("SUPER_SECRET_TOK", out)
        doc = json.loads(out)
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["version"], pulse.VERSION)

        # 2. --doctor rejects invalid URL scheme, non-integer EDGE_NODE_ID, and out-of-range node_id
        buf_err = io.StringIO()
        with contextlib.redirect_stdout(buf_err):
            rc_bad = pulse.main(["--doctor", "--json", "--pihole-url", "ftp://bad.host", "--node-id", "99"])
        self.assertEqual(rc_bad, 1)
        doc_bad = json.loads(buf_err.getvalue())
        self.assertFalse(doc_bad["ok"])

        with mock.patch.dict(os.environ, {"EDGE_NODE_ID": "abc"}):
            with self.assertRaises(SystemExit) as help_cm:
                with contextlib.redirect_stdout(io.StringIO()):
                    pulse.main(["--help"])
            self.assertEqual(help_cm.exception.code, 0)
            buf_env_bad = io.StringIO()
            with contextlib.redirect_stdout(buf_env_bad):
                rc_env_bad = pulse.main(["--doctor", "--json"])
            self.assertEqual(rc_env_bad, 1)
            self.assertFalse(json.loads(buf_env_bad.getvalue())["ok"])

        # Non-range node_id fails cleanly in normal/dry-run mode too
        buf_n9 = io.StringIO()
        with contextlib.redirect_stdout(buf_n9):
            rc_n9 = pulse.main(["--dry-run", "--json", "--node-id", "9"])
        self.assertEqual(rc_n9, 2)
        self.assertFalse(json.loads(buf_n9.getvalue())["ok"])

        # 3. --dry-run --json against mock Pi-hole scrapes, closes session, NEVER writes output_file or pushes
        with tempfile.TemporaryDirectory(prefix="pep_dry_") as td:
            out_file = Path(td) / "should_not_exist.json"
            with _MockPiholeServer(expected_password="pw123") as mock_srv:
                buf_dry = io.StringIO()
                with mock.patch.object(pulse, "push_to_edge") as m_push:
                    with contextlib.redirect_stdout(buf_dry):
                        rc_dry = pulse.main([
                            "--pihole-url", mock_srv.base_url,
                            "--password", "pw123",
                            "--push-url", "https://example.invalid/api/sinkhole",
                            "--push-token", "tok",
                            "--output-file", str(out_file),
                            "--dry-run",
                            "--json",
                        ])
                self.assertEqual(rc_dry, 0)
                m_push.assert_not_called()
                self.assertFalse(out_file.exists())
                self.assertEqual(mock_srv.active_sids, set())
                dry = json.loads(buf_dry.getvalue())
                self.assertTrue(dry["ok"])
                self.assertTrue(dry["dry_run"])
                self.assertTrue(dry["zero_strings_verified"])
                self.assertTrue(dry["push_skipped"])
                self.assertEqual(dry["summary_total"], 45210)

        # 4. --dry-run with offline --input-fixture
        with tempfile.TemporaryDirectory(prefix="pep_fx_") as td:
            fx_path = Path(td) / "fixture.json"
            fx_path.write_text(json.dumps(_sample_pihole_payloads()), encoding="utf-8")
            buf_fx = io.StringIO()
            with contextlib.redirect_stdout(buf_fx):
                rc_fx = pulse.main(["--dry-run", "--json", "--input-fixture", str(fx_path), "--node-id", "2"])
            self.assertEqual(rc_fx, 0)
            fx_res = json.loads(buf_fx.getvalue())
            self.assertEqual(fx_res["node_id"], 2)
            self.assertEqual(fx_res["summary_total"], 45210)


class TestPiholeHAUpdater(unittest.TestCase):
    def test_udp_dns_probe_against_ephemeral_responder(self) -> None:
        with _MockUdpDnsServer(mode="ok") as dns_ok:
            self.assertTrue(updater.probe_dns_udp("127.0.0.1", dns_ok.port, "cloudflare.com", timeout=1.0, retries=1))
            self.assertGreaterEqual(dns_ok.requests_seen, 1)

        with _MockUdpDnsServer(mode="servfail") as dns_sf:
            self.assertFalse(updater.probe_dns_udp("127.0.0.1", dns_sf.port, "cloudflare.com", timeout=0.5, retries=1))

        with _MockUdpDnsServer(mode="bad_txid") as dns_tx:
            self.assertFalse(updater.probe_dns_udp("127.0.0.1", dns_tx.port, "cloudflare.com", timeout=0.5, retries=1))

        with self.assertRaises(ValueError):
            updater.build_dns_query("", 1)

    def test_ha_updater_doctor_and_native_failover_gating(self) -> None:
        # 1. --doctor --json valid & invalid checks
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = updater.main(["--doctor", "--json", "--mode", "native", "--peer-dns-ip", "192.0.2.2"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["version"], updater.VERSION)

        buf_bad = io.StringIO()
        with contextlib.redirect_stdout(buf_bad):
            rc_bad = updater.main(["--doctor", "--json", "--peer-dns-ip", "not-an-ip", "--daily-gravity-spec", "bad cron"])
        self.assertEqual(rc_bad, 1)

        # Reject invalid HA_UPDATER_MODE, non-integer PEER_DNS_PORT, and shell metacharacters in cron spec
        with mock.patch.dict(os.environ, {"HA_UPDATER_MODE": "bogus", "PEER_DNS_PORT": "notaport"}):
            with self.assertRaises(SystemExit) as help_cm:
                with contextlib.redirect_stdout(io.StringIO()):
                    updater.main(["--help"])
            self.assertEqual(help_cm.exception.code, 0)
            buf_bogus = io.StringIO()
            with contextlib.redirect_stdout(buf_bogus):
                rc_bogus = updater.main(["--doctor", "--json", "--daily-gravity-spec", "* * * * *;id"])
            self.assertEqual(rc_bogus, 1)
            bogus_doc = json.loads(buf_bogus.getvalue())
            self.assertFalse(bogus_doc["ok"])
            by_name = {c["check"]: c["status"] for c in bogus_doc["checks"]}
            self.assertEqual(by_name["mode"], "error")
            self.assertEqual(by_name["peer_dns_port"], "error")
            self.assertEqual(by_name["daily_gravity_spec"], "error")

        with tempfile.TemporaryDirectory(prefix="pha_cron_") as td:
            with self.assertRaises(ValueError):
                updater.ensure_daily_gravity_cron(str(Path(td) / "daily"), "* * * * *;id")

        # 2. Native mode defers update when HA peer DNS fails (zero pihole -up calls!)
        with tempfile.TemporaryDirectory(prefix="pha_nat_") as td:
            tdp = Path(td)
            ver_f = tdp / "versions"
            ver_f.write_text("CORE_VERSION=v6.7\nGITHUB_CORE_VERSION=v6.8\nFTL_VERSION=v6.9\nGITHUB_FTL_VERSION=v6.9\n", encoding="utf-8")
            daily_cron = tdp / "pihole-gravity-daily"
            pcron = tdp / "pihole"
            pcron.write_text("15 3 * * 7 pihole pihole updateGravity\n", encoding="utf-8")
            lock_f = tdp / "updater.lock"

            with _MockUdpDnsServer(mode="servfail") as dead_peer:
                ran_cmds: list[list[str]] = []

                def fake_run(cmd, **_kw):
                    ran_cmds.append(cmd)
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

                with mock.patch.object(updater, "_run", side_effect=fake_run):
                    rc_def = updater.main([
                        "--mode", "native",
                        "--peer-dns-ip", "127.0.0.1",
                        "--peer-dns-port", str(dead_peer.port),
                        "--versions-file", str(ver_f),
                        "--daily-gravity-cron", str(daily_cron),
                        "--pihole-cron", str(pcron),
                        "--lock-file", str(lock_f),
                        "--no-trigger-edge-pulse",
                    ])
                self.assertEqual(rc_def, 0)
                self.assertFalse(any("-up" in c for c in ran_cmds))
                self.assertTrue(daily_cron.exists())
                self.assertIn("# [managed by pihole-ha-updater daily cron]", pcron.read_text(encoding="utf-8"))

            # 3. Native mode dry-run with healthy peer does NOT run pihole -up
            with _MockUdpDnsServer(mode="ok") as healthy_peer:
                with mock.patch.object(updater, "_run") as m_run:
                    rc_dry = updater.main([
                        "--mode", "native",
                        "--dry-run",
                        "--peer-dns-ip", "127.0.0.1",
                        "--peer-dns-port", str(healthy_peer.port),
                        "--versions-file", str(ver_f),
                        "--lock-file", str(lock_f),
                    ])
                self.assertEqual(rc_dry, 0)
                m_run.assert_not_called()

    def test_docker_mode_rollback_on_unhealthy_upgrade(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pha_doc_") as td:
            tdp = Path(td)
            (tdp / "compose.yaml").write_text("services:\n  pihole:\n    image: pihole/pihole:latest\n", encoding="utf-8")
            lock_f = tdp / "updater.lock"
            calls: list[list[str]] = []

            def fake_run(cmd, **_kw):
                calls.append(cmd)
                if cmd[:3] == ["docker", "inspect", "-f"]:
                    # Before pull: running with old_digest; after up -d: unhealthy!
                    if any("up" in c for c in calls):
                        return subprocess.CompletedProcess(cmd, 0, stdout="sha256:new111|pihole/pihole:latest|true|unhealthy\n", stderr="")
                    return subprocess.CompletedProcess(cmd, 0, stdout="sha256:old000|pihole/pihole:latest|true|healthy\n", stderr="")
                if cmd[:3] == ["docker", "image", "inspect"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="sha256:new111\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with _MockUdpDnsServer(mode="ok") as healthy_peer:
                with mock.patch.object(updater, "_run", side_effect=fake_run), \
                     mock.patch.object(updater, "probe_dns_udp", side_effect=lambda host, port=53, *a, **k: port == healthy_peer.port), \
                     mock.patch.object(updater.time, "sleep", return_value=None), \
                     mock.patch.object(updater.time, "time", side_effect=[100.0, 101.0, 200.0]):
                    rc = updater.main([
                        "--mode", "docker",
                        "--compose-dir", str(tdp),
                        "--pihole-container", "pihole",
                        "--doh-container", "",
                        "--nebula-container", "",
                        "--peer-dns-ip", "127.0.0.1",
                        "--peer-dns-port", str(healthy_peer.port),
                        "--lock-file", str(lock_f),
                        "--no-trigger-edge-pulse",
                    ])
            self.assertEqual(rc, 1)
            # Verify rollback re-tagged old image digest and re-ran docker compose up -d
            self.assertIn(["docker", "tag", "sha256:old000", "pihole/pihole:latest"], calls)

    def test_lockfile_prevents_concurrent_execution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pha_lock_") as td:
            lock_f = Path(td) / "updater.lock"
            with open(lock_f, "w", encoding="utf-8") as fh:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    rc = updater.main(["--mode", "native", "--dry-run", "--lock-file", str(lock_f)])
                    self.assertEqual(rc, 0)
                finally:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


class TestCloudflareWorkerLogic(unittest.TestCase):
    def test_worker_auth_sanitization_and_ha_merge(self) -> None:
        deno = shutil.which("deno")
        if not deno:
            self.skipTest("deno not installed for worker.js verification")

        worker_url = (REPO_ROOT / "worker" / "worker.js").resolve().as_uri()
        js_harness = f"""
import worker, {{ sanitizePayload, mergeNodeSnapshots, timingSafeEqualStr, normBucketTs }} from {json.dumps(worker_url)};

function assert(cond, msg) {{
  if (!cond) throw new Error("Assertion failed: " + msg);
}}

assert(timingSafeEqualStr("abc", "abc") === true, "equal strings");
assert(timingSafeEqualStr("abc", "abd") === false, "diff strings");
assert(timingSafeEqualStr("abc", "ab") === false, "diff len");
assert(normBucketTs(1797173155) === 1797173100, "bucket norm");

// Mock KV + ctx
const kvStore = new Map();
const env = {{
  PUSH_TOKEN: "edge-secret-token",
  YUUP_SINKHOLE_KV: {{
    async get(k) {{ return kvStore.has(k) ? kvStore.get(k) : null; }},
    async put(k, v) {{ kvStore.set(k, v); }},
  }},
}};
const ctx = {{ waitUntil(_p) {{}} }};

// 1. OPTIONS CORS preflight
const optResp = await worker.fetch(new Request("https://edge.example/api/sinkhole", {{ method: "OPTIONS" }}), env, ctx);
assert(optResp.status === 204, "OPTIONS 204");

// 2. Empty GET -> 503 awaiting_initial_push
const emptyResp = await worker.fetch(new Request("https://edge.example/api/sinkhole", {{ method: "GET" }}), env, ctx);
assert(emptyResp.status === 503, "Empty GET 503");

// 3. Unauthorized POST -> 401
const unauth = await worker.fetch(new Request("https://edge.example/api/sinkhole", {{
  method: "POST",
  headers: {{ Authorization: "Bearer wrong" }},
  body: "{{}}",
}}), env, ctx);
assert(unauth.status === 401, "POST 401");

// 4. Oversized POST (>98304 bytes) -> 413
const bigResp = await worker.fetch(new Request("https://edge.example/api/sinkhole", {{
  method: "POST",
  headers: {{ Authorization: "Bearer edge-secret-token" }},
  body: "x".repeat(99000),
}}), env, ctx);
assert(bigResp.status === 413, "POST 413");

// 5. Malformed JSON -> 400
const badJson = await worker.fetch(new Request("https://edge.example/api/sinkhole", {{
  method: "POST",
  headers: {{ Authorization: "Bearer edge-secret-token" }},
  body: "{{not-json",
}}), env, ctx);
assert(badJson.status === 400, "POST 400");

// 6. Push Node 1 and Node 2 with injected strings that MUST be dropped
const nowSec = Math.floor(Date.now() / 1000);
const node1 = {{
  node_id: 1,
  generated_at: nowSec - 30,
  leaked_domain: "secret.internal",
  versions: {{ core: [6, 8], ftl: [6, 9, 1], web: [6, 6, 2], updates_available: 0 }},
  summary: {{ total: 1000, blocked: 250, percent_blocked: 25, cached: 600, forwarded: 150, unique_domains: 120, domains_being_blocked: 900000, active_clients: 18, frequency: 0.9, gravity_last_update: nowSec - 3600 }},
  types: {{ A: 600, AAAA: 300, HTTPS: 100, SVCB: 0, PTR: 0, OTHER: 0 }},
  replies: {{ IP: 700, CNAME: 200, NODATA: 100, NXDOMAIN: 0, SERVFAIL: 0, OTHER: 0 }},
  upstreams: {{ cache: 600, blocklist: 250, unbound: 150, doh: 0, lan_rev: 0, other: 0 }},
  node: {{ ftl_up: true, unbound_up: true, doh_up: false, log2ram_up: true, dnssec_recursive: true, cpu_temp_c: 45.2, cpu_pct: 2.1, nprocs: 4, procs: 100, load_1: 0.1, load_5: 0.1, load_15: 0.1, mem_used_pct: 10.5, log_used_pct: 5.0, uptime_sec: 10000 }},
  history: [{{ t: 1797173100, total: 100, blocked: 25, cached: 60, forwarded: 15 }}],
  clients_history: [[70], [30]],
}};
const node2 = {{
  ...node1,
  node_id: 2,
  generated_at: nowSec - 15,
  versions: {{ core: [6, 8], ftl: [6, 9, 1], web: [6, 6, 2], updates_available: 1 }},
  summary: {{ ...node1.summary, total: 500, blocked: 50, percent_blocked: 10, cached: 350, forwarded: 100, domains_being_blocked: 910000, active_clients: 12, frequency: 0.4 }},
  upstreams: {{ cache: 350, blocklist: 50, unbound: 0, doh: 100, lan_rev: 0, other: 0 }},
  node: {{ ...node1.node, unbound_up: false, doh_up: true }},
  history: [{{ t: 1797173120, total: 50, blocked: 5, cached: 35, forwarded: 10 }}],
  clients_history: [[50]],
}};

for (const payload of [node1, node2]) {{
  const pr = await worker.fetch(new Request("https://edge.example/api/sinkhole", {{
    method: "POST",
    headers: {{ Authorization: "Bearer edge-secret-token", "Content-Type": "application/json" }},
    body: JSON.stringify(payload),
  }}), env, ctx);
  assert(pr.status === 200, "POST node 200");
}}

assert(kvStore.has("telemetry_node_1") && kvStore.has("telemetry_node_2"), "isolated per-node KV keys");
assert(!kvStore.get("telemetry_node_1").includes("secret.internal"), "worker stripped injected string");

// 7. GET merges Node 1 + Node 2 dynamically
const getResp = await worker.fetch(new Request("https://edge.example/api/sinkhole", {{ method: "GET" }}), env, ctx);
assert(getResp.status === 200, "GET merged 200");
const merged = await getResp.json();
assert(merged.summary.total === 1500, "merged total 1500");
assert(merged.summary.blocked === 300, "merged blocked 300");
assert(merged.summary.percent_blocked === 20, "recomputed percent_blocked 20");
assert(merged.summary.domains_being_blocked === 910000, "max domains_being_blocked");
assert(merged.summary.active_clients === 18, "max active_clients");
assert(merged.upstreams.unbound === 150 && merged.upstreams.doh === 100, "merged upstreams");
assert(merged.node.unbound_up === true && merged.node.doh_up === true, "OR health flags");
assert(merged.versions.updates_available === 1, "summed online updates_available");
assert(merged.history.length === 1 && merged.history[0].total === 150, "normalized 10-min bucket merge");
assert(merged.instances.length === 2 && merged.instances.every(i => i.online), "both instances online");

// 8. Unsupported method -> 405
const putResp = await worker.fetch(new Request("https://edge.example/api/sinkhole", {{ method: "PUT" }}), env, ctx);
assert(putResp.status === 405, "PUT 405");

console.log("WORKER_TESTS_OK");
"""
        proc = subprocess.run(
            [deno, "eval", "--no-lock", js_harness],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Worker test failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}")
        self.assertIn("WORKER_TESTS_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
