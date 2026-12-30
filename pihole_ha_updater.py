#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""
pihole-ha-updater — Staggered, peer-gated automatic updater for Pi-hole v6 HA clusters.

Supports both:
  - Native Debian/Raspberry Pi OS installations (`--mode native`, via `pihole -up`,
    preserving dedicated daily Gravity cron snippets across installer rewrites).
  - Scoped Docker Compose stacks (`--mode docker`, via `docker compose pull` +
    `up -d`, with fast no-op digest checks, post-upgrade DNS/health verification,
    and automatic image-digest rollback on failure).

Before restarting Pi-hole on either node, probes the HA partner over UDP port 53
so a single-node outage or failed canary upgrade can never take down LAN DNS.
"""

from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

VERSION = "1.5.0"


def build_dns_query(qname: str, txid: int) -> bytes:
    """Encode a minimal RFC 1035 A/IN recursive DNS query packet."""
    clean = (qname or "").strip().strip(".")
    if not clean or len(clean) > 253:
        raise ValueError(f"Invalid DNS qname: {qname!r}")
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    labels = []
    for part in clean.split("."):
        raw = part.encode("ascii")
        if not raw or len(raw) > 63:
            raise ValueError(f"Invalid DNS label: {part!r}")
        labels.append(bytes([len(raw)]) + raw)
    question = b"".join(labels) + b"\x00" + struct.pack("!HH", 1, 1)
    return header + question


def parse_dns_reply(pkt: bytes, expected_txid: int) -> tuple[bool, int, int]:
    """Validate DNS response header; returns (ok, rcode, ancount)."""
    if len(pkt) < 12:
        return False, -1, 0
    txid, flags, _qd, ancount, _ns, _ar = struct.unpack("!HHHHHH", pkt[:12])
    is_response = bool(flags & 0x8000)
    rcode = flags & 0x000F
    ok = (txid == (expected_txid & 0xFFFF)) and is_response and (rcode == 0) and (ancount >= 1)
    return ok, rcode, ancount


def probe_dns_udp(
    host: str,
    port: int = 53,
    qname: str = "cloudflare.com",
    timeout: float = 2.5,
    retries: int = 2,
) -> bool:
    """Send a UDP DNS A query and verify NOERROR with >= 1 answer record."""
    if not host:
        return False
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    for attempt in range(max(1, retries)):
        txid = random.randint(1, 65535)
        pkt = build_dns_query(qname, txid)
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(pkt, (host, int(port)))
            reply, _addr = sock.recvfrom(1024)
            ok, _rcode, _ancount = parse_dns_reply(reply, txid)
            if ok:
                return True
        except OSError:
            pass
        finally:
            sock.close()
        if attempt + 1 < retries:
            time.sleep(0.5)
    return False


def parse_versions_file(text: str) -> dict[str, str]:
    """Parse key=value pairs from /etc/pihole/versions."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def pending_native_updates(ver_map: dict[str, str]) -> list[str]:
    """Return list of human-readable component upgrades pending in /etc/pihole/versions."""
    pending: list[str] = []
    invalid = {"", "null", "n/a", "none", "unknown"}
    for label, loc_k, rem_k in (
        ("Core", "CORE_VERSION", "GITHUB_CORE_VERSION"),
        ("Web", "WEB_VERSION", "GITHUB_WEB_VERSION"),
        ("FTL", "FTL_VERSION", "GITHUB_FTL_VERSION"),
    ):
        loc = ver_map.get(loc_k, "").strip()
        rem = ver_map.get(rem_k, "").strip()
        if not loc or rem.lower() in invalid:
            continue
        if loc != rem:
            pending.append(f"{label} {loc} -> {rem}")
    return pending


_CRON_FIELD_RE = re.compile(r"^[0-9*/,-]+$")


def validate_cron_spec(spec: str) -> str:
    """Validate a strict 5-field numeric cron schedule, rejecting newlines and shell metacharacters."""
    if not isinstance(spec, str) or any(ch in spec for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"Invalid cron schedule (control/newline characters): {spec!r}")
    fields = spec.strip().split()
    if len(fields) != 5 or not all(_CRON_FIELD_RE.fullmatch(f) for f in fields):
        raise ValueError(f"Invalid 5-field cron schedule (allowed chars 0-9*/,-): {spec!r}")
    return " ".join(fields)


def ensure_daily_gravity_cron(
    cron_path: str,
    spec: str = "49 3 * * *",
    pihole_cron: str = "/etc/cron.d/pihole",
) -> bool:
    """
    Maintain a dedicated daily Gravity cron file that survives `pihole -up`,
    and comment out any active `pihole updateGravity` line inside `/etc/cron.d/pihole`.
    """
    spec = validate_cron_spec(spec)
    changed = False
    daily_content = (
        "# Managed by pihole-ha-updater — persists daily Gravity updates across `pihole -up`\n"
        "SHELL=/bin/sh\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
        f"{spec} pihole PATH=\"$PATH:/usr/sbin:/usr/local/bin/\" pihole updateGravity "
        ">/var/log/pihole/pihole_updateGravity.log 2>&1 || cat /var/log/pihole/pihole_updateGravity.log\n"
    )
    target = Path(cron_path)
    if not target.exists() or target.read_text(encoding="utf-8") != daily_content:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.parent / f".{target.name}.tmp.{os.getpid()}"
        try:
            tmp.write_text(daily_content, encoding="utf-8")
            os.chmod(tmp, 0o644)
            os.replace(tmp, target)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        changed = True

    pcron = Path(pihole_cron)
    if pcron.exists():
        lines = pcron.read_text(encoding="utf-8").splitlines(keepends=True)
        new_lines: list[str] = []
        pcron_dirty = False
        for line in lines:
            stripped = line.lstrip()
            if not stripped.startswith("#") and "pihole updateGravity" in line:
                new_lines.append("# [managed by pihole-ha-updater daily cron] " + line)
                pcron_dirty = True
            else:
                new_lines.append(line)
        if pcron_dirty:
            tmp = pcron.parent / f".{pcron.name}.tmp.{os.getpid()}"
            try:
                tmp.write_text("".join(new_lines), encoding="utf-8")
                os.chmod(tmp, 0o644)
                os.replace(tmp, pcron)
            except Exception:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            changed = True
    return changed


def _run(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: int = 300,
    capture: bool = True,
) -> subprocess.CompletedProcess[str]:
    if capture:
        return subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            timeout=timeout,
            check=False,
        )
    return subprocess.run(cmd, env=env, timeout=timeout, check=False)


def _trigger_edge_pulse(enabled: bool) -> None:
    if not enabled:
        return
    r = _run(["systemctl", "is-enabled", "pihole-edge-pulse.timer"], timeout=5)
    if r.returncode == 0:
        print("Triggering pihole-edge-pulse.service to publish updated versions...")
        _run(["systemctl", "start", "pihole-edge-pulse.service"], timeout=45)


def _check_peer_gate(args: argparse.Namespace) -> bool:
    if args.skip_peer_check or not args.peer_dns_ip:
        return True
    ok = probe_dns_udp(args.peer_dns_ip, args.peer_dns_port, args.dns_test_domain)
    if not ok:
        print(
            f"WARNING: DEFERRED update — peer Pi-hole DNS ({args.peer_dns_ip}:{args.peer_dns_port}) "
            f"failed resolution check for {args.dns_test_domain}. Refusing to restart sole healthy DNS node.",
            file=sys.stderr,
        )
        return False
    print(f"Peer HA DNS gate OK ({args.peer_dns_ip}:{args.peer_dns_port} resolved {args.dns_test_domain}).")
    return True


def _docker_inspect_container(name: str) -> dict[str, str] | None:
    r = _run(
        [
            "docker",
            "inspect",
            "-f",
            "{{.Image}}|{{.Config.Image}}|{{.State.Running}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
            name,
        ],
        timeout=10,
    )
    if r.returncode != 0:
        return None
    parts = r.stdout.strip().split("|")
    if len(parts) != 4:
        return None
    return {
        "image_id": parts[0],
        "image_tag": parts[1],
        "running": parts[2],
        "health": parts[3],
    }


def _docker_tag_image_id(tag: str) -> str:
    r = _run(["docker", "image", "inspect", "-f", "{{.Id}}", tag], timeout=10)
    return r.stdout.strip() if r.returncode == 0 else ""


def _resolve_compose_file(compose_dir: Path) -> Path | None:
    for name in ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"):
        candidate = compose_dir / name
        if candidate.exists():
            return candidate
    return None


def run_docker_mode(args: argparse.Namespace) -> int:
    compose_dir = Path(args.compose_dir)
    compose_file = _resolve_compose_file(compose_dir)
    if compose_file is None:
        print(f"ERROR: Compose file not found in: {compose_dir}", file=sys.stderr)
        return 2

    containers = [c for c in (args.doh_container, args.pihole_container, args.nebula_container) if c]
    before: dict[str, dict[str, str]] = {}
    for cname in containers:
        info = _docker_inspect_container(cname)
        if info:
            before[cname] = info

    compose_base = ["docker", "compose", "--project-directory", str(compose_dir), "-f", str(compose_file)]
    print(f"Pulling latest images for {compose_file}...")
    pull = _run(compose_base + ["pull", "--quiet"], timeout=300)
    if pull.returncode != 0:
        print(f"ERROR: docker compose pull failed: {pull.stderr.strip()}", file=sys.stderr)
        return 1

    changed: list[tuple[str, str, str, str]] = []  # (container, tag, old_id, new_id)
    for cname in containers:
        prev = before.get(cname)
        if not prev:
            changed.append((cname, "", "", "missing"))
            continue
        tag = prev["image_tag"]
        new_id = _docker_tag_image_id(tag)
        if prev["running"] != "true" or (new_id and new_id != prev["image_id"]):
            changed.append((cname, tag, prev["image_id"], new_id))

    if not changed:
        print(f"All Pi-hole HA Docker containers ({', '.join(containers)}) are already up to date (no restart needed).")
        return 0

    summary_str = ", ".join(f"{c} ({tag or 'recreate'})" for c, tag, _o, _n in changed)
    print(f"Updates detected for: {summary_str}")

    if not _check_peer_gate(args):
        return 0

    if args.dry_run:
        print("Dry-run enabled; skipping docker compose up -d.")
        return 0

    up = _run(compose_base + ["up", "-d", "--remove-orphans"], timeout=180, capture=False)
    if up.returncode != 0:
        print("ERROR: docker compose up -d failed; attempting rollback...", file=sys.stderr)
        _docker_rollback(compose_base, changed)
        return 1

    # Poll post-upgrade container health and local DNS resolution up to 45s
    deadline = time.time() + 45.0
    healthy_ok = False
    while time.time() < deadline:
        all_running = True
        pihole_ready = False
        for cname in containers:
            cur = _docker_inspect_container(cname)
            if not cur or cur["running"] != "true":
                all_running = False
                break
            if cname == args.pihole_container:
                pihole_ready = cur["health"] in ("healthy", "none")
        if all_running and pihole_ready and probe_dns_udp("127.0.0.1", 53, args.dns_test_domain, timeout=2.0, retries=1):
            healthy_ok = True
            break
        time.sleep(3.0)

    if not healthy_ok:
        print("CRITICAL: Post-upgrade Docker health/DNS verification failed; rolling back!", file=sys.stderr)
        _docker_rollback(compose_base, changed)
        return 1

    # Strip duplicate container-internal weekly updateGravity cron after container recreation
    if args.pihole_container:
        _run(
            [
                "docker",
                "exec",
                args.pihole_container,
                "sh",
                "-c",
                "sed -i '/pihole updateGravity/d' /etc/crontabs/root 2>/dev/null || true",
            ],
            timeout=15,
        )

    # Remove only superseded image digests (never touch unrelated stacks)
    for _cname, _tag, old_id, new_id in changed:
        if old_id and new_id and old_id != new_id:
            _run(["docker", "image", "rm", old_id], timeout=30)

    print("Docker Pi-hole HA upgrade complete and verified healthy.")
    _trigger_edge_pulse(args.trigger_edge_pulse)
    return 0


def _docker_rollback(compose_base: list[str], changed: list[tuple[str, str, str, str]]) -> None:
    for cname, tag, old_id, new_id in changed:
        if tag and old_id and old_id != new_id:
            print(f"Rolling back {cname}: re-tagging {old_id[:19]} -> {tag}", file=sys.stderr)
            _run(["docker", "tag", old_id, tag], timeout=15)
    _run(compose_base + ["up", "-d"], timeout=120, capture=False)


def run_native_mode(args: argparse.Namespace) -> int:
    pihole_cron = getattr(args, "pihole_cron", "/etc/cron.d/pihole")
    versions_file = Path(getattr(args, "versions_file", "/etc/pihole/versions"))
    toml_path = Path(getattr(args, "pihole_toml", "/etc/pihole/pihole.toml"))

    if not args.dry_run:
        # Refresh /etc/pihole/versions as unprivileged pihole user (GHSA-xch2-4qxw-g5vj safe)
        if shutil.which("runuser"):
            _run(["runuser", "-u", "pihole", "--", "/usr/local/bin/pihole", "updatechecker"], timeout=45)
        else:
            _run(["/usr/local/bin/pihole", "updatechecker"], timeout=45)

        # Always enforce persistent daily Gravity cron snippet
        if ensure_daily_gravity_cron(args.daily_gravity_cron, args.daily_gravity_spec, pihole_cron=pihole_cron):
            print(f"Synced daily Gravity cron at {args.daily_gravity_cron}.")

    if not versions_file.exists():
        print(f"ERROR: {versions_file} not found.", file=sys.stderr)
        return 1

    ver_map = parse_versions_file(versions_file.read_text(encoding="utf-8"))
    pending = pending_native_updates(ver_map)
    if not pending:
        print(
            f"Pi-hole native installation already up to date "
            f"(Core={ver_map.get('CORE_VERSION', '?')}, Web={ver_map.get('WEB_VERSION', '?')}, FTL={ver_map.get('FTL_VERSION', '?')})."
        )
        return 0

    print("Pending Pi-hole native updates: " + ", ".join(pending))
    if not _check_peer_gate(args):
        return 0

    if args.dry_run:
        print("Dry-run enabled; skipping `pihole -up`.")
        return 0

    # Backup pihole.toml before upgrade
    if toml_path.exists():
        shutil.copy2(toml_path, toml_path.with_name(toml_path.name + ".pre-autoupdate.bak"))

    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    print("Running unattended `pihole -up`...")
    up = _run(["/usr/local/bin/pihole", "-up"], env=env, timeout=900, capture=False)
    if up.returncode != 0:
        print(f"ERROR: `pihole -up` exited with code {up.returncode}.", file=sys.stderr)
        return up.returncode

    # Re-enforce daily Gravity cron because basic-install.sh overwrites /etc/cron.d/pihole
    ensure_daily_gravity_cron(args.daily_gravity_cron, args.daily_gravity_spec, pihole_cron=pihole_cron)

    if shutil.which("runuser"):
        _run(["runuser", "-u", "pihole", "--", "/usr/local/bin/pihole", "updatechecker"], timeout=45)

    # Verify unbound, pihole-FTL, TLS cert, and live local DNS resolution
    for svc in ("unbound.service", "pihole-FTL.service"):
        if _run(["systemctl", "is-active", "--quiet", svc], timeout=5).returncode != 0:
            print(f"Service {svc} inactive after upgrade; restarting...", file=sys.stderr)
            _run(["systemctl", "restart", svc], timeout=30)

    tls_pem = Path("/etc/pihole/tls.pem")
    renew_script = Path("/usr/local/sbin/pihole-renew-tls.sh")
    if (not tls_pem.exists() or tls_pem.stat().st_size == 0) and renew_script.exists():
        print("Restoring local-CA TLS certificate via pihole-renew-tls.sh...")
        _run([str(renew_script)], timeout=30)

    dns_ok = False
    deadline = time.time() + 30.0
    while time.time() < deadline:
        if probe_dns_udp("127.0.0.1", 53, args.dns_test_domain, timeout=2.0, retries=1):
            dns_ok = True
            break
        time.sleep(2.0)

    if not dns_ok:
        print("CRITICAL: Local DNS resolution on 127.0.0.1:53 failed after `pihole -up`!", file=sys.stderr)
        return 1

    new_ver = parse_versions_file(versions_file.read_text(encoding="utf-8"))
    print(
        f"Native Pi-hole upgrade complete and verified healthy "
        f"(Core={new_ver.get('CORE_VERSION', '?')}, Web={new_ver.get('WEB_VERSION', '?')}, FTL={new_ver.get('FTL_VERSION', '?')})."
    )
    _trigger_edge_pulse(args.trigger_edge_pulse)
    return 0


def run_selftest() -> int:
    # 1. DNS wire query + reply parser test
    pkt = build_dns_query("cloudflare.com", 0x1A2B)
    assert len(pkt) > 12
    assert struct.unpack("!H", pkt[:2])[0] == 0x1A2B
    good_reply = struct.pack("!HHHHHH", 0x1A2B, 0x8180, 1, 1, 0, 0) + b"\x00"
    ok, rcode, ancount = parse_dns_reply(good_reply, 0x1A2B)
    assert ok and rcode == 0 and ancount == 1
    bad_reply = struct.pack("!HHHHHH", 0x1A2B, 0x8182, 1, 0, 0, 0) + b"\x00"  # SERVFAIL
    ok2, rcode2, ancount2 = parse_dns_reply(bad_reply, 0x1A2B)
    assert (not ok2) and rcode2 == 2 and ancount2 == 0

    # 2. /etc/pihole/versions parser & pending diff test
    sample_ver = (
        "CORE_VERSION=v6.6\nGITHUB_CORE_VERSION=v6.7\n"
        "WEB_VERSION=v6.6.1\nGITHUB_WEB_VERSION=v6.6.2\n"
        "FTL_VERSION=v6.9\nGITHUB_FTL_VERSION=v6.9\n"
    )
    vmap = parse_versions_file(sample_ver)
    pend = pending_native_updates(vmap)
    assert pend == ["Core v6.6 -> v6.7", "Web v6.6.1 -> v6.6.2"], f"Unexpected pending: {pend}"

    # 3. Daily gravity cron persistence & weekly comment-out test
    with tempfile.TemporaryDirectory() as td:
        daily = Path(td) / "pihole-gravity-daily"
        pcron = Path(td) / "pihole"
        pcron.write_text(
            "49 3 * * 7 pihole PATH=\"$PATH\" pihole updateGravity >/var/log/pihole/pihole_updateGravity.log\n"
            "44 14 * * * pihole PATH=\"$PATH\" pihole updatechecker\n",
            encoding="utf-8",
        )
        assert ensure_daily_gravity_cron(str(daily), "49 3 * * *", str(pcron)) is True
        assert "49 3 * * * pihole" in daily.read_text(encoding="utf-8")
        p_after = pcron.read_text(encoding="utf-8")
        assert "# [managed by pihole-ha-updater daily cron]" in p_after
        assert "\n44 14 * * * pihole" in p_after
        # Second pass is idempotent
        assert ensure_daily_gravity_cron(str(daily), "49 3 * * *", str(pcron)) is False

    print(f"pihole-ha-updater v{VERSION} selftest: OK")
    return 0


def _parse_port_opt(raw: Any) -> tuple[int | None, str | None]:
    s = str(raw if raw is not None else "").strip()
    try:
        n = int(s)
    except (TypeError, ValueError):
        return None, f"must be an integer (got {raw!r})"
    if n < 1 or n > 65535:
        return None, f"port {n} out of range 1..65535"
    return n, None


def run_doctor(args: argparse.Namespace) -> int:
    """Run read-only HA updater diagnostics (never modifies cron/files or sends live network packets)."""
    checks: list[dict[str, Any]] = []

    def add_check(name: str, status: str, detail: str) -> None:
        checks.append({"check": name, "status": status, "detail": detail})

    mode_str = str(args.mode or "").strip()
    if mode_str in ("native", "docker"):
        add_check("mode", "ok", f"mode={mode_str}")
    elif mode_str:
        add_check("mode", "error", f"invalid mode {mode_str!r} (expected 'native' or 'docker')")
    else:
        add_check("mode", "warn", "unset (specify --mode native|docker or HA_UPDATER_MODE)")

    port_val, port_err = _parse_port_opt(args.peer_dns_port)
    if args.peer_dns_ip:
        try:
            ipaddress.ip_address(args.peer_dns_ip)
            add_check("peer_dns_ip", "ok", f"valid peer IP ({args.peer_dns_ip}:{port_val or args.peer_dns_port})")
        except ValueError:
            add_check("peer_dns_ip", "error", f"invalid IP address: {args.peer_dns_ip!r}")
    else:
        add_check("peer_dns_ip", "warn", "unset (HA peer gate disabled)")

    if port_val is not None:
        add_check("peer_dns_port", "ok", f"port={port_val}")
    else:
        add_check("peer_dns_port", "error", f"invalid PEER_DNS_PORT/--peer-dns-port: {port_err}")

    try:
        build_dns_query(args.dns_test_domain, 0x1234)
        add_check("dns_test_domain", "ok", f"RFC 1035 query encoding valid for {args.dns_test_domain}")
    except ValueError as exc:
        add_check("dns_test_domain", "error", str(exc))

    try:
        clean_spec = validate_cron_spec(args.daily_gravity_spec or "")
        add_check("daily_gravity_spec", "ok", f"5-field cron schedule ({clean_spec})")
    except ValueError as exc:
        add_check("daily_gravity_spec", "error", str(exc))

    lock_parent = Path(args.lock_file).parent
    lock_writable = lock_parent.exists() and os.access(lock_parent, os.W_OK)
    add_check("lock_dir", "ok" if lock_writable else "warn", f"{lock_parent} ({'writable' if lock_writable else 'not writable by current user'})")

    if mode_str == "native":
        vf = Path(args.versions_file)
        add_check("versions_file", "ok" if vf.exists() else "warn", f"{vf} ({'found' if vf.exists() else 'missing'})")
        add_check("pihole_cli", "ok" if shutil.which("pihole") else "warn", shutil.which("pihole") or "not on PATH")
    elif mode_str == "docker":
        cfile = _resolve_compose_file(Path(args.compose_dir))
        add_check("compose_file", "ok" if cfile else "warn", str(cfile) if cfile else f"not found in {args.compose_dir}")
        add_check("docker_cli", "ok" if shutil.which("docker") else "warn", shutil.which("docker") or "not installed")

    has_errors = any(c["status"] == "error" for c in checks)
    has_warnings = any(c["status"] == "warn" for c in checks)
    overall = "error" if has_errors else ("warn" if has_warnings else "ok")
    report = {
        "tool": "pihole-ha-updater",
        "version": VERSION,
        "status": overall,
        "ok": not has_errors,
        "checks": checks,
    }
    if getattr(args, "json_out", False):
        print(json.dumps(report, indent=2))
    else:
        print(f"pihole-ha-updater v{VERSION} doctor: {overall.upper()}")
        for c in checks:
            print(f"  [{c['status'].upper():5s}] {c['check']}: {c['detail']}")
    return 1 if has_errors else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Staggered, peer-gated HA auto-updater for Pi-hole v6.")
    parser.add_argument("--mode", default=os.environ.get("HA_UPDATER_MODE", ""))
    parser.add_argument("--peer-dns-ip", default=os.environ.get("PEER_DNS_IP", ""))
    parser.add_argument("--peer-dns-port", default=(os.environ.get("PEER_DNS_PORT") or "53"))
    parser.add_argument("--dns-test-domain", default=os.environ.get("DNS_TEST_DOMAIN", "cloudflare.com"))
    parser.add_argument("--skip-peer-check", action="store_true", default=os.environ.get("SKIP_PEER_CHECK", "") == "1")
    parser.add_argument("--lock-file", default=os.environ.get("HA_UPDATER_LOCK", "/run/pihole-ha-updater.lock"))
    parser.add_argument("--compose-dir", default=os.environ.get("COMPOSE_DIR", "/container/pihole"))
    parser.add_argument("--pihole-container", default=os.environ.get("PIHOLE_CONTAINER", "pihole"))
    parser.add_argument("--doh-container", default=os.environ.get("PIHOLE_DOH_CONTAINER", "pihole-doh"))
    parser.add_argument("--nebula-container", default=os.environ.get("NEBULA_SYNC_CONTAINER", "nebula-sync"))
    parser.add_argument("--versions-file", default=os.environ.get("PIHOLE_VERSIONS_FILE", "/etc/pihole/versions"))
    parser.add_argument("--pihole-cron", default=os.environ.get("PIHOLE_CRON_FILE", "/etc/cron.d/pihole"))
    parser.add_argument("--pihole-toml", default=os.environ.get("PIHOLE_TOML_FILE", "/etc/pihole/pihole.toml"))
    parser.add_argument("--daily-gravity-cron", default=os.environ.get("DAILY_GRAVITY_CRON", "/etc/cron.d/pihole-gravity-daily"))
    parser.add_argument("--daily-gravity-spec", default=os.environ.get("DAILY_GRAVITY_SPEC", "49 3 * * *"))
    parser.add_argument(
        "--no-trigger-edge-pulse",
        dest="trigger_edge_pulse",
        action="store_false",
        default=os.environ.get("TRIGGER_EDGE_PULSE", "1") != "0",
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--doctor", action="store_true", help="Run read-only configuration diagnostics and exit")
    parser.add_argument("--json", dest="json_out", action="store_true", help="Format --doctor output as JSON")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--version", action="version", version=f"pihole-ha-updater {VERSION}")
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest()

    if args.doctor:
        return run_doctor(args)

    if args.mode not in ("native", "docker"):
        print("ERROR: --mode (or HA_UPDATER_MODE) must be 'native' or 'docker'.", file=sys.stderr)
        return 2

    port_val, port_err = _parse_port_opt(args.peer_dns_port)
    if port_val is None:
        print(f"ERROR: Invalid --peer-dns-port / PEER_DNS_PORT: {port_err}", file=sys.stderr)
        return 2
    args.peer_dns_port = port_val

    try:
        args.daily_gravity_spec = validate_cron_spec(args.daily_gravity_spec)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    lock_path = args.lock_file
    try:
        lock_fd = open(lock_path, "w", encoding="utf-8")
    except OSError as exc:
        if args.dry_run and lock_path == "/run/pihole-ha-updater.lock":
            fallback_lock = os.path.join(tempfile.gettempdir(), "pihole-ha-updater.dryrun.lock")
            lock_fd = open(fallback_lock, "w", encoding="utf-8")
        else:
            print(f"ERROR: Unable to open lock file {lock_path}: {exc}", file=sys.stderr)
            return 1
    try:
        try:
            fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"Another pihole-ha-updater instance holds {args.lock_file}; exiting.", file=sys.stderr)
            return 0
        if args.mode == "docker":
            return run_docker_mode(args)
        return run_native_mode(args)
    finally:
        try:
            fcntl.flock(lock_fd.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        lock_fd.close()


if __name__ == "__main__":
    raise SystemExit(main())
