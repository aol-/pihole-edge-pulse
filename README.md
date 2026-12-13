# Pi-hole Edge Pulse (`pihole-edge-pulse`)

Zero-knowledge **Pi-hole v6 + Unbound** public telemetry exporter, schema-enforcing **Cloudflare Worker + KV** edge receiver, and interactive dark-terminal web dashboard.

Publish live 24-hour DNS sinkhole graphs and aggregate counters to your website **without opening a single inbound port into your LAN or ever exporting a single domain name, client hostname, MAC address, or IP address**.

## Architecture

```text
[Raspberry Pi / Pi-hole v6 + Unbound]
   │  Local loopback API (/api/stats/summary + /api/history only)
   │  Strict numeric allowlist filter (zero strings from DNS traffic)
   ▼  Outbound HTTPS POST every 5 min (Bearer token auth)
[Cloudflare Worker + KV]
   │  Re-validates & reconstructs pure numeric JSON (< 48 KB cap)
   ▼  Cached edge GET (/api/sinkhole)
[Static Dashboard (web/index.html)]
   └─ Interactive 24h 10-min timeline, cache/recursive/blocked split,
      query record types, reply codes, and node health telemetry
```

## Privacy Guarantees

- **Zero inbound network exposure:** Your Pi-hole host never accepts public connections; only a one-way outbound HTTPS `POST` leaves the Pi every 5 minutes.
- **Zero browsing or LAN identity leakage:** Neither `/api/queries`, `/api/stats/top_domains`, nor `/api/stats/top_clients` is ever queried. Both the Python exporter and the Cloudflare Worker independently drop all non-allowlisted keys and coerce every field to bounded numbers or booleans.
- **Session-safe FTL authentication:** Every run authenticates via `POST /api/auth` and unconditionally logs out via `DELETE /api/auth` in a `finally:` block so Pi-hole v6's concurrent session limit never fills.

## Quick Start

### 1. Run Self-Test

```bash
python3 pihole_edge_pulse.py --selftest
```

### 2. Deploy Cloudflare Worker + KV

```bash
cd worker
wrangler kv namespace create YUUP_SINKHOLE_KV
cp wrangler.toml.example wrangler.toml
# Paste your KV namespace ID (and optional custom route) into wrangler.toml
wrangler deploy
python3 -c 'import secrets; print(secrets.token_urlsafe(36))' | wrangler secret put PUSH_TOKEN
```

### 3. Install 5-Minute Systemd Timer on Your Pi-hole Host

```bash
sudo install -m 0755 pihole_edge_pulse.py /usr/local/bin/pihole-edge-pulse
sudo install -m 0600 systemd/edge-pulse.env.example /etc/pihole/edge-pulse.env
sudo $EDITOR /etc/pihole/edge-pulse.env
sudo install -m 0644 systemd/pihole-edge-pulse.service systemd/pihole-edge-pulse.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pihole-edge-pulse.timer
sudo systemctl start pihole-edge-pulse.service
```

### 4. Host the Dashboard

Copy `web/index.html` to your static site (e.g., `/sinkhole/index.html` on Cloudflare Pages). By default it fetches `/api/sinkhole` and falls back to `./telemetry.json`.

## License

Licensed under `GPL-3.0-or-later`. See `LICENSE`.
