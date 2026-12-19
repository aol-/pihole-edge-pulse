# Pi-hole Edge Pulse (`pihole-edge-pulse`)

Zero-knowledge **Pi-hole v6 + Unbound** public telemetry exporter, schema-enforcing **Cloudflare Worker + KV** edge receiver, and pixel-faithful **Pi-hole v6 dashboard mirror** (default **Star Trek LCARS** skin + 1-click **Midnight** dark & **Starlight** light themes).

Publish live 24-hour DNS sinkhole graphs and aggregate counters to your website **without opening a single inbound port into your LAN or ever exporting a single domain name, client hostname, MAC address, or IP address**.

## Architecture

```text
[Raspberry Pi / Pi-hole v6 + Unbound]
   │  Local loopback API (summary, history, anonymized client matrix, upstreams, system)
   │  Strict numeric allowlist + recursive zero-string assertion (_assert_no_strings)
   ▼  Outbound HTTPS POST every 5 min (Bearer token auth)
[Cloudflare Worker + KV]
   │  Re-validates & reconstructs pure numeric JSON (< 96 KB cap)
   ▼  Cached edge GET (/api/sinkhole)
[Pi-hole v6 LCARS + AdminLTE Mirror (web/index.html)]
   └─ Default Star Trek LCARS skin (Antonio font, sweeping curved elbows,
      animated stardate telemetry, Vulcan salute icon, LCARS chart palette)
      plus Midnight & Starlight themes, collapsible status sidebar, 4 KPI boxes,
      24h stacked Total Queries + anonymized Client Activity charts,
      Query Types & Upstream Servers doughnuts, and striped frequency tables
```

## Privacy Guarantees

- **Zero inbound network exposure:** Your Pi-hole host never accepts public connections; only a one-way outbound HTTPS `POST` leaves the Pi every 5 minutes.
- **Zero browsing or LAN identity leakage:** Neither `/api/queries`, `/api/stats/top_domains`, nor `/api/stats/top_clients` is ever queried. Per-client timelines from `/api/history/clients` have all IP/MAC/hostname keys discarded on-device before being sorted purely as anonymous integer arrays (`Client #1`..`Client #10`), and `/api/stats/upstreams` is collapsed into fixed numeric buckets. Both the Python exporter (`_assert_no_strings`) and the Cloudflare Worker independently drop all non-allowlisted keys and guarantee zero string values leave the LAN.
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
