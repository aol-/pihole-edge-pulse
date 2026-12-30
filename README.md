# Pi-hole Edge Pulse (`pihole-edge-pulse`)

Zero-knowledge **Pi-hole v6 HA cluster (Unbound + DoH)** public telemetry exporter, multi-node merging **Cloudflare Worker + KV** edge receiver, staggered peer-gated **HA auto-updater** (`pihole_ha_updater.py`), and pixel-faithful **Pi-hole v6 dashboard mirror** (default **Star Trek LCARS** skin + 1-click **Midnight** dark & **Starlight** light themes).

Publish live 24-hour DNS sinkhole graphs and combined High-Availability cluster counters to your website **without opening a single inbound port into your LAN or ever exporting a single domain name, client hostname, MAC address, or IP address**.

## Architecture

```text
[Pi-hole v6 Node 1 (Primary / Unbound)]  ──┐  Outbound HTTPS POST (node_id=1)
[Pi-hole v6 Node 2 (Replica / DoH)]      ──┴─▶ [Cloudflare Worker + Edge KV]
   │  Local loopback API + zero-string guard      │  Stores telemetry_node_1 / _2
   │  (_assert_no_strings, ephemeral FTL SID)     │  Merges combined 24h buckets,
   │  + pure-int versions (core/ftl/web)          │  clients, upstreams & instances[]
   │                                              ▼  Cached edge GET (/api/sinkhole)
[Pi-hole v6 LCARS + AdminLTE Combined HA Mirror (web/index.html)]
   └─ Default Star Trek LCARS skin (Antonio font, sweeping curved elbows,
      animated stardate telemetry, Vulcan salute icon, LCARS bar palette)
      plus Midnight & Starlight themes, Combined HA KPI totals + dual-node
      status & traffic-share cards, merged 24h stacked charts, Unbound + DoH
      upstream breakdown, striped frequency tables, and auto-updating footer versions
```

## Privacy Guarantees

- **Zero inbound network exposure:** Your Pi-hole hosts never accept public connections; only a one-way outbound HTTPS `POST` leaves each node every 10 minutes.
- **Zero browsing or LAN identity leakage:** Neither `/api/queries`, `/api/stats/top_domains`, nor `/api/stats/top_clients` is ever queried. Per-client timelines from `/api/history/clients` have all IP/MAC/hostname keys discarded on-device before being sorted purely as anonymous integer arrays (`Client #1`..`Client #10`), `/api/stats/upstreams` is collapsed into fixed numeric buckets (`cache`, `blocklist`, `unbound`, `doh`, `lan_rev`, `other`), and `/api/info/version` is parsed into pure integer arrays (`[6, 7]`, `[6, 9, 1]`, `[6, 6, 2]`). Both the Python exporter (`_assert_no_strings`) and the Cloudflare Worker independently drop all non-allowlisted keys and guarantee zero string values leave the LAN.
- **Session-safe FTL authentication:** Every run authenticates via `POST /api/auth` and unconditionally logs out via `DELETE /api/auth` in a `finally:` block so Pi-hole v6's concurrent session limit never fills.

## Staggered HA Auto-Updater (`pihole_ha_updater.py`)

Keep dual Pi-hole v6 installations automatically updated without risking simultaneous DNS downtime:

- **Staggered Canary Schedule:** Schedule the Replica (`--mode docker`, e.g. `02:35`) ahead of the Primary (`--mode native`, e.g. `04:25`) using `systemd/pihole-ha-updater.timer`.
- **Peer DNS Health Gate:** Before restarting Pi-hole on either node, probes `PEER_DNS_IP:53` over UDP (pure-stdlib RFC 1035 query) and defers the upgrade if the HA partner fails DNS resolution.
- **Fast No-Op & Docker Digest Rollback:** Exits in `<2s` with zero restarts when already current. In `--mode docker`, snapshots running image digests before `docker compose pull`, verifies container health + local `127.0.0.1:53` DNS after recreation, and automatically re-tags and rolls back to previous image digests on failure.
- **Daily Gravity Cron Survival:** In `--mode native`, maintains a dedicated `/etc/cron.d/pihole-gravity-daily` snippet and comments out the weekly `updateGravity` line that `pihole -up` rewrites in `/etc/cron.d/pihole`.

## Quick Start

### 1. Run Self-Tests, Diagnostics & Unit Tests

```bash
python3 pihole_edge_pulse.py --selftest
python3 pihole_edge_pulse.py --doctor --json
python3 pihole_edge_pulse.py --dry-run --json --pihole-url http://127.0.0.1 --password "$PIHOLE_PASSWORD"
python3 pihole_ha_updater.py --selftest
python3 pihole_ha_updater.py --doctor --json
python3 -m unittest discover -s tests -v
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

### 3. Install Telemetry & Auto-Updater Systemd Timers on Your Pi-hole Host(s)

```bash
# Telemetry exporter (10-minute timer)
sudo install -m 0755 pihole_edge_pulse.py /usr/local/bin/pihole-edge-pulse
sudo install -m 0600 systemd/edge-pulse.env.example /etc/pihole/edge-pulse.env
sudo $EDITOR /etc/pihole/edge-pulse.env
sudo install -m 0644 systemd/pihole-edge-pulse.service systemd/pihole-edge-pulse.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pihole-edge-pulse.timer
sudo systemctl start pihole-edge-pulse.service

# Peer-gated HA auto-updater (daily staggered timer)
sudo install -m 0755 pihole_ha_updater.py /usr/local/sbin/pihole-ha-updater
sudo install -m 0600 systemd/ha-updater.env.example /etc/pihole/ha-updater.env
sudo $EDITOR /etc/pihole/ha-updater.env
sudo install -m 0644 systemd/pihole-ha-updater.service systemd/pihole-ha-updater.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pihole-ha-updater.timer
```

For a **dual-instance High-Availability (HA)** cluster, install the exporter on both Pi-hole hosts using the same `EDGE_PUSH_URL` and `EDGE_PUSH_TOKEN`, setting `EDGE_NODE_ID=1` on the primary node and `EDGE_NODE_ID=2` (and optional `PIHOLE_DOH_CONTAINER=pihole-doh`) on the secondary node. Each `POST` writes only its own KV key (`telemetry_node_1` or `telemetry_node_2` — **1 KV write/push**, ~288 writes/day across a 2-node cluster, `<29%` of Cloudflare Workers KV Free Tier) and `GET /api/sinkhole` merges both snapshots dynamically on-read behind Cloudflare's 60-second Edge Cache (summing 24h queries, blocks, reply/query/upstream buckets, and 10-minute timelines while taking `max()` for shared Gravity blocklist counts and active clients).

### 4. Host the Dashboard

Copy `web/index.html` to your static site (e.g., `/sinkhole/index.html` on Cloudflare Pages). By default it fetches `/api/sinkhole` and falls back to `./telemetry.json`.

## License

Licensed under `GPL-3.0-or-later`. See `LICENSE`.
