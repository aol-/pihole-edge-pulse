# Pi-hole Edge Pulse (`pihole-edge-pulse`)

Zero-knowledge **Pi-hole v6 HA cluster (Unbound + DoH)** public telemetry exporter, multi-node merging **Cloudflare Worker + KV** edge receiver, and pixel-faithful **Pi-hole v6 dashboard mirror** (default **Star Trek LCARS** skin + 1-click **Midnight** dark & **Starlight** light themes).

Publish live 24-hour DNS sinkhole graphs and combined High-Availability cluster counters to your website **without opening a single inbound port into your LAN or ever exporting a single domain name, client hostname, MAC address, or IP address**.

## Architecture

```text
[Pi-hole v6 Node 1 (Primary / Unbound)]  ──┐  Outbound HTTPS POST (node_id=1)
[Pi-hole v6 Node 2 (Replica / DoH)]      ──┴─▶ [Cloudflare Worker + Edge KV]
   │  Local loopback API + zero-string guard      │  Stores telemetry_node_1 / _2
   │  (_assert_no_strings, ephemeral FTL SID)     │  Merges combined 24h buckets,
   │                                              │  clients, upstreams & instances[]
   │                                              ▼  Cached edge GET (/api/sinkhole)
[Pi-hole v6 LCARS + AdminLTE Combined HA Mirror (web/index.html)]
   └─ Default Star Trek LCARS skin (Antonio font, sweeping curved elbows,
      animated stardate telemetry, Vulcan salute icon, LCARS bar palette)
      plus Midnight & Starlight themes, Combined HA KPI totals + dual-node
      status & traffic-share cards, merged 24h stacked charts, Unbound + DoH
      upstream breakdown, and striped frequency tables
```

## Privacy Guarantees

- **Zero inbound network exposure:** Your Pi-hole hosts never accept public connections; only a one-way outbound HTTPS `POST` leaves each node every 5 minutes.
- **Zero browsing or LAN identity leakage:** Neither `/api/queries`, `/api/stats/top_domains`, nor `/api/stats/top_clients` is ever queried. Per-client timelines from `/api/history/clients` have all IP/MAC/hostname keys discarded on-device before being sorted purely as anonymous integer arrays (`Client #1`..`Client #10`), and `/api/stats/upstreams` is collapsed into fixed numeric buckets (`cache`, `blocklist`, `unbound`, `doh`, `lan_rev`, `other`). Both the Python exporter (`_assert_no_strings`) and the Cloudflare Worker independently drop all non-allowlisted keys and guarantee zero string values leave the LAN.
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

### 3. Install 5-Minute Systemd Timer on Your Pi-hole Host(s)

```bash
sudo install -m 0755 pihole_edge_pulse.py /usr/local/bin/pihole-edge-pulse
sudo install -m 0600 systemd/edge-pulse.env.example /etc/pihole/edge-pulse.env
sudo $EDITOR /etc/pihole/edge-pulse.env
sudo install -m 0644 systemd/pihole-edge-pulse.service systemd/pihole-edge-pulse.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pihole-edge-pulse.timer
sudo systemctl start pihole-edge-pulse.service
```

For a **dual-instance High-Availability (HA)** cluster, install the exporter on both Pi-hole hosts using the same `EDGE_PUSH_URL` and `EDGE_PUSH_TOKEN`, setting `EDGE_NODE_ID=1` on the primary node and `EDGE_NODE_ID=2` (and optional `PIHOLE_DOH_CONTAINER=pihole-doh`) on the secondary node. The Cloudflare Worker stores each node independently (`telemetry_node_1`, `telemetry_node_2`) and merges them into a unified combined `telemetry_v1` payload (summing 24h queries, blocks, reply/query/upstream buckets, and 10-minute timelines while taking `max()` for shared Gravity blocklist counts and active clients).

### 4. Host the Dashboard

Copy `web/index.html` to your static site (e.g., `/sinkhole/index.html` on Cloudflare Pages). By default it fetches `/api/sinkhole` and falls back to `./telemetry.json`.

## License

Licensed under `GPL-3.0-or-later`. See `LICENSE`.
