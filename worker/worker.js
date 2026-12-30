function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

function num(v, max = 1e12) {
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(n, max);
}

function int(v, max = 1e12) {
  return Math.round(num(v, max));
}

function sanitizeVerArr(arr) {
  if (!Array.isArray(arr)) return [];
  return arr.slice(0, 4).map((x) => int(x, 9999));
}

function sanitizeVersions(vRaw) {
  const v = vRaw && typeof vRaw === "object" ? vRaw : {};
  return {
    core: sanitizeVerArr(v.core),
    ftl: sanitizeVerArr(v.ftl),
    web: sanitizeVerArr(v.web),
    updates_available: int(v.updates_available, 10),
  };
}

function sanitizePayload(raw) {
  if (!raw || typeof raw !== "object") throw new Error("invalid_object");
  const s = raw.summary && typeof raw.summary === "object" ? raw.summary : {};
  const ty = raw.types && typeof raw.types === "object" ? raw.types : {};
  const rp = raw.replies && typeof raw.replies === "object" ? raw.replies : {};
  const up = raw.upstreams && typeof raw.upstreams === "object" ? raw.upstreams : {};
  const nd = raw.node && typeof raw.node === "object" ? raw.node : {};
  const histIn = Array.isArray(raw.history) ? raw.history.slice(-160) : [];
  const chIn = Array.isArray(raw.clients_history) ? raw.clients_history.slice(0, 12) : [];

  const history = histIn.map((b) => ({
    t: int(b?.t ?? b?.timestamp, 4e9),
    total: int(b?.total, 1e8),
    blocked: int(b?.blocked, 1e8),
    cached: int(b?.cached, 1e8),
    forwarded: int(b?.forwarded, 1e8),
  })).filter((b) => b.t > 1e9);

  const clients_history = chIn
    .filter((row) => Array.isArray(row))
    .map((row) => row.slice(-160).map((v) => int(v, 1e8)));

  return {
    schema: 1,
    node_id: Math.max(1, Math.min(4, int(raw.node_id || 1, 4))),
    generated_at: int(raw.generated_at || Date.now() / 1000, 4e9),
    versions: sanitizeVersions(raw.versions),
    summary: {
      total: int(s.total),
      blocked: int(s.blocked),
      percent_blocked: Math.round(num(s.percent_blocked, 100) * 100) / 100,
      cached: int(s.cached),
      forwarded: int(s.forwarded),
      unique_domains: int(s.unique_domains),
      domains_being_blocked: int(s.domains_being_blocked),
      active_clients: int(s.active_clients, 10000),
      frequency: Math.round(num(s.frequency, 1e6) * 100) / 100,
      gravity_last_update: int(s.gravity_last_update, 4e9),
    },
    types: {
      A: int(ty.A),
      AAAA: int(ty.AAAA),
      HTTPS: int(ty.HTTPS),
      SVCB: int(ty.SVCB),
      PTR: int(ty.PTR),
      OTHER: int(ty.OTHER),
    },
    replies: {
      IP: int(rp.IP),
      CNAME: int(rp.CNAME),
      NODATA: int(rp.NODATA),
      NXDOMAIN: int(rp.NXDOMAIN),
      SERVFAIL: int(rp.SERVFAIL),
      OTHER: int(rp.OTHER),
    },
    upstreams: {
      cache: int(up.cache),
      blocklist: int(up.blocklist),
      unbound: int(up.unbound),
      doh: int(up.doh),
      lan_rev: int(up.lan_rev),
      other: int(up.other),
    },
    node: {
      ftl_up: Boolean(nd.ftl_up),
      unbound_up: Boolean(nd.unbound_up),
      doh_up: Boolean(nd.doh_up),
      log2ram_up: Boolean(nd.log2ram_up),
      dnssec_recursive: Boolean(nd.dnssec_recursive ?? true),
      cpu_temp_c: Math.round(num(nd.cpu_temp_c, 120) * 10) / 10,
      cpu_pct: Math.round(num(nd.cpu_pct, 100) * 10) / 10,
      nprocs: int(nd.nprocs || 4, 256),
      procs: int(nd.procs, 100000),
      load_1: Math.round(num(nd.load_1, 999) * 100) / 100,
      load_5: Math.round(num(nd.load_5, 999) * 100) / 100,
      load_15: Math.round(num(nd.load_15, 999) * 100) / 100,
      mem_used_pct: Math.round(num(nd.mem_used_pct, 100) * 10) / 10,
      log_used_pct: Math.round(num(nd.log_used_pct, 100) * 10) / 10,
      uptime_sec: int(nd.uptime_sec, 1e9),
    },
    history,
    clients_history,
  };
}

function normBucketTs(ts) {
  return Math.floor(ts / 600) * 600 + 300;
}

function buildInstanceInfo(n, nowSec) {
  return {
    node_id: n.node_id,
    online: (nowSec - n.generated_at) < 1800 && Boolean(n.node?.ftl_up),
    generated_at: n.generated_at,
    versions: n.versions || { core: [], ftl: [], web: [], updates_available: 0 },
    summary: n.summary,
    node: n.node,
  };
}

function mergeNodeSnapshots(nodes, nowSec) {
  const ordered = nodes.slice().sort((a, b) => a.node_id - b.node_id);
  const instances = ordered.map((n) => buildInstanceInfo(n, nowSec));

  if (ordered.length === 1) {
    return {
      ...ordered[0],
      instances,
    };
  }

  let total = 0, blocked = 0, cached = 0, forwarded = 0, frequency = 0;
  let unique_domains = 0, domains_being_blocked = 0, active_clients = 0, gravity_last_update = 0;
  let generated_at = 0;

  const types = { A: 0, AAAA: 0, HTTPS: 0, SVCB: 0, PTR: 0, OTHER: 0 };
  const replies = { IP: 0, CNAME: 0, NODATA: 0, NXDOMAIN: 0, SERVFAIL: 0, OTHER: 0 };
  const upstreams = { cache: 0, blocklist: 0, unbound: 0, doh: 0, lan_rev: 0, other: 0 };

  for (const n of ordered) {
    generated_at = Math.max(generated_at, n.generated_at || 0);
    const s = n.summary;
    total += s.total;
    blocked += s.blocked;
    cached += s.cached;
    forwarded += s.forwarded;
    frequency += s.frequency;
    unique_domains = Math.max(unique_domains, s.unique_domains);
    domains_being_blocked = Math.max(domains_being_blocked, s.domains_being_blocked);
    active_clients = Math.max(active_clients, s.active_clients);
    gravity_last_update = Math.max(gravity_last_update, s.gravity_last_update);

    for (const k of Object.keys(types)) types[k] += n.types[k] || 0;
    for (const k of Object.keys(replies)) replies[k] += n.replies[k] || 0;
    for (const k of Object.keys(upstreams)) upstreams[k] += n.upstreams[k] || 0;
  }

  // Merge 10-minute history buckets across nodes
  const bucketMap = new Map();
  for (const n of ordered) {
    for (const b of n.history) {
      const bk = normBucketTs(b.t);
      const cur = bucketMap.get(bk) || { t: bk, total: 0, blocked: 0, cached: 0, forwarded: 0 };
      cur.total += b.total;
      cur.blocked += b.blocked;
      cur.cached += b.cached;
      cur.forwarded += b.forwarded;
      bucketMap.set(bk, cur);
    }
  }
  const history = Array.from(bucketMap.values())
    .sort((a, b) => a.t - b.t)
    .slice(-145);

  const slotIndex = new Map();
  history.forEach((b, idx) => slotIndex.set(b.t, idx));
  const nSlots = history.length;

  // Align anonymized client vectors across all nodes to merged 10-minute slots
  const allClientVecs = [];
  if (nSlots > 0) {
    for (const n of ordered) {
      const nodeTs = n.history.map((b) => normBucketTs(b.t));
      for (const row of n.clients_history) {
        const aligned = new Array(nSlots).fill(0);
        let rowSum = 0;
        for (let i = 0; i < row.length && i < nodeTs.length; i++) {
          const val = row[i] || 0;
          if (val <= 0) continue;
          const idx = slotIndex.get(nodeTs[i]);
          if (idx !== undefined) {
            aligned[idx] += val;
            rowSum += val;
          }
        }
        if (rowSum > 0) allClientVecs.push({ sum: rowSum, vec: aligned });
      }
    }
  }
  allClientVecs.sort((a, b) => b.sum - a.sum);
  let clients_history;
  if (allClientVecs.length <= 10) {
    clients_history = allClientVecs.map((x) => x.vec);
  } else {
    const otherVec = new Array(nSlots).fill(0);
    for (let j = 10; j < allClientVecs.length; j++) {
      const v = allClientVecs[j].vec;
      for (let i = 0; i < nSlots; i++) otherVec[i] += v[i];
    }
    clients_history = allClientVecs.slice(0, 10).map((x) => x.vec);
    if (otherVec.some((x) => x > 0)) clients_history.push(otherVec);
  }

  const primary = ordered[0];
  const verSource = ordered.find((x) => x.versions && Array.isArray(x.versions.core) && x.versions.core.length > 0) || primary;
  const combinedVersions = {
    core: (verSource.versions && verSource.versions.core) || [],
    ftl: (verSource.versions && verSource.versions.ftl) || [],
    web: (verSource.versions && verSource.versions.web) || [],
    updates_available: instances.reduce(
      (acc, inst) => acc + (inst.online ? int(inst.versions?.updates_available, 10) : 0),
      0
    ),
  };

  const node = {
    ftl_up: instances.some((i) => i.online && i.node.ftl_up),
    unbound_up: ordered.some((n) => n.node.unbound_up),
    doh_up: ordered.some((n) => n.node.doh_up),
    log2ram_up: ordered.some((n) => n.node.log2ram_up),
    dnssec_recursive: ordered.some((n) => n.node.dnssec_recursive),
    cpu_temp_c: primary.node.cpu_temp_c,
    cpu_pct: primary.node.cpu_pct,
    nprocs: primary.node.nprocs,
    procs: primary.node.procs,
    load_1: primary.node.load_1,
    load_5: primary.node.load_5,
    load_15: primary.node.load_15,
    mem_used_pct: primary.node.mem_used_pct,
    log_used_pct: primary.node.log_used_pct,
    uptime_sec: primary.node.uptime_sec,
  };

  return {
    schema: 1,
    generated_at,
    versions: combinedVersions,
    summary: {
      total,
      blocked,
      percent_blocked: total > 0 ? Math.round((blocked / total) * 10000) / 100 : 0,
      cached,
      forwarded,
      unique_domains,
      domains_being_blocked,
      active_clients,
      frequency: Math.round(frequency * 100) / 100,
      gravity_last_update,
    },
    types,
    replies,
    upstreams,
    node,
    history,
    clients_history,
    instances,
  };
}

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "X-Content-Type-Options": "nosniff",
};

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS });
    }

    const cache = typeof caches !== "undefined" && caches.default ? caches.default : null;
    const cacheUrl = new URL(request.url);
    cacheUrl.search = "";
    const cacheKey = new Request(cacheUrl.toString(), { method: "GET" });

    if (request.method === "GET") {
      if (cache) {
        const hit = await cache.match(cacheKey);
        if (hit) return hit;
      }

      const maxNodes = Math.max(1, Math.min(4, Number(env.MAX_NODES || 2) || 2));
      const kvReads = [];
      for (let nid = 1; nid <= maxNodes; nid++) {
        kvReads.push(env.YUUP_SINKHOLE_KV.get(`telemetry_node_${nid}`));
      }
      const rawNodes = await Promise.all(kvReads);
      const presentNodes = [];
      for (const rawNode of rawNodes) {
        if (!rawNode) continue;
        try {
          presentNodes.push(sanitizePayload(JSON.parse(rawNode)));
        } catch (e) {}
      }

      if (presentNodes.length === 0) {
        const legacy = await env.YUUP_SINKHOLE_KV.get("telemetry_v1");
        if (legacy) {
          return new Response(legacy, {
            status: 200,
            headers: {
              ...CORS,
              "Content-Type": "application/json; charset=utf-8",
              "Cache-Control": "public, max-age=60, s-maxage=60",
            },
          });
        }
        return new Response(JSON.stringify({ error: "awaiting_initial_push" }), {
          status: 503,
          headers: { ...CORS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
        });
      }

      const combined = mergeNodeSnapshots(presentNodes, Math.floor(Date.now() / 1000));
      const resp = new Response(JSON.stringify(combined), {
        status: 200,
        headers: {
          ...CORS,
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "public, max-age=60, s-maxage=60",
        },
      });
      if (cache && ctx && typeof ctx.waitUntil === "function") {
        ctx.waitUntil(cache.put(cacheKey, resp.clone()));
      }
      return resp;
    }

    if (request.method === "POST") {
      const expected = env.PUSH_TOKEN || "";
      const auth = request.headers.get("Authorization") || "";
      const m = auth.match(/^Bearer\s+(.+)$/i);
      if (!expected || !m || !timingSafeEqualStr(m[1].trim(), expected)) {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401,
          headers: { ...CORS, "Content-Type": "application/json; charset=utf-8" },
        });
      }
      const rawText = await request.text();
      if (rawText.length > 98304) {
        return new Response(JSON.stringify({ error: "payload_too_large" }), {
          status: 413,
          headers: { ...CORS, "Content-Type": "application/json; charset=utf-8" },
        });
      }
      let clean;
      try {
        clean = sanitizePayload(JSON.parse(rawText));
      } catch (e) {
        return new Response(JSON.stringify({ error: "invalid_payload" }), {
          status: 400,
          headers: { ...CORS, "Content-Type": "application/json; charset=utf-8" },
        });
      }

      const nid = clean.node_id;
      await env.YUUP_SINKHOLE_KV.put(`telemetry_node_${nid}`, JSON.stringify(clean));
      if (cache && ctx && typeof ctx.waitUntil === "function") {
        ctx.waitUntil(cache.delete(cacheKey));
      }
      return new Response(
        JSON.stringify({
          ok: true,
          node_id: nid,
          buckets: clean.history.length,
          generated_at: clean.generated_at,
        }),
        {
          status: 200,
          headers: { ...CORS, "Content-Type": "application/json; charset=utf-8" },
        }
      );
    }

    return new Response(JSON.stringify({ error: "method_not_allowed" }), {
      status: 405,
      headers: { ...CORS, "Content-Type": "application/json; charset=utf-8" },
    });
  },
};

export { timingSafeEqualStr, sanitizePayload, mergeNodeSnapshots, normBucketTs };
