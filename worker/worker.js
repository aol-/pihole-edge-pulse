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
    generated_at: int(raw.generated_at || Date.now() / 1000, 4e9),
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
      lan_rev: int(up.lan_rev),
      other: int(up.other),
    },
    node: {
      ftl_up: Boolean(nd.ftl_up),
      unbound_up: Boolean(nd.unbound_up),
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

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "X-Content-Type-Options": "nosniff",
};

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS });
    }

    if (request.method === "GET") {
      const data = await env.YUUP_SINKHOLE_KV.get("telemetry_v1");
      if (!data) {
        return new Response(JSON.stringify({ error: "awaiting_initial_push" }), {
          status: 503,
          headers: { ...CORS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
        });
      }
      return new Response(data, {
        status: 200,
        headers: {
          ...CORS,
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "public, max-age=60, s-maxage=60",
        },
      });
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
      await env.YUUP_SINKHOLE_KV.put("telemetry_v1", JSON.stringify(clean));
      return new Response(JSON.stringify({ ok: true, buckets: clean.history.length, generated_at: clean.generated_at }), {
        status: 200,
        headers: { ...CORS, "Content-Type": "application/json; charset=utf-8" },
      });
    }

    return new Response(JSON.stringify({ error: "method_not_allowed" }), {
      status: 405,
      headers: { ...CORS, "Content-Type": "application/json; charset=utf-8" },
    });
  },
};
