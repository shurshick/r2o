"use strict";

const assert = require("node:assert/strict");
const { App } = require("../assets/panel.js");
const flow = require("../assets/telegram-flow.js");

const stats = {
  process_started_at: 1_800_000_000,
  listener_ready: true,
  active_connections: 1,
  active_sessions: [{
    id: 1,
    dc: 2,
    is_media: false,
    stage: "first_wss_binary_response",
    direct_state: "idle",
    direct_transport: null,
    fallback_state: "selected",
    fallback_transport: "cloudflare_worker",
    selected_transport: "cloudflare_worker",
    telegram_response_seen: true,
    events: [{ sequence: 1, branch: "fallback", transport: "cloudflare_worker", state: "first_binary_response" }],
  }],
  route_sessions_truncated: false,
  max_connections: 128,
  accepted_connections: 7,
  wss_established: 5,
  mtproto_success: 4,
  mtproto_failure: 1,
  last_mtproto_response_at: 1_800_000_001,
  dc_map: { generation: 1, fetched_at: 1, freshness_seconds: 5 },
  cf_domain_pool: { domains: [], fetched_at: 1, freshness_seconds: 5 },
  workers: {},
  sessions_by_dc_transport: { "dc2:cf-worker": 4 },
  failures: { tls: 1 },
  ttfb: {},
  rss_kib: 1024,
  rss_hwm_kib: 2048,
};

const view = flow.summarizeTelegramFlow(stats);
assert.equal(view.activeConnections, 1);
assert.equal(view.acceptedConnections, 7);
assert.equal(view.lanes[0].counts.selected, 1);
assert.equal(view.lanes[0].confirmed, 1);
assert.deepEqual(view.dcActivity[1], { active: 1, media: 0, confirmed: 1 });
assert.deepEqual(view.routeResponses, [4, 0]);
const idle = flow.summarizeTelegramFlow({ ...stats, active_connections: 0, active_sessions: [],
  sessions_by_dc_transport: { "dc2:cf-worker": 4, "dc203:cf-worker": 3, "dc5:cf-proxy": 2, "dc5:cf-h2": 1 } });
assert.deepEqual(idle.routeResponses, [7, 3]);
assert.deepEqual(idle.dcResponses, [0, 7, 0, 0, 3]);
assert.equal(flow.motionRoutes(idle).size, 0);
assert.match(flow.summarizeTelegramFlow({ ...stats, active_connections: 0,
  accepted_connections: 0, active_sessions: [] }).caption, /не принял ни одного подключения/);
assert.equal(flow.summarizeTelegramFlow(null).routeResponses, null);
assert.deepEqual([...flow.motionRoutes(view)], [["0:2", { lane: 0, dc: 2, state: "confirmed" }]]);
assert.deepEqual(view.lanes.map(lane => lane.transport), ["cloudflare_worker", "cloudflare_proxy"]);
const alternate = { ...stats.active_sessions[0], dc: 5, events: [], direct_state: "cancelled",
  fallback_transport: "cloudflare_proxy", fallback_state: "connecting",
  selected_transport: null, telegram_response_seen: false };
const showing = session => flow.motionRoutes(flow.summarizeTelegramFlow({ ...stats, active_sessions: [session] }));
assert.deepEqual([...showing(alternate)], [["1:pending", { lane: 1, dc: null, state: "discovery" }]]);
assert.deepEqual([...showing({ ...alternate, fallback_state: "selected", selected_transport: "cloudflare_proxy",
  telegram_response_seen: true })], [["1:5", { lane: 1, dc: 5, state: "confirmed" }]]);
assert.equal(showing({ ...alternate, fallback_state: "cancelled", selected_transport: "cloudflare_proxy",
  telegram_response_seen: true }).size, 0);
assert.equal(flow.motionRoutes(flow.summarizeTelegramFlow(stats, "stale")).size, 0);
assert.equal(flow.hasCurrentRouteFailure(stats), false,
  "исторические MTProto ошибки не объявляются текущим отказом маршрута");
const cfOnly = {
  ...stats,
  active_connections: 5, accepted_connections: 13, mtproto_success: 6, mtproto_failure: 7,
  sessions_by_dc_transport: { "dc2:cf-proxy": 6 },
  active_sessions: Array.from({ length: 5 }, (_, i) => ({
    ...stats.active_sessions[0], id: i + 1, direct_state: "idle", direct_transport: null,
    fallback_state: "selected", fallback_transport: "cloudflare_proxy",
    selected_transport: "cloudflare_proxy", events: [],
  })),
};
const state = (telegram_stats, telegram_status = "local") =>
  App.prototype.telegramState({ snap: { telegram_stats, telegram_status, telegram_running: true } });
assert.equal(state(cfOnly), "connected", "пять подтверждённых CF Proxy сессий при семи прошлых ошибках");
assert.equal(state({ ...cfOnly, listener_ready: false }), "local");
assert.equal(state({ ...cfOnly, active_connections: 0 }), "local");
assert.equal(state({ ...cfOnly, active_connections: 0, active_sessions: [] }), "local",
  "накопленные ответы не подтверждают новое соединение");
assert.equal(state({ ...cfOnly, active_sessions: [{ telegram_response_seen: false }] }), "local",
  "WebSocket без ответа Telegram не подтверждает соединение");
for (const status of ["stopped", "firewall_error", "not_configured"]) {
  assert.equal(state(cfOnly, status), status);
}
assert.deepEqual(flow.collectConfirmedTrafficDeltas(new Map(), stats.active_sessions), [],
  "отсутствующие byte counters не рисуют вымышленный трафик");

const confirmedSession = {
  ...stats.active_sessions[0],
  bytes_from_clients: 120,
  bytes_from_upstreams: 80,
};
const previousTraffic = new Map();
assert.deepEqual(flow.collectConfirmedTrafficDeltas(previousTraffic, [confirmedSession]), [],
  "первый снимок задаёт начальные счётчики без анимации");
assert.deepEqual(flow.collectConfirmedTrafficDeltas(previousTraffic, [{
  ...confirmedSession,
  bytes_from_clients: 152,
  bytes_from_upstreams: 96,
}]), [
  { id: 1, laneIndex: 0, dc: 2, direction: "request", bytes: 32 },
  { id: 1, laneIndex: 0, dc: 2, direction: "response", bytes: 16 },
], "рисуются только новые байты подтверждённой сессии");
assert.deepEqual(flow.collectConfirmedTrafficDeltas(previousTraffic, [{
  ...confirmedSession, dc: 4, selected_transport: "cloudflare_proxy", bytes_from_clients: 720,
}]), [], "смена маршрута сбрасывает точку отсчёта байтов");
console.log("Telegram panel Rust stats compatibility: PASS");
