(function (global) {
"use strict";

const ROUTES = [
  { transport: "cloudflare_worker", label: "Cloudflare Worker" },
  { transport: "cloudflare_proxy", label: "Прокси Cloudflare" },
];

const TRANSPORT_TO_LANE = new Map([
  ["cloudflare_worker", 0],
  ["cloudflare_proxy", 1],
  ["cloudflare_h2", 1],
]);

const RESPONSE_TRANSPORT_TO_LANE = new Map([
  ["cf-worker", 0],
  ["cf-proxy", 1],
  ["cf-h2", 1],
]);

const STATUS_ORDER = ["selected", "connecting", "connected", "cooldown", "failed", "cancelled", "skipped"];
function telegramDcNumber(dc) {
  const number = Number(dc);
  if (number === 203) return 2;
  return Number.isInteger(number) && number >= 1 && number <= 5 ? number : null;
}

function telegramDcActivity(sessions) {
  const dcs = Array.from({ length: 5 }, () => ({ active: 0, media: 0, confirmed: 0 }));
  (Array.isArray(sessions) ? sessions : []).forEach(session => {
    const dc = telegramDcNumber(session?.dc);
    if (!dc) return;
    const current = dcs[dc - 1];
    current.active += 1;
    if (session.is_media === true) current.media += 1;
    if (session.telegram_response_seen === true) current.confirmed += 1;
  });
  return dcs;
}

function normalizeCooldowns(snapshot) {
  if (!Array.isArray(snapshot?.route_cooldowns)) return [];
  return snapshot.route_cooldowns.flatMap(cooldown => {
    const remainingMs = Number(cooldown?.remaining_ms);
    const lane = transportLane(cooldown?.transport);
    if (lane < 0 || !Number.isFinite(remainingMs) || remainingMs <= 0) return [];
    const dc = telegramDcNumber(cooldown.dc);
    return [{ dc, isMedia: cooldown.is_media === true,
      transport: cooldown.transport, remainingMs,
      failureStage: Number(cooldown.failure_stage) || 0 }];
  });
}

function applyCooldowns(lanes, cooldowns) {
  cooldowns.forEach(cooldown => {
    const lane = lanes[transportLane(cooldown.transport)];
    if (!lane) return;
    const newestCooldown = cooldown.remainingMs >= (lane.cooldownRemainingMs || 0);
    lane.cooldownCount = (lane.cooldownCount || 0) + 1;
    lane.cooldownRemainingMs = Math.max(lane.cooldownRemainingMs || 0, cooldown.remainingMs);
    lane.cooldownDcNumbers = [...new Set([...(lane.cooldownDcNumbers || []), cooldown.dc].filter(Number.isInteger))];
    if (newestCooldown) lane.failureStage = cooldown.failureStage || lane.failureStage || 0;
    if (lane.status === "idle") lane.status = "cooldown";
  });
  return lanes;
}

function transportLane(transport) {
  return TRANSPORT_TO_LANE.has(transport) ? TRANSPORT_TO_LANE.get(transport) : -1;
}

function routeState(value) {
  return STATUS_ORDER.includes(value) ? value : "idle";
}

function eventState(value) {
  if (value === "first_binary_response") return "selected";
  return routeState(value);
}

function routeDescription(transport, lane) {
  if (transport === "cloudflare_h2") return "Прокси Cloudflare по HTTP/2";
  return ROUTES[lane]?.label || "Транспорт не определён";
}

function latestRouteFailure(snapshot) {
  const stage = Number(snapshot?.last_failure_stage) || 0;
  const successDc = Number(snapshot?.last_success_dc) || 0;
  const failureAge = Number(snapshot?.last_failure_age_ms);
  const successAge = Number(snapshot?.last_success_age_ms);
  if (!stage || !Number.isFinite(failureAge) ||
      (successDc && Number.isFinite(successAge) && failureAge > successAge)) return null;
  const routes = {
    2: [0, "Cloudflare Worker"],
    3: [1, "Прокси Cloudflare"],
  };
  const stages = {
    1: "DNS",
    2: "TCP",
    3: "TLS",
    4: "WebSocket",
    5: "MTProto",
    6: "Настройка маршрута",
    7: "WSS-маршрут недоступен",
  };
  const route = routes[Number(snapshot?.last_failure_route)] || [-1, "WSS-маршрут"];
  const dc = Number(snapshot?.last_failure_dc) || 0;
  return {
    lane: route[0], route: route[1], stage: stages[stage] || "Ошибка соединения",
    dc: dc ? `DC${dc}` : "DC неизвестен",
  };
}

function hasCurrentRouteFailure(snapshot) {
  return Math.max(0, Number(snapshot?.active_connections) || 0) === 0
    && latestRouteFailure(snapshot) !== null;
}

function selectedLaneFor(session) {
  return session?.selected_transport ? transportLane(session.selected_transport) : -1;
}

function collectConfirmedTrafficDeltas(previousBySession, sessions) {
  const live = new Set();
  const deltas = [];
  (Array.isArray(sessions) ? sessions : []).forEach(session => {
    const id = Number(session?.id);
    const fromClients = Number(session?.bytes_from_clients);
    const fromUpstreams = Number(session?.bytes_from_upstreams);
    if (!Number.isSafeInteger(id) || id <= 0 || !Number.isFinite(fromClients) ||
        !Number.isFinite(fromUpstreams) || fromClients < 0 || fromUpstreams < 0) return;
    live.add(id);
    const previous = previousBySession.get(id);
    const laneIndex = selectedLaneFor(session);
    const dc = telegramDcNumber(session.dc);
    const confirmed = session.telegram_response_seen === true;
    previousBySession.set(id, { fromClients, fromUpstreams, laneIndex, dc, confirmed });
    if (!confirmed || laneIndex < 0 || dc === null || !previous?.confirmed ||
        previous.laneIndex !== laneIndex || previous.dc !== dc) return;
    if (fromClients > previous.fromClients) {
      deltas.push({ id, laneIndex, dc, direction: "request",
        bytes: fromClients - previous.fromClients });
    }
    if (fromUpstreams > previous.fromUpstreams) {
      deltas.push({ id, laneIndex, dc, direction: "response",
        bytes: fromUpstreams - previous.fromUpstreams });
    }
  });
  for (const id of previousBySession.keys()) {
    if (!live.has(id)) previousBySession.delete(id);
  }
  return deltas;
}

function laneStatesForSession(session) {
  const states = ROUTES.map(() => "idle");
  const transports = ROUTES.map(route => route.transport);
  const fallbackLane = transportLane(session.fallback_transport);
  if (fallbackLane >= 0) {
    transports[fallbackLane] = session.fallback_transport;
    states[fallbackLane] = routeState(session.fallback_state);
  }
  (session.events || []).forEach(event => {
    const lane = transportLane(event.transport);
    if (lane >= 0) {
      transports[lane] = event.transport;
      states[lane] = eventState(event.state);
    }
  });
  const selectedLane = selectedLaneFor(session);
  if (selectedLane >= 0) {
    transports[selectedLane] = session.selected_transport;
    states[selectedLane] = "selected";
  }
  return { states, transports, selectedLane };
}

function motionRoutes(view) {
  const routes = new Map();
  if (view.state === "stale") return routes;
  for (const session of view.sessions) {
    const dc = telegramDcNumber(session.dc);
    const { states, selectedLane } = laneStatesForSession(session);
    const transport = session.selected_transport;
    const latest = (session.events || []).findLast(event => event.transport === transport);
    const status = transport === session.fallback_transport ? session.fallback_state
      : undefined;
    const selected = !["cancelled", "failed", "skipped"].includes(latest?.state || status);
    if (dc && selected && session.telegram_response_seen === true && selectedLane >= 0) {
      routes.set(`${selectedLane}:${dc}`, { lane: selectedLane, dc, state: "confirmed" });
    }
    states.forEach((state, lane) => {
      if (state === "connecting" || state === "connected"
          || (state === "selected" && selected && session.telegram_response_seen !== true)) {
        routes.set(`${lane}:pending`, { lane, dc: null, state: "discovery" });
      }
    });
  }
  return routes;
}

function summarize(snapshot, error) {
  if (error === "stale" && snapshot) {
    const current = summarize(snapshot);
    return { ...current, state: "stale", caption: `Данные маршрутов устарели · ${current.caption}` };
  }
  if (error || !snapshot) {
    return {
      state: "unavailable", caption: "Статистика маршрутов недоступна", transportLabel: "Недоступно",
      dcLabel: "DC неизвестен", lanes: ROUTES.map(route => ({ ...route, status: "idle", counts: {} })),
      sessions: [], truncated: false, activeConnections: 0,
      acceptedConnections: 0, mediaSessions: 0, cooldowns: [], cooldownDurationMs: 0,
      dcActivity: telegramDcActivity([]), routeResponses: null, dcResponses: null,
    };
  }

  const activeConnections = Math.max(0, Number(snapshot?.active_connections) || 0);
  const acceptedConnections = Number(snapshot.accepted_connections) || 0;
  const responseCounters = snapshot.sessions_by_dc_transport;
  const hasResponseCounters = responseCounters && typeof responseCounters === "object"
    && !Array.isArray(responseCounters);
  const routeResponses = hasResponseCounters ? ROUTES.map(() => 0) : null;
  const dcResponses = hasResponseCounters ? [0, 0, 0, 0, 0] : null;
  if (hasResponseCounters) {
    for (const [key, count] of Object.entries(responseCounters)) {
      const match = /^dc(\d+):(.+)$/.exec(key);
      if (!match || !Number.isSafeInteger(count) || count < 0) continue;
      const dc = telegramDcNumber(match[1]);
      const lane = RESPONSE_TRANSPORT_TO_LANE.get(match[2]);
      if (dc !== null) dcResponses[dc - 1] += count;
      if (lane !== undefined) routeResponses[lane] += count;
    }
  }
  const responseHistory = { routeResponses, dcResponses };
  const sessions = Array.isArray(snapshot?.active_sessions) ? snapshot.active_sessions.slice(0, 64) : [];
  const cooldowns = normalizeCooldowns(snapshot);
  const cooldownDurationMs = Math.max(0, Number(snapshot?.route_cooldown_ms) || 0);
  const emptyLanes = ROUTES.map(route => ({ ...route, status: "idle", counts: {} }));
  if (activeConnections === 0) {
    const failure = latestRouteFailure(snapshot);
    const lanes = applyCooldowns(emptyLanes, cooldowns);
    if (failure) {
      if (failure.lane >= 0) {
        lanes[failure.lane].status = "failed";
        lanes[failure.lane].counts.failed = (lanes[failure.lane].counts.failed || 0) + 1;
        lanes[failure.lane].failureStage = Number(snapshot?.last_failure_stage) || 0;
        lanes[failure.lane].failureAgeMs = Number(snapshot?.last_failure_age_ms) || 0;
      }
      return {
        state: "unavailable",
        caption: `Последняя ошибка: ${failure.stage} · ${failure.dc} · ${failure.route}`,
        transportLabel: "Недоступно", dcLabel: failure.dc, lanes, sessions: [],
        truncated: Boolean(snapshot?.route_sessions_truncated), activeConnections,
        acceptedConnections, mediaSessions: 0, ...responseHistory,
        cooldowns, cooldownDurationMs, dcActivity: telegramDcActivity([]),
      };
    }
    return {
      state: cooldowns.length ? "cooling" : "idle",
      caption: cooldowns.length ? "Нет активных сессий · часть маршрутов на паузе"
        : snapshot.listener_ready === true && snapshot.accepted_connections === 0
          ? "Прокси слушает, но ещё не принял ни одного подключения с момента запуска"
          : "Нет активных соединений",
      transportLabel: cooldowns.length ? "Маршруты на паузе" : "Нет подключений",
      dcLabel: "DC неизвестен", lanes, sessions: [],
      truncated: Boolean(snapshot?.route_sessions_truncated), activeConnections,
      acceptedConnections, mediaSessions: 0, ...responseHistory,
      cooldowns, cooldownDurationMs, dcActivity: telegramDcActivity([]),
    };
  }
  if (!Array.isArray(snapshot?.active_sessions) || !sessions.length) {
    applyCooldowns(emptyLanes, cooldowns);
    return {
      state: "unavailable", caption: "Активные соединения есть, маршрут пока не определён", transportLabel: "Определяется",
      dcLabel: "DC неизвестен", lanes: emptyLanes, sessions: [],
      truncated: Boolean(snapshot?.route_sessions_truncated), activeConnections,
      acceptedConnections, mediaSessions: 0, ...responseHistory,
      cooldowns, cooldownDurationMs, dcActivity: telegramDcActivity([]),
    };
  }

  const counts = ROUTES.map(() => Object.create(null));
  const sessionViews = sessions.map(session => {
    const view = laneStatesForSession(session);
    view.states.forEach((state, lane) => {
      if (state !== "idle") counts[lane][state] = (counts[lane][state] || 0) + 1;
    });
    return { session, ...view };
  });
  const lanes = ROUTES.map((route, index) => {
    const laneCounts = counts[index];
    const status = STATUS_ORDER.find(value => laneCounts[value]) || "idle";
    const transports = [...new Set(sessionViews
      .filter(session => session.states[index] !== "idle")
      .map(session => session.transports[index]).filter(Boolean))];
    const label = transports.length === 1 ? routeDescription(transports[0], index) : route.label;
    const confirmed = sessionViews.filter(({ session, selectedLane }) =>
      selectedLane === index && session.telegram_response_seen === true).length;
    return { ...route, label, status, counts: laneCounts, confirmed };
  });
  applyCooldowns(lanes, cooldowns);
  lanes.forEach(lane => {
    if (lane.cooldownCount) lane.failureAgeMs = Math.max(0, cooldownDurationMs - lane.cooldownRemainingMs);
  });
  sessionViews.forEach(({ session }) => {
    (Array.isArray(session.events) ? session.events : []).forEach(event => {
      if (event.state !== "failed") return;
      const lane = lanes[transportLane(event.transport)];
      const ageMs = Number(event.age_ms);
      if (!lane || !Number.isFinite(ageMs)) return;
      if (!Number.isFinite(lane.failureAgeMs) || ageMs <= lane.failureAgeMs) {
        lane.failureAgeMs = ageMs;
        lane.failureStage = Number(event.failure_stage) || 0;
      }
    });
    const laneIndex = selectedLaneFor(session);
    if (laneIndex < 0 || !session.selected_transport) return;
    const lane = lanes[laneIndex];
    lane.passedGate = Math.max(lane.passedGate || 0,
      session.stage === "first_wss_binary_response" ? 5
        : session.stage === "upstream_ready" ? 4 : 0);
  });
  const selectedLanes = lanes.filter(lane => lane.counts.selected);
  const connectingLanes = lanes.filter(lane => lane.counts.connecting);
  const failedLanes = lanes.filter(lane => lane.counts.failed || lane.counts.cooldown);
  const dcValues = new Set(sessions
    .map(({ dc }) => telegramDcNumber(dc))
    .filter(Number.isInteger));
  const mediaSessions = sessions.filter(session => session.is_media === true).length;
  const mediaLabel = mediaSessions ? ` · медиа ${mediaSessions}` : "";
  const dcLabel = dcValues.size === 1 ? `DC${[...dcValues][0]}${mediaLabel}`
    : dcValues.size > 1 ? `Несколько DC${mediaLabel}` : "DC неизвестен";
  const transportLabel = selectedLanes.length > 1 ? "Разные маршруты"
    : selectedLanes.length === 1 ? selectedLanes[0].label
      : connectingLanes.length === 1 ? connectingLanes[0].label
        : connectingLanes.length > 1 ? "Несколько попыток" : failedLanes.length ? "Недоступно" : "Определяется";
  const selectedTransportKeys = new Set(sessionViews.map(({ session }) => session.selected_transport).filter(Boolean));
  const mixedRoutes = selectedTransportKeys.size > 1;
  const anyConnecting = connectingLanes.length > 0;
  const anySelected = selectedLanes.length > 0;
  const allFailed = !anySelected && !anyConnecting && failedLanes.length > 0
    && lanes.every(lane => ["idle", "failed", "cooldown", "cancelled", "skipped"].includes(lane.status));
  const state = anySelected ? (mixedRoutes ? "mixed" : "active")
    : anyConnecting ? "searching"
      : allFailed ? "unavailable" : "searching";
  const caption = mixedRoutes ? `Сессии используют разные маршруты · ${dcLabel}`
      : selectedLanes.length > 1 ? `Активны несколько маршрутов · ${dcLabel}`
        : anySelected ? `Выбран маршрут ${selectedLanes[0].label} · ${dcLabel}`
          : anyConnecting ? `Прокси устанавливает соединение · ${dcLabel}`
            : allFailed ? `Для активных соединений маршрут недоступен · ${dcLabel}`
              : `Маршрут определяется · ${dcLabel}`;

  return {
    state, caption, transportLabel, dcLabel, lanes, sessions,
    truncated: Boolean(snapshot.route_sessions_truncated), activeConnections,
    acceptedConnections, mediaSessions, ...responseHistory,
    cooldowns, cooldownDurationMs, dcActivity: telegramDcActivity(sessions),
  };
}

function mountTelegramFlow(canvas) {
  if (!global.R2oTelegramPrototype) throw new Error("Анимация Telegram не загружена");
  return global.R2oTelegramPrototype.mountTelegramFlow(canvas);
}

global.R2oTelegramFlow = {
  mountTelegramFlow,
  summarizeTelegramFlow: summarize,
  telegramDcNumber,
  telegramDcActivity,
  collectConfirmedTrafficDeltas,
  motionRoutes,
  routeDescription,
  hasCurrentRouteFailure,
};
if (typeof module === "object" && module.exports) module.exports = global.R2oTelegramFlow;
})(typeof window !== "undefined" ? window : globalThis);
