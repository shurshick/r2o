"use strict";

const assert = require("node:assert/strict");
const { once } = require("node:events");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");

const root = path.resolve(__dirname, "../../..");
const assets = path.join(root, "crates/r2o-panel/assets");
const panelUi = require(path.join(assets, "panel.js"));
const diagnosticsUi = require(path.join(assets, "diagnostics.js"));
const work = fs.mkdtempSync(path.join(os.tmpdir(), "r2o-panel-browser-"));
const chromeProfile = path.join(work, "chrome");
const panelBinary = process.env.R2O_PANEL_BIN || path.join(root, "target/debug/r2o-panel");
const chromeBinary = process.env.CHROME_BIN || "google-chrome";
const captureDir = process.env.R2O_CAPTURE_DIR;
let panel;
let chrome;
let socket;
let liveHeartbeat;

function delay(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function verifyUpdatePollingMatchesD2oIdleCadence() {
  const realNow = Date.now;
  let clock = 100000;
  let calls = 0;
  let busy = "";
  let fail = false;
  Date.now = () => clock;
  try {
    const app = new panelUi.App({ hidden: false, getElementById: (id) => id === "updates-body" ? {} : null }, {
      setTimeout,
      clearTimeout,
      fetch: async () => ({}),
    });
    app.updateRequest = async () => {
      calls += 1;
      if (fail) throw new Error("offline");
      return { ok: true, data: { busy } };
    };
    app.renderUpdates = () => {};

    await app.pollUpdates();
    for (let i = 0; i < 29; i += 1) {
      clock += 2000;
      await app.pollUpdates(true);
    }
    assert.equal(calls, 1, "idle scheduled polling waits one minute, as in d2o");
    clock += 2000;
    await app.pollUpdates(true);
    assert.equal(calls, 2, "idle polling refreshes at one minute");
    await app.pollUpdates();
    assert.equal(calls, 3, "manual refresh bypasses the idle interval");

    busy = "checking";
    await app.pollUpdates();
    clock += 2000;
    await app.pollUpdates(true);
    assert.equal(calls, 5, "scheduled polling stays fast while updater is busy");

    busy = "";
    await app.pollUpdates();
    fail = true;
    await app.pollUpdates();
    fail = false;
    clock += 2000;
    await app.pollUpdates(true);
    assert.equal(calls, 8, "polling retries quickly after an error");
    clock += 2000;
    await app.pollUpdates(true);
    assert.equal(calls, 8, "polling returns to the idle interval after recovery");
  } finally {
    Date.now = realNow;
  }
}

async function freePort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "localhost", resolve);
  });
  const port = server.address().port;
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  return port;
}

async function waitFor(read, description, attempts = 200) {
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const value = await read();
    if (value) return value;
    await delay(50);
  }
  throw new Error(`Истекло время ожидания: ${description}`);
}

async function verifyPanelInteraction(call, evaluate, press) {
  await call("Emulation.setDeviceMetricsOverride", { width: 320, height: 640, deviceScaleFactor: 1, mobile: true });
  await waitFor(() => evaluate("!document.querySelector('#nav-more').hidden"), "мобильное меню");
  await evaluate("document.querySelector('#nav-more').click(); document.querySelector('[data-nav=updates]').click()");
  await evaluate("document.querySelector('.skip').focus()");
  await press("Enter", 13);
  assert.deepEqual(await evaluate("[location.hash, document.activeElement.id, document.querySelector('#updates').hidden]"),
    ["#updates", "app", false], "ссылка пропускает меню и сохраняет открытый раздел");

  await evaluate("document.querySelector('#nav-more').click(); document.querySelector('#command-open').click()");
  assert.equal(await evaluate(`(() => {
    const list = document.querySelector(".command-body");
    return document.activeElement.id === "command-input" && !document.querySelector("#nav-tools").matches(":popover-open")
      && list.scrollWidth <= list.clientWidth;
  })()`), true, "поиск помещается на телефоне");
  await press("ArrowDown", 40);
  assert.equal(await evaluate(`document.querySelector("#command-input").getAttribute("aria-activedescendant") ===
    document.querySelector("#command-list [aria-selected=true]").id`), true);
  await evaluate(`(() => {
    const input = document.querySelector("#command-input");
    input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", isComposing: true, bubbles: true }));
    input.value = "no-matches-for-this-command";
    input.dispatchEvent(new Event("input"));
  })()`);
  assert.equal(await evaluate(`document.querySelector("#command").open && !document.querySelector("#command-empty").hidden &&
    !document.querySelector("#command-input").hasAttribute("aria-activedescendant")`), true);
  await evaluate("document.querySelector('#command-close').click()");
  assert.equal(await evaluate("document.querySelector('#command').open"), false);
  await call("Emulation.clearDeviceMetricsOverride");
  await evaluate("document.querySelector('[data-nav=telegram]').click()");
  await waitFor(() => evaluate("!!document.querySelector('[data-control=telegram-workers]:enabled')"), "настройки Workers");
  // Обе загрузки управляются тестом. Первая завершается после повторного открытия.
  await evaluate(`(() => {
    const original = window.fetch;
    const pending = [];
    window.fetch = (url, opts) => url === "/api/telegram/workers"
      ? new Promise(resolve => pending.push(resolve)) : original(url, opts);
    window.workerTest = { pending, original };
    document.querySelector("[data-control=telegram-workers]").click();
  })()`);
  try {
    assert.equal(await evaluate("document.querySelector('[data-worker-save]').disabled"), true);
    await evaluate(`(() => {
      const dialog = document.querySelector('[aria-labelledby="tg-worker-title"]');
      dialog.close();
      document.querySelector("[data-control=telegram-workers]").click();
      workerTest.pending[1](Response.json({ domains: ["new.example"] }));
    })()`);
    await waitFor(() => evaluate("!document.querySelector('[data-worker-save]').disabled"), "свежий список загружен");
    await evaluate('workerTest.pending[0](Response.json({domains:["old.example"]}))');
    await evaluate("new Promise(resolve => setTimeout(resolve, 0))");
    assert.match(await evaluate("document.querySelector('[data-worker-list]').textContent"), /^new\.example/);
    await evaluate(`(() => {
      document.querySelector("[data-worker-add]").click();
      document.dispatchEvent(new KeyboardEvent("keydown", { ctrlKey: true, key: "k" }));
    })()`);
    assert.equal(await evaluate(`!document.querySelector("#command").open &&
      document.activeElement.matches("[data-worker-input][aria-invalid=true]")`), true);
    await evaluate(`(() => {
      document.querySelector('[aria-labelledby="tg-worker-title"]').close();
      document.querySelector("[data-control=telegram-workers]").click();
      workerTest.pending[2](Response.json({ message: "Нет данных" }, { status: 503 }));
    })()`);
    await waitFor(() => evaluate("document.querySelector('#tg-worker-message').textContent === 'Нет данных'"), "ошибка загрузки Workers");
    assert.equal(await evaluate(`document.querySelector("[data-worker-save]").disabled &&
      !document.querySelector("[data-worker-list]").childElementCount`), true, "после ошибки нельзя записать прошлый список");
  } finally {
    await evaluate(`window.fetch = workerTest.original; delete window.workerTest;
      document.querySelector('[aria-labelledby="tg-worker-title"]').close()`);
  }
  // Use the real embedded panel and its temporary config. Saving an uncommitted
  // field used to restart Telegram with an empty list.
  async function openWorkers() {
    await waitFor(() => evaluate("!!document.querySelector('[data-control=telegram-workers]:enabled')"), "редактирование Worker");
    await evaluate("document.querySelector('[data-control=telegram-workers]').click()");
    await waitFor(() => evaluate("!!document.querySelector('.tg-worker-dialog[open] [data-worker-input]:enabled')"), "поле Worker");
    await evaluate("document.querySelector('[data-worker-input]').focus()");
  }
  await openWorkers();
  await call("Input.insertText", {text: "https://invalid.example/path"});
  await evaluate("document.querySelector('[data-worker-save]').click()");
  assert.equal(await evaluate("document.activeElement.matches('[data-worker-input][aria-invalid=true]')"), true);
  await evaluate("document.querySelector('[data-worker-input]').select()");
  await call("Input.insertText", {text: "https://First.Test.Workers.Dev/"});
  await evaluate("document.querySelector('[data-worker-save]').click()");
  await waitFor(() => evaluate(`!document.querySelector('.tg-worker-dialog').open &&
    document.querySelector('[data-tg-setting-workers]').textContent.includes('first.test.workers.dev')`), "сохранён первый Worker");
  assert.match(await evaluate("document.querySelector('[data-tg-setting-workers]').textContent"), /Приоритет перед CF Proxy/);
  await waitFor(() => evaluate("!!document.querySelector('[data-control=telegram-cf-proxy]:enabled')"), "редактирование CF Proxy");
  await evaluate("document.querySelector('[data-control=telegram-cf-proxy]').click()");
  await waitFor(() => evaluate("!!document.querySelector('.tg-proxy-section-head button:enabled')"), "свой домен CF Proxy");
  await evaluate("document.querySelector('.tg-proxy-section-head button').click()");
  await call("Input.insertText", {text: "relay.example"});
  await evaluate("document.querySelector('.tg-proxy-form button[type=submit]').click()");
  await waitFor(() => evaluate(`!document.querySelector('.tg-proxy-form') &&
    document.querySelector('[data-tg-setting-proxy]').textContent.includes('relay.example')`), "свой домен виден в смешанном режиме");
  await openWorkers();
  assert.match(await evaluate("document.querySelector('[data-worker-list]').textContent"), /^first\.test\.workers\.dev/);
  await call("Input.insertText", {text: "first.test.workers.dev"});
  await evaluate("document.querySelector('[data-worker-save]').click()");
  assert.equal(await evaluate("document.activeElement.matches('[data-worker-input][aria-invalid=true]')"), true);
  await evaluate("document.querySelector('[data-worker-input]').select()");
  await call("Input.insertText", {text: "second.test.workers.dev"});
  await evaluate("document.querySelector('[data-worker-add]').click(); document.querySelector('[data-worker-save]').click()");
  await waitFor(() => evaluate("!document.querySelector('.tg-worker-dialog').open"), "сохранён второй Worker");
  assert.deepEqual(await evaluate("fetch('/api/telegram/workers').then(r=>r.json()).then(r=>r.domains)"),
    ["first.test.workers.dev", "second.test.workers.dev"]);
  assert.deepEqual(await evaluate("fetch('/api/telegram/cf-proxy').then(r=>r.json()).then(r=>r.domains)"), ["relay.example"]);
  await evaluate(`(() => {
    window.diagTest = { original: window.fetch, reports: 0 };
    window.fetch = (url, opts) => {
      if (url === "/api/diagnostics?report") {
        diagTest.reports++;
        return Promise.resolve(Response.json({ enabled: false, samples: [], events: [] }));
      }
      if (url === "/api/diagnostics?enable") {
        diagTest.origin = new Headers(opts.headers).get("X-R2O-Origin");
        return Promise.resolve(new Response("", { status: 403 }));
      }
      return diagTest.original(url, opts);
    };
  })()`);
  try {
    for (const visit of [1, 2]) {
      await evaluate("document.querySelector('[data-nav=diagnostics]').click()");
      await waitFor(() => evaluate(`diagTest.reports === ${visit} &&
        document.querySelector('#diagnostic-state').dataset.phase === 'off' &&
        !document.querySelector('#diagnostic-toggle').disabled`), "свежий отчёт при переходе из меню");
      if (visit === 1) await evaluate("document.querySelector('[data-nav=now]').click()");
    }
    await evaluate("document.querySelector('#diagnostic-toggle').click()");
    await waitFor(() => evaluate(`!document.querySelector('#diagnostic-toggle').disabled &&
      document.querySelector('#diagnostic-status').textContent.includes('Управление сбором недоступно')`),
      "после перерисовки видна ошибка управления диагностикой");
    assert.equal(await evaluate("diagTest.origin === location.origin"), true);
  } finally {
    await evaluate(`window.fetch = diagTest.original; delete window.diagTest;
      document.querySelector('[data-nav=now]').click()`);
  }
  console.log("Навигация, поиск, повторное открытие Workers и отказ диагностики проверены");
}

async function main() {
  await verifyUpdatePollingMatchesD2oIdleCadence();
  const voiceStages = [
    ["измеряем живой голосовой поток", 0],
    ["приём голоса стоит, ждём разговора", 1],
    ["приём применился к разговору, ждём ответа сервера", 2],
  ];
  for (const [phase, at] of voiceStages) {
    const track = panelUi.trackFor(phase);
    assert.equal(track?.voice, true, `голосовой статус «${phase}» использует дорожку d2o`);
    assert.equal(track?.at, at, `голосовой статус «${phase}» отмечает правильный этап d2o`);
    assert.deepEqual(track?.steps.map((step) => step.label), ["Замер голоса", "Приём стоит", "Ждём ответа"]);
  }
  const ownPlanTrack = panelUi.trackFor("проверяем свои планы");
  assert.equal(ownPlanTrack?.at, 5, "фаза проверки своего плана остаётся на дорожке d2o");
  assert.deepEqual(ownPlanTrack?.steps.map((step) => step.label), ["Очередь", "Форма", "Распознаём", "Свойства", "Планы", "Проверка", "Подтверждено"]);
  assert.equal(panelUi.trackFor("неизвестная фаза новой сборки"), null, "неизвестная фаза не выдумывает этап");
  assert.equal(diagnosticsUi.summary({ samples: [{ at: 1, processes: [], bindings: 0, plans: 0 }], events: [{ outcome: "failed" }, { outcome: "queue-expired" }, { outcome: "plan-found" }] }).includes("без подтверждённого результата: 2"), true, "диагностика считает отказ и истёкшую очередь неподтверждёнными исходами");
  const datapathSnapshot = (at, ticks, rss, anonymous) => ({ at, mono_ms: at * 1000,
    processes: [{ name: "r2o-datapath", pid: 17, start_ticks: ticks, rss_kib: rss, anon_kib: anonymous,
      heap_live_bytes: 95, heap_peak_bytes: 300 }] });
  const datapathHistory = diagnosticsUi.processMemoryRows([
    datapathSnapshot(60, 17, 1024, 0), datapathSnapshot(120, 17, 1536, 256),
    datapathSnapshot(180, 18, 4096, null), datapathSnapshot(240, 18, 5120, 2048)
  ], "r2o-datapath");
  assert.equal(datapathHistory[0].rss_anon, 0);
  assert.equal(datapathHistory[2].rss_anon, null);
  assert.equal(datapathHistory[2].heap_peak, 300);
  assert.equal(diagnosticsUi.seriesEndpoints(datapathHistory, "rss").delta, 1048576,
    "повторный PID не выдаёт рост предыдущего процесса");
  for (const [base, step] of [[1, 60], [1000, 60000]]) {
    const history = diagnosticsUi.memoryRows({
      memory_history: { time_base: [1000, base], fields: ["at_delta_s", "mono_delta_s", "rss_kib"],
        samples: [[0, 0, 100], [60, step, 200]] },
      samples: [{ at: 1000, mono_ms: 1000 }, { at: 1060, mono_ms: 61000 }]
    });
    assert.equal(history[1].time - history[0].time, 60, "старые и новые отчёты дают одну минуту между точками");
    assert.equal(diagnosticsUi.rowsInRange(history, 2).length, 2);
  }
  assert.ok(fs.existsSync(panelBinary), `Не найден исполняемый файл панели: ${panelBinary}`);
  fs.mkdirSync(chromeProfile, { recursive: true });

  const port = await freePort();
  const configPath = path.join(work, "config");
  const serviceLog = path.join(work, "service.log");
  const servicePath = path.join(work, "service.sh");
  const livePath = path.join(work, "live.json");
  const metaListStatus = path.join(work, "meta-list-status.json");
  fs.mkdirSync(path.join(work, "state"), { recursive: true });
  fs.writeFileSync(path.join(work, "telegram.status"), "error\n");
  fs.writeFileSync(path.join(work, "telegram-diagnostics.json"), JSON.stringify({
    checked_at: 1_800_000_000,
    state: "partial",
    data_centers: [
      { dc: 1, state: "healthy", routes: [
        { transport: "cf-worker", state: "healthy", domain: "worker.example", selected_ip: "203.0.113.1", telegram_dst: "[2001:db8::1]:443", http_status: null, dns_ms: 2, tcp_ms: null, tls_ms: 5, websocket_ms: 3, mtproto_ms: 4, first_response_ms: 14 },
        { transport: "cf-proxy", state: "unavailable", domain: "kws1.pool.example", extended: true, failed_stage: "timeout" },
      ] },
      { dc: 2, state: "blocked", routes: [] },
      { dc: 3, state: "unavailable", routes: [] },
      { dc: 4, state: "unverified", routes: [] },
      { dc: 5, state: "healthy", routes: [] },
    ],
  }));
  const enginePidPath = path.join(work, "engine.pid");
  const splitEnginePidPath = path.join(work, "engine4.pid");
  const controllerPidPath = path.join(work, "controller.pid");
  const splitControllerPidPath = path.join(work, "controller4.pid");
  fs.writeFileSync(configPath, `MODE=observe\nSTATE_DIR=${path.join(work, "state")}\nQUEUE_NUM=2000\nQUEUE_NUM6=2001\nR2O_FLOW_CAPACITY=2048\nIPV6_ENABLED=1\nMARK=45\nPROBE_MARK=0\nONLY_MARK=\nFW_BACKEND=auto\nPORTS=0:65535\nCONNBYTES=0:8\nVOICE_PORTS=50000:50099,1400,3478:3481,5349,19294:19344\nVOICE_CONNBYTES=0:4\nHTTP_KEEPALIVE_PORTS=80\nDNS_PORTS=53,853\nTG_ENABLED=1\nTG_MODE=local\nTG_PORT=1443\nR2O_PPE_DEOFFLOAD=1\nLOGMAX=2097152\nLOGKEEP=1048576\nLOG_EVERY=60\n`);
  fs.writeFileSync(enginePidPath, String(process.pid));
  fs.writeFileSync(controllerPidPath, String(process.pid));
  fs.writeFileSync(livePath, JSON.stringify({
    linked: true,
    catalog_at: new Date().toISOString(),
    boxes: [],
    groups: [],
    recipes: { schema: 2, state: "empty", rows: [], history: [], families: [
      { family: "composite", plans: 0, bindings: 0, history: 0, recipe_rows: 0, recipe_supported: false,
        history_source: "scoped_tcp", history_ranking: true, outcomes: { events: 1, probes: 3, application: 1 } },
      { family: "tcp_order", plans: 0, bindings: 0, history: 0, recipe_rows: 0, recipe_supported: true,
        history_source: "scoped_tcp", history_ranking: false, outcomes: null },
      { family: "dns", plans: 0, bindings: 0, history: 0, recipe_rows: 0, recipe_supported: false,
        history_source: "separate_protocol", outcomes: null },
    ] },
    dns_source_status: "known",
    dns_services: [
      { protocol: "dot", host: "dns.example", port: 853, resolved_ip: "192.0.2.8", state: "direct_ok", checked_at: new Date().toISOString(), answer_rtt_ms: 17, availability: "available", usage_observed: false, dns_answer_confirmed: true, status_reason: "DoT: получен корректный DNS-ответ" },
      { protocol: "doq", host: "quic-with-a-long-resolver-name.example", port: 853, resolved_ip: "2001:db8::9", router_seen_at: new Date(Date.now() - 1000).toISOString(), state: "plan_applied", availability: "checking", plan_applied: true, applied_plan_id: "8d3c8fc1b32c52c2013cb04f82891245", dns_answer_via_plan: false, status_reason: "DNS-ответ через план ещё проверяется" },
      { protocol: "doh3", host: "old.example", port: 443, path: "/dns-query", resolved_ip: "192.0.2.9", state: "direct_ok", availability: "available", dns_answer_confirmed: true, checked_at: new Date(Date.now() - 720000).toISOString(), last_result: { state: "available", checked_at: new Date(Date.now() - 720000).toISOString(), answer_rtt_ms: 22 } },
      { protocol: "doh", host: "refused.example", port: 443, path: "/dns-query", resolved_ip: "192.0.2.10", state: "failed", availability: "unavailable", failure: "server", checked_at: new Date().toISOString(), status_reason: "HTTP 403: сервер отклонил запрос" },
    ].map(({ protocol, host, port, path, usage_observed = true, router_seen_at, ...connection }) => ({
      profile_id: host, protocol, host, port, path, scope: "router", configured: true,
      service_active: true, usage_observed, router_seen_at,
      connections: [{ family: connection.resolved_ip.includes(":") ? 6 : 4, ...connection }],
    })),
    searches: [{
      target: "blocked.example",
      family: 4,
      transport: 6,
      ip: "192.0.2.4",
      port: 443,
      phase: "проверяем выведенный план",
      since: new Date().toISOString(),
      attempts: 1,
      probes: 3,
      question: "",
      candidate: "план поставлен: split sni_middle +0",
      source: "выведен из замера",
      plan: "split sni_middle +0 · fake payload=1 poison=1…",
      application: "точный APPLIED получен",
      last_result: "план применён; получен полный HTTPS-ответ HTTP 200",
      shape: 1,
    }],
    targets: 0,
    confirms: 0,
    probes_used: 3,
    client_unfit: 0,
    measurements: { active: 1, limit: 2, queued: 0, cpu_usage_pct: 48,
      busiest_core_usage_pct: 100, scheduler_cpu_reserve_pct: 7, free_pct: 7, cores: 4 },
  }));
  const liveState = JSON.parse(fs.readFileSync(livePath, "utf8"));
  liveState.searches.push(
    {
      target: "queued.example",
      family: 4,
      transport: 6,
      ip: "192.0.2.5",
      port: 443,
      phase: "ожидает безопасного слота замера",
      since: new Date().toISOString(),
      attempts: 0,
      probes: 0,
      question: "",
      candidate: "",
      source: "",
      plan: "",
      application: "",
      last_result: "",
      shape: 1,
    },
    {
      target: "classifying.example",
      family: 4,
      transport: 6,
      ip: "192.0.2.6",
      port: 443,
      phase: "распознаём поведение",
      since: new Date().toISOString(),
      attempts: 0,
      probes: 1,
      question: "whole",
      candidate: "",
      source: "",
      plan: "",
      application: "",
      last_result: "",
      shape: 1,
    },
    {
      target: "failed.example",
      family: 4,
      transport: 6,
      ip: "192.0.2.7",
      port: 443,
      phase: "проверяем выведенный план",
      since: new Date().toISOString(),
      attempts: 1,
      probes: 3,
      question: "",
      candidate: "план поставлен: split sni_middle +0",
      source: "выведен из замера",
      plan: "",
      application: "обход не подтверждён",
      last_result: "TLS-рукопожатие не завершилось: Resource temporarily unavailable (os error 11)",
      shape: 1,
    },
    {
      target: "starting.example",
      family: 4,
      transport: 6,
      ip: "192.0.2.8",
      port: 443,
      phase: "заводим поиск",
      since: new Date().toISOString(),
      attempts: 0,
      probes: 0,
      question: "",
      candidate: "",
      source: "",
      plan: "",
      application: "",
      last_result: "",
      shape: 1,
    }
  );
  liveState.boxes.push({
    id: "discord-voice",
    created: new Date().toISOString(),
    updated: new Date().toISOString(),
    signals: [{ kind: "discord-voice", human: "Голос Discord" }],
    plans: [],
    bindings: [{
      target: "@discord-voice",
      endpoint: "[2001:db8::a]:443",
      kind: "name",
      family: 6,
      transport: 17,
      shape: 5,
      level: 3,
      level_name: "подтверждено",
      successes: 1,
      confirmed: new Date().toISOString(),
      enabled: true,
      recheck: false,
      verified_by: 3,
    }],
  });
  liveState.boxes[0].bindings.push({
    ...liveState.boxes[0].bindings[0], target: "office.example", endpoint: "192.0.2.17:443",
    transport: 6, shape: 1, family: 4, confirmed: new Date(Date.now() - 60000).toISOString(),
  });
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  fs.writeFileSync(servicePath, `#!/bin/sh\nprintf '%s\\n' "$*" >> '${serviceLog}'
if [ "$1" = meta-protection-product ]; then
  case "$3" in
    off) touch '${work}/meta-protection.'"$2"'.disabled' ;;
    on) rm -f '${work}/meta-protection.'"$2"'.disabled' ;;
  esac
fi
case "$1" in
  meta-protection-off) touch '${work}/meta-protection.disabled'; rm -f '${work}/meta-protection.enabled' ;;
  meta-protection-on) touch '${work}/meta-protection.enabled'; rm -f '${work}/meta-protection.disabled' ;;
esac
`);
  fs.chmodSync(servicePath, 0o700);
  const managerRoot = path.join(work, "manager");
  fs.mkdirSync(path.join(managerRoot, "run"), { recursive: true });
  fs.writeFileSync(path.join(managerRoot, "run/meta-dns-scheduler.pid"), String(process.pid));
  const metaTime = Math.floor(Date.now() / 1000);
  const metaStatusPath = path.join(work, "meta-status.json");
  const metaCertificateError = "TLS: certificate not valid for name; certificate is only valid for example.test";
  const metaStatus = {
    checked_at: metaTime,
    families: [
      { product: "facebook", checked: 2, verified_domains: 2, dns_ok: 2, domains: 24, ipv4: 2 },
      { product: "instagram", checked: 6, verified_domains: 5, domains: 12, dns_ok: 5, ipv4: 3, ipv6: 2, pinned: 1,
        checked_at: metaTime,
        local_dns: { host: "i.instagram.com", status: "получены адреса Meta" },
        dns_aliases: [{ service: "i.instagram.com", family: 6, targets: ["first.edge.instagram.com", "second.edge.instagram.com"] }],
        last_failure: { host: "failed.instagram.com", at: metaTime, detail: metaCertificateError },
        sample: [
          { host: "i.instagram.com", address: { ip: "2a03:2880::1", asn: 32934, result: "TLS подтверждён · HTTP 404", verified_at: metaTime, checked_at: metaTime } },
          { host: "failed.instagram.com", address: { ip: "192.0.2.1", result: metaCertificateError, verified_at: metaTime - 1, checked_at: metaTime } },
        ] },
      { product: "whatsapp", checked: 5, verified_domains: 5 },
      { product: "messenger", checked: 1, verified_domains: 0, last_failure: { host: "edge-chat.facebook.com", at: metaTime, detail: "Тайм-аут TCP" } },
      { product: "quest", checked: 3, verified_domains: 3 },
    ],
    sources: [{ id: "geosite-meta", synced_at: metaTime, entries: 43, sha256: "82fe2d56672eabc3" }],
  };
  fs.writeFileSync(metaStatusPath, JSON.stringify(metaStatus));
  const updateFile = path.join(managerRoot, "state/update.json");
  const updateState = { current: "test-1", latest: { release_id: "test-2", version: "R2O 2",
    notes: "### Новый выпуск\n\n- **Обновлена** проверка `R2O_META=1`." }, check_ok: true };
  fs.mkdirSync(path.dirname(updateFile), { recursive: true });
  const writeUpdate = (state) => fs.writeFileSync(updateFile, JSON.stringify({
    ...updateState, checked_utc: Math.floor(Date.now() / 1000), ...state,
  }));
  writeUpdate({});
  // Контроллер обновляет снимок, даже когда его содержимое не меняется.
  liveHeartbeat = setInterval(() => {
    const now = new Date();
    fs.utimesSync(livePath, now, now);
  }, 4000);
  panel = spawn(panelBinary, [
    "serve",
    "--listen", `localhost:${port}`,
    "--config", configPath,
    "--service", servicePath,
    "--manager", servicePath,
    "--manager-root", managerRoot,
    "--assets", path.join(work, "embedded-only"),
    "--state-dir", work,
    "--live", livePath,
    "--engine-pid", enginePidPath,
    "--engine-pid-fallback", splitEnginePidPath,
    "--controller-pid", controllerPidPath,
    "--controller-pid-fallback", splitControllerPidPath,
    "--health-file", path.join(work, "panel.health"),
  ], { stdio: ["ignore", "pipe", "pipe"] });
  let panelOutput = "";
  panel.stdout.on("data", (chunk) => { panelOutput = (panelOutput + chunk).slice(-4000); });
  panel.stderr.on("data", (chunk) => { panelOutput = (panelOutput + chunk).slice(-4000); });
  const panelExit = new Promise((resolve) => panel.once("exit", (code) => resolve(code)));
  await waitFor(async () => {
    if (panel.exitCode !== null) throw new Error(`Панель завершилась с кодом ${await panelExit}: ${panelOutput}`);
    try {
      const response = await fetch(`http://localhost:${port}/`);
      return response.ok;
    } catch {
      return false;
    }
  }, "запуск HTTP-панели");

  const chromeArgs = [
    "--headless=new",
    "--no-first-run",
    "--disable-dev-shm-usage",
    "--hide-scrollbars",
    "--remote-debugging-port=0",
    `--user-data-dir=${chromeProfile}`,
    "about:blank",
  ];
  if (process.env.R2O_CHROME_NO_SANDBOX === "1") chromeArgs.unshift("--no-sandbox");
  chrome = spawn(chromeBinary, chromeArgs, { stdio: ["ignore", "ignore", "pipe"] });
  let chromeOutput = "";
  chrome.stderr.on("data", (chunk) => { chromeOutput = (chromeOutput + chunk).slice(-4000); });
  const activePortFile = path.join(chromeProfile, "DevToolsActivePort");
  const debugPort = await waitFor(() => {
    try {
      return Number(fs.readFileSync(activePortFile, "utf8").split("\n")[0]);
    } catch {
      return null;
    }
  }, `запуск Chrome: ${chromeOutput}`);
  const tab = await (await fetch(`http://localhost:${debugPort}/json/new?about:blank`, { method: "PUT" })).json();

  socket = new WebSocket(tab.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, { once: true });
    socket.addEventListener("error", reject, { once: true });
  });

  let nextId = 0;
  const pending = new Map();
  const runtimeErrors = [];
  let controlOrigin;
  socket.addEventListener("message", (event) => {
    const message = JSON.parse(String(event.data));
    if (message.id) {
      const request = pending.get(message.id);
      if (!request) return;
      pending.delete(message.id);
      if (message.error) request.reject(new Error(message.error.message));
      else request.resolve(message.result);
    } else if (message.method === "Network.requestWillBeSent") {
      const req = message.params.request;
      if (req.method === "POST" && req.url.endsWith("/api/control/meta-lists-refresh")) {
        controlOrigin = new Headers(req.headers).get("X-R2O-Origin");
      }
    } else if (message.method === "Runtime.exceptionThrown") {
      runtimeErrors.push(message.params.exceptionDetails.text);
    }
  });

  function call(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = ++nextId;
      pending.set(id, { resolve, reject });
      socket.send(JSON.stringify({ id, method, params }));
    });
  }

  async function evaluate(expression) {
    const result = await call("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.text);
    return result.result.value;
  }

  async function press(key, windowsVirtualKeyCode) {
    await call("Input.dispatchKeyEvent", { type: "rawKeyDown", key, code: key, windowsVirtualKeyCode });
    await call("Input.dispatchKeyEvent", { type: "keyUp", key, code: key, windowsVirtualKeyCode });
  }

  await call("Page.enable");
  await call("Runtime.enable");
  async function checkNavigation(width, warpInstalled) {
    const result = await evaluate(`(() => {
      const mobile = matchMedia("(max-width: 760px)").matches;
      const nav = document.querySelector(".index");
      const links = [...nav.querySelectorAll("a, #nav-more")].filter(el => el.getClientRects().length);
      return {
        links: links.map(el => el.dataset.nav || "more"),
        fits: document.documentElement.scrollWidth <= innerWidth && links.every(el => {
          const r = el.getBoundingClientRect();
          return r.width >= (mobile ? 48 : 44) && r.height >= (mobile ? 48 : 44)
            && r.left >= 0 && r.right <= innerWidth && r.bottom <= innerHeight && el.scrollWidth <= r.width + .5;
        }),
        aligned: !mobile || (new Set(links.map(el => el.offsetTop)).size === 1
          && document.querySelector(".rail").offsetHeight <= 64 && document.querySelector(".mast").offsetHeight <= 76)
      };
    })()`);
    const destinations = ["now", "boxes", "telegram"];
    if (warpInstalled) destinations.push("warp");
    destinations.push(...(width <= 760 ? ["more"] : ["updates", "diagnostics"]));
    assert.deepEqual(result, { links: destinations, fits: true, aligned: true }, `навигация и шапка на ${width} px`);
  }

  await call("Page.navigate", { url: `http://localhost:${port}/` });
  await waitFor(() => evaluate("document.readyState === 'complete' && !!document.querySelector('#app')"), "загрузка страницы R2O");
  for (const file of ["panel.css", "supporter-gallery.css"]) {
    const source = fs.readFileSync(path.join(assets, file), "utf8");
    assert.equal(await evaluate(`(async () => {
      const rules = css => {
        const sheet = new CSSStyleSheet();
        sheet.replaceSync(css);
        return Array.from(sheet.cssRules, r => r.cssText);
      };
      const delivered = await (await fetch("/assets/" + ${JSON.stringify(file)})).text();
      const expected = rules(${JSON.stringify(source)});
      return expected.length > 0 && JSON.stringify(expected) === JSON.stringify(rules(delivered));
    })()`), true, "состав и порядок правил CSS после сборки " + file);
  }
  await evaluate("document.fonts.ready.then(() => true)");
  await waitFor(() => evaluate("!!document.querySelector('#telegram-body')?.dataset.state"), "первый снимок панели");
  await verifyPanelInteraction(call, evaluate, press);
  await evaluate("document.querySelector('[data-nav=diagnostics]').click()");
  await waitFor(() => evaluate("!document.querySelector('#warp-install').hidden"), "установка WARP доступна в диагностике");
  assert.equal(await evaluate("document.querySelector('#warp-nav') === null"), true, "без установленного пакета раздел WARP отсутствует");
  assert.equal(await evaluate("performance.getEntriesByType('resource').some(entry => new URL(entry.name).pathname.startsWith('/assets/warp/'))"), false, "основная панель не запрашивает ресурсы выключенного WARP");
  await evaluate("document.querySelector('[data-nav=now]').click()");
  const warpPackage = path.join(managerRoot, "modules/warp/current");
  const warpExecutable = path.join(warpPackage, "r2o-warp");
  fs.mkdirSync(warpPackage, { recursive: true });
  fs.writeFileSync(warpExecutable, "", { mode: 0o700 });
  for (const name of ["warp.html", "warp.css", "warp.js", "warp-flags.webp"]) {
    fs.copyFileSync(path.join(__dirname, "../../r2o-warp/panel", name), path.join(warpPackage, name));
  }
  fs.writeFileSync(path.join(warpPackage, "release.json"), JSON.stringify({ release_id: "r2o-warp-fixture", version: "0.1.0" }));
  const warpRuntime = path.join(work, "warp");
  fs.mkdirSync(warpRuntime);
  fs.writeFileSync(path.join(warpRuntime, "scan.json"), JSON.stringify({
    protocol: "wireguard", phase: "complete", done: 3, total: 3, elapsed_ms: 500, parallel: 2,
    rows: [
      { endpoint: { protocol: "wireguard", address: "162.159.192.2:2408" }, outcome: "confirmed",
        handshake_ms: 16, https_ms: 60, loss_percent: 5, https_loss_percent: 33, node: "FRA", node_country: "DE",
        exit: { ip: "104.28.15.23", country: "NL" }, speed_bps: 4000000 },
      { endpoint: { protocol: "wireguard", address: "162.159.192.3:2408" }, outcome: "handshake", handshake_ms: 13 },
      { endpoint: { protocol: "wireguard", address: "[2606:4700:100::2]:2408" }, outcome: "confirmed",
        handshake_ms: 11, https_ms: 32, node: "AMS", node_country: "NL", region: "PL",
        exit: { ip: "104.28.15.24", country: "RU" }, speed_bps: 8000000 },
    ],
  }));
  await evaluate("document.dispatchEvent(new Event('visibilitychange'))");
  await waitFor(() => evaluate(`(() => {
    const warp = document.querySelector('#memory-components [data-memory=warp]');
    return warp?.dataset.state === 'stopped' && warp.textContent.includes('Остановлен');
  })()`), "установленный WARP виден в блоке памяти");
  await evaluate(`(() => {
    const original = window.fetch.bind(window);
    const data = {
      catalog: {updated_at: 1764324000, profiles: [{id:"fixture", title:"Тестовая игра", kind:"game", broad:false, entry_count:3}]},
      devices: [{mac:"02:00:00:12:34:56", name:"Игровой ПК", interface:"br-lan", addresses:["192.168.1.42"]}],
      settings: {selected:[], devices:[], lists:[]}
    };
    window.restoreWarpFetch = () => { window.fetch = original; };
    window.fetch = async (url, options) => {
      if (url === "/api/warp/games") return new Response(JSON.stringify(data));
      if (url === "/api/warp/devices") return new Response(JSON.stringify([
        ...data.devices, {mac:"02:00:00:12:34:57", name:"Ноутбук", interface:"br-lan", addresses:["192.168.1.43"]}
      ]));
      if (url === "/api/warp/configure-games") {
        window.savedWarpGames = data.settings = JSON.parse(options.body);
        return new Response('{"ok":true}', {status:202});
      }
      const reply = await original(url, options);
      if ((url === "/api/warp" || url === "/api/warp?summary") && window.savedWarpGames) {
        return new Response(JSON.stringify({...(await reply.json()),game_last:{action:"configure-games",ok:true}}));
      }
      return reply;
    };
  })()`);
  await evaluate("document.querySelector('#memory-components [data-memory=warp] a').click()");
  await waitFor(() => evaluate("!document.querySelector('#warp').hidden && document.querySelectorAll('#warp-rows tr').length === 3"),
    "показаны результаты WARP");
  assert.equal(await evaluate("!!document.querySelector('#warp-nav')"), true, "после установки появился раздел WARP");
  await call("Emulation.setDeviceMetricsOverride", { width: 320, height: 740, deviceScaleFactor: 1, mobile: true });
  await waitFor(() => evaluate("document.querySelector('#theme-toggle').closest('#nav-options') !== null"), "мобильное меню с WARP");
  await checkNavigation(320, true);
  await evaluate("document.querySelector('[data-nav=now]').click()");
  await waitFor(() => evaluate(`(() => {
    const memory = document.querySelector("#overview-memory");
    return !memory.open && memory.offsetHeight <= 68 && /[КМГ]иБ/.test(memory.querySelector("#memory-brief").textContent)
      && !memory.querySelector(".memory-body").checkVisibility();
  })()`), "по умолчанию видна только сводка RSS");
  await evaluate("document.querySelector('.cpu-head').click()");
  await waitFor(() => evaluate(`!document.querySelector('#overview-cpu').open
    && document.querySelector('#overview-cpu').offsetHeight <= 68
    && localStorage.getItem('r2o.ui.cpuMobile') === '0'`), "компактная сводка CPU на телефоне");
  await evaluate("document.querySelector('.cpu-head').click()");
  await waitFor(() => evaluate(`document.querySelector('#overview-cpu').open
    && !document.querySelector('.resource-grid [data-folding]') && !document.querySelector('#overview-memory').open
    && localStorage.getItem('r2o.ui.cpuMobile') === '1'`), "график открывается отдельно от памяти");
  await call("Emulation.setSafeAreaInsetsOverride", { insets: { bottom: 34, bottomMax: 34 } });
  assert.equal(await evaluate("innerHeight - document.querySelector('.rail').getBoundingClientRect().bottom"), 34,
    "нижнее меню учитывает системный отступ один раз");
  await call("Emulation.setSafeAreaInsetsOverride", { insets: {} });
  await evaluate("document.querySelector('.memory-head').click()");
  await waitFor(() => evaluate("localStorage.getItem('r2o.ui.memoryMobile') === '1'"), "сохранён выбор детализации памяти");
  assert.equal(await evaluate(`(() => {
    const list = document.querySelector("#memory-components");
    const rows = [...list.querySelectorAll("a")];
    return rows.length >= 5 && list.offsetWidth === list.parentNode.clientWidth
      && rows.every(el => el.offsetHeight >= 48 && el.scrollWidth <= el.clientWidth)
      && list.querySelector("[data-memory=warp] a").offsetWidth > 0;
  })()`), true, "процессы занимают всю ширину и доступны для нажатия");
  await evaluate("document.querySelector('#memory-components [data-memory=warp] a').click()");
  await waitFor(() => evaluate("!document.querySelector('#warp').hidden"), "из памяти можно перейти к модулю");
  await call("Emulation.clearDeviceMetricsOverride");
  await waitFor(() => evaluate("document.querySelector('#mast #theme-toggle') !== null"), "возврат к боковой навигации");
  assert.deepEqual(await evaluate("[...document.querySelectorAll('#warp-rows tr:first-child td')].map(cell => cell.textContent)"),
    ["FRAГермания", "Нидерланды104.28.15.23", "Подтверждён", "16 мс", "60 мс", "5 %", "33 %", "4 Мбит/с"]);
  await waitFor(() => evaluate("performance.getEntriesByType('resource').some(entry => entry.name.endsWith('/warp-flags.webp'))"),
    "локальный атлас стран загрузился");
  assert.equal(await evaluate("document.querySelectorAll('#warp-rows tr:first-child .warp-flag').length"), 2);
  assert.equal(await evaluate("getComputedStyle(document.querySelector('#warp-rows tr:first-child td:nth-of-type(2) .warp-flag')).backgroundPosition"), "-180px -150px");
  assert.deepEqual(await evaluate('Array.from(document.querySelectorAll("#warp h3"), node => node.id).filter(Boolean)'),
    ["warp-scan-title", "warp-connection-title", "warp-endpoint-title", "warp-rows-title",
      "warp-routing-title", "warp-games-title", "warp-devices-title", "warp-lists-title"]);
  assert.equal(await evaluate("document.querySelector('#warp-connect').disabled"), false,
    "первое подключение автоматически регистрирует аккаунт");
  assert.deepEqual(await evaluate("Array.from(document.querySelector('#warp-protocol').options, option => option.textContent)"),
    ["WireGuard", "AmneziaWG", "MASQUE"]);
  assert.equal(await evaluate("document.querySelector('#warp-carrier input')"), null);
  await evaluate("(() => {const search = document.querySelector('#warp-node-search'); search.value = 'германия'; search.dispatchEvent(new Event('input'));})()");
  const choices = "#warp-node-choices input[type=radio]";
  assert.deepEqual(await evaluate(`Array.from(document.querySelectorAll('${choices}'), input => input.value)`), ["", "162.159.192.2:2408"]);
  await evaluate(`document.querySelectorAll('${choices}')[1].click()`);
  assert.equal(await evaluate("document.querySelector('#warp-endpoint').value"), "162.159.192.2:2408");
  await evaluate("(() => {const search = document.querySelector('#warp-node-search'); search.value = ''; search.dispatchEvent(new Event('input'));})()");
  await evaluate("document.querySelector('#warp-confirmed-only').click()");
  assert.equal(await evaluate("document.querySelectorAll('#warp-rows tr').length"), 2);
  await evaluate("const sort = document.querySelector('#warp-sort'); sort.value = 'https_ms'; sort.dispatchEvent(new Event('change'))");
  assert.match(await evaluate("document.querySelector('#warp-rows tr:first-child th').textContent"), /^\[2606:4700:100::2\]:2408/);
  await evaluate("document.querySelector('#warp-rows .warp-pick-node').click()");
  assert.equal(await evaluate("document.activeElement.id"), "warp-connection-title");
  assert.equal(await evaluate("document.querySelector('#warp-endpoint').value"), "[2606:4700:100::2]:2408");
  const setWarpMode = (mode) => evaluate(`(() => {
    const select = document.querySelector('#warp-location-mode');
    select.value = ${JSON.stringify(mode)};
    select.dispatchEvent(new Event('change'));
  })()`);
  await setWarpMode("foreign");
  assert.deepEqual(await evaluate(`Array.from(document.querySelectorAll('${choices}'), input => input.value)`), ["", "162.159.192.2:2408"]);
  assert.equal(await evaluate("document.querySelector('#warp-endpoint').value"), "");
  assert.match(await evaluate("document.querySelector('#warp-rows tr:first-child td:nth-child(3)').textContent"), /Нидерланды/);
  await setWarpMode("foreign-edge");
  assert.deepEqual(await evaluate(`Array.from(document.querySelectorAll('${choices}'), input => input.value)`),
    ["", "[2606:4700:100::2]:2408", "162.159.192.2:2408"]);
  assert.equal(await evaluate("document.querySelector('#warp-endpoint').value"), "[2606:4700:100::2]:2408");
  assert.match(await evaluate("document.querySelector('#warp-rows tr:first-child td:nth-child(3)').textContent"), /Россия/);
  await setWarpMode("auto");
  assert.equal(await evaluate('!document.querySelector("#warp [data-warp-mode]") && ["#warp-scan-title", "#warp-connection-title", "#warp-games-title", "#warp-devices-title", "#warp-lists-title"].every(selector => document.querySelector(selector).getClientRects().length > 0)'),
    true, "все разделы WARP доступны на одной странице");

  await waitFor(() => evaluate("document.querySelector('#warp-games-rows [role=switch]')"), "загружены игровые профили");
  assert.match(await evaluate("document.querySelector('#warp-games-meta').textContent"), /3 записей/);
  await evaluate("document.querySelector('#warp-games-rows [role=switch]').click()");
  assert.match(await evaluate("document.querySelector('#warp-devices-rows').textContent"), /Игровой ПК.*Тестовая игра/s);
  await evaluate("document.querySelector('[data-warp-target=warp-devices-title]').click()");
  assert.equal(await evaluate("document.activeElement.id"), "warp-devices-title");
  await waitFor(() => evaluate("document.querySelector('#warp-devices-rows').textContent.includes('Ноутбук')"),
    "список устройств обновился автоматически", 420);
  await evaluate(`(() => {
    const search = document.querySelector('#warp-devices-search');
    search.value = 'Игровой';
    search.dispatchEvent(new Event('input'));
  })()`);
  assert.equal(await evaluate("document.querySelectorAll('#warp-devices-rows article').length"), 1);
  assert.equal(await evaluate("document.querySelectorAll('#warp-games-rows article').length"), 1);
  await evaluate(`(() => {
    const select = document.querySelector('#warp-devices-rows select');
    select.value = 'profiles';
    select.dispatchEvent(new Event('change'));
    document.querySelector('#warp-add-list').click();
    const area = document.querySelector('#warp-lists-rows textarea');
    area.value = '203.0.113.8/32';
    area.dispatchEvent(new Event('input'));
    document.querySelector('#warp-game-save').click();
  })()`);
  await waitFor(() => evaluate("window.savedWarpGames?.lists[0]?.entries[0]"), "настройки игровых профилей и устройств отправлены");
  assert.deepEqual(await evaluate("window.savedWarpGames.selected"), ["fixture"]);
  assert.deepEqual(await evaluate("window.savedWarpGames.devices[0]"), {mac:"02:00:00:12:34:56", mode:"profiles", profiles:["fixture"]});
  await evaluate("window.restoreWarpFetch()");
  fs.unlinkSync(warpExecutable);
  await evaluate("document.querySelector('[data-nav=diagnostics]').click()");
  await waitFor(() => evaluate("document.querySelector('#warp-nav') === null"), "после удаления раздел WARP исчезает");
  await evaluate("document.querySelector('[data-nav=now]').click()");
  await waitFor(() => evaluate("!!document.querySelector('#engine-state small')"), "состояние движка в верхней панели");
  await waitFor(() => evaluate("document.querySelectorAll('#status-panel .metric-card').length === 6"), "единая сводка Discovery");
  await waitFor(() => evaluate(`(() => {
    const panel = document.querySelector('#memory-components [data-memory=panel]');
    return panel?.dataset.state === 'running' && /[КМГ]иБ/.test(panel.textContent)
      && document.querySelector('#diagnostic-data').hidden;
  })()`), "RSS панели доступен при выключенном сборе истории");
  await waitFor(() => evaluate("!document.querySelector('#memory-components [data-memory=warp]')"),
    "после удаления WARP исчезает из блока памяти");
  await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  await evaluate(`document.querySelector('a[href="#boxes"]').click()`);
  await evaluate("document.querySelector('#boxes-body .exclude-ip').click()");
  await waitFor(() => evaluate("document.querySelector('#ask').open"), "исключается адрес сервера");
  assert.match(await evaluate("document.querySelector('#ask-title').textContent"), /2001:db8::a/);
  await evaluate("document.querySelector('#ask [data-ask=yes]').click()");
  const userList = path.join(work, "user-cidr.txt");
  await waitFor(() => fs.existsSync(userList) && fs.readFileSync(userList, "utf8") === "2001:db8::a\n", "у IPv6 удалён порт");
  await waitFor(() => fs.existsSync(serviceLog) && fs.readFileSync(serviceLog, "utf8").includes("exclusions-apply"), "применение исключений");
  const ex = (name, action) => evaluate(`document.getElementById('exclusion-${name}').${action}`);
  const typeRule = async (name, value) => {
    await evaluate(`(() => {
      const field = document.getElementById("exclusion-${name}");
      field.value = ${JSON.stringify(value)};
      field.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
  };
  const submitRule = async (address, comment) => {
    await typeRule("address", address);
    await typeRule("comment", comment);
    await ex("add", "click()");
    await waitFor(async () => !(await ex("address", "disabled")), "проверка адреса закончилась");
  };
  await waitFor(async () => (await ex("count", "textContent")) === "1 правило", "счётчик свёрнутого списка");
  await evaluate("document.querySelector('#user-exclusions').open = true");
  assert.match(await ex("list", "textContent"), /2001:db8::a/);
  assert.equal(await ex("save", "disabled"), true);
  await submitRule("bad..example", "");
  assert.equal(await ex("address", "getAttribute('aria-invalid')"), "true");
  assert.equal(await ex("text", "value"), "2001:db8::a\n");
  await submitRule("пример.рф", "Работа");
  assert.equal(await ex("text", "value"), "2001:db8::a\nxn--e1afmkfd.xn--p1ai # Работа\n");
  await submitRule("*.ПРИМЕР.РФ", "");
  assert.match(await ex("error", "textContent"), /Уже в списке/);
  await ex("cancel", "click()");
  await typeRule("search", "работа");
  assert.equal(await ex("list", "children.length"), 1);
  await ex("list", "querySelector('[data-action=edit]').click()");
  assert.equal(await ex("comment", "value"), "Работа");
  await submitRule("example.org", "Мой # VPN");
  assert.match(await ex("list", "textContent"), /Мой # VPN/);
  await typeRule("search", "example.org");
  await ex("list", "querySelector('[data-action=erase]').click()");
  assert.equal(await ex("text", "value"), "2001:db8::a\n");
  assert.equal(await ex("dirty", "hidden"), true);
  assert.equal(await ex("empty", "hidden"), false);
  await ex("mode", "click()");
  await typeRule("text", "# Записи\n\n" + Array.from({length: 8}, (_, i) => "192.0.2." + i).join("\n"));
  await ex("mode", "click()");
  assert.equal(await ex("count", "textContent"), "8 правил");
  await ex("next", "click()");
  assert.match(await ex("list", "textContent"), /192\.0\.2\.7/);
  await submitRule("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128", "x".repeat(90));
  assert.equal(await ex("text", "value.startsWith('# Записи\\n\\n')"), true);
  for (const width of [320, 390, 768, 1440]) {
    await call("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: false });
    assert.equal(await evaluate(`[...document.querySelectorAll('#user-exclusions, .exclusion-row, .exclusion-copy, .exclusion-tools .btn')]
      .every(el => el.scrollWidth <= el.clientWidth + 1)`), true, "исключения без переполнения при " + width);
  }
  assert.equal(fs.readFileSync(userList, "utf8"), "2001:db8::a\n", "правки до сохранения остаются в черновике");
  await ex("reload", "click()");
  await evaluate("document.querySelector('#ask [data-ask=yes]').click()");
  await waitFor(async () => await ex("dirty", "hidden") && !(await ex("address", "disabled")), "отмена правок");
  assert.equal(await ex("text", "value"), "2001:db8::a\n");
  await ex("mode", "click()");
  await typeRule("text", "192.0.2.0/24 # VPN");
  await ex("save", "click()");
  await evaluate("document.querySelector('#ask [data-ask=yes]').click()");
  await waitFor(() => fs.readFileSync(userList, "utf8") === "192.0.2.0/24 # VPN", "замена строки и комментарий");
  const importTxt = async texts => {
    await waitFor(() => evaluate("!document.querySelector('#exclusion-import').disabled"), "доступен импорт TXT");
    await evaluate(`(() => {
      const dt = new DataTransfer(), input = document.querySelector('#exclusion-file');
      ${JSON.stringify(texts)}.forEach((text, i) => dt.items.add(new File([text], i + '.txt', { type: 'text/plain' })));
      input.files = dt.files;
      input.dispatchEvent(new Event('change'));
    })()`);
    await waitFor(() => evaluate("!document.querySelector('#exclusion-import').disabled"), "файлы проверены");
  };
  const draft = "document.querySelector('#exclusion-text').value";
  await importTxt(["\uFEFFexample.org # офис\r\n", "*.EXAMPLE.org.\nпример.рф\n192.0.2.0/24"]);
  const merged = "192.0.2.0/24 # VPN\nexample.org # офис\nxn--e1afmkfd.xn--p1ai\n";
  assert.equal(await evaluate(draft), merged, "объединение TXT без дублей");
  await importTxt(["other.test\nbad..name"]);
  assert.match(await evaluate("document.querySelector('#exclusion-message').textContent"), /Импорт отменён/);
  assert.equal(await evaluate(draft), merged, "ошибка не меняет черновик");
  assert.equal(fs.readFileSync(userList, "utf8"), "192.0.2.0/24 # VPN", "импорт не применяет настройки");
  await evaluate("document.querySelector('#exclusion-save').click(); document.querySelector('#ask [data-ask=yes]').click()");
  await waitFor(() => fs.readFileSync(userList, "utf8").includes("#@r2o-host example.org # офис"), "применён импорт");
  await waitFor(async () => await ex("dirty", "hidden") && !(await ex("import", "disabled")), "список применён");
  await ex("mode", "click()");
  assert.equal(await ex("count", "textContent"), "3 правила");
  assert.equal(await ex("list", "querySelectorAll('[data-changed]').length"), 0);
  await evaluate(`document.querySelector('#boxes-body [aria-label="Не трогать office.example"]').click()`);
  await waitFor(() => evaluate(`document.querySelector('#ask').open && !document.querySelector('#exclusion-scope').hidden
    && document.querySelector('#exclusion-scope [value=host]').checked
    && document.querySelector('#exclude-by-ip').textContent === '192.0.2.17'`), "по умолчанию выбран домен, а не весь IP");
  await evaluate("document.querySelector('#ask [data-ask=yes]').click()");
  await waitFor(() => fs.readFileSync(userList, "utf8").includes("#@r2o-host office.example"), "добавлено имя с привязки");
  assert.ok(!fs.readFileSync(userList, "utf8").includes("192.0.2.17"));
  await waitFor(async () => (await ex("list", "textContent")).includes("office.example"), "кнопка «Не трогать» обновляет список");
  await evaluate("document.querySelector('#user-exclusions').open = false");
  assert.equal(await evaluate("document.querySelector('#discovery-recipes').open"), false);
  await evaluate(`document.querySelector('a[href="#recipes-heading"]').click()`);
  await waitFor(() => evaluate("document.querySelectorAll('.experience-family-table tbody tr').length === 3"),
    "панель показывает семейства даже при пустой истории");
  const familyCells = await evaluate(`[...document.querySelectorAll('.experience-family-table tbody tr')]
    .map(row => [...row.cells].map(cell => cell.textContent))`);
  assert.equal(familyCells[0][0], "composite");
  assert.match(familyCells[0][2], /История TCP влияет на порядок проб/);
  assert.match(familyCells[0][3], /полный обмен 1/);
  assert.match(familyCells[1][2], /Поддерживает параметры/);
  assert.deepEqual(await evaluate("[...document.querySelectorAll('#experience-tabs [role=tab] span')].map(tab => tab.textContent)"),
    ["Планы", "История", "Привязки"]);
  assert.match(familyCells[1][3], /Проб пока нет/);
  assert.match(familyCells[2][2], /Отдельный учёт протокола/);
  await evaluate("document.querySelector('#recipes-heading').focus()");
  await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", text: "\r", windowsVirtualKeyCode: 13 });
  await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  await waitFor(() => evaluate("!document.querySelector('#discovery-recipes').open"), "заголовок сворачивает опыт с клавиатуры");
  await evaluate(`document.querySelector('a[href="#now"]').click()`);
  assert.deepEqual(await evaluate(`(() => {
    const cards = [...document.querySelectorAll('#status-panel .metric-card')];
    return [new Set(cards.map(card => card.offsetTop)).size,
      cards[1].querySelector('.metric-reading').textContent,
      document.querySelector('#discovery-slots').children.length,
      document.querySelector('#discovery-cpu-label').textContent,
      document.querySelector('#discovery-cpu-value').textContent,
      document.querySelector('#discovery-cpu .discovery-gauge').getBoundingClientRect().width > 100];
  })()`), [1, "1 / 2", 2, "Общая нагрузка CPU", "48%", true]);
  const measurements = liveState.measurements;
  const nextSlot = "document.querySelectorAll('.discovery-slot-fill')[1]";
  const slotAnimating = `${nextSlot}.getAnimations().some(animation => animation.playState === 'running')`;
  const metricReading = "document.querySelectorAll('#overview-metrics .metric-value')[1].firstElementChild";
  const readingAnimating = `${metricReading}.getAnimations().some(animation => animation.playState === 'running')`;
  const updateActiveSlots = async (active, limit = measurements.limit, cpu = {}) => {
    liveState.measurements = { ...measurements, active, limit, ...cpu };
    fs.writeFileSync(livePath, JSON.stringify(liveState));
    await evaluate("document.dispatchEvent(new Event('visibilitychange'))");
  };
  await updateActiveSlots(measurements.active, measurements.limit, {
    cpu_usage_pct: undefined, busiest_core_usage_pct: undefined, scheduler_cpu_reserve_pct: undefined, free_pct: 92,
  });
  await waitFor(() => evaluate(`document.querySelector('#discovery-cpu-value').textContent === '—'
    && document.querySelector('#discovery-cpu-core').textContent === '—'
    && document.querySelector('#discovery-cpu-reserve').textContent === '92%'
    && document.querySelector('#discovery-cpu').offsetHeight > 0`), "из старого снимка читается только резерв CPU");
  await updateActiveSlots(measurements.active, measurements.limit, { cpu_usage_pct: 0 });
  await waitFor(() => evaluate("document.querySelector('#discovery-cpu-value').textContent === '0%' && document.querySelector('#discovery-cpu-fill').style.transform === 'scaleX(0)'"), "реальный нулевой замер отличается от отсутствия данных");
  await updateActiveSlots(measurements.active, measurements.limit, { cpu_usage_pct: 71 });
  await waitFor(() => evaluate("document.querySelector('#discovery-cpu-value').textContent === '71%' && document.querySelector('#discovery-cpu-fill').style.transform === 'scaleX(0.71)'"), "процент и длина шкалы CPU совпадают");
  await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "no-preference" }] });
  // The screen's entrance transform temporarily changes offsetParent. Measure
  // both rows in the same frame so scrolling and screen motion cancel out.
  const rowDistance = () => evaluate(`document.querySelector('.overview-grid').getBoundingClientRect().top
    - document.querySelector('.resource-grid').getBoundingClientRect().top`);
  const expandedDistance = await rowDistance();
  const toggleCards = "document.querySelector('.cpu-head').click(); document.querySelector('.memory-head').click()";
  await evaluate(toggleCards);
  await waitFor(() => evaluate(`!document.querySelector('#overview-cpu').open
    && !document.querySelector('.resource-grid [data-folding]')
    && !document.querySelector('#overview-memory').open
    && localStorage.getItem('r2o.ui.cpu') === '0'
    && localStorage.getItem('r2o.ui.memory') === '0'`), "обе карточки свёрнуты");
  assert.equal(await evaluate("document.querySelector('#cpu-brief').textContent"), "71%");
  const foldedDistance = await rowDistance();
  assert.ok(expandedDistance - foldedDistance > 160,
    `сводка заняла освободившееся место (расстояние между рядами ${expandedDistance} → ${foldedDistance} px)`);
  if (captureDir) {
    const shot = await call("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(captureDir, "resources-folded.png"), Buffer.from(shot.data, "base64"));
  }
  await evaluate(toggleCards);
  await waitFor(() => evaluate(`!document.querySelector('.resource-grid [data-folding]')
    && document.querySelector('#overview-cpu').open && document.querySelector('#overview-memory').open`),
    "графики восстановлены");
  await evaluate(`window.initialDiscoverySlot = ${nextSlot}`);
  await updateActiveSlots(2);
  await waitFor(() => evaluate(`${slotAnimating} && ${nextSlot}.style.getPropertyValue('--slot-fill') === '1'`), "новый слот плавно заполняется");
  await waitFor(() => evaluate(`${readingAnimating} && ${metricReading}.textContent === '2 / 2'`), "оба числа замеров обновляются одной прокруткой");
  await waitFor(() => evaluate(`!${slotAnimating} && !${readingAnimating}`), "при неизменной загрузке шкала и цифры статичны");
  await updateActiveSlots(1);
  await waitFor(() => evaluate(`${slotAnimating} && ${nextSlot}.style.getPropertyValue('--slot-fill') === '0'`), "освободившийся слот плавно гаснет");
  await waitFor(() => evaluate(`${readingAnimating} && ${metricReading}.textContent === '1 / 2'`), "пара чисел прокручивается при освобождении слота");
  assert.equal(await evaluate(`window.initialDiscoverySlot === ${nextSlot}`), true, "слоты сохраняют DOM между замерами");
  assert.equal(await evaluate("document.querySelector('#discovery-capacity-status').textContent"), "Свободно 1");
  await updateActiveSlots(2, 1, { limited_by: "память", discovery_queued: 4, worker_threads_finishing: 1 });
  await waitFor(() => evaluate(`document.querySelector('#discovery-capacity-status').textContent === 'Активны 2 при лимите 1'
    && document.querySelector('#discovery-limit-note').textContent === 'Ограничение допуска · память. Потоки завершаются · 1'
    && document.querySelector('#overview-metrics').children[2].querySelector('.metric-number').textContent === '4'`),
  "снижение лимита отделено от очереди и выхода потоков");
  await updateActiveSlots(2, 1, { limited_by: "NFQUEUE", discovery_queued: 4, worker_threads_finishing: 0 });
  await waitFor(() => evaluate("document.querySelector('#discovery-limit-note').textContent === 'Ограничение допуска · NFQUEUE'"),
    "причина меняется при прежнем лимите");
  await updateActiveSlots(0, 6);
  await waitFor(() => evaluate("document.querySelector('#discovery-capacity-status').textContent === 'Свободно 6'"), "шесть свободных слотов");
  await updateActiveSlots(6, 6);
  await waitFor(() => evaluate(`(() => {
    const slots = document.querySelector('#discovery-slots');
    return slots.querySelectorAll('.discovery-slot[data-occupied]').length === 6
      && slots.querySelectorAll('.discovery-slot[data-preview]').length === 6
      && document.querySelector('#discovery-capacity-status[data-full]').textContent === 'Все 6 заняты'
      && slots.getAnimations({subtree: true}).some(animation => animation.effect.target?.classList.contains('discovery-slot'));
  })()`), "при шести занятых слотах шкала плавно расширяется еще на шесть ячеек");
  await waitFor(() => evaluate("!document.querySelector('#discovery-slots').getAnimations({subtree: true}).length"), "при полной загрузке анимация завершается");
  assert.equal(await evaluate("Number(document.querySelector('#overview-metrics').children[2].querySelector('.metric-number').textContent) > 0"), true, "очередь видна отдельно от полной шкалы");
  assert.equal(await evaluate(`${metricReading}.textContent`), "6 / 6", "пунктирные ячейки не меняют лимит");
  await updateActiveSlots(6, 12);
  await waitFor(() => evaluate(`${metricReading}.textContent === '6 / 12' && !document.querySelector('#discovery-slots [data-preview]')`),
    "дополнительные слоты становятся реальными после изменения лимита");
  await updateActiveSlots(12, 12);
  await waitFor(() => evaluate("document.querySelectorAll('#discovery-slots [data-preview]').length === 6"
    + " && document.querySelectorAll('#discovery-slots [data-occupied]').length === 12"), "следующий блок появляется при 12 / 12");
  await updateActiveSlots(measurements.active);
  liveState.confirms += 1;
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(() => evaluate(`(() => {
    const metrics = document.querySelector('#overview-metrics');
    return metrics.children[3].querySelector('.metric-number').textContent === '1'
      && !metrics.querySelector('.metric-reading-outgoing') && !metrics.getAnimations({subtree: true}).length;
  })()`), "после обновления счётчика сводка статична");
  if (captureDir) {
    const screenshot = await call("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(captureDir, "discovery-overview-desktop.png"), Buffer.from(screenshot.data, "base64"));
  }
  liveState.confirms -= 1;
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await call("Emulation.clearDeviceMetricsOverride");
  assert.match(await evaluate("document.querySelector('#engine-state .mast-state-text').textContent"), /^Движок работает /);
  assert.equal(await evaluate("document.querySelectorAll('#engine-state[role=status]').length === 1 && !document.querySelector('#status-state, #rail-status')"), true);
  assert.equal(await evaluate(`(() => {
    document.querySelector('#engine-actions [data-control=restart]').click();
    const status = document.querySelector('#engine-state');
    return status.textContent.includes('Движок перезапускается') && status.querySelector('.lamp').dataset.tone === 'live';
  })()`), true, "запрос перезапуска сразу меняет единственный статус");
  await waitFor(() => evaluate("document.querySelector('#engine-state .mast-state-text').textContent.startsWith('Движок работает')"), "возврат к статусу движка после команды");
  fs.writeFileSync(splitEnginePidPath, String(process.pid));
  fs.writeFileSync(splitControllerPidPath, String(process.pid));
  fs.unlinkSync(enginePidPath);
  fs.unlinkSync(controllerPidPath);
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  assert.deepEqual(
    await evaluate(`fetch('/api/status').then(response => response.json()).then(({snapshot, knowledge}) =>
      [snapshot.engine_running, snapshot.controller_running, knowledge.linked])`),
    [true, true, true],
    "переход на раздельные процессы сохраняет актуальное состояние без перезапуска панели",
  );
  await waitFor(() => evaluate(`fetch('/api/status').then(r => r.json()).then(({snapshot}) => {
    const history = snapshot.cpu_history;
    return Array.isArray(history) && history.length >= 4 && history.length <= 302 &&
      history.every((value, i) => Number.isInteger(value) && value >= 0 &&
        (i % 2 ? value <= 100 : value <= 300000 && (!i || value < history[i - 2])));
  })`), "панель получает отсчёты CPU из памяти роутера");
  fs.unlinkSync(splitEnginePidPath);
  fs.unlinkSync(splitControllerPidPath);
  await waitFor(() => evaluate("document.querySelector('#engine-state .mast-state-text').textContent.startsWith('Движок остановлен')"), "опрос отражает фактическую остановку");
  await waitFor(() => evaluate("document.querySelector('#now-title').textContent === 'Подбор приостановлен'"), "карточка обзора показывает состояние подбора");
  assert.equal(await evaluate("document.querySelector('#dns-protection-list .meta-chip').textContent"), "Состояние неизвестно");
  assert.equal(await evaluate("document.querySelector('#nav-now').textContent"), "");
  fs.writeFileSync(enginePidPath, String(process.pid));
  fs.writeFileSync(controllerPidPath, String(process.pid));
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(() => evaluate("document.querySelector('#engine-state .mast-state-text').textContent.startsWith('Движок работает')"), "опрос отражает возобновление работы");
  await evaluate(`(() => {
    const fetchStatus = window.fetch;
    window.restoreStatusFetch = () => { window.fetch = fetchStatus; };
    window.fetch = (url, options) => String(url).startsWith("/api/status")
      ? (window.denyStatus ? Promise.resolve(new Response("", {status: window.denyStatus})) :
        Promise.reject(new Error("Связь с панелью прервана")))
      : fetchStatus.call(window, url, options);
  })()`);
  for (const [status, label] of [[401, "Войти снова"], [403, "Проверить доступ"]]) {
    await evaluate(`window.denyStatus = ${status}; document.dispatchEvent(new Event('visibilitychange'))`);
    await waitFor(() => evaluate(`(() => {
      const link = document.querySelector('#notice a');
      return link?.textContent === ${JSON.stringify(label)} && link.pathname === '/' && link.target === '_blank'
        && document.body.dataset.stale === 'true';
    })()`), "панель поясняет отказ " + status);
  }
  await evaluate("delete window.denyStatus; document.dispatchEvent(new Event('visibilitychange'))");
  await waitFor(() => evaluate("!document.querySelector('#notice a')"), "ошибка сети отличается от отказа в доступе");
  await waitFor(() => evaluate(`(() => {
    const status = document.querySelector('#engine-state');
    return status.textContent.trim() === 'Статус движка неизвестен'
      && status.querySelector('.lamp').dataset.tone === 'warn'
      && !status.querySelector('small');
  })()`), "при недоступном API старый статус сменяется предупреждением");
  assert.deepEqual(await evaluate("[...document.querySelectorAll('#dns-protection-list .meta-chip, #dns-protection-extra .meta-chip')].map(node => node.textContent)"), ["Состояние неизвестно", "Состояние неизвестно", "Состояние неизвестно", "Состояние неизвестно"]);
  assert.equal(await evaluate("document.querySelector('#dns-protection-list').textContent.includes('Последний план')"), true);
  await evaluate("window.restoreStatusFetch()");
  await waitFor(() => evaluate("document.querySelector('#engine-state .mast-state-text').textContent.startsWith('Движок работает')"), "успешный запрос возвращает актуальный статус");
  await waitFor(() => evaluate("!document.querySelector('#now').hidden && document.querySelector('#now #dns-protection-list').children.length === 3"), "карточки зашифрованного DNS на обзоре");
  assert.equal(await evaluate("document.querySelector('#dns-protection').open"), false);
  assert.match(await evaluate("document.querySelector('#dns-protection-summary').textContent"), /4 профиля · подтверждено 1/);
  await evaluate("document.querySelector('#dns-protection > summary').click()");
  await waitFor(() => evaluate("document.querySelector('#dns-protection').open"), "список DNS раскрывается на обзоре");
  assert.deepEqual(await evaluate("[...document.querySelectorAll('#dns-protection-list .meta-chip')].map(node => node.textContent)"), ["Доступен", "Проверяется", "Состояние неизвестно"]);
  assert.equal(await evaluate("!!document.querySelector('[data-nav=dns-protection]')"), false);
  assert.equal(await evaluate("document.querySelector('[data-nav=now]').getAttribute('aria-current')"), "page");
  assert.equal(await evaluate("document.querySelector('#dns-protection-list').textContent.includes('[2001:db8::9]:853')"), true);
  assert.equal(await evaluate("document.querySelector('#dns-protection-list').textContent.includes('17 мс')"), true);
  assert.equal(await evaluate("document.querySelector('#dns-protection-more summary').textContent"), "Ещё 1 профиль · с ошибкой 1");
  await evaluate("document.querySelector('#dns-protection-more summary').click()");
  assert.equal(await evaluate("document.querySelector('#dns-protection-more').open && document.querySelector('#dns-protection-extra .meta-chip').textContent === 'Недоступен'"), true);
  const dot = liveState.dns_services[0];
  const counted = [[dot, 42], [liveState.dns_services[1], 17], [liveState.dns_services[3], 8]];
  for (const [service, sent] of counted) {
    service.requests_sent = sent;
    service.usage_observed = true;
  }
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(() => evaluate(`[42, 17, 8].every(sent =>
    [...document.querySelectorAll('#dns-protection .dns-service-diagnostics')]
      .some(card => card.textContent.includes('ЗапросыОтправлено ' + sent)))`),
  "счётчики запросов отображаются в карточках DoT, DoQ и DoH");
  for (const [service] of counted) delete service.requests_sent;
  const dotV4 = dot.connections[0];
  const refusedResolver = liveState.dns_services[3];
  for (const service of [dot, refusedResolver]) {
    service.usage_observed = null;
    service.shared_listener_observed = true;
  }
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(() => evaluate(`[...document.querySelectorAll('#dns-protection .dns-service-diagnostics')]
    .filter(card => card.textContent.includes('ЗапросыВидны на общем входе прокси')).length === 2`),
  "DoH и DoT показывают входящие запросы к общему DNS-прокси");
  for (const service of [dot, refusedResolver]) {
    service.usage_observed = true;
    delete service.shared_listener_observed;
  }
  assert.deepEqual(await evaluate(`[...document.querySelectorAll('#dns-protection-list > li')].slice(0, 2).map(card =>
    [...card.querySelectorAll('.dns-service-connection')].map(path => path.dataset.family))`),
    [["4"], ["6"]], "карточки IPv4-only и IPv6-only показывают только своё семейство");
  const dotV6 = { ...dotV4, family: 6, resolved_ip: "2001:db8::53", answer_rtt_ms: 24 };
  const explicitV6 = { ...dot, profile_id: "explicit-ip", host: "2001:db8::54", connections: [{
    family: 6, resolved_ip: "2001:db8::54", state: "no_route", availability: "unavailable",
    checked_at: new Date().toISOString(), failure: "no_route", status_reason: "У роутера нет маршрута к этому адресу.",
  }] };
  liveState.dns_services[3] = explicitV6;
  dot.connections.push(dotV6);
  dotV4.answer_rtt_ms = 18;
  dot.usage_observed = null;
  liveState.dns_source_status = "activity_unknown";
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(() => evaluate(`(() => {
    const card = document.querySelector('#dns-protection-list > li');
    const variants = [...card.querySelectorAll('.dns-service-connection')];
    const diagnostics = card.querySelector('.dns-service-diagnostics');
    return variants.length === 2 && variants[0].dataset.family === '4' && variants[0].textContent.includes('18 мс')
      && variants[1].dataset.family === '6' && variants[1].textContent.includes('24 мс')
      && !diagnostics.open && diagnostics.textContent.includes('ЗапросыНеизвестно')
      && !card.querySelector('.dns-service-connections').textContent.includes('Настройка')
      && card.querySelector('.meta-chip').textContent === 'Доступен';
  })()`), "оба семейства одного профиля и отдельные подробности диагностики");
  dot.parallel = true;
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(() => evaluate(`document.querySelector('#dns-protection-list > li .dns-service-diagnostics')
    .textContent.includes('ЗапросыПараллельный режим')`),
  "параллельный режим dnsproxy не показывается как неизвестное состояние запросов");
  delete dot.parallel;
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  assert.equal(await evaluate("document.querySelectorAll('#dns-protection-list > li').length"), 3, "дополнительное семейство не создаёт карточку");
  assert.equal(await evaluate("document.querySelector('#dns-protection-extra .meta-chip').textContent"), "Недоступен");
  assert.equal(await evaluate("document.querySelector('#dns-protection-extra').textContent.includes('[2001:db8::54]:853')"), true);
  await evaluate("document.querySelector('#dns-protection-list .dns-service-diagnostics summary').click()");
  assert.equal(await evaluate("document.querySelector('#dns-protection-list .dns-service-diagnostics').open"), true);
  assert.equal(await evaluate(`(() => {
    const first = document.querySelector('#dns-protection-list .dns-service-diagnostics');
    const next = document.querySelectorAll('#dns-protection-list .dns-service-diagnostics')[1];
    return first.firstElementChild.tagName === "SUMMARY"
      && first.querySelector('.dns-service-body').getClientRects().length > 0
      && next.querySelector('.dns-service-body').getClientRects().length === 0;
  })()`), true, "параметры каждого DNS-профиля раскрываются независимо");
  liveState.dns_source_status = "unknown";
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(() => evaluate("document.querySelector('#dns-protection-summary').textContent.includes('неизвестно')"), "потеря системного источника");
  assert.equal(await evaluate("document.querySelector('#dns-protection-list').textContent.includes('22 мс')"), true, "прошлый достоверный результат остаётся видимым");
  assert.equal(await evaluate("document.querySelector('#dns-protection-list .dns-service-diagnostics').open"), true,
    "обновление данных сохраняет раскрытые подробности профиля");
  liveState.dns_source_status = "known";
  liveState.dns_services[3] = { ...explicitV6, service_active: false };
  dot.connections.pop();
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(() => evaluate("document.querySelector('#dns-protection-extra').textContent.includes('Служба выключена')"),
    "выключенная служба не отображается доступной");
  assert.equal(await evaluate("document.querySelector('#dns-protection-extra .meta-chip').textContent"), "Состояние неизвестно");
  assert.equal(await evaluate("document.querySelector('#dns-protection-list li').querySelector('[data-family=\"6\"]') === null"), true, "неприменимый IPv6 исчезает из профиля");
  liveState.dns_services[3] = refusedResolver;
  dotV4.answer_rtt_ms = 17;
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(() => evaluate("document.querySelector('#dns-protection-extra .meta-chip')?.textContent === 'Недоступен'"), "отказ DNS-сервера остаётся ошибкой");
  await evaluate("document.querySelector('#dns-protection-more summary').click()");
  await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  assert.equal(await evaluate(`(() => {
    const cards = [...document.querySelectorAll('#dns-protection-list > li')].map(node => node.getBoundingClientRect());
    return cards.every(card => card.top === cards[0].top)
      && cards[0].right < cards[1].left && cards[1].right < cards[2].left;
  })()`), true, "на широком экране три карточки идут в один ряд");
  if (captureDir) {
    await delay(350);
    const screenshot = await call("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(captureDir, "dns-overview-desktop.png"), Buffer.from(screenshot.data, "base64"));
  }
  const masterSwitch = "document.getElementById('meta-protection-switch')";
  const metaDetailsHidden = `(() => {
    const blocks = ["meta-protection-families", "meta-protection-infrastructure"];
    return blocks.every(id => getComputedStyle(document.getElementById(id)).display === "none");
  })()`;
  assert.equal(await evaluate(masterSwitch + ".getAttribute('aria-checked')"), "false");
  assert.equal(await evaluate(metaDetailsHidden), true, "при первом запуске сервисы, CDN и источники скрыты");
  await evaluate(masterSwitch + ".click()");
  await waitFor(() => evaluate(masterSwitch + ".getAttribute('aria-checked') === 'true'"), "Meta Protection включается общим переключателем");
  assert.equal(await evaluate(metaDetailsHidden), false, "после включения доступны все сервисы");
  const metaSwitch = "[data-family=instagram] [role=switch]";
  const metaLabel = "[data-family=instagram] .meta-family-head";
  assert.equal(await evaluate("document.querySelectorAll('#meta-protection [role=switch]').length"), 8);
  assert.equal(await evaluate("document.querySelectorAll('#meta-protection-families .meta-mark').length"), 6);
  assert.equal(await evaluate("fetch('/assets/meta-marks.png').then(r => r.ok && r.headers.get('Content-Type') === 'image/png')"), true);
  assert.match(await evaluate(`document.querySelector('${metaLabel}').textContent`), /TLS частично 5\/6/);
  await call("Page.bringToFront");
  await evaluate(`document.querySelector('${metaLabel}').focus()`);
  assert.equal(await evaluate(`document.activeElement.matches('${metaLabel}')`), true);
  await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", text: "\r", windowsVirtualKeyCode: 13 });
  await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  await waitFor(() => evaluate("document.querySelector('[data-family=instagram] details').open"), "раскрытие Instagram с клавиатуры");
  const metaDetails = "[data-family=instagram] .meta-detail-body";
  const metaLastFailure = metaDetails + " .meta-technical[data-key='last-failure']";
  assert.deepEqual(await evaluate(`Array.from(document.querySelectorAll("${metaDetails} h3"), el => el.textContent)`),
    ["Локальный DNS", "DNS-алиасы", "Последний сбой", "Примеры проверок"]);
  assert.match(await evaluate(`document.querySelector("${metaDetails}").innerText`), /first\.edge\.instagram\.com → second\.edge\.instagram\.com/);
  assert.match(await evaluate(`document.querySelector("${metaDetails}").innerText`), /2a03:2880::1 · AS32934 · HTTP 404/);
  assert.match(await evaluate(`document.querySelector("${metaDetails}").innerText`), /Сертификат не соответствует имени/);
  assert.doesNotMatch(await evaluate(`document.querySelector("${metaDetails}").innerText`), /certificate not valid/);
  await evaluate(`document.querySelector("${metaLastFailure} summary").focus()`);
  await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", text: "\r", windowsVirtualKeyCode: 13 });
  await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  await waitFor(() => evaluate(`document.querySelector("${metaLastFailure}").open`), "технические подробности раскрываются с клавиатуры");
  assert.match(await evaluate(`document.querySelector("${metaLastFailure}").innerText`), /certificate not valid/);
  metaStatus.families[1].observed = 4;
  fs.writeFileSync(metaStatusPath, JSON.stringify(metaStatus));
  await waitFor(() => evaluate(`document.querySelector("${metaDetails} dd").textContent === "12 / 4"`), "новые показатели Meta в раскрытой карточке");
  assert.equal(await evaluate(`document.querySelector("${metaLastFailure}").open`), true);
  assert.equal(await evaluate(`document.activeElement.matches("${metaLastFailure} summary")`), true);
  await evaluate("document.querySelector('#meta-protection-source-details summary').click()");
  assert.match(await evaluate("document.querySelector('#meta-protection-sources').textContent"), /Домены Meta · V2Fly/);
  const sources = [
    { id: "geosite-meta", origin: "downloaded", synced_at: metaTime, entries: 43 },
    { id: "meta-ranges", origin: "bundled", entries: 24 },
  ];
  await call("Network.enable");
  await evaluate("document.querySelector('#meta-lists-refresh').click()");
  await waitFor(() => fs.readFileSync(serviceLog, "utf8").includes("meta-lists-refresh\n"), "кнопка запрашивает обновление базы");
  await call("Network.disable");
  assert.equal(controlOrigin, await evaluate("location.origin"));
  fs.writeFileSync(metaListStatus, JSON.stringify({ sources, processed: 1, total: 2, active_source: "meta-ranges" }));
  await waitFor(() => evaluate("document.querySelector('#meta-protection-sync-state').textContent.includes('50%')"), "загрузка показывает фактический процент");
  assert.equal(await evaluate("document.querySelector('#meta-protection-progress').value"), 50);
  assert.equal(await evaluate("document.querySelector('#meta-lists-refresh').disabled"), true);
  assert.match(await evaluate("document.querySelector('#meta-protection-source-count').textContent"), /Скачано 1 из 2/);
  fs.writeFileSync(metaListStatus, JSON.stringify({ sources, processed: 2, total: 2, active_source: null }));
  await waitFor(() => evaluate("document.querySelector('#meta-protection-sync').hidden"), "индикатор скрывается после завершения");
  assert.match(await evaluate("document.querySelector('#meta-protection-sources').textContent"), /Встроенная база/);
  assert.equal(await evaluate("document.querySelector('#meta-lists-refresh').disabled"), false);
  const checkPidFile = path.join(work, "meta-dns-check.pid");
  const checkStageFile = path.join(work, "meta-dns-check.stage");
  fs.writeFileSync(checkPidFile, `${process.pid}\n`);
  const started = new Date(Date.now() - 65000);
  fs.utimesSync(checkPidFile, started, started);
  fs.writeFileSync(checkStageFile, `${process.pid} verifying\n`);
  await waitFor(() => evaluate("document.querySelector('#meta-protection-sync-state').textContent.includes('Проверяем сертификаты TLS')"), "панель показывает фактический этап проверки");
  assert.match(await evaluate("document.querySelector('#meta-protection-sync-state').textContent"), /· 1 мин \d+ с/);
  assert.equal(await evaluate("document.querySelector('#meta-lists-refresh').disabled"), true);
  fs.writeFileSync(checkStageFile, `${process.pid} applying\n`);
  await waitFor(() => evaluate("document.querySelector('#meta-protection-sync-state').textContent.includes('Применяем DNS-записи')"), "применение помечается отдельным этапом");
  fs.unlinkSync(checkPidFile);
  fs.unlinkSync(checkStageFile);
  await waitFor(() => evaluate("document.querySelector('#meta-protection-sync').hidden"), "после проверки индикатор исчезает");
  assert.equal(await evaluate("document.querySelector('#meta-lists-refresh').disabled"), false);
  await evaluate(`document.querySelector('${metaSwitch}').focus()`);
  await call("Input.dispatchKeyEvent", { type: "keyDown", key: " ", code: "Space", text: " ", windowsVirtualKeyCode: 32 });
  await call("Input.dispatchKeyEvent", { type: "keyUp", key: " ", code: "Space", windowsVirtualKeyCode: 32 });
  await waitFor(() => evaluate(`document.querySelector('${metaSwitch}').getAttribute('aria-checked') === 'false'`), "выключение защиты Instagram с клавиатуры");
  assert.equal(await evaluate(`document.activeElement.matches('${metaSwitch}') && document.querySelector('[data-family=instagram] details').open`), true);
  assert.equal(await evaluate("document.querySelector('[data-family=facebook] [role=switch]').getAttribute('aria-checked')"), "true");
  const beforeReload = await evaluate("performance.timeOrigin");
  await call("Page.reload");
  await waitFor(() => evaluate(`performance.timeOrigin > ${beforeReload} && document.querySelector('${metaSwitch}')?.getAttribute('aria-checked') === 'false'`), "настройка Instagram переживает перезагрузку панели");
  await evaluate(`document.querySelector('${metaSwitch}').scrollIntoView({block:'center'})`);
  const thumb = await evaluate(`(() => {
    const {left, right, top, height} = document.querySelector('${metaSwitch} .meta-switch-track').getBoundingClientRect();
    return { left: left + 6, right: right - 6, y: top + height / 2 };
  })()`);
  await call("Input.dispatchMouseEvent", { type: "mousePressed", x: thumb.left, y: thumb.y, button: "left", clickCount: 1 });
  await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: thumb.right, y: thumb.y, button: "left", buttons: 1 });
  await call("Input.dispatchMouseEvent", { type: "mouseReleased", x: thumb.right, y: thumb.y, button: "left", clickCount: 1 });
  await waitFor(() => evaluate(`document.querySelector('${metaSwitch}').getAttribute('aria-checked') === 'true'`), "включение защиты Instagram перетаскиванием");
  assert.deepEqual(fs.readFileSync(serviceLog, "utf8").split("\n").filter(line => line.startsWith("meta-protection-product")), [
    "meta-protection-product instagram off", "meta-protection-product instagram on",
  ]);
  const masterSwitchReady = masterSwitch + ".getAttribute('aria-disabled') === 'false'";
  await waitFor(() => evaluate(masterSwitchReady), "завершение сохранения настройки Instagram");
  await evaluate(masterSwitch + ".click()");
  await waitFor(() => evaluate(masterSwitch + ".getAttribute('aria-checked') === 'false'"), "общий переключатель останавливает Meta Protection");
  assert.equal(await evaluate(metaDetailsHidden), true, "после выключения сервисы снова скрыты");
  assert.equal(await evaluate("document.querySelector('[data-family=facebook] [role=switch]').getAttribute('aria-checked')"), "true");
  await waitFor(() => evaluate(masterSwitchReady), "завершение остановки Meta Protection");
  await evaluate(masterSwitch + ".click()");
  await waitFor(() => evaluate(masterSwitch + ".getAttribute('aria-checked') === 'true'"), "общий переключатель восстанавливает Meta Protection");
  assert.equal(await evaluate(metaDetailsHidden), false);
  for (const width of [1440, 390, 320]) {
    await call("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: false });
    await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
    await evaluate("document.querySelector('#meta-protection').scrollIntoView()");
    const frame = await evaluate(`(() => {
      const card = document.getElementById('meta-protection');
      const { left, top, width, height } = card.getBoundingClientRect();
      return { x: left + scrollX, y: top + scrollY, width, height, scale: 1,
        overflow: card.scrollWidth > card.clientWidth,
        motion: getComputedStyle(card.querySelector('.meta-switch-thumb')).transitionProperty };
    })()`);
    assert.equal(frame.overflow, false, `карточка Meta помещается при ${width} px`);
    assert.equal(frame.motion, "none");
    if (captureDir && width !== 320) {
      const {overflow, motion, ...clip} = frame;
      const screenshot = await call("Page.captureScreenshot", { format: "png", clip, captureBeyondViewport: true });
      fs.writeFileSync(path.join(captureDir, `meta-protection-${width}.png`), Buffer.from(screenshot.data, "base64"));
    }
  }
  await call("Emulation.setEmulatedMedia", { features: [] });
  for (const width of [320, 390, 768, 1024]) {
    await call("Emulation.setDeviceMetricsOverride", { width, height: 844, deviceScaleFactor: 1, mobile: false });
    await waitFor(() => evaluate(`document.querySelector('#nav-more').hidden === ${width > 760}`), "вид навигации");
    await checkNavigation(width, false);
  }
  await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: false });
  await waitFor(() => evaluate("!document.querySelector('#nav-more').hidden"), "мобильное меню без WARP");
  assert.equal(await evaluate("document.querySelector('#overview-memory').open"), true, "после поворота сохранён выбор памяти");
  await evaluate("document.querySelector('.memory-head').click()");
  await waitFor(() => evaluate("localStorage.getItem('r2o.ui.memoryMobile') === '0'"), "на телефоне можно снова свернуть память");
  await evaluate("document.querySelector('#nav-more').click()");
  const popover = "document.querySelector('#nav-tools').matches(':popover-open')";
  assert.equal(await evaluate(`(() => {
    const tools = document.querySelector("#nav-tools");
    const r = tools.getBoundingClientRect();
    return ${popover} && r.left >= 0 && r.right <= innerWidth && r.bottom <= document.querySelector(".rail").getBoundingClientRect().top
      && [...tools.querySelectorAll("a, button")].every(el => el.offsetWidth >= 48 && el.offsetHeight >= 48);
  })()`), true, "система, обновления, сворачивание и тема доступны в меню");
  await press("Escape", 27);
  await waitFor(() => evaluate("!" + popover), "Escape закрывает меню");
  await evaluate("document.querySelector('#nav-more').click(); document.querySelector('#nav-fold').click()");
  assert.equal(await evaluate("document.querySelector('.index').hidden && document.querySelector('#nav-restore').offsetHeight >= 48"), true);
  await evaluate("document.querySelector('#nav-restore').click()");
  await checkNavigation(390, false);
  await evaluate("document.querySelector('#nav-more').click(); document.querySelector('[data-nav=updates]').click()");
  assert.equal(await evaluate("!" + popover + " && !document.querySelector('#updates').hidden"), true, "выбор раздела закрывает меню");
  await evaluate("document.querySelector('[data-nav=now]').click()");
  assert.equal(await evaluate(`document.querySelectorAll('#dns-protection-list > li')[1]
    .querySelector('.dns-service-body').getClientRects().length`), 0, "на телефоне параметры DNS скрыты при загрузке");
  await evaluate("document.querySelectorAll('#dns-protection-list > li')[1].querySelector('summary').click()");
  assert.equal(await evaluate(`(() => {
    const row = document.querySelectorAll('#dns-protection-list > li')[1];
    const protocol = row.querySelector('.dns-service-protocol').getBoundingClientRect();
    const host = row.querySelector('.dns-service-host').getBoundingClientRect();
    const address = row.querySelector('.dns-service-address').getBoundingClientRect();
    const status = row.querySelector('.meta-chip').getBoundingClientRect();
    const details = row.querySelector('.dns-service-details').getBoundingClientRect();
    return status.left > protocol.right && status.bottom <= host.top
      && host.bottom < address.top && address.bottom < details.top && row.scrollWidth <= row.clientWidth;
  })()`), true, "на телефоне длинное имя, адрес, план и статус помещаются в карточку");
  await evaluate("document.querySelectorAll('#dns-protection-list > li')[1].querySelector('summary').click()");
  if (captureDir) {
    await evaluate("document.querySelector('#dns-protection').scrollIntoView()");
    await delay(350);
    const screenshot = await call("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(captureDir, "dns-overview-mobile.png"), Buffer.from(screenshot.data, "base64"));
  }
  const doq = liveState.dns_services[1];
  const previousDnsConnection = doq.connections[0];
  doq.connections[0] = {
    ...previousDnsConnection,
    state: "recovered",
    availability: "recovered",
    checked_at: new Date().toISOString(),
    dns_answer_via_plan: true,
    dns_answer_confirmed: false,
  };
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  const doqBadge = "document.querySelectorAll('#dns-protection-list .meta-chip')[1].textContent";
  await waitFor(async () => await evaluate(doqBadge) === "Состояние неизвестно", "статус восстановления требует подтверждённого DNS-ответа");
  doq.connections[0].dns_answer_confirmed = true;
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(async () => await evaluate(doqBadge) === "Восстановлен", "подтверждённый DNS-ответ отображает восстановление");
  doq.connections[0] = previousDnsConnection;
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await call("Emulation.clearDeviceMetricsOverride");
  await evaluate("location.hash = '#diagnostics'");
  await waitFor(() => evaluate("document.querySelector('#diagnostic-state')?.dataset.phase === 'off'"), "загрузка управления диагностикой");
  await waitFor(() => evaluate("!document.querySelector('#system-access').hidden && !document.querySelector('#access-switch').disabled"), "доступ к настройкам из локальной сети");
  assert.equal(await evaluate("document.querySelector('[data-nav=diagnostics] .nav-full').textContent"), "Система");
  assert.equal(await evaluate("document.querySelector('#keendns-password')"), null);
  assert.equal(await evaluate(`(() => {
    const guide = document.querySelector('#system-access .access-guide');
    guide.querySelector('summary').click();
    const fits = guide.open && guide.scrollWidth <= guide.clientWidth &&
      guide.innerText.includes("KeenDNS") && guide.innerText.includes("Cloudflare Tunnel");
    guide.open = false;
    return fits;
  })()`), true, "подсказки по подключению через прокси");
  assert.equal(await evaluate("document.querySelector('#access-switch').checked"), false);
  await evaluate("document.querySelector('#access-switch').click()");
  assert.equal(await evaluate("document.querySelector('#access-dialog').open && document.querySelector('#access-confirm').disabled"), true);
  if (captureDir) {
    const shot = await call("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(captureDir, "system-access.png"), Buffer.from(shot.data, "base64"));
  }
  // The close event is queued. Reopen immediately, then wait for the old
  // event so that a late form.reset() cannot erase the new network.
  await evaluate(`new Promise(resolve => {
    const dialog = document.querySelector("#access-dialog");
    dialog.addEventListener("close", () => resolve(true), { once: true });
    document.querySelector("#access-cancel").click();
    document.querySelector("#access-switch").click();
    const ranges = document.querySelector("#access-networks");
    ranges.value = "10.77.0.2/32";
    ranges.dispatchEvent(new Event("input"));
  })`);
  assert.equal(fs.existsSync(path.join(managerRoot, "state/panel-access.json")), false);
  assert.equal(await evaluate("document.querySelector('#access-dialog').open"), true);
  assert.equal(await evaluate("document.querySelector('#access-networks').value"), "10.77.0.2/32");
  assert.equal(await evaluate("document.querySelector('#access-confirm').disabled"), true);
  await evaluate("document.querySelector('#access-risk').click(); document.querySelector('#access-confirm').click()");
  await waitFor(() => evaluate("document.querySelector('#access-key').value.length === 48 && document.querySelector('#access-switch').checked"), "ключ для сети VPN");
  assert.equal(await evaluate("document.querySelector('#external-switch').disabled"), true, "нельзя случайно заменить список VPN");
  await evaluate("document.querySelector('#access-close').click()");
  await waitFor(() => evaluate("!document.querySelector('#access-key').value"), "ключ удалён из формы");
  await evaluate("document.querySelector('#access-switch').click()");
  await waitFor(() => evaluate("!document.querySelector('#access-switch').checked && !document.querySelector('#access-switch').disabled"), "отключение доступа");
  assert.equal(fs.readFileSync(path.join(managerRoot, "state/panel-access.json"), "utf8"), "null");
  assert.equal(await evaluate("document.querySelector('#system-rci').hidden"), true, "в OpenWrt настройка RCI скрыта");
  await call("Emulation.setDeviceMetricsOverride", { width: 320, height: 640, deviceScaleFactor: 1, mobile: true });
  await evaluate(`(async () => {
    window.beforeRci = window.fetch;
    window.rciUpdates = [];
    window.fetch = async (url, opts) => {
      if (url === "/api/panel/access") return Response.json({keenetic:true,enabled:false});
      if (url === "/api/panel/keendns") return Response.json({enabled:false});
      if (url !== "/api/panel/rci-token") return window.beforeRci(url, opts);
      if (!opts.body) return Response.json({state:"empty"});
      const edit = JSON.parse(opts.body);
      window.rciUpdates.push(edit);
      return Response.json({state:edit.remove ? "empty" : "saved"});
    };
    await document.querySelector("#diagnostics").refreshSystem();
  })()`);
  await waitFor(() => evaluate("!document.querySelector('#system-rci').hidden"), "управление токеном на Keenetic");
  await evaluate("document.querySelector('#rci-edit').click()");
  assert.equal(await evaluate("document.activeElement.id === 'rci-value' && document.activeElement.type === 'password'"), true);
  assert.equal(await evaluate("['system-rci','rci-dialog'].every(id => { const el = document.getElementById(id); return el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().right <= innerWidth; })"), true);
  await evaluate("document.querySelector('#rci-value').value = 'bad value'; document.querySelector('#rci-submit').click()");
  assert.equal(await evaluate("window.rciUpdates.length === 0 && !!document.querySelector('#rci-error').textContent"), true);
  await evaluate("document.querySelector('#rci-value').value = 'example.fixture'; document.querySelector('#rci-submit').click()");
  await waitFor(() => evaluate("!document.querySelector('#rci-dialog').open && !document.querySelector('#rci-value').value && !document.querySelector('#rci-remove').hidden"), "сохранение и очистка поля RCI");
  await evaluate("document.querySelector('#rci-edit').click(); document.querySelector('#rci-value').value = 'cancelled'; document.querySelector('#rci-cancel').click()");
  await waitFor(() => evaluate("!document.querySelector('#rci-value').value"), "очистка поля после отмены");
  await evaluate("document.querySelector('#rci-remove').click()");
  assert.equal(await evaluate("document.activeElement.id === 'rci-cancel' && window.rciUpdates.length === 1"), true);
  await evaluate("document.querySelector('#rci-submit').click()");
  await waitFor(() => evaluate("document.querySelector('#rci-remove').hidden"), "удаление токена после подтверждения");
  assert.deepEqual(await evaluate("window.rciUpdates"), [{token:"example.fixture"},{remove:true}]);
  await evaluate("window.fetch = window.beforeRci; delete window.beforeRci; delete window.rciUpdates; document.querySelector('#diagnostics').refreshSystem()");
  await call("Emulation.clearDeviceMetricsOverride");
  // The host fixture is OpenWrt. Supply the same read-only policy data
  // as the Keenetic adapter and check that user titles stay plain text.
  await evaluate(`(() => {
    window.originalSystemFetch = window.fetch;
    window.fetch = async (url, opts) => {
      if (url !== "/api/panel/policies") return window.originalSystemFetch(url, opts);
      const edit = opts.body && JSON.parse(opts.body);
      if (edit) window.savedPolicies = edit;
      return Response.json({mode: edit?.mode || "include", selected: edit ? edit.ids.split(",") : ["Office"],
        policies: [{id:"@default",title:""},{id:"Office",title:"Офис <b>VPN</b>"}]});
    };
    document.querySelector("#policy-refresh").click();
  })()`);
  await waitFor(() => evaluate("document.querySelectorAll('#policy-list input').length === 2"), "политики Keenetic");
  assert.equal(await evaluate("document.querySelector('#policy-list').textContent.includes('Офис <b>VPN</b>') && !document.querySelector('#policy-list b')"), true);
  await evaluate(`(() => {
    const mode = document.querySelector("#policy-mode");
    mode.value = "exclude";
    mode.dispatchEvent(new Event("change"));
    document.querySelector("#policy-list input").click();
    document.querySelector("#policy-save").click();
  })()`);
  await waitFor(() => evaluate("window.savedPolicies && !document.querySelector('#policy-refresh').disabled"), "сохранение выбора политик");
  assert.deepEqual(await evaluate("window.savedPolicies"), { mode: "exclude", ids: "@default,Office" });
  await evaluate("window.fetch = window.originalSystemFetch; delete window.originalSystemFetch; document.querySelector('#policy-refresh').click()");
  await waitFor(() => evaluate("document.querySelector('#system-policies').hidden"), "в OpenWrt блок политик скрыт");
  assert.equal(await evaluate("(() => { const help = document.querySelector('#diagnostic-history-help'); return !!help && help.querySelector('summary')?.textContent.includes('Что сохраняется') && help.textContent.includes('120') && help.textContent.includes('64') && help.textContent.includes('домены и IP-адреса') && help.textContent.includes('никуда не отправляется'); })()"), true, "диагностика сообщает пределы истории и состав локального отчёта");
  await evaluate("document.querySelector('#diagnostic-toggle').click()");
  await waitFor(() => evaluate("document.querySelector('#diagnostic-state').dataset.enabled === 'true'"), "включение локальной диагностики");
  assert.equal(await evaluate("document.querySelector('#diagnostic-download').hidden"), true, "скачивание ждёт первого снимка контроллера");
  assert.equal(await evaluate("document.querySelector('#diagnostic-data').hidden"), true, "пустые виджеты скрыты до первого снимка");
  const diagDir = path.join(work, "diagnostics");
  const now = Math.floor(Date.now() / 1000);
  const common = { processes: [{ name: "r2o-controller", pid: 7, rss_kib: 2048, anon_kib: 1024 }], workers_running: 1 };
  const diag = {
    enabled: true, sample_interval_ms: 60000,
    events_overwritten: 6, diagnostic_write_failures: 1,
    anomalies: [{ kind: "diagnostic-json-write-error", stage: "rename", error_code: 5 }],
    samples: Array.from({ length: 18 }, (_, i) => ({
      ...common, at: now - (17 - i) * 60,
      processes: [{ ...common.processes[0], rss_kib: 4879 + [0, 35, 13, 126, 109, 153][i % 6] + i * 23,
        anon_kib: 1120 + i * 7 },
      { name: "r2o-datapath", pid: 20, start_ticks: 124, rss_kib: 6280 + i * 6, anon_kib: 2010 + i }]
    })),
    memory_tracking: { sites: [{ name: "Пустой участок", live_bytes: 0, peak_bytes: 0, created: 0 }] },
    madvise: { successes: 0, failures: 0, requested_bytes: 0, errno: [] },
    limit_transitions: [
      { at: now - 60, measurement_limit: 2, measurement_slots: 64, limit_reason: ["no-current-resource-limit"] },
      { at: now, measurement_limit: 2, measurement_slots: 64, limit_reason: ["no-current-resource-limit"], cpu_valid: true }
    ],
    memory_details: [{ name: "r2o-controller", latest: { pid: 7, smaps_rollup_status: "unsupported" } }],
    events: [
      { id: 3, at: now, target: "declined.example", outcome: "application-refused",
        direct_http: { status: 404, complete: true, application_verified: false, result: "application-refused" } },
      { id: 2, at: now, target: "v.example", outcome: "inconclusive", reason: "истёк срок пробы", elapsed_ms: 2200 },
      { id: 1, at: now - 1, target: "ok.example", outcome: "plan-found" }
    ]
  };
  fs.writeFileSync(path.join(diagDir, "report.json"), JSON.stringify(diag), {mode: 0o600});
  await waitFor(() => evaluate("document.querySelector('#diagnostic-state').dataset.phase === 'ready'"), "первый отчёт появляется после короткого опроса");
  assert.equal(await evaluate("document.querySelector('#diagnostic-data').hidden"), false, "появились данные");
  assert.match(await evaluate("document.querySelector('#diagnostic-event-list').textContent"), /HTTP 404 · Сервер отклонил запрос/);
  assert.doesNotMatch(await evaluate("document.querySelector('#diagnostic-workers-trend').textContent"), /undefined/);
  assert.equal(await evaluate("document.querySelector('.diag-process-panel .table-scroll').tabIndex"), 0);
  assert.equal(await evaluate("document.querySelector('#diagnostic-memory-chart').getBoundingClientRect().height > 0"), true, "график виден после первого отчёта");
  assert.equal(await evaluate(`(() => {
    const process = document.querySelector('#diagnostic-memory-process');
    return process.options.length === 2 && process.getClientRects().length === 1
      && !document.querySelector('#diagnostic-memory-process-trigger');
  })()`), true, "диагностика показывает один нативный выбор процесса");
  await evaluate(`(() => {
    const process = document.querySelector('#diagnostic-memory-process');
    process.value = 'r2o-datapath'; process.dispatchEvent(new Event('change'));
  })()`);
  assert.match(await evaluate("document.querySelector('#diagnostic-memory-chart').getAttribute('aria-label')"), /^Датапат/);
  await evaluate(`(() => {
    const process = document.querySelector('#diagnostic-memory-process');
    process.value = 'r2o-controller'; process.dispatchEvent(new Event('change'));
  })()`);
  await evaluate("document.querySelector('#diagnostic-event-filter-trigger').scrollIntoView({block:'center', behavior:'instant'})");
  await evaluate("document.querySelector('#diagnostic-event-filter-trigger').click()");
  await waitFor(() => evaluate("document.querySelector('#diagnostic-event-filter-options').matches(':popover-open')"), "меню фильтра открывается в панели");
  await press("End", 35);
  assert.equal(await evaluate("document.activeElement.textContent.trim()"), "Без подтверждения");
  await press("Enter", 13);
  assert.equal(await evaluate("document.querySelector('#diagnostic-event-filter').value"), "unconfirmed");
  await evaluate("const f = document.querySelector('#diagnostic-event-filter'); f.value = 'all'; f.dispatchEvent(new Event('change'))");
  for (const [width, height] of [[1440, 1050], [1024, 900], [768, 1024], [390, 1020], [320, 900]]) {
    await call("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: width < 600 });
    await waitFor(() => evaluate("(() => {const svg = document.querySelector('#diagnostic-memory-chart'); return getComputedStyle(svg).visibility === 'visible' && Math.abs(svg.viewBox.baseVal.width - svg.clientWidth) <= 2})()"), "график занимает доступную ширину " + width);
    assert.equal(await evaluate("document.documentElement.scrollWidth <= innerWidth"), true, "без горизонтальной прокрутки на " + width);
    if (captureDir && (width === 1440 || width === 390)) {
      await evaluate("scrollTo(0, 0)");
      const screenshot = await call("Page.captureScreenshot", { format: "png" });
      fs.writeFileSync(path.join(captureDir, "diagnostics-" + width + ".png"), Buffer.from(screenshot.data, "base64"));
    }
  }
  await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  await evaluate("document.querySelector('[data-memory-range=\\\"24\\\"]').click()");
  assert.equal(await evaluate("new URLSearchParams(location.search).get('diag-period')"), "24");
  assert.equal(await evaluate("document.querySelector('#diagnostic-memory-chart').getAnimations().length"), 0, "уменьшение движения отключает анимацию графика");
  await evaluate("document.querySelector('[data-memory-range=\\\"2\\\"]').click()");
  await call("Emulation.setEmulatedMedia", { features: [] });
  await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1050, deviceScaleFactor: 1, mobile: false });
  await evaluate("document.querySelector('#diagnostic-event-filter').value = 'unconfirmed'; document.querySelector('#diagnostic-event-filter').dispatchEvent(new Event('change'))");
  assert.equal(await evaluate("document.querySelector('#diagnostic-event-list').childElementCount"), 1);
  await evaluate("document.querySelector('#diagnostic-event-list summary').click()");
  assert.equal(await evaluate("document.querySelector('#diagnostic-event-list details[open] p').textContent"), "истёк срок пробы");
  assert.equal(await evaluate("document.querySelector('#diagnostic-cursor-input').disabled"), false, "можно выбрать снимок");
  await evaluate("(() => { const graph = document.querySelector('#diagnostic-memory-chart'); graph.dispatchEvent(new MouseEvent('click', { clientX: graph.getBoundingClientRect().left + 40 })); })()");
  assert.equal(await evaluate("document.querySelector('#diagnostic-cursor-input').value"), "0", "нажатие по графику выбирает ближайший снимок");
  await evaluate("document.querySelector('#diagnostic-cursor-input').focus()");
  await call("Input.dispatchKeyEvent", { type: "rawKeyDown", key: "ArrowRight", code: "ArrowRight", windowsVirtualKeyCode: 39 });
  await call("Input.dispatchKeyEvent", { type: "keyUp", key: "ArrowRight", code: "ArrowRight", windowsVirtualKeyCode: 39 });
  assert.equal(await evaluate("document.querySelector('#diagnostic-cursor-input').value"), "1", "ползунок переключает снимок с клавиатуры");
  assert.equal(await evaluate("document.querySelector('#diagnostic-technical').hidden"), true, "нет технических карточек без измерений");
  assert.equal(await evaluate("document.querySelector('#diagnostic-warnings, .diag-notice, #nav-diagnostics')"), null,
    "диагностические предупреждения и значок в меню не выводятся");
  const fullSamples = diag.samples;
  diag.samples = fullSamples.slice(-2);
  fs.writeFileSync(path.join(diagDir, "report.json"), JSON.stringify(diag));
  await evaluate("document.querySelector('#diagnostic-refresh').click()");
  await waitFor(() => evaluate("document.querySelector('#diagnostic-memory-chart').dataset.points === '2'"), "короткий ряд доступен");
  assert.equal(await evaluate("document.querySelector('#diagnostic-memory-chart path[data-series=rss]').getAttribute('d').includes('L')"), true,
    "два соседних снимка образуют линию");
  const recent = fullSamples.slice(-3);
  diag.samples = [{ ...recent[0], at: recent[0].at - 120 }, recent[1],
    { ...recent[2], processes: [{ ...recent[2].processes[0], pid: 8 }] }];
  fs.writeFileSync(path.join(diagDir, "report.json"), JSON.stringify(diag));
  await evaluate("document.querySelector('#diagnostic-refresh').click()");
  await waitFor(() => evaluate("document.querySelector('#diagnostic-memory-chart').dataset.points === '3'"), "ряд с разрывами доступен");
  assert.equal(await evaluate("document.querySelector('#diagnostic-memory-chart path[data-series=rss]')"), null,
    "через пропущенный снимок и смену PID линия не рисуется");
  assert.equal(await evaluate("document.querySelectorAll('#diagnostic-memory-chart circle.diag-line-rss.diag-point:not(.diag-cursor-mark *)').length"),
    3, "изолированные замеры остаются видимыми");
  diag.samples = fullSamples;
  diag.memory_tracking.sites.push({ name: "Измеренный участок", peak_bytes: 2048, created: 1, destroyed: 1 });
  diag.madvise.failures = 1;
  diag.limit_transitions.push({ at: now, measurement_limit: 1, measurement_slots: 64, limit_reason: ["cpu"] });
  fs.writeFileSync(path.join(diagDir, "report.json"), JSON.stringify(diag));
  await evaluate("document.querySelector('#diagnostic-refresh').click()");
  await waitFor(() => evaluate("!document.querySelector('#diagnostic-technical').hidden"), "технические данные появились");
  assert.equal(await evaluate("document.querySelector('#diagnostic-memory-sites').children.length"), 1);
  assert.equal(await evaluate("document.querySelector('#diagnostic-aimd-history').children.length"), 1);
  assert.equal(await evaluate("document.querySelector('#diagnostic-madvise-errors').parentElement.hidden"), true);
  assert.equal(await evaluate("document.querySelector('#diagnostic-madvise-results').textContent"), "ошибок 1");

  await evaluate("document.querySelector('#diagnostic-toggle').click()");
  await waitFor(() => evaluate("document.querySelector('#diagnostic-state').dataset.phase === 'paused'"), "остановка записи");
  assert.equal(fs.existsSync(path.join(diagDir, "report.json")), true, "остановка сохраняет отчёт");
  await evaluate("document.querySelector('#diagnostic-clear').click()");
  assert.equal(await evaluate("document.querySelector('#diagnostic-stop-dialog').open"), true);
  await evaluate("document.querySelector('#diagnostic-stop-dialog button[value=cancel]').click()");
  assert.equal(await evaluate("document.querySelector('#diagnostic-stop-dialog').open"), false);
  assert.equal(fs.existsSync(path.join(diagDir, "report.json")), true, "отмена сохраняет историю");
  await evaluate("document.querySelector('#diagnostic-clear').click(); document.querySelector('#diagnostic-stop-dialog button[value=clear]').click()");
  await waitFor(() => evaluate("document.querySelector('#diagnostic-state').dataset.phase === 'paused' && document.querySelector('#diagnostic-data').hidden"), "очистка истории при остановленном сборе");
  assert.equal(fs.existsSync(path.join(diagDir, "report.json")), false);
  await evaluate("location.hash = '#now'");
  await waitFor(() => evaluate("!document.querySelector('#now').hidden"), "возврат к обзору");
  assert.equal(await evaluate("document.title.includes('R2O')"), true, "заголовок страницы панели");
  assert.equal(await evaluate("document.querySelector('#r2o-settings') === null && ![...document.querySelectorAll('.index a')].some((link) => link.hash === '#r2o-settings')"), true, "в панели нет отдельного раздела настроек, которого нет в d2o");
  assert.equal(await evaluate("document.querySelector('#dns-protection')?.closest('[data-screen]')?.id"), "now", "карточки DNS остаются внутри обзора");
  assert.equal(await evaluate("[...document.querySelectorAll('#app > section')].filter((section) => !section.hidden).length"), 1, "одновременно открыт ровно один экран");
  assert.equal(await evaluate("document.querySelector('#now').hidden === false"), true, "панель открывается на обзоре");
  assert.equal(await evaluate("!!document.querySelector('#overview-metrics .metric-card')"), true, "обзор содержит быстрые переходы к разделам");
  assert.equal(await evaluate("document.querySelectorAll('#overview-metrics .metric-card').length"), 6, "сводка обзора показывает шесть ключевых чисел");
  assert.equal(await evaluate("getComputedStyle(document.body).fontFamily.includes('Manrope')"), true, "оформление использует Manrope");
  assert.equal(await evaluate("document.fonts.check('500 16px Manrope')"), true, "локальный шрифт Manrope загружен");
  assert.equal(await evaluate("document.fonts.check('600 16px Unbounded')"), true, "локальный шрифт Unbounded загружен");
  assert.equal(await evaluate("document.fonts.check('400 16px \\\"IBM Plex Mono\\\"')"), true, "локальный IBM Plex Mono загружен");
  assert.equal(await evaluate("document.querySelectorAll('script:not([src])').length"), 0, "встроенные скрипты макета не исполняются");
  await waitFor(() => evaluate("document.querySelector('#now-title').textContent !== 'Получаем состояние…'"), "состояние из /api/status");
  assert.equal(await evaluate("document.querySelector('#now-lede').textContent"), "Измеряем сетевые сбои и проверяем стратегии.");
  assert.deepEqual(await evaluate(`[
    document.querySelector("#discovery-cpu-label").textContent,
    document.querySelector("#discovery-cpu-value").textContent,
    document.querySelector("#discovery-cpu-fill").style.transform,
    document.querySelector("#discovery-cpu-core").textContent,
    document.querySelector("#discovery-cpu-reserve").textContent
  ]`), ["Общая нагрузка CPU", "48%", "scaleX(0.48)", "100%", "7%"], "общая загрузка, ядро и резерв отображаются раздельно");
  await waitFor(() => evaluate("document.querySelector('.bindings tr[data-enabled] .t')?.firstChild?.nodeValue === 'Голос Discord'"), "голосовая привязка в коробке");
  assert.equal(await evaluate("document.querySelectorAll('.bindings .proof-note').length"), 0, "голосовая привязка не добавляет заметку о RTP, которой нет в d2o");
  assert.equal(await evaluate("[...document.querySelectorAll('.search-plan-details')].some(plan => !plan.hidden)"), true, "карточка Discovery раскрывает сведения о плане");
  await waitFor(() => evaluate("[...document.querySelectorAll('.search-call .search-question')].some((row) => !row.hidden && row.textContent.includes('Что проверяем: whole'))"), "текущий вопрос классификатора в карточке Discovery");
  assert.equal(await evaluate("document.querySelectorAll('#searches .search').length"), 4, "активные стадии представлены карточками, очередь выделена отдельно");
  assert.equal(await evaluate("document.querySelectorAll('#searches .search-visual').length"), 4, "у каждой карточки поиска есть сцена текущего этапа");
  assert.equal(await evaluate("[...document.querySelectorAll('#searches .search')].every((row) => row.dataset.stage !== undefined && row.dataset.stage !== 'idle')"), true, "сцена поиска получает этап подбора для анимации");
  assert.equal(await evaluate("document.querySelectorAll('#searches .queue-list .queue-target').length"), 1, "ожидающие замера собраны в список D2O");
  assert.equal(await evaluate("document.querySelector('#workload-meta').textContent"), "4 в работе · 1 ждут", "ожидающая задача не входит в число работающих");
  assert.equal(await evaluate("(() => { const row = [...document.querySelectorAll('#searches .search')].find((item) => item.querySelector('.search-target')?.textContent === 'starting.example'); return row?.querySelector('.search-phase')?.textContent === 'Заводим поиск' && row.querySelector('.search-clock').textContent.includes('идёт') && !row.querySelector('.search-clock').textContent.includes('в очереди'); })()"), true, "фаза запуска совпадает с D2O и не дублирует отдельную очередь");
  assert.equal(await evaluate(`(() => {
    const row = [...document.querySelectorAll('.search')].find(item => item.querySelector('.search-target')?.textContent === 'failed.example');
    const details = row.querySelector('.search-plan-details');
    return row.dataset.callState === 'running' && row.querySelector('.search-call .search-phase').textContent === 'Проверяем план'
      && !!row.querySelector('.status-mark') && !details.open
      && details.querySelector('.search-findings').textContent.includes('Resource temporarily unavailable');
  })()`), true, "ошибка отдельной пробы остаётся в подробностях активного поиска");
  assert.equal(await evaluate("[...document.querySelectorAll('.search .track')].every((track) => track.querySelectorAll('.track-step').length === 7 && track.querySelector('.track-step:last-child').textContent === 'Подтверждено')"), true, "карточка использует исходные семь этапов d2o");
  const liveSearch = liveState.searches.find((search) => search.target === "classifying.example");
  liveSearch.probes = 2;
  liveSearch.question = "split";
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(() => evaluate("[...document.querySelectorAll('.search-call .search-question')].some((row) => !row.hidden && row.textContent.includes('Что проверяем: split'))"), "автоматическое обновление вопроса и числа зондов");
  const closed = liveState.searches.find((search) => search.target === "failed.example");
  Object.assign(closed, {
    phase: "проверяем рецепт синтеза", source: "рецепт перебора из истории",
    probe_applied: true, verified: false, applied_plan_id: "trial-test", plan_id: "",
    plan: "segment 1400 · payload-pad64 2 77… · seqovl payload=2 poison=0",
  });
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(() => evaluate(`(() => {
    const row = [...document.querySelectorAll('.search')].find(item => item.querySelector('.search-target')?.textContent === 'failed.example');
    const details = row.querySelector('.search-plan-details');
    return row.dataset.callState === 'running' && row.dataset.stage === '5'
      && row.querySelector('.search-phase').textContent === 'Проверяем план по сохранённым параметрам'
      && row.querySelector('.search-meta').textContent.includes('Параметры плана из истории')
      && row.querySelector('.search-stage-code').hidden
      && details.dataset.label === 'Исполнен на пробе' && !details.open
      && details.querySelector('.search-plan-summary').textContent === 'Заполнение · Наложение TCP'
      && details.querySelector('.candidate-facts').textContent.includes('План пробы');
  })()`), "выбраны параметры из истории, исполнение пробы не завершает поиск");
  Object.assign(closed, {
    phase: "подбор завершился без сохранения плана", outcome: "closed", completed_at: new Date().toISOString(),
    candidate: "", plan: "", probe_applied: false,
    last_result: "TLS-рукопожатие не завершилось: Connection reset by peer (os error 104)"
  });
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(() => evaluate("document.querySelector('.search[data-outcome=closed][data-call-state=failed] .search-call') !== null"),
    "неудачный поиск показывает итог без сохранённого плана");
  assert.deepEqual(await evaluate(`(() => {
    const row = document.querySelector('.search[data-outcome=closed]');
    const details = row.querySelector('.search-plan-details');
    const closed = !details.open && !details.hidden;
    details.querySelector('summary').click();
    const proof = details.querySelector('.search-findings');
    return [closed, row.dataset.stage, details.open, row.querySelector('.search-phase').textContent,
      proof.textContent.includes('Не подтверждено'), proof.textContent.includes('Connection reset by peer (os error 104)')];
  })()`), [true, "5", true, "Обход не подтверждён", true, true],
  "в раскрытых деталях сохранены данные о применении и полная ошибка зонда");
  const resolved = liveState.searches.shift();
  liveState.searches.push(resolved);
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await waitFor(() => evaluate("[...document.querySelectorAll('#searches .search-target')].at(-1)?.textContent === 'blocked.example'"), "проверяемый поиск находится внизу списка");
  await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "no-preference" }] });
  Object.assign(resolved, {
    phase: "подбор завершён", outcome: "saved", completed_at: new Date().toISOString(),
    plan_id: "test-plan", probe_applied: true, verified: true, verify_level: 3,
    source: "запасной перебор d2o",
    last_result: "Продолжаю запасной перебор D2O. Получен полный HTTPS-ответ.",
  });
  liveState.boxes[0].plans.push({ id: "test-plan", text: "r2o-plan 1 5\nproto tcp tls\nsplit sni_middle +0\norder reverse" });
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  /* В headless-вкладке document.hidden может остаться true, и панель
     штатно не опрашивает сервер по visibilitychange. Для проверки
     возврата карточки считаем вкладку видимой. */
  await evaluate("Object.defineProperty(document, 'hidden', { configurable: true, get: () => false })");
  await evaluate("document.dispatchEvent(new Event('visibilitychange'))");
  await waitFor(() => evaluate("document.querySelector('#searches .search:first-child[data-outcome=saved] summary')?.dataset.mark === 'Сохранено · test-plan'"), "завершённый поиск поднялся наверх, хотя в снимке он последний");
  assert.equal(await evaluate(`(() => {
    const row = document.querySelector('.search[data-outcome=saved][data-call-state=saved]');
    const details = row.querySelector('.search-plan-details');
    const proof = details.querySelector('.search-findings').textContent;
    return !details.open && proof.includes('Применён для проверки') && proof.includes('Сервис ответил на проверку')
      && proof.includes('полный HTTPS-ответ') && !row.querySelector('.search-proof')
      && row.querySelector('.search-meta').textContent.includes('Перебор вариантов');
  })()`), true, "подтверждение, уровень и подробный ответ помещены в карточку плана");
  assert.equal(await evaluate("document.querySelector('.search[data-outcome=saved] summary').textContent.includes('разрез SNI')"), true);
  assert.equal(await evaluate("document.querySelector('.search[data-outcome=saved]').textContent.toLowerCase().includes('d2o')"), false, "старые снимки отображаются без имени донора");
  const expireSearchResults = async (...searches) => {
    const expiredAt = new Date(Date.now() - 120_000).toISOString();
    for (const search of searches) search.completed_at = expiredAt;
    fs.writeFileSync(livePath, JSON.stringify(liveState));
    await evaluate("document.dispatchEvent(new Event('visibilitychange'))");
  };
  if (captureDir) {
    await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await waitFor(() => evaluate("document.querySelector('.search[data-outcome=saved] .track-step:last-child').dataset.state === 'now'"), "маркер дошёл до итога");
    await evaluate("document.querySelector('.search[data-outcome=saved]').scrollIntoView({block:'center'})");
    const screenshot = await call("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(captureDir, "discovery-result.png"), Buffer.from(screenshot.data, "base64"));
  }
  /* Проверка исчезновения не должна зависеть от того, успела ли карточка
     прожить свой 15-секундный срок, пока шли скриншоты и проверки. */
  Object.assign(resolved, { completed_at: new Date().toISOString() });
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await evaluate("document.dispatchEvent(new Event('visibilitychange'))");
  await waitFor(() => evaluate("document.querySelector('#searches .search[data-outcome=saved]') !== null"),
    "карточка результата снова видима перед проверкой исчезновения");
  /* Раскрытые подробности удерживают карточку — это проверено отдельно.
     Перед проверкой исчезновения закрываем их, иначе закрытая карточка
     останется в списке и сломает ожидание очистки. */
  await evaluate(`(() => {
    const row = document.querySelector('#searches .search[data-outcome=closed]');
    if (row) {
      row.__hover = false;
      row.__focus = false;
      row.__pinned = false;
    }
    const details = row && row.querySelector('.search-plan-details');
    if (details) {
      details.open = false;
      details.dispatchEvent(new Event('toggle'));
    }
    if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
    for (const saved of document.querySelectorAll('#searches .search[data-outcome=saved]')) {
      saved.__hover = false;
      saved.__focus = false;
      saved.__pinned = false;
    }
  })()`);
  /* Удаление не должно зависеть от rAF headless-вкладки. */
  await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  await expireSearchResults(resolved, closed);
  /* Таймаут карточки считается от локального __resultAt. В headless
     вкладке poll может быть отложен, поэтому для проверки удаления
     переводим уже завершённые строки в просроченное состояние. */
  await evaluate(`(() => {
    for (const row of document.querySelectorAll('#searches .search[data-outcome=saved], #searches .search[data-outcome=closed]')) {
      row.__resultAt = 1;
    }
  })()`);
  await waitFor(() => evaluate(`(() => {
    const row = document.querySelector('#searches .search[data-outcome=saved]');
    /* Мгновенное удаление без анимации — тоже корректное исчезновение. */
    if (!row) return true;
    const style = getComputedStyle(row);
    return +style.opacity > 0 && +style.opacity < 1 && new DOMMatrixReadOnly(style.transform).m42 < 0;
  })()`), "готовый результат гаснет и уходит вверх с первой позиции", 400);
  await waitFor(() => evaluate("!document.querySelector('#searches .search:is([data-outcome=saved], [data-outcome=closed])')"), "завершённые карточки удалены из списка", 400);
  Object.assign(closed, { completed_at: new Date().toISOString() });
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await evaluate("document.dispatchEvent(new Event('visibilitychange'))");
  await waitFor(() => evaluate("document.querySelector('#searches .search[data-outcome=closed]') !== null"), "неудачный поиск показывается как свежий результат");
  await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 0, y: 0 });
  await evaluate("document.activeElement?.blur()");
  await waitFor(() => evaluate(`(() => {
    const row = document.querySelector('#searches .search[data-outcome=closed]');
    return row && !row.__hover && !row.__focus && !row.__pinned;
  })()`), "курсор и фокус вне завершённой карточки");
  await expireSearchResults(closed);
  await evaluate(`(() => {
    for (const row of document.querySelectorAll('#searches .search[data-outcome=closed]')) row.__resultAt = 1;
  })()`);
  await waitFor(() => evaluate("!document.querySelector('#searches .search[data-outcome=closed]')"), "неудачный поиск скрывается после завершения, а не остаётся навсегда", 400);
  assert.equal(await evaluate("document.querySelectorAll('#searches .search').length"), 2, "оставшиеся активные карточки видны");
  await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  for (const [name, width, height] of [
    ["телефон", 320, 740],
    ["широкий телефон", 390, 844],
    ["граница компактного режима", 640, 1020],
    ["планшет", 768, 1024],
    ["ноутбук", 1280, 800],
    ["широкий экран", 1920, 1080],
  ]) {
    await call("Emulation.setDeviceMetricsOverride", {
      width,
      height,
      deviceScaleFactor: 1,
      mobile: width < 600,
    });
    await evaluate("scrollTo(0, 0)");
    await delay(100);
    const layout = await evaluate(`(() => ({
      overflow: document.documentElement.scrollWidth > innerWidth,
      mast: document.querySelector('.mast').getBoundingClientRect().width > 0
    }))()`);
    assert.equal(layout.overflow, false, `${name}: нет горизонтальной прокрутки`);
    await checkNavigation(width, false);
    assert.equal(layout.mast, true, `${name}: шапка панели отображается`);

    if (captureDir && [320, 1280].includes(width)) {
      const screenshot = await call("Page.captureScreenshot", { format: "png" });
      fs.writeFileSync(path.join(captureDir, `r2o-panel-${width}.png`), Buffer.from(screenshot.data, "base64"));
    }
  }

  assert.equal(await evaluate("document.querySelector('#searches .search[data-outcome=saved]')"), null, "старый результат из следующего снимка не появляется снова");
  resolved.completed_at = new Date().toISOString();
  liveState.searches = [resolved];
  fs.writeFileSync(livePath, JSON.stringify(liveState));
  await evaluate("document.dispatchEvent(new Event('visibilitychange'))");
  await waitFor(() => evaluate("document.querySelectorAll('#searches .search[data-outcome=saved]').length === 1"), "финальная карточка показывается с уменьшенным движением");
  await expireSearchResults(resolved);
  await waitFor(() => evaluate("document.querySelector('#searches .quiet') !== null"), "после ухода последней карточки появляется пустой список");
  assert.equal(await evaluate("document.querySelector('#searches .quiet').textContent"), "Результаты для сайтов сохраняются в каталоге, для DNS отображаются в карточке сервера.", "пустой список показывает, где появятся результаты, независимо от счётчика замеров");
  await waitFor(() => evaluate("!!document.querySelector('#telegram-body')?.dataset.state"), "обновление статуса Telegram");
  assert.equal(await evaluate("document.querySelector('#telegram-body').dataset.state"), "stopped", "неизвестный Telegram status использует fallback d2o");

  await evaluate(`document.querySelector('a[href="#telegram"]').click()`);
  assert.equal(await evaluate("location.hash"), "#telegram", "ссылка навигации открывает раздел Telegram");
  assert.equal(await evaluate("document.querySelector('#telegram').hidden === false && document.querySelector('#now').hidden === true"), true, "переход меняет активный экран, а не просто прокручивает страницу");
  assert.equal(await evaluate("document.querySelector('.index a[data-nav=\\\"telegram\\\"]').getAttribute('aria-current')"), "page", "активный пункт навигации отмечен");
  await waitFor(() => evaluate(
    "(() => { const body = document.querySelector('#telegram-body'); const c = document.querySelector('#telegram-body canvas.tg-flow-canvas'); return !!body && !!body.dataset.state && !!document.querySelector('.tg-hero') && !!c && c.width >= 300 && document.querySelectorAll('.tg-route').length === 2; })()"
  ), "новый экран Telegram-прокси и карта маршрутов смонтированы");
  await evaluate(`(() => {
    window.historyFetch = window.fetch;
    window.fetch = (url, opts) => url !== "/tunnel/history" ? window.historyFetch(url, opts) : Promise.resolve(Response.json([{
      dc: 2, is_media: true, route: "cloudflare_worker", worker: 2, ended_at_ms: Date.now(),
      observer: "progress_only", end: "client_closed", ws_close_code: 1000, cf_ray: "0123456789abcdef",
      attempts: [{ transport: "cloudflare_worker", candidate: 1, result: "http_error", http_status: 504, start_ms: 0, duration_ms: 315 },
        { transport: "cloudflare_worker", candidate: 2, result: "connected", start_ms: 315, duration_ms: 46 }]
    }, {
      destination_ip: "2001:db8::1", destination_port: 443, dc_lookup: "address_not_listed",
      route_reason: "unverified_destination", end: "route_rejected", ended_at_ms: Date.now(), attempts: []
    }]));
    document.querySelector(".tg-history summary").click();
  })()`);
  await waitFor(() => evaluate("document.querySelector('.tg-history').textContent.includes('CF-Ray 0123456789abcdef')"), "история сессий Telegram");
  assert.match(await evaluate("document.querySelector('.tg-history').textContent"), /DC2 · медиа · Worker №2.*Клиент закрыл соединение · WS 1000.*Только контроль передачи/);
  assert.match(await evaluate("document.querySelector('.tg-history').textContent"), /\[2001:db8::1\]:443 · Адреса нет в карте DC.*Worker №1 · Ошибка HTTP · HTTP 504 · 315 мс.*Worker №2 · Соединение установлено/);
  await evaluate("window.fetch = window.historyFetch; delete window.historyFetch; document.querySelector('.tg-history summary').click()");
  assert.equal(await evaluate("document.querySelectorAll('.tg-stat').length"), 6, "у прокси шесть ровных карточек состояния");
  assert.equal(await evaluate("document.querySelector('#telegram').textContent.toLowerCase().includes('туннель')"), false, "в разделе Telegram больше нет слова «туннель»");
  await waitFor(() => evaluate("document.querySelector('.tg-check-details')?.textContent.includes('DC5')"), "диагностика маршрутов Telegram DC1–DC5");
  assert.equal(await evaluate("document.querySelector('.tg-check-details').textContent.includes('Все пять DC')"), false, "частичный resPQ не отображается как успех для всех DC");
  assert.equal(await evaluate("document.querySelector('.tg-check-details').textContent.includes('DC2 · маршруты заблокированы')"), true, "панель показывает заблокированный DC из отчёта");
  assert.equal(await evaluate("document.querySelector('.tg-check-details').textContent.includes('HTTP 0')"), false, "отсутствующий HTTP status не превращается в ноль");
  assert.equal(await evaluate("[...document.querySelectorAll('#telegram-body button')].some(button => button.textContent.includes('Проверить DC1–DC5'))"), true, "в Telegram-секции есть запуск активной проверки");
  assert.equal(await evaluate("document.querySelector('[data-control=telegram-check-extended]')?.textContent"), "С проверкой публичных доменов", "расширенная проверка явно указывает публичный пул");
  assert.equal(await evaluate("document.querySelector('.tg-check-details').textContent.includes('Cloudflare 203.0.113.1 · цель Telegram [2001:db8::1]:443')"), true, "видны адрес узла Cloudflare и цель Worker");
  assert.equal(await evaluate("document.querySelector('.tg-check-details').textContent.includes('всего до resPQ 14 мс')"), true, "показано полное время до MTProto-ответа");
  assert.equal(await evaluate("document.querySelector('.tg-check-details').textContent.includes('расширенная проверка')"), true, "таймаут публичного пула помечен как результат расширенной проверки");
  assert.deepEqual(await evaluate(`(() => {
    const transparent = document.querySelector('[data-tg-mode-transparent]');
    const mtproto = document.querySelector('[data-tg-mode-mtproto]');
    return {
      transparent: transparent.checked && !transparent.disabled,
      mtproto: !mtproto.checked && !mtproto.disabled,
      sharesLink: !document.querySelector('[data-tg-mode-share]').hidden,
    };
  })()`), { transparent: true, mtproto: true, sharesLink: false }, "переключатели показывают настройки каждого входа, QR выключен");
  assert.equal(await evaluate("document.querySelector('[data-tg-state-badge]').textContent"), "Остановлен", "состояние прокси показано явно");

  await call("Emulation.setDeviceMetricsOverride", {
    width: 1280,
    height: 800,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await evaluate("scrollTo(0, 0)");
  await delay(500);
  assert.equal(await evaluate("document.querySelector('.tg-flow-canvas').classList.contains('is-compact')"), false,
    "широкая карта располагает клиент, прокси, маршруты и DC в одном ряду");
  if (captureDir) {
    const screenshot = await call("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(captureDir, "r2o-panel-telegram-1280.png"), Buffer.from(screenshot.data, "base64"));
  }
  await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "no-preference" }] });
  assert.deepEqual(await evaluate(`(() => {
    const orb = document.querySelector('.tg-flow-orb');
    const pause = document.querySelector('.tg-pause');
    const map = document.querySelector('#tg-map');
    const summary = document.querySelector('#tg-summary');
    pause.click();
    const paused = map.classList.contains('is-motion-paused') && pause.getAttribute('aria-pressed') === 'false';
    document.querySelector('[aria-controls=tg-summary]').click();
    const hasSummary = map.hidden && !summary.hidden && summary.querySelectorAll('.tg-route').length === 2;
    document.querySelector('[aria-controls=tg-map]').click();
    const restored = !map.hidden && summary.hidden && pause.getAttribute('aria-pressed') === 'false';
    pause.click();
    return { paused, hasSummary, restored, sameLogo: orb === document.querySelector('.tg-flow-orb'),
      playing: pause.getAttribute('aria-pressed') === 'true' };
  })()`), { paused: true, hasSummary: true, restored: true, sameLogo: true, playing: true },
    "смена вида сохраняет логотип и выбор паузы");
  await evaluate("document.querySelector('.tg-flow-orb').scrollIntoView({ block: 'center', behavior: 'instant' })");
  await evaluate("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))");
  await evaluate(`(() => {
    const canvas = document.querySelector('.tg-flow-canvas');
    const context = document.querySelector('.tg-flow-particles').getContext('2d');
    const arc = context.arc;
    window.routeMapSamples = 0;
    window.routeMapSizes = new Set();
    window.routeMapColors = new Set();
    context.arc = function (...args) {
      window.routeMapSamples += 1;
      window.routeMapSizes.add(args[2]);
      window.routeMapColors.add(this.fillStyle);
      return arc.apply(this, args);
    };
    window.routeMapFixture = { active_connections: 10, accepted_connections: 993, max_connections: 64,
      active_sessions: Array.from({ length: 10 }, (_, i) => ({ id: i + 1, dc: i === 9 ? 203 : 2,
        is_media: i === 9, fallback_state: 'selected', fallback_transport: i === 0 ? 'cloudflare_worker' : 'cloudflare_proxy',
        selected_transport: i === 0 ? 'cloudflare_worker' : 'cloudflare_proxy', stage: 'first_wss_binary_response',
        telegram_response_seen: true, bytes_from_clients: 0, bytes_from_upstreams: 0 })) };
    const random = Math.random;
    const draws = [0.1, 0.15, 0.75, 0.95];
    let draw = 0;
    Math.random = () => draws[draw++ % draws.length];
    try { canvas.closest('.tg-proxy').__flow.update(window.routeMapFixture) } finally { Math.random = random; }
  })()`);
  await waitFor(() => evaluate("window.routeMapSamples > 0 && !!document.querySelector('.tg-flow-links [data-link=out-1-2][data-state=confirmed]')"), "поток по SVG-линии подтверждённого маршрута DC2");
  await waitFor(() => evaluate("window.routeMapColors.size > 1 && window.routeMapSizes.size > 1"),
    "частицы различаются цветом и размером");
  await waitFor(() => evaluate(`(() => {
    const worker = document.querySelector('[data-link="out-0-2"]');
    const proxy = document.querySelector('[data-link="out-1-2"]');
    return worker && proxy && getComputedStyle(worker).stroke !== getComputedStyle(proxy).stroke;
  })()`), "Worker и CF Proxy имеют собственные цвета линий");
  const orbPoint = await evaluate(`(() => {
    const rect = document.querySelector('.tg-flow-orb').getBoundingClientRect();
    return { x: Math.round(rect.left + rect.width * .24), y: Math.round(rect.top + rect.height * .59) };
  })()`);
  await waitFor(() => evaluate(`document.elementFromPoint(${orbPoint.x}, ${orbPoint.y})?.classList.contains('tg-orbit-hit')`),
    "ядро доступно курсору в видимой области");
  await evaluate(`(() => {
    const orb = document.querySelector('.tg-flow-orb');
    window.orbPieces = [...orb.querySelectorAll('g rect')];
    window.orbRotation = orb.querySelector('.tg-orbit-turn').getAnimations()[0];
    window.orbPhase = window.orbRotation.currentTime;
  })()`);
  await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...orbPoint });
  await waitFor(() => evaluate(`(() => {
    const pieces = [...document.querySelectorAll('.tg-orbit-label rect[transform]')];
    const offsets = pieces.map(piece => piece.transform.baseVal.getItem(0).matrix);
    return offsets.length > 30 && offsets.some(m => m.e < -20) && offsets.some(m => m.e > 20)
      && offsets.some(m => m.f < -15) && offsets.some(m => m.f > 15)
      && !!document.querySelector('.tg-orbit-turn rect[transform]');
  })()`), "частицы букв и орбит разлетаются в разные стороны");
  await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 1, y: 1 });
  assert.equal(await evaluate("!!document.querySelector('.tg-orbit-label rect[transform]')"), true,
    "после ухода курсора надпись продолжает движение из текущего положения");
  await waitFor(() => evaluate("!document.querySelector('.tg-flow-orb g rect[transform]')"),
    "ядро плавно собирается из тех же частиц");
  assert.equal(await evaluate(`(() => {
    const orb = document.querySelector('.tg-flow-orb');
    const pieces = [...orb.querySelectorAll('g rect')];
    return pieces.length === window.orbPieces.length && pieces.every((piece, i) => piece === window.orbPieces[i])
      && orb.querySelector('.tg-orbit-turn').getAnimations()[0] === window.orbRotation
      && window.orbRotation.currentTime > window.orbPhase + 200;
  })()`), true, "у ядра сохраняются частицы и фаза вращения");

  const pulseDuration = await evaluate(`['in', 'dispatch-1', 'out-1-2'].reduce((ms, link) =>
    ms + document.querySelector('[data-link="' + link + '"]').getTotalLength() / .31, 120)`);
  await delay(pulseDuration);
  await evaluate(`(() => {
    const path = document.querySelector('[data-link="out-1-2"]');
    const point = path.getPointAtLength;
    window.routeOffsets = [];
    path.getPointAtLength = function (offset) {
      window.routeOffsets.push(offset);
      return point.call(this, offset);
    };
    window.routePulse = field => {
      window.routeOffsets.length = 0;
      window.routeMapFixture.active_sessions[1][field] += 64;
      path.closest('.tg-proxy').__flow.update(window.routeMapFixture);
    };
    window.routePulse('bytes_from_upstreams');
  })()`);
  await waitFor(() => evaluate("window.routeOffsets.length >= 10 && window.routeOffsets.at(-1) < window.routeOffsets[0]"),
    "ответ идёт от DC к клиенту");
  await delay(pulseDuration);
  await evaluate("window.routePulse('bytes_from_clients')");
  await waitFor(() => evaluate("window.routeOffsets.length >= 10 && window.routeOffsets.at(-1) > window.routeOffsets[0]"),
    "запрос идёт от клиента к DC");
  if (captureDir) {
    const clip = await evaluate(`(() => {
      const r = document.querySelector('.tg-flow-stage').getBoundingClientRect();
      return { x: r.x + scrollX, y: r.y + scrollY, width: r.width, height: r.height, scale: 1 };
    })()`);
    const screenshot = await call("Page.captureScreenshot", { format: "png", clip, captureBeyondViewport: true });
    fs.writeFileSync(path.join(captureDir, "telegram-route-map-desktop.png"), Buffer.from(screenshot.data, "base64"));
  }
  await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  const samplesBefore = await evaluate("window.routeMapSamples");
  await delay(240);
  assert.equal(await evaluate("window.routeMapSamples"), samplesBefore, "настройка уменьшенного движения останавливает поток частиц");

  await call("Emulation.setDeviceMetricsOverride", {
    width: 390,
    height: 844,
    deviceScaleFactor: 1,
    mobile: true,
  });
  await evaluate("scrollTo(0, 0)");
  await delay(500);
  const telegramMobile = await evaluate(`(() => ({
    overflow: document.documentElement.scrollWidth > innerWidth,
    stats: getComputedStyle(document.querySelector('.tg-stats')).gridTemplateColumns.split(' ').length,
    routes: getComputedStyle(document.querySelector('.tg-route-grid')).gridTemplateColumns.split(' ').length,
    canvas: !!document.querySelector('.tg-flow-canvas.is-compact')
  }))()`);
  assert.equal(telegramMobile.overflow, false, "Telegram на телефоне: нет горизонтальной прокрутки");
  assert.equal(telegramMobile.stats, 2, "Telegram на телефоне: две колонки статистики");
  assert.equal(telegramMobile.routes, 1, "Telegram на телефоне: маршруты в одну колонку");
  assert.equal(telegramMobile.canvas, true, "Telegram на телефоне: карта маршрутов остаётся видимой");
  assert.equal(await evaluate("getComputedStyle(document.querySelector('.tg-pause')).display"), "none",
    "при уменьшенном движении кнопка паузы скрыта");
  const checkTelegramTargets = async (withPause) => {
    const sizes = await evaluate(`[...document.querySelectorAll('.tg-mode-label, .tg-views button${withPause ? ", .tg-pause" : ""}')]
      .map(node => [node.offsetWidth, node.offsetHeight])`);
    assert.equal(sizes.length, withPause ? 5 : 4, "два режима, два вида карты и пауза при включённой анимации");
    for (const [width, height] of sizes) {
      assert.ok(width >= 48 && height >= 48, `зона нажатия Telegram ${width}×${height}, минимум 48×48`);
    }
  };
  await checkTelegramTargets(false);
  await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "no-preference" }] });
  await checkTelegramTargets(true);
  await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  if (captureDir) {
    const screenshot = await call("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(captureDir, "r2o-panel-telegram-390.png"), Buffer.from(screenshot.data, "base64"));
    const clip = await evaluate(`(() => {
      const canvas = document.querySelector('.tg-flow-canvas');
      canvas.closest('.tg-proxy').__flow.update(window.routeMapFixture);
      const r = canvas.getBoundingClientRect();
      return { x: r.x + scrollX, y: r.y + scrollY, width: r.width, height: r.height, scale: 1 };
    })()`);
    const map = await call("Page.captureScreenshot", { format: "png", clip, captureBeyondViewport: true });
    fs.writeFileSync(path.join(captureDir, "telegram-route-map-mobile.png"), Buffer.from(map.data, "base64"));
  }
  await call("Emulation.setDeviceMetricsOverride", {
    width: 1280,
    height: 800,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await evaluate("document.querySelector('#filter').focus(); document.querySelector('#filter').value = 'example'; document.querySelector('#filter').dispatchEvent(new Event('input', { bubbles: true }))");
  assert.equal(await evaluate("document.querySelector('#filter').value"), "example", "поле поиска принимает ввод");
  await delay(100);
  assert.equal(await evaluate("document.querySelector('#filter-clear').hidden === false"), true, "у активного поиска есть очистка");
  await evaluate("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true }))");
  await waitFor(() => evaluate("document.querySelector('#command').open === true"), "командная палитра открывается по Ctrl K");
  assert.equal(await evaluate("document.querySelectorAll('#command-list .command-item').length >= 6"), true, "палитра содержит навигацию по разделам");
  await evaluate("document.querySelector('#command').close()");
  await evaluate("location.hash = '#updates'");
  await waitFor(() => evaluate("!document.querySelector('#update-install').hidden"), "доступный выпуск в панели");
  assert.equal(await evaluate("document.querySelector('#update-notes-text h3')?.textContent"), "Новый выпуск",
    "описание latest без каталога выпусков разбирается как Markdown");
  assert.equal(await evaluate("document.querySelector('#update-notes-text li strong')?.textContent"), "Обновлена");
  assert.equal(await evaluate("document.querySelector('#update-notes-text li code')?.textContent"), "R2O_META=1");
  await evaluate("document.querySelector('#update-install').click()");
  assert.equal(await evaluate("document.querySelector('#ask').open"), true);
  await evaluate("document.querySelector('[data-ask=no]').click()");
  assert.equal(fs.existsSync(serviceLog) && fs.readFileSync(serviceLog, "utf8").includes("update-install"), false);
  await evaluate("document.querySelector('#update-install').click(); document.querySelector('[data-ask=yes]').click()");
  await waitFor(() => fs.existsSync(serviceLog) && fs.readFileSync(serviceLog, "utf8").includes("update-install"), "штатный HTTP-запуск установки");
  await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "no-preference" }] });
  for (const stage of [0, 1, 2, 3, 4]) {
    writeUpdate({
      busy: stage < 2 ? "staging" : "", install_stage: stage,
      last_ok: stage >= 2, last_utc: Math.floor(Date.now() / 1000), current: stage >= 3 ? "test-2" : "test-1",
    });
    await waitFor(() => evaluate(`document.querySelector('#update-progress').value === ${stage} && !document.querySelector('#update-progress').hidden`), "этап установки " + stage);
    if (stage < 4) {
      assert.equal(await evaluate("getComputedStyle(document.querySelector('#install-steps [aria-current=step]'), '::after').animationName"), "install-progress-signal");
    }
    if (stage === 3) {
      await call("Network.enable");
      await call("Network.setBlockedURLs", { urls: [`http://localhost:${port}/api/update`] });
      await waitFor(() => evaluate("document.querySelector('#update-progress-text').textContent.includes('ждём связи')"), "потеря связи во время перезапуска");
      assert.equal(await evaluate("document.querySelector('#update-progress').value"), 3);
      assert.equal(await evaluate("getComputedStyle(document.querySelector('#install-steps [aria-current=step]'), '::after').animationName"), "install-progress-signal");
      await call("Network.setBlockedURLs", { urls: [] });
    }
    if (stage === 3 && captureDir) {
      assert.equal(await evaluate("document.querySelector('#update-empty').hidden"), true);
      const screenshot = await call("Page.captureScreenshot", { format: "png" });
      fs.writeFileSync(path.join(captureDir, "update-startup.png"), Buffer.from(screenshot.data, "base64"));
    }
  }
  assert.equal(await evaluate("document.querySelector('#updates-body').dataset.install"), "done");
  assert.equal(await evaluate("document.querySelector('#install-steps [aria-current=step]')"), null);
  const failedAt = Math.floor(Date.now() / 1000);
  writeUpdate({ busy: "", install_stage: 2, last_utc: failedAt, last_ok: false,
    last_message: "Активация прервана, рабочая версия восстановлена" });
  await call("Page.reload");
  await waitFor(() => evaluate("document.querySelector('#updates-body')?.dataset.install === 'error'"), "ошибка установки после перезапуска");
  assert.equal(await evaluate("document.querySelector('#update-install').disabled"), false);
  assert.match(await evaluate("document.querySelector('#update-reason').textContent"), /рабочая версия восстановлена/);

  const unsafeNotes = [
    "### Проверка безопасного Markdown", "",
    "[Обычная ссылка](https://example.invalid/notes) и [Почта](mailto:release@example.invalid).", "",
    "[JavaScript](javascript:alert%281%29)",
    "[Entity](jav&#x61;script:alert%281%29)",
    "[Control](java&#x0a;script:alert%281%29)",
    "[Data](data:text/html,unsafe)",
    "[Команда роутера](/api/control/update-install)",
    "[Относительный путь](./api/control/stop)", "",
    "![Внешняя картинка](https://example.invalid/pixel.png)", "",
    "<script>window.__r2oNotesXss = true</script>", "",
    "<img src=x onerror=\"window.__r2oNotesXss = true\">", "",
    "<iframe srcdoc=\"unsafe\"></iframe>", "",
    "<form action=\"/api/control/stop\"><input name=\"danger\"></form>", "",
    "<a href=\"javascript:alert(1)\" onclick=\"window.__r2oNotesXss = true\">HTML-ссылка</a>", "",
    "Текстовая сущность: &lt;button onclick=\"bad()\"&gt; &amp;.", "",
    "```sh\" onclick=\"bad()", "<tag> &amp; **literal**", "```",
  ].join("\n");
  const codeLine = "printf '%s\\n' '<tag> & **literal**' # " + "long_argument_".repeat(30);
  const releaseNotes = [
    "### Изменения базы", "",
    "Описание с **жирным текстом**, *курсивом* и ~~устаревшей пометкой~~.", "",
    "- Сохранены `R2O_META=1` и `&amp;`.",
    "  - Вложенный пункт для выбранной версии.",
    "- Второй пункт списка.", "",
    "1. Проверить выпуск.", "2. Выбрать версию.", "",
    "- [x] Сохранена предыдущая версия.", "- [ ] Проверить после обновления.", "",
    "> Привязки сохраняются до проверенной замены.", "",
    "```sh", codeLine, "```", "",
    "| Платформа | Результат | Примечание |", "| --- | :---: | ---: |",
    "| OpenWrt | Проверено | DNS работает |", "| Keenetic | Проверено | Предыдущая версия сохранена |", "",
    "[Подробнее о выпуске](https://example.invalid/release) и [почта](mailto:release@example.invalid).", "",
    "https://example.invalid/" + "длинный-путь-".repeat(24),
  ].join("\n");
  const latest = { release_id: "r2o-test-2", version: "R2O 2", title: "Последний выпуск", created_utc: failedAt,
    sequence: 2, notes: unsafeNotes, commit: "2".repeat(40), architecture: "mipsel", size: 8192,
    sources: ["github", "gh-proxy", "ghproxy", "ghfast"] };
  const older = { ...latest, release_id: "r2o-test-1", version: "R2O 1", title: "Базовый выпуск",
    sequence: 1, notes: releaseNotes, commit: "1".repeat(40) };
  fs.writeFileSync(path.join(managerRoot, "state/update-catalog.json"), JSON.stringify({ releases: [latest, older] }));
  writeUpdate({ latest, current: "r2o-test-2", previous: "r2o-test-1",
    history: [{ utc: failedAt, message: "Проверка пройдена", release_id: "r2o-test-2" }] });
  await call("Page.reload");
  await waitFor(() => evaluate("document.querySelector('#update-target')?.options.length === 2"), "каталог подписанных выпусков");
  const markdownSafety = await evaluate(`(() => {
    const notes = document.querySelector('#update-notes-text');
    const links = [...notes.querySelectorAll('a[href]')];
    return {
      heading: notes.querySelector('h3')?.textContent,
      dangerous: notes.querySelectorAll('script, style, iframe, object, embed, form, img, button, input').length,
      events: [...notes.querySelectorAll('*')].flatMap(node => [...node.attributes]).filter(attr => /^on/i.test(attr.name)).length,
      protocols: links.map(link => new URL(link.href).protocol),
      unsafeLinks: links.filter(link => /JavaScript|Entity|Control|Data|Команда роутера|Относительный путь|HTML-ссылка/.test(link.textContent)).length,
      webLinks: links.filter(link => /^https?:$/.test(new URL(link.href).protocol)).map(link => ({ target: link.target, rel: link.rel })),
      imageLabel: notes.textContent.includes('Внешняя картинка'),
      literalCode: notes.querySelector('pre code')?.textContent.trimEnd(),
      externalImageRequests: performance.getEntriesByType('resource').filter(entry => entry.name.includes('example.invalid/pixel.png')).length,
      executed: window.__r2oNotesXss === true,
    };
  })()`);
  assert.equal(markdownSafety.heading, "Проверка безопасного Markdown");
  assert.equal(markdownSafety.dangerous, 0, "сырой HTML заметок не создаёт исполняемые элементы или формы");
  assert.equal(markdownSafety.events, 0, "Markdown не добавляет обработчики событий из текста");
  assert.equal(markdownSafety.unsafeLinks, 0, "опасные схемы и команды роутера остаются обычным текстом");
  assert.equal(markdownSafety.protocols.every(protocol => ["http:", "https:", "mailto:"].includes(protocol)), true);
  assert.ok(markdownSafety.protocols.includes("https:") && markdownSafety.protocols.includes("mailto:"));
  assert.equal(markdownSafety.webLinks.every(link => link.target === "_blank" && /\bnoopener\b/.test(link.rel) && /\bnoreferrer\b/.test(link.rel)), true);
  assert.equal(markdownSafety.imageLabel, true, "описание внешнего изображения сохраняется");
  assert.equal(markdownSafety.literalCode, "<tag> &amp; **literal**", "в fenced code сущности и Markdown остаются дословными");
  assert.equal(markdownSafety.externalImageRequests, 0, "внешние изображения не загружаются автоматически");
  assert.equal(markdownSafety.executed, false);
  await evaluate("document.querySelector('#update-target-trigger').scrollIntoView({block:'center', behavior:'instant'})");
  await evaluate("document.querySelector('#update-target-trigger').focus()");
  await press("ArrowDown", 40);
  await waitFor(() => evaluate("document.querySelector('#update-target-options').matches(':popover-open')"), "список выпусков открывается с клавиатуры");
  await press("End", 35);
  await press("Enter", 13);
  assert.equal(await evaluate("document.querySelector('#update-target').value"), "r2o-test-1");
  const markdownContent = await evaluate(`(() => {
    const notes = document.querySelector('#update-notes-text');
    return {
      heading: notes.querySelector('h3')?.textContent,
      strong: notes.querySelector('strong')?.textContent,
      emphasis: notes.querySelector('em')?.textContent,
      deleted: notes.querySelector('del')?.textContent,
      nested: notes.querySelector('ul ul li')?.textContent.trim(),
      ordered: [...notes.querySelectorAll('ol > li')].map(node => node.textContent.trim()),
      checkboxes: [...notes.querySelectorAll('input[type=checkbox]')].map(node => ({ disabled: node.disabled, checked: node.checked })),
      quote: notes.querySelector('blockquote')?.textContent.trim(),
      inlineEntities: [...notes.querySelectorAll('code')].some(node => node.textContent === '&amp;'),
      code: notes.querySelector('pre code')?.textContent.trimEnd(),
      language: notes.querySelector('pre code')?.className,
      headers: [...notes.querySelectorAll('th')].map(node => node.textContent),
      tableRows: notes.querySelectorAll('tbody tr').length,
    };
  })()`);
  assert.equal(markdownContent.heading, "Изменения базы", "выбранный выпуск использует тот же Markdown renderer");
  assert.equal(markdownContent.strong, "жирным текстом");
  assert.equal(markdownContent.emphasis, "курсивом");
  assert.equal(markdownContent.deleted, "устаревшей пометкой");
  assert.equal(markdownContent.nested, "Вложенный пункт для выбранной версии.");
  assert.deepEqual(markdownContent.ordered, ["Проверить выпуск.", "Выбрать версию."]);
  assert.deepEqual(markdownContent.checkboxes, [{ disabled: true, checked: true }, { disabled: true, checked: false }]);
  assert.equal(markdownContent.quote, "Привязки сохраняются до проверенной замены.");
  assert.equal(markdownContent.inlineEntities, true, "inline code не декодирует HTML-сущности");
  assert.equal(markdownContent.code, codeLine);
  assert.match(markdownContent.language, /\blanguage-sh\b/);
  assert.deepEqual(markdownContent.headers, ["Платформа", "Результат", "Примечание"]);
  assert.equal(markdownContent.tableRows, 2);
  await evaluate(`(() => {
    const details = document.querySelector('#update-notes');
    details.open = true;
    details.scrollIntoView({ block: 'start', behavior: 'instant' });
    return new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  })()`);
  await evaluate(`(() => {
    const notes = document.querySelector('#update-notes-text');
    window.markdownFirstHeading = notes.querySelector('h3');
    window.markdownFocusedLink = notes.querySelector('a[href="https://example.invalid/release"]');
    markdownFocusedLink.focus({ preventScroll: true });
    window.markdownScroll = scrollY;
    document.querySelector('#update-target').dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
  assert.equal(await evaluate("document.querySelector('#update-notes-text h3') === markdownFirstHeading && document.activeElement === markdownFocusedLink && scrollY === markdownScroll"), true,
    "повторный render выбранного выпуска сохраняет DOM, фокус ссылки и прокрутку");
  const checkedBeforeNotesPoll = await evaluate("document.querySelector('#update-checked').textContent");
  writeUpdate({ latest, current: "r2o-test-2", previous: "r2o-test-1", checked_utc: failedAt + 120,
    history: [{ utc: failedAt, message: "Проверка пройдена", release_id: "r2o-test-2" }] });
  await evaluate("document.dispatchEvent(new Event('visibilitychange'))");
  await waitFor(() => evaluate(`document.querySelector('#update-checked').textContent !== ${JSON.stringify(checkedBeforeNotesPoll)}`), "повторный HTTP-опрос состояния обновлений");
  assert.equal(await evaluate("document.querySelector('#update-target').value === 'r2o-test-1' && document.querySelector('#update-notes-text h3') === markdownFirstHeading && document.activeElement === markdownFocusedLink && scrollY === markdownScroll"), true,
    "опрос обновлятора сохраняет выбранную версию, готовую разметку и место чтения");
  assert.equal(await evaluate("document.querySelector('#update-rollback').hidden"), false);
  assert.match(await evaluate("document.querySelector('#update-history-list').textContent"), /Проверка пройдена/);
  for (const [width, height] of [[1280, 900], [390, 844]]) {
    await call("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: width < 600 });
    await evaluate("document.querySelector('#update-notes').scrollIntoView({block:'start', behavior:'instant'})");
    const notesLayout = await evaluate(`(() => {
      const notes = document.querySelector('#update-notes-text');
      const rect = notes.getBoundingClientRect();
      const pre = notes.querySelector('pre');
      return {
        fits: document.documentElement.scrollWidth <= innerWidth + 1 && rect.left >= 0 && rect.right <= innerWidth + 1,
        codeScrolls: pre.scrollWidth > pre.clientWidth && ['auto', 'scroll'].includes(getComputedStyle(pre).overflowX),
      };
    })()`);
    assert.equal(notesLayout.fits, true, "Markdown не расширяет страницу на " + width + " пикселях");
    assert.equal(notesLayout.codeScrolls, true, "длинный код прокручивается внутри своего блока на " + width + " пикселях");
    if (captureDir) {
      const clip = await evaluate(`(() => {
        const rect = document.querySelector('#update-notes').getBoundingClientRect();
        return { x: rect.left + scrollX, y: rect.top + scrollY, width: rect.width, height: rect.height, scale: 1 };
      })()`);
      const screenshot = await call("Page.captureScreenshot", { format: "png", clip, captureBeyondViewport: true });
      fs.writeFileSync(path.join(captureDir, `update-notes-${width}.png`), Buffer.from(screenshot.data, "base64"));
    }
    await evaluate("document.querySelector('#update-source-trigger').scrollIntoView({block:'center', behavior:'instant'})");
    await evaluate("document.querySelector('#update-source-trigger').click()");
    await waitFor(() => evaluate("document.querySelector('#update-source-options').matches(':popover-open')"), "фирменное меню источника " + width);
    const popup = await evaluate(`(() => {
      const menu = document.querySelector('#update-source-options');
      const rect = menu.getBoundingClientRect();
      return { bg: getComputedStyle(menu).backgroundImage,
        fits: rect.top >= 0 && rect.left >= 0 && rect.right <= innerWidth && rect.bottom <= innerHeight };
    })()`);
    assert.match(popup.bg, /linear-gradient/);
    assert.equal(popup.fits, true, "меню вписывается в экран " + width);
    if (captureDir) {
      const screenshot = await call("Page.captureScreenshot", { format: "png" });
      fs.writeFileSync(path.join(captureDir, `update-source-${width}.png`), Buffer.from(screenshot.data, "base64"));
    }
    await press("Escape", 27);
    assert.equal(await evaluate("document.activeElement.id"), "update-source-trigger");
    assert.equal(await evaluate("document.querySelector('#update-source-options').matches(':popover-open')"), false);
  }
  await press("ArrowDown", 40);
  await press("ArrowDown", 40);
  await press("ArrowDown", 40);
  await press("Enter", 13);
  assert.equal(await evaluate("document.querySelector('#update-source').value"), "gh-proxy");
  await evaluate("document.querySelector('#update-selected').click(); document.querySelector('[data-ask=yes]').click()");
  await waitFor(() => fs.readFileSync(serviceLog, "utf8").includes("update-install --release r2o-test-1 --source gh-proxy"),
    "выбранный downgrade и зеркало переданы обновлятору");

  await call("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
  await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "no-preference" }] });
  assert.equal(await evaluate("performance.getEntriesByType('resource').some(item => item.name.includes('/assets/supporter'))"), false,
    "ресурсы страницы подгружаются только с логотипа");
  await evaluate("document.querySelector('.brand-mark').scrollIntoView({ block: 'nearest', behavior: 'instant' })");
  await evaluate("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))");
  const brandPoint = await waitFor(() => evaluate(`(() => {
    const mark = document.querySelector(".brand-mark");
    const flow = mark.querySelector(".brand-flow").getAnimations()
      .find(animation => animation.animationName === "loop-flow");
    const transform = mark.getScreenCTM();
    if (!transform || flow?.playState !== "running" || flow.pending) return null;
    const stroke = document.querySelector("#r2o-loop").getPointAtLength(0);
    const { x, y } = stroke.matrixTransform(transform);
    if (!mark.contains(document.elementFromPoint(x, y))) return null;
    window.panelBrandFlow = flow;
    return { x, y };
  })()`), "видимый логотип панели с работающей анимацией после смены размера экрана");
  const brandTime = await evaluate("panelBrandFlow.currentTime");
  await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...brandPoint });
  await waitFor(() => evaluate("document.querySelector('.brand-mark[data-mark-repel] rect[data-flow-lit]') !== null"),
    "световой импульс остаётся видимым во время рассыпания логотипа панели");
  const brandPulse = await evaluate(`Array.from(document.querySelectorAll(".brand-mark .brand-pixels rect"),
    pixel => Number(pixel.hasAttribute("data-flow-lit"))).join("")`);
  await waitFor(() => evaluate(`Array.from(document.querySelectorAll(".brand-mark .brand-pixels rect"),
    pixel => Number(pixel.hasAttribute("data-flow-lit"))).join("") !== "${brandPulse}"`),
    "импульс продолжает двигаться по частицам под неподвижным курсором");
  await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 500, y: 93 });
  await waitFor(() => evaluate("!document.querySelector('.brand-mark[data-mark-repel]')"), "логотип панели собирается обратно");
  assert.equal(await evaluate(`document.querySelector(".brand-mark .brand-flow").getAnimations().includes(panelBrandFlow)
    && panelBrandFlow.currentTime > ${brandTime}`), true, "фаза CSS-анимации сохраняется после сборки логотипа");

  await evaluate("document.querySelector('.brand').focus()");
  const beforeGallery = await evaluate("[location.hash, scrollY, document.querySelector('#update-target').value]");
  await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", text: "\r", windowsVirtualKeyCode: 13 });
  await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  await waitFor(() => evaluate("document.querySelector('#supporter-gallery')?.open"), "открытие страницы с логотипа");
  assert.equal(await evaluate("document.activeElement.id"), "supporter-title");
  assert.equal(await evaluate("document.querySelectorAll('.index a').length"), 5);
  const notes = await evaluate("[...document.querySelectorAll('.supporter-note')].map(node => node.textContent.trim())");
  assert.equal(notes.every(Boolean) && new Set(notes).size === notes.length, true, "у каждого участника свой текст");
  const canvases = "Array.from(document.querySelectorAll('.supporter-exhibit canvas'))";
  const painted = `${canvases}.every(canvas => canvas.width > 300 && canvas.getContext('2d').getImageData(canvas.width / 2, canvas.height / 2, 1, 1).data[3] > 0)`;
  await waitFor(() => evaluate(painted), "отрисовка отдельных сцен");
  await evaluate(`window.artBefore = ${canvases}.map(canvas => canvas.toDataURL())`);
  await waitFor(() => evaluate(`${canvases}.every((canvas, i) => canvas.toDataURL() !== artBefore[i])`), "анимация обеих сцен");
  const galleryCaptureDir = process.env.R2O_LOCAL_GALLERY_CAPTURE_DIR;
  async function galleryCapture(name) {
    if (!galleryCaptureDir) return;
    await delay(580);
    const screenshot = await call("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(galleryCaptureDir, `${name}.png`), Buffer.from(screenshot.data, "base64"));
  }
  await galleryCapture("gallery-desktop");
  await evaluate("document.querySelector('.supporter-exhibit').focus()");
  await call("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", text: "\r", windowsVirtualKeyCode: 13 });
  await call("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  await waitFor(() => evaluate("document.querySelector('#supporter-detail').open"), "увеличенная сцена первого участника");
  assert.equal(await evaluate("document.activeElement.id"), "supporter-detail-name");
  assert.equal(await evaluate("document.querySelector('#supporter-detail-name').textContent === document.querySelector('.supporter-name').textContent"), true);
  await evaluate(`window.artPaused = ${canvases}[0].toDataURL()`);
  await galleryCapture("gallery-orbital");
  await delay(180);
  assert.equal(await evaluate(`${canvases}[0].toDataURL() === artPaused`), true, "галерея приостанавливается за открытой сценой");
  await press("Escape", 27);
  await waitFor(() => evaluate("!document.querySelector('#supporter-detail').open"), "Esc закрывает сцену");
  assert.equal(await evaluate("document.activeElement === document.querySelector('.supporter-exhibit')"), true);
  await evaluate("document.querySelectorAll('.supporter-exhibit')[1].click()");
  await waitFor(() => evaluate("document.querySelector('#supporter-detail').open"), "увеличенная сцена второго участника");
  await galleryCapture("gallery-prism");
  await evaluate("history.back()");
  await waitFor(() => evaluate("!document.querySelector('#supporter-detail').open"), "браузер возвращает из сцены");
  await evaluate("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true }))");
  assert.equal(await evaluate("document.querySelector('#command').open"), false, "командная палитра не перекрывает галерею");
  await evaluate("document.querySelector('.supporter-footer').scrollIntoView({ block: 'end', behavior: 'instant' })");
  const finaleCanvas = "document.querySelector('.supporter-finale canvas')";
  await waitFor(() => evaluate(`${finaleCanvas}.width > 300`), "финальная сборка логотипа видна в галерее");

  await waitFor(() => evaluate(`import('/assets/supporter-art.js').then(({ artTime }) => artTime(${finaleCanvas}) >= 3.6)`),
    "логотип собирается из частиц");
  const markPoint = await evaluate(`(() => {
    window.finaleMark = ${finaleCanvas};
    const rect = finaleMark.getBoundingClientRect();
    return { x: rect.left + rect.width * .4, y: rect.top + rect.height * .5 };
  })()`);
  const scatteredPixels = `(() => {
    const { width, height } = finaleMark;
    const data = finaleMark.getContext('2d').getImageData(0, 0, width, height).data;
    const limit = 59 * Math.min(width / 570, height / 178);
    let count = 0;
    for (let y = 0; y < height; y += 2) {
      if (Math.abs(y - height / 2) < limit) continue;
      for (let x = 0; x < width; x += 2) {
        if (data[(y * width + x) * 4 + 3] > 100) count++;
      }
    }
    return count;
  })()`;
  const restPixels = await evaluate(scatteredPixels);
  await call("Input.dispatchMouseEvent", { type: "mouseMoved", ...markPoint });
  await waitFor(() => evaluate(`${scatteredPixels} > ${restPixels + 20}`), "частицы логотипа расходятся от курсора");
  await delay(450);
  await evaluate("window.finaleFrame = finaleMark.toDataURL()");
  await waitFor(() => evaluate("finaleMark.toDataURL() !== finaleFrame"), "световой импульс виден в рассыпанном знаке");
  await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: 24, y: 24 });
  await waitFor(() => evaluate(`${scatteredPixels} <= ${restPixels + 3}`), "те же частицы возвращаются на контур");
  assert.equal(await evaluate(`${finaleCanvas} === finaleMark && !finaleMark.hidden`), true,
    "собранный логотип остаётся частицами");
  await galleryCapture("gallery-finale");
  await evaluate("history.back()");
  await waitFor(() => evaluate("!document.querySelector('#supporter-gallery')?.open"), "браузер возвращает в прежний раздел");
  assert.deepEqual(await evaluate("[location.hash, scrollY, document.querySelector('#update-target').value]"), beforeGallery);
  assert.equal(await evaluate("document.activeElement.matches('.brand')"), true);
  await waitFor(() => evaluate("!document.querySelector('#supporter-gallery')"), "закрытая галерея освобождает сцены");

  await call("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  await call("Emulation.setDeviceMetricsOverride", { width: 375, height: 812, deviceScaleFactor: 1, mobile: true });
  await evaluate("document.querySelector('.mast-brand').click()");
  await waitFor(() => evaluate("document.querySelector('#supporter-gallery')?.open"), "мобильный логотип открывает галерею");
  await galleryCapture("gallery-mobile");
  const layoutFits = `(() => {
    const gallery = document.querySelector('#supporter-gallery');
    const back = gallery.querySelector('.supporter-back').getBoundingClientRect();
    return gallery.scrollWidth === gallery.clientWidth && back.height >= 44;
  })()`;
  assert.equal(await evaluate(layoutFits), true, "галерея и кнопка возврата помещаются на 375 пикселях");
  const mobileCanvas = `${canvases}[0]`;
  await waitFor(() => evaluate(`${mobileCanvas}.width > 300`), "первый объект виден в статическом режиме");
  await delay(80);
  await evaluate(`window.stillArt = ${mobileCanvas}.toDataURL()`);
  await delay(180);
  assert.equal(await evaluate(`${mobileCanvas}.toDataURL() === stillArt`), true, "режим уменьшенного движения оставляет статическую сцену");
  await call("Emulation.setDeviceMetricsOverride", { width: 812, height: 375, deviceScaleFactor: 1, mobile: true });
  assert.equal(await evaluate(layoutFits), true, "галерея помещается в альбомной ориентации");
  await call("Emulation.setDeviceMetricsOverride", { width: 375, height: 812, deviceScaleFactor: 1, mobile: true });
  await evaluate("document.querySelector('#supporter-gallery .supporter-back').click()");
  await waitFor(() => evaluate("!document.querySelector('#supporter-gallery')"), "мобильная кнопка возвращает в панель");
  assert.equal(await evaluate("document.activeElement.matches('.mast-brand')"), true, "фокус возвращается на мобильный логотип");
  // Check a separate opt-in and a full page reload with the key required even on loopback.
  await call("Emulation.setDeviceMetricsOverride", { width: 320, height: 640, deviceScaleFactor: 1, mobile: true });
  await evaluate("location.hash = '#diagnostics'");
  const anySwitch = "document.querySelector('#external-switch')";
  await waitFor(() => evaluate(`${anySwitch}?.offsetWidth && !${anySwitch}.disabled`), "доступ из любых сетей");
  assert.equal(await evaluate(`${anySwitch}.checked`), false);
  await evaluate(`${anySwitch}.click()`);
  const critical = "document.querySelector('#external-dialog')";
  assert.equal(await evaluate(`${critical}.open && !document.querySelector('#access-dialog').open`), true);
  assert.equal(await evaluate(`[${critical},document.querySelector('#system-access')].every(e => e.scrollWidth <= e.clientWidth)`), true);
  const typeWord = word => evaluate(`(() => {
    const field = document.querySelector('#external-word');
    field.value = ${JSON.stringify(word)};
    field.dispatchEvent(new Event('input'));
    return document.querySelector('#external-confirm').disabled;
  })()`);
  assert.equal(await evaluate("document.querySelector('#external-without-key').checked"), false);
  await evaluate("document.querySelector('#external-without-key').click()");
  assert.equal(await typeWord("ПОДТВЕРЖДАЮ"), true, "нужна отметка о рисках");
  await press("Escape", 27);
  await waitFor(() => evaluate(`!${critical}.open && !${anySwitch}.checked`), "отмена критического режима");
  await evaluate(`${anySwitch}.click(); document.querySelector('#external-risk').click()`);
  assert.equal(await evaluate("document.querySelector('#external-without-key').checked"), false, "выбор без ключа сброшен после отмены");
  assert.equal(await typeWord("подтверждаю"), true);
  assert.equal(await typeWord("ПОДТВЕРЖДАЮ"), false);
  await evaluate("document.querySelector('#external-confirm').click()");
  const anyKey = await waitFor(() => evaluate("document.querySelector('#access-key').value"), "ключ для внешнего доступа");
  assert.equal(anyKey.length, 48);
  assert.equal(fs.readFileSync(path.join(managerRoot, "state/panel-access.json"), "utf8").includes(anyKey), false);
  async function loginWithKey(secret) {
    await evaluate("document.querySelector('#access-close').click()");
    await waitFor(() => evaluate("document.querySelector('#keendns-login-form button:enabled')?.offsetWidth").catch(() => false), "вход по ключу");
    await evaluate(`document.querySelector('#keendns-login-password').value = ${JSON.stringify(secret)};
      document.querySelector('#keendns-login-form button').click()`);
    await waitFor(() => evaluate(`${anySwitch}?.checked && !${anySwitch}.disabled`).catch(() => false), "локальный вход с ключом");
    assert.equal(await evaluate("document.querySelector('#access-switch').disabled"), false);
  }
  await loginWithKey(anyKey);
  await evaluate("document.querySelector('#access-switch').click()");
  assert.equal(await evaluate("document.querySelector('#access-dialog').open && document.querySelector('#access-heading').textContent.includes('Заменить')"), true);
  await evaluate("document.querySelector('#access-cancel').click()");
  assert.equal(await evaluate(`${anySwitch}.checked`), true);
  const authButton = "document.querySelector('#external-auth')";
  assert.equal(await evaluate(`${authButton}.offsetWidth > 0 && ${authButton}.textContent.includes("Отключить")`), true);
  await evaluate(`${authButton}.click()`);
  assert.equal(await evaluate(`${critical}.open && document.querySelector('#external-confirm').disabled &&
    !document.querySelector('#external-without-key').offsetWidth && ${critical}.scrollWidth <= ${critical}.clientWidth`), true);
  await press("Escape", 27);
  await waitFor(() => evaluate(`!${critical}.open && ${anySwitch}.checked && document.activeElement === ${authButton}`), "отмена смены входа");
  async function changeExternalLogin() {
    await evaluate(`${authButton}.click(); document.querySelector('#external-risk').click()`);
    assert.equal(await evaluate("document.querySelector('#external-confirm').disabled"), true);
    assert.equal(await typeWord("ПОДТВЕРЖДАЮ"), false);
    await evaluate("document.querySelector('#external-confirm').click()");
  }
  await changeExternalLogin();
  await waitFor(() => evaluate(`${anySwitch}.checked && document.querySelector('#external-state').hasAttribute('data-keyless') &&
    !document.querySelector('dialog[open]')`), "ключ отключён без закрытия доступа");
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(managerRoot, "state/panel-access.json"), "utf8")), { any_network: true, without_key: true });
  await changeExternalLogin();
  const freshKey = await waitFor(() => evaluate("document.querySelector('#access-key').value"), "новый ключ для внешнего доступа");
  assert.equal(freshKey.length, 48);
  assert.notEqual(freshKey, anyKey);
  await loginWithKey(freshKey);
  await evaluate(`${anySwitch}.click()`);
  await waitFor(() => evaluate(`!${anySwitch}.checked && !${anySwitch}.disabled`), "отключение внешнего доступа");
  assert.equal(fs.readFileSync(path.join(managerRoot, "state/panel-access.json"), "utf8"), "null");
  // Keyless access is deliberate. Neither an extra dialog nor a reload is needed.
  for (const prefix of ["external", "access"]) {
    const id = suffix => `document.querySelector('#${prefix}-${suffix}')`;
    await evaluate(`${id("switch")}.click()`);
    assert.equal(await evaluate(`${id("without-key")}.checked`), false);
    await evaluate(`${id("without-key")}.click(); ${id("risk")}.click()`);
    if (prefix === "external") {
      assert.equal(await typeWord("ПОДТВЕРЖДАЮ"), false);
    } else {
      await evaluate(`${id("networks")}.value = "10.8.0.2"; ${id("networks")}.dispatchEvent(new Event("input"))`);
    }
    assert.equal(await evaluate(`${id("dialog")}.scrollWidth <= ${id("dialog")}.clientWidth && ${id("confirm")}.textContent.includes("без ключа")`), true);
    await evaluate(`${id("confirm")}.click()`);
    await waitFor(() => evaluate(`${id("switch")}.checked && ${id("state")}.hasAttribute("data-keyless") && !document.querySelector("dialog[open]")`), "включение без выдачи ключа");
    assert.equal(await evaluate("document.querySelector('#access-key').value"), "");
    const saved = JSON.parse(fs.readFileSync(path.join(managerRoot, "state/panel-access.json"), "utf8"));
    assert.deepEqual(saved, prefix === "external" ? { any_network: true, without_key: true } : { networks: "10.8.0.2", without_key: true });
    await evaluate(`${id("switch")}.click()`);
    await waitFor(() => evaluate(`!${id("switch")}.checked && !${id("switch")}.disabled`), "отключение режима без ключа");
  }
  // Router-local proxies may strip all forwarding headers. A bookmarked
  // system page must only poll the reduced status on either platform.
  for (const platform of ["keenetic", "openwrt"]) {
    const monitorPort = await freePort();
    const tgPid = path.join(work, "monitor.pid");
    const tgConfig = path.join(work, "monitor.config");
    const tgStatus = path.join(work, "monitor.status");
    const tgSocket = path.join(work, "monitor.sock");
    fs.writeFileSync(tgPid, String(process.pid));
    fs.writeFileSync(tgConfig, "TG_ENABLED=1\nTG_MODE=local\n");
    fs.writeFileSync(tgStatus, "local\n");
    const telegram = net.createServer(stream => {
      stream.once("data", request => {
        assert.equal(request.toString(), "monitor\n");
        stream.end('"connected"\n');
      });
    });
    telegram.listen(tgSocket);
    await once(telegram, "listening");
    const monitor = spawn(panelBinary, [
      "serve", "--listen", `localhost:${monitorPort}`, "--mode", "off",
      "--manager-root", managerRoot, "--config", tgConfig, "--live", livePath,
      "--telegram-pid", tgPid, "--telegram-status", tgStatus, "--telegram-stats", tgSocket,
      "--assets", path.join(work, "embedded-only"), "--state-dir", work
    ], { env: { ...process.env, R2O_PANEL_PLATFORM: platform } });
    try {
      await once(monitor.stdout, "data");
      await call("Emulation.setDeviceMetricsOverride", { width: 360, height: 800, deviceScaleFactor: 1, mobile: true });
      await call("Page.navigate", { url: `http://localhost:${monitorPort}/#diagnostics` });
      await waitFor(() => evaluate(`location.port === "${monitorPort}" && document.getElementById("notice")?.innerText.includes("Только просмотр")`), `обзор через прокси на ${platform}`);
      const summary = await evaluate(`fetch("/api/status").then(r => r.json()).then(data => data.snapshot)`);
      assert.equal(summary.telegram_status, "connected");
      assert.equal(summary.telegram_stats, undefined);
      assert.equal(await evaluate(`document.querySelector(".monitor-version").innerText.includes(${JSON.stringify(summary.version)}) &&
        document.querySelector("#notice .meta-chip").innerText === "Telegram · Подключён"`), true);
      fs.unlinkSync(tgPid);
      await waitFor(() => evaluate(`document.querySelector("#notice .meta-chip")?.innerText === "Telegram · Остановлен"`), "обновление Telegram без перезагрузки");
      assert.equal(await evaluate(`document.body.scrollWidth <= innerWidth && !document.querySelector(".rail").offsetWidth &&
        document.querySelector("#diagnostics").hidden && !!document.querySelector("#overview-cpu").offsetWidth &&
        !document.querySelector("#engine-actions button, #now a[href], #now .metric-card:is(button,a)")`), true);
      assert.deepEqual(await evaluate(`[...new Set(performance.getEntriesByType("resource")
        .map(r => new URL(r.name).pathname).filter(path => path.startsWith("/api/")))]`), ["/api/status"]);
      assert.equal(await evaluate(`fetch("/api/control/start", {method:"POST", headers:{"X-R2O-Origin":location.origin}}).then(r => r.status)`), 403);
    } finally {
      monitor.kill();
      await new Promise(resolve => telegram.close(resolve));
    }
  }
  assert.deepEqual(runtimeErrors, [], `ошибки JavaScript в браузере: ${runtimeErrors.join("; ")}`);
  console.log("Проверка Chrome-панели R2O: ПРОЙДЕНА");
}

main()
  .catch((error) => {
    console.error(error.stack || error);
    process.exitCode = 1;
  })
  .finally(async () => {
    clearInterval(liveHeartbeat);
    socket?.close();
    for (const child of [chrome, panel]) {
      if (!child?.pid || child.exitCode !== null || child.signalCode !== null) continue;
      const exited = once(child, "exit");
      child.kill("SIGTERM");
      await exited;
    }
    fs.rmSync(work, { recursive: true, force: true, maxRetries: 4 });
  });
