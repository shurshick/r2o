/* R2O — локальная панель. Состояние движка, управление службами и обновления.
   Данные из сети попадают в DOM исключительно через textContent. */
(function (global) {
  "use strict";

  function postHeaders(json) {
    var headers = json ? { "Content-Type": "application/json" } : {};
    if (global.location) headers["X-R2O-Origin"] = global.location.origin;
    return headers;
  }

  var POLL_MS = 2000;
  /* Результат живёт 15 секунд после завершения: этого хватает, чтобы
     прочитать сводку; наведение, фокус или раскрытые подробности
     продлевают жизнь карточки. */
  var SEARCH_RESULT_MS = 15000;
  /* «Обходить нечего» — это не провал поиска, а готовый ответ. Такую
     карточку не нужно держать перед глазами: 5 секунд достаточно,
     чтобы заметить итог; наведение/фокус/раскрытые детали продлевают. */
  var SEARCH_NO_BYPASS_MS = 5000;
  var IDLE_POLL_MS = 6000;
  var UPDATE_IDLE_POLL_MS = 60000;
  var STALE_MS = 9000;

  /* ─── Словарь ─── */

  var SHAPES = {
    0: "", 1: "TLS 1.3", 2: "TLS 1.2", 3: "QUIC", 4: "любая форма", 5: "голос",
    6: "TLS 1.3 + ECH", 7: "HTTP", 8: "TLS 1.3 без TCP-меток", 9: "TLS 1.2 без TCP-меток",
    10: "TLS 1.3 + ECH без TCP-меток", 11: "TLS 1.3 с TCP-метками", 12: "TLS 1.2 с TCP-метками",
    13: "TLS 1.3 + ECH с TCP-метками", 14: "DNS-проба", 15: "DNS/TCP"
  };
  var MODES = { apply: "применение", observe: "наблюдение", off: "выключен" };
  var ENGINE_TRANSITIONS = {
    start: "Движок запускается",
    restart: "Движок перезапускается",
    stop: "Движок останавливается"
  };

  var TRACK = [
    { label: "Очередь", phases: ["ожидает безопасного слота замера", "заводим поиск"] },
    { label: "Форма", phases: ["ждём форму приветствия"] },
    { label: "Распознаём", phases: ["распознаём поведение"] },
    { label: "Свойства", phases: ["спрашиваем коробку о свойствах"] },
    { label: "Планы", phases: ["выводим планы"] },
    { label: "Проверка", phases: ["проверяем готовое узнанной коробки", "проверяем выведенный план", "проверяем свои планы", "проверяем рецепт синтеза"] },
    { label: "Подтверждено", phases: ["подтверждено, смотрим живой трафик"] }
  ];
  var VOICE_TRACK = [
    { label: "Замер голоса", phases: ["измеряем живой голосовой поток"] },
    { label: "Приём стоит", phases: ["приём голоса стоит, ждём разговора"] },
    { label: "Ждём ответа", phases: ["приём применился к разговору, ждём ответа сервера"] }
  ];

  var TRACK_ICONS = [
    "M3 5h7M3 8h10M3 11h6",
    "M8 2.2 13.2 5v6L8 13.8 2.8 11V5Z",
    "M8 2.8a5.2 5.2 0 1 0 5.2 5.2M8 8l4-2.4",
    "M3 5h10M3 8h10M3 11h10M5.5 3.5v3M10 6.5v3M7 9.5v3",
    "M3 4h7v9H3zM6 2h7v9",
    "M2 8h8M13 8h1M10 5l3 3-3 3",
    "M3 8.5l3 3 7-7"
  ];
  var VOICE_ICONS = [
    "M2 8h2l1.5-4 2 8 2-6 1.5 2H14",
    "M2 8h2l1.5-3 2 6 2-4 1.5 1H14",
    "M2 8h2l1.5-4 2 8 2-6 1.5 2H14"
  ];

  function plural(n, one, few, many) {
    var m10 = n % 10, m100 = n % 100;
    if (m10 === 1 && m100 !== 11) return one;
    if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return few;
    return many;
  }
  function count(n, one, few, many) { return n + " " + plural(n, one, few, many); }

  function num(v) { return typeof v === "number" && isFinite(v) ? v : null; }
  function list(v) { return Array.isArray(v) ? v : []; }
  function str(v) { return v === undefined || v === null ? "" : String(v); }
  function bodyAttribute(doc, name) {
    var body = doc && doc.body;
    return body && typeof body.getAttribute === "function" ? body.getAttribute(name) : null;
  }

  function shapeLabel(shape, transport) {
    if (shape === 254) return "TLS 1.3 GREASE";
    var s = SHAPES[shape];
    if (s) return s;
    if (transport === 17) return "UDP";
    if (transport === 6) return "TCP";
    return "протокол не указан";
  }
  function familyLabel(f) { return f === 6 ? "IPv6" : f === 4 ? "IPv4" : "IP?"; }
  function targetLabel(t) {
    if (t === "@discord-voice") return "Голос Discord";
    return str(t) || "цель без имени";
  }

  function trackFor(phase) {
    var tracks = [TRACK, VOICE_TRACK];
    for (var t = 0; t < tracks.length; t++) {
      for (var i = 0; i < tracks[t].length; i++) {
        if (tracks[t][i].phases.indexOf(phase) >= 0) return { steps: tracks[t], at: i, voice: t === 1 };
      }
    }
    /* Фазы D2O и старых сборок могут отличаться формулировкой. Не оставляем
       карточку без дорожки: узнаём этап по ключевому слову. */
    var text = str(phase).toLowerCase();
    var rules = [
      /* Отрицание важнее слова «подтверждено»: «установка плана не
         подтверждена» — это провал проверки, а не пройденный этап. */
      [/не подтвержд|не подтвердил|не удалось|недоступ|таймаут|истёк срок|обрыв|закрыт/, 5],
      [/подтвержд/, 6],
      [/провер/, 5],
      [/свойств/, 3],
      [/распозна|классифиц/, 2],
      [/план|вывед/, 4],
      [/форм|приветств/, 1],
      [/очеред|слот|завод|старт/, 0]
    ];
    for (var r = 0; r < rules.length; r++) {
      if (rules[r][0].test(text)) return { steps: TRACK, at: rules[r][1], voice: false };
    }
    return null;
  }

  function parseTime(iso) {
    var t = Date.parse(iso);
    return isFinite(t) && t > 86400000 ? t : null;
  }

  function duration(ms) {
    var s = Math.max(0, Math.floor(ms / 1000));
    if (s < 60) return s + " с";
    var m = Math.floor(s / 60);
    if (m < 60) return m + " мин " + (s % 60 < 10 ? "0" : "") + (s % 60) + " с";
    var h = Math.floor(m / 60);
    if (h < 48) return h + " ч " + (m % 60) + " мин";
    return Math.floor(h / 24) + " дн " + (h % 24) + " ч";
  }
  function telegramMilliseconds(ms) {
    return Number.isFinite(Number(ms)) ? Math.max(0, Math.round(Number(ms))) + " мс" : "—";
  }
  function telegramBytes(bytes) {
    var value = Math.max(0, Number(bytes) || 0), units = ["Б", "КБ", "МБ", "ГБ"];
    var unit = 0;
    while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
    return (unit ? new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 1 }).format(value) : String(value)) + " " + units[unit];
  }
  function clock(ms) {
    var s = Math.max(0, Math.floor(ms / 1000));
    var m = Math.floor(s / 60), h = Math.floor(m / 60);
    var pad = function (x) { return (x < 10 ? "0" : "") + x; };
    return (h ? h + ":" + pad(m % 60) : m) + ":" + pad(s % 60);
  }
  function ago(ms) {
    if (ms < 45000) return "только что";
    return duration(ms).replace(/ \d+ с$/, "").replace(/ 0 (мин|ч)$/, "") + " назад";
  }
  function localTime(t) {
    try {
      return new Date(t).toLocaleString("ru-RU", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
    } catch (e) { return new Date(t).toISOString(); }
  }

  /* Краткая выжимка плана — только директивы, без полезной нагрузки. */
  function planGist(text) {
    var skip = { "r2o-plan": 1, id: 1, proto: 1, payload: 1, wire: 1, input: 1 };
    return str(text).split("\n").map(function (line) { return line.trim(); }).filter(function (line) {
      return line && !skip[line.split(/\s+/)[0]];
    }).map(function (line) {
      var parts = line.split(/\s+/);
      return parts.length > 3 ? parts.slice(0, 3).join(" ") + "…" : line;
    }).join(" · ");
  }

  /* Короткая подпись для свёрнутой строки: подробности — в раскрывашке. */
  function planShort(text) {
    return str(text).split(/\r?\n/).map(function (line) {
      var parts = line.trim().split(/\s+/), op = parts[0], a = parts[1], b = parts[2];
      switch (op) {
        case "segment": return "сегмент " + a;
        case "payload-pad64": case "payload-pad": return "блок №" + a + " · " + b + " Б";
        case "seqovl": return "перекрытие №" + (a || "?").replace("payload=", "");
        case "split": return a === "sni_middle" ? "разрез SNI" : "разрез " + (a || "");
        case "fake": return "ложный №" + (a || "?").replace("payload=", "");
        case "poison": return "порча " + (b || "");
        case "order": return "порядок " + (a || "");
        case "settle": return "пауза " + planMicros(a);
        case "pace": case "delay": return "шаг " + planMicros(a);
        default: return "";
      }
    }).filter(Boolean);
  }

  function planMicros(value) {
    var n = Number(value);
    if (!isFinite(n)) return str(value) + " мкс";
    return n >= 1000 ? (n / 1000).toLocaleString("ru-RU", { maximumFractionDigits: 3 }) + " мс" : n + " мкс";
  }

  function describePlan(text) {
    var anchors = { sni_middle: "середины имени сервера (SNI)", sni_start: "начала имени сервера",
      sni_end: "конца имени сервера", hello_middle: "середины приветствия", record_end: "конца записи", payload_start: "начала данных" };
    var place = { "place=before": "перед разрезом", "place=between": "между сегментами", "place=after": "после разреза" };
    return str(text).split(/\r?\n/).map(function (line) {
      var parts = line.trim().split(/\s+/), op = parts[0], a = parts[1], b = parts[2];
      switch (op) {
        case "": case "r2o-plan": case "d2k-plan": case "id": case "proto": case "wire": case "input": case "payload": return "";
        case "segment": return "Задаёт размер TCP-сегмента " + a + " байт: TLS-запись делится на части, которые фильтр трафика должен собрать заново, а не прочитать одной сигнатурой.";
        case "settle": return "Пауза " + planMicros(a) + " перед продолжением: даёт стеку и фильтру трафика по-разному обработать уже отправленные сегменты.";
        case "pace": case "delay": return (op === "pace" ? "Пауза между отправками" : "Задержка отправки") + " " + planMicros(a) + ": разносит сегменты по времени, чтобы фильтр трафика не склеил их в один поток.";
        case "split":
          if (a === "sni_middle" && Number(b) === 0) return "Делит TLS-приветствие в середине имени сервера (SNI): сигнатура фильтра трафика не помещается в один TCP-сегмент.";
          return "Делит данные относительно " + (anchors[a] || a) + " со смещением " + b + " байт, чтобы сигнатура фильтра трафика пересекала границу сегментов.";
        case "payload-pad64": case "payload-pad":
          var fill = parts[3];
          var padded = "Добавляет блок №" + a + " длиной " + b + " байт";
          if (fill !== undefined) padded += " с заполнителем " + fill;
          if (parts[4]) padded += ", " + (op === "payload-pad64" ? "base64" : "hex") + "-префикс";
          return padded + ": меняет длину и границы TLS-записи, чтобы обойти фильтр трафика по размеру или смещению.";
        case "seqovl":
          return "Перекрывает TCP-последовательность полезной нагрузкой №" + (parts[1] || "?").replace("payload=", "") + ": фильтр трафика и сервер могут собрать разные данные — классический desync.";
        case "fake":
          var fake = "Добавляет ложный сегмент из блока №" + (parts[1] || "?").replace("payload=", "");
          if (parts[3]) fake += ", повторов " + parts[3].replace("repeats=", "");
          if (parts[5] && place[parts[5]]) fake += ", " + place[parts[5]];
          return fake + ": фильтр трафика может принять его за начало потока, а сервер отбросить.";
        case "poison":
          var flags = parts.slice(2).filter(function (value) { return value.indexOf("=") < 0; });
          var known = { badsum: "неверная контрольная сумма", tcpts: "сдвиг TCP timestamp", ipidzero: "нулевой IP ID", md5: "подмена MD5", tsup: "timestamp вверх" };
          var names = flags.map(function (value) { return known[value] || value; });
          return "Портит служебные поля ложного пакета №" + a + (names.length ? ": " + names.join(", ") : "") + ", чтобы фильтр трафика отбросил его иначе, чем сервер.";
        case "payload-slice": return "Берёт фрагмент блока №" + b + ": смещение " + parts[3] + ", длина " + parts[4] + " — для несимметричной пересборки.";
        case "oob": return "Добавляет внеполосные данные TCP: часть стека может их проигнорировать, а фильтр трафика — учесть.";
        case "ipfrag": return "Разбивает IP-пакет на фрагменты: фильтр трафика должен собрать их заново, иначе сигнатура не совпадёт.";
        case "quicsplit": return "Делит начальные данные QUIC между пакетами, чтобы сигнатура не читалась целиком.";
        case "quicdeny": return "Блокирует попытку соединения по QUIC, чтобы клиент перешёл на TCP.";
        case "udplen": return "Меняет длину UDP-пакета, чтобы сбить разбор длины у фильтра трафика.";
        case "guard": if (a === "rst_alien") return "Включает защиту от посторонних пакетов сброса TCP: отбрасывает RST, не принадлежащие потоку."; break;
        case "scope": return "Ограничивает план точным адресом и именем из строки scope.";
        case "order":
          if (a === "forward" || a === "reverse") return "Отправляет сегменты в " + (a === "forward" ? "прямом" : "обратном") + " порядке: сервер собирает поток, а фильтр трафика видит другой порядок.";
          if (a) return "Отправляет сегменты в порядке " + a + ".";
          break;
      }
      return "Дополнительная директива «" + op + "». Параметры указаны в исходном плане.";
    }).filter(Boolean);
  }

  function planExplanation(doc, text) {
    var lines = describePlan(text);
    if (!lines.length) return null;
    var panel = el(doc, "div", "plan-explanation");
    var steps = el(doc, "ul");
    lines.forEach(function (line) { steps.appendChild(el(doc, "li", "", line)); });
    add(panel, el(doc, "strong", "", "Как работает план"));
    add(panel, el(doc, "p", "plan-note", "Фильтр трафика — промежуточная система, которая анализирует соединения и может их блокировать."));
    add(panel, steps);
    return panel;
  }

  function normName(n) { return str(n).toLowerCase().replace(/\.$/, ""); }

  /* Привязка, уже покрытая применяемым семейством, не дублируется как отдельный результат.
     Исключения семейства остаются видимыми. */
  function coveredBy(binding, groups) {
    if (binding.kind && binding.kind !== "name") return null;
    var name = normName(binding.target);
    for (var i = 0; i < groups.length; i++) {
      var g = groups[i];
      var suffix = normName(g.suffix);
      if (!g.active || (binding.transport || 6) !== g.transport || (binding.family || 4) !== g.family ||
          (binding.shape || 0) !== g.shape ||
          (binding.probe_path || "/") !== (g.probe_path || "/") ||
          (binding.ech_origin || "") !== (g.ech_origin || "")) continue;
      if (name !== suffix && name.slice(-suffix.length - 1) !== "." + suffix) continue;
      var excepted = list(g.exceptions).some(function (ex) {
        return normName(ex && typeof ex === "object" ? ex.name : ex) === name;
      });
      if (!excepted) return g;
    }
    return null;
  }

  /* ─── Модель: что можно честно утверждать по снимку ─── */

  var DISCOVERY_QUEUED = "ожидает безопасного слота замера";

  function model(status, received, now) {
    var snap = (status && status.snapshot) || {};
    var k = (status && status.knowledge) || {};
    var linked = !!k.linked;
    var engine = !!snap.engine_running;
    var searches = linked ? list(k.searches) : [];
    var active = searches.filter(function (s) { return !s.completed_at && s.phase !== "подтверждено, смотрим живой трафик"; });
    var m = {
      snap: snap, k: k, linked: linked, engine: engine,
      fresh: snap.live_fresh !== false,
      searches: searches, hunting: snap.monitor_only ? num(k.active_searches) : active.length,
      running: searches.filter(function (s) { return s.phase !== DISCOVERY_QUEUED; }),
      queued: searches.filter(function (s) { return s.phase === DISCOVERY_QUEUED; }),
      groups: list(k.groups), boxes: list(k.boxes),
      mode: str(snap.mode) || "observe"
    };

    if (!engine) {
      m.tone = "bad"; m.lamp = "bad";
      m.headline = ["Подбор ", "приостановлен"];
      m.state = "Движок остановлен";
      m.lede = m.snap.mode === "off"
        ? "В конфигурации задан режим MODE=off. Трафик не читается и обходы не применяются."
        : "Трафик не читается, подбор не идёт, сохранённые обходы не применяются. Каталог ниже — последнее сохранённое состояние.";
      if (snap.monitor_only) m.lede = "Движок остановлен. Обходы не применяются.";
    } else if (!linked) {
      m.tone = "bad"; m.lamp = "warn";
      m.headline = ["Данные о поисках ", "недоступны"];
      m.state = "Нет связи с датапатом";
      m.lede = (k.link_note ? "Причина: " + k.link_note + ". " : "") +
        "Идут ли поиски и применяются ли обходы, отсюда не видно. Это не «ноль поисков», а отсутствие измерения.";
    } else if (m.hunting > 0) {
      m.tone = "live"; m.lamp = "ok";
      m.headline = ["Идёт ", "подбор"];
      m.state = "Движок работает";
      m.lede = "Измеряем сетевые сбои и проверяем стратегии.";
    } else {
      m.tone = "ok"; m.lamp = "ok";
      m.headline = ["Наблюдаем ", "за трафиком"];
      m.state = "Движок работает";
      m.lede = "При устойчивом сетевом сбое запустится проверка.";
    }
    if (engine && !m.fresh) {
      m.lamp = "warn";
      m.state = "Снимок движка устарел";
    }
    /* uptime_seconds — время работы процесса панели, а не движка. */
    m.panelUptime = num(snap.uptime_seconds);
    m.stateDetail = "режим: " + (MODES[m.mode] || m.mode);
    return m;
  }

  /* ─── Движение ───
     GSAP — локальный /assets/gsap.js. Без него (или при «уменьшить движение»)
     панель полностью работает: состояния выставляются сразу, без переходов. */

  var Motion = (function () {
    var g = global && global.gsap;
    var doc = global && global.document;
    var mq = global && global.matchMedia ? global.matchMedia("(prefers-reduced-motion: reduce)") : null;
    if (g) {
      var plugins = [global.Flip, global.DrawSVGPlugin, global.MorphSVGPlugin, global.CustomEase, global.CustomWiggle]
        .filter(Boolean);
      if (plugins.length) g.registerPlugin.apply(g, plugins);
      if (global.CustomEase) global.CustomEase.create("r2o", ".16,1,.3,1");
      g.defaults({ ease: global.CustomEase ? "r2o" : "power3.out", duration: 0.35 });
      if (global.CustomWiggle) global.CustomWiggle.create("r2oShake", { wiggles: 5, type: "easeOut" });
      if (doc && doc.documentElement) doc.documentElement.classList.add("has-gsap");
    }
    function on() { return !!g && !(mq && mq.matches); }
    /* Перестроения раскладки (Flip) при смене размера окна завершаются сразу:
       иначе зафиксированные на время анимации размеры вылезают за новый край. */
    var live = new Set();
    function track(anim) {
      if (!anim) return anim;
      live.add(anim);
      ["onComplete", "onInterrupt"].forEach(function (event) {
        var previous = anim.eventCallback(event);
        anim.eventCallback(event, function () {
          live.delete(anim);
          if (previous) previous.apply(this, arguments);
        }, anim.vars[event + "Params"]);
      });
      return anim;
    }
    function finishLive() {
      Array.from(live).forEach(function (anim) { anim.progress(1); });
    }
    if (g && global.addEventListener) global.addEventListener("resize", finishLive);
    if (mq && mq.addEventListener) mq.addEventListener("change", finishLive);
    if (doc) {
      var syncVisibility = function () {
        doc.documentElement.toggleAttribute("data-motion-paused", doc.hidden);
      };
      doc.addEventListener("visibilitychange", syncVisibility);
      syncVisibility();
    }
    return { g: g, on: on, Flip: global && global.Flip, track: track };
  })();

  /* ─── DOM ─── */

  var SVG = "http://www.w3.org/2000/svg";
  var ICONS = {
    play: "M8 5.5v13l10.5-6.5z",
    stop: "M7 7h10v10H7z",
    restart: "M20 11.5a8 8 0 1 1-2.3-5.6M20 4.5v5h-5",
    reapply: "M4 7h11M4 12h16M4 17h9M17 15l3 2-3 2",
    edit: "M15 5l4 4M4 20l5-1L21 7l-4-4L5 15z",
    erase: "M5 7h14M9 7V5h6v2M7 7l1 12h8l1-12M10.5 10.5v6M13.5 10.5v6",
    check: "M5 12.5l4.5 4.5L19 7.5",
    cross: "M6.5 6.5l11 11M17.5 6.5l-11 11",
    dash: "M6 12h12",
    plus: "M12 5v14M5 12h14",
    send: "M21 3 3 10.5l7 2.5 2.5 7zM10 13l5-5",
    chevron: "m7 10 5 5 5-5",
    boxes: "m12 3 8 4.5v9L12 21l-8-4.5v-9L12 3ZM4.4 7.7l7.6 4.4 7.6-4.4M12 12v9"
  };

  function el(doc, tag, cls, text) {
    var n = doc.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function add(parent) {
    for (var i = 1; i < arguments.length; i++) {
      var c = arguments[i];
      if (c === null || c === undefined || c === false) continue;
      parent.appendChild(typeof c === "string" ? parent.ownerDocument.createTextNode(c) : c);
    }
    return parent;
  }
  function icon(doc, name) {
    var s = doc.createElementNS(SVG, "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("aria-hidden", "true");
    var p = doc.createElementNS(SVG, "path");
    p.setAttribute("d", ICONS[name]);
    s.appendChild(p);
    return s;
  }
  function tag(doc, text, tone) {
    var t = el(doc, "span", "tag", text);
    if (tone) t.setAttribute("data-tone", tone);
    return t;
  }

  /* Раздел перерисовывается, только если изменились его данные: так не теряются
     раскрытые подробности, фокус и выделение текста. */
  function section(node, key, build) {
    if (node.__r2oKey === key) return false;
    var open = {};
    var nodes = node.querySelectorAll("details[data-key]");
    for (var i = 0; i < nodes.length; i++) {
      if (nodes[i].__foldMotion) nodes[i].__foldMotion.progress(1);
      if (nodes[i].open) open[nodes[i].getAttribute("data-key")] = true;
    }
    var fresh = build();
    if (Motion.g) {
      /* Анимации уходящих узлов не должны доживать после перерисовки. */
      var gone = node.querySelectorAll("[style]");
      if (gone.length) Motion.g.killTweensOf(gone);
      var tls = node.querySelectorAll(".box-card, .family-card");
      for (var ti = 0; ti < tls.length; ti++) if (tls[ti].__tl) tls[ti].__tl.kill();
    }
    /* Пересборка не должна проигрывать переходы раскрытия заново: открытые
       карточки на миг схлопывались в 0fr и разворачивались обратно. Пока
       секция собирается, переходы выключены; снимаем запрет после кадра. */
    node.setAttribute("data-rerender", "");
    node.replaceChildren.apply(node, fresh);
    var again = node.querySelectorAll("details[data-key]");
    for (var j = 0; j < again.length; j++) {
      if (!open[again[j].getAttribute("data-key")]) continue;
      /* Программное раскрытие не должно запускать анимацию появления
         содержимого: это выглядело как быстрое сворачивание и разворот. */
      again[j].__restoring = true;
      again[j].open = true;
    }
    var view = (node.ownerDocument && node.ownerDocument.defaultView) || global;
    if (view.requestAnimationFrame) {
      view.requestAnimationFrame(function () {
        view.requestAnimationFrame(function () { node.removeAttribute("data-rerender"); });
      });
    } else {
      node.removeAttribute("data-rerender");
    }
    node.__r2oKey = key;
    return true;
  }

  function App(doc, win) {
    this.doc = doc;
    this.win = win;
    this.status = null;
    this.catalogRevision = null;
    this.lastPoll = 0;
    this.lastUpdatePoll = null;
    this.received = 0;
    this.lastOk = 0;
    this.failed = false;
    this.pending = null;
    this.engineCommand = null;
    this.armed = null;
    this.filter = "";
    this.flash = null;
    this.workerDialog = null;
    this.workerDomains = null;
    this.screen = "now";
    this.screenTitle = "Обзор";
    this.screenKicker = "Пульт";
    this.commandItems = [];
    this.commandIndex = 0;
    this.commandOpened = false;
    this.$ = function (id) { return doc.getElementById(id); };
  }


  class WarpPackage {
    constructor(app) {
      this.app = app;
      this.doc = app.doc;
      this.win = app.win;
      this.state = null;
      this.view = null;
      this.localAction = "";
      this.deepLink = this.win.location.hash === "#warp";
      this.$("warp-install").onclick = () => this.action("install");
      this.$("warp-rollback").onclick = () => this.confirm("rollback",
        "Вернуться к предыдущей версии?", "Будет восстановлен предыдущий подписанный пакет WARP.", "Откатить");
      this.$("warp-remove").onclick = () => this.confirm("remove",
        "Полностью удалить WARP?", "На роутере будут удалены пакет, приватные ключи, маршруты и результаты проверок.", "Удалить");
      this.doc.addEventListener("visibilitychange", () => {
        if (this.doc.hidden) this.clearTimer();
        else if (this.visible() || this.state?.busy || this.state?.game_busy || this.localAction) this.refresh();
      });
      this.refresh();
    }

    $(id) { return this.doc.getElementById(id); }
    installed() { return this.state?.installed === true && !!this.view; }
    visible() { return this.app.screen === "warp" || this.app.screen === "diagnostics"; }

    screenChanged() {
      if (this.visible()) {
        this.render();
        this.refresh();
      } else if (!this.state?.busy && !this.state?.game_busy && !this.localAction) this.clearTimer();
    }

    clearTimer() { this.win.clearTimeout(this.timer); }

    schedule() {
      this.clearTimer();
      const state = this.state;
      const active = (state?.operation || state?.starting) && this.visible();
      if (!this.doc.hidden && (state?.busy || state?.game_busy || this.localAction || active)) {
        this.timer = this.win.setTimeout(() => this.refresh(), this.app.screen === "warp" ? 1200 : 2100);
      }
    }

    unmount() {
      if (!this.style) return;
      this.style.remove();
      this.view?.dispose();
      this.style = this.view = this.release = null;
      this.$("warp-nav").remove();
      const screen = this.$("warp");
      screen.replaceChildren();
      screen.setAttribute("data-unavailable", "");
      this.app.screenLinks = Array.from(this.doc.querySelectorAll(".index a[data-nav]"));
    }

    async mount(release) {
      const prefix = "/assets/warp/" + encodeURIComponent(release) + "/";
      const stylesheet = this.doc.createElement("link");
      stylesheet.rel = "stylesheet";
      stylesheet.href = prefix + "warp.css";
      const styled = new Promise((resolve, reject) => {
        stylesheet.onload = resolve;
        stylesheet.onerror = reject;
      });
      this.doc.head.append(stylesheet);
      try {
        const [view, html] = await Promise.all([
          import(prefix + "warp.js"),
          this.win.fetch(prefix + "warp.html").then(reply => {
            if (!reply.ok) throw new Error();
            return reply.text();
          }),
          styled
        ]);
        this.unmount();
        const screen = this.$("warp");
        // Разметка поступает из активного подписанного пакета WARP.
        screen.innerHTML = html;
        const template = this.$("warp-nav-template");
        template.after(template.content.cloneNode(true));
        this.app.screenLinks = Array.from(this.doc.querySelectorAll(".index a[data-nav]"));
        screen.removeAttribute("data-unavailable");
        this.style = stylesheet;
        this.release = release;
        this.view = new view.WarpPanel(this.app, this);
      } catch {
        stylesheet.remove();
        this.unmount();
        throw new Error("Не удалось загрузить вкладку. Попробуйте обновить пакет WARP.");
      }
    }

    async refresh() {
      if (this.pending) {
        this.refreshAfter = true;
        return;
      }
      this.pending = true;
      this.clearTimer();
      const detailed = this.visible() || this.deepLink;
      try {
        const reply = await this.win.fetch("/api/warp" + (detailed ? "" : "?summary"), { cache: "no-store" });
        if (!reply.ok) throw new Error("Не удалось прочитать состояние WARP.");
        const state = await reply.json();
        this.state = !detailed && this.state?.installed && state.installed ? { ...this.state, ...state } : state;
        this.readError = "";
        if (!state.installed) this.unmount();
        else if (this.release !== state.release) await this.mount(state.release);
        if (this.deepLink && this.win.location.hash === "#warp" && this.installed()) this.app.navigate("warp");
        this.deepLink = false;
      } catch (error) {
        this.readError = error.message || "Не удалось прочитать состояние WARP.";
      } finally {
        if (!this.installed() && this.app.screen === "warp") this.app.navigate("diagnostics");
        this.render();
        this.pending = false;
        if (this.refreshAfter) {
          this.refreshAfter = false;
          this.refresh();
        } else this.schedule();
      }
    }

    confirm(action, title, text, yes) {
      this.app.ask({ title, text, yes }, () => this.action(action));
    }

    async action(action, command = action, body) {
      if (this.localAction) return false;
      this.localAction = action;
      this.error = null;
      this.render();
      try {
        const options = { method: "POST", cache: "no-store", headers: postHeaders(!!body) };
        if (body) {
          options.body = JSON.stringify(body);
        }
        const reply = await this.win.fetch("/api/warp/" + command, options);
        const outcome = await reply.json();
        if (!reply.ok || !outcome.ok) throw new Error(outcome.message || "Операция WARP завершилась ошибкой.");
        if (action === "configure-games" || action === "refresh-games") {
          this.state.game_last = null;
          this.state.game_busy = action;
        } else {
          this.state.last = null;
          if (action === "connect") this.state.starting = true;
          else this.state.busy = action;
        }
        return true;
      } catch (error) {
        this.error = { action, message: error.message };
        return false;
      } finally {
        this.localAction = "";
        this.render();
        this.refresh();
      }
    }

    render() {
      const state = this.state;
      if (!state) {
        if (this.readError) this.$("warp-package-state").textContent = this.readError;
        return;
      }
      const actions = {
        install: ["Пакет WARP готов.", "Не удалось установить пакет WARP. Проверьте доступность выпуска и место на роутере."],
        rollback: ["Предыдущая версия восстановлена.", "Не удалось восстановить предыдущую версию WARP."],
        remove: ["Пакет и локальные данные WARP удалены.", "Не удалось полностью удалить WARP."]
      };
      const busy = state.busy || this.localAction;
      const blocked = !state.controls || !!(busy || state.game_busy || state.operation || state.starting);
      const last = !busy && state.last;
      const error = actions[this.error?.action] && this.error.message;
      const result = actions[last?.action]?.[last.ok ? 0 : 1];
      this.$("warp-package-state").textContent = error || this.readError
        || (actions[busy] ? "Выполняется операция с пакетом…" : result)
        || (state.installed ? "Установлен отдельным пакетом." : state.manageable
          ? "Установите подписанный пакет для работы с WARP." : "Менеджер пакетов недоступен.");
      const version = state.version || state.release;
      this.$("warp-package-version").hidden = !state.installed || !version;
      this.$("warp-package-version").textContent = version || "";
      this.$("warp-open").hidden = !this.installed();
      this.$("warp-install").hidden = !state.manageable;
      this.$("warp-install").disabled = blocked;
      this.$("warp-install").textContent = state.installed ? "Обновить" : "Установить";
      this.$("warp-rollback").hidden = !state.manageable || !state.installed || !state.rollback;
      this.$("warp-rollback").disabled = blocked;
      this.$("warp-remove").hidden = !state.manageable || !state.installed;
      this.$("warp-remove").disabled = blocked;
      this.view?.render();
    }
  }

  App.prototype.trackMastHeight = function () {
    var doc = this.doc, win = this.win;
    var mast = doc.querySelector && doc.querySelector(".mast");
    var root = doc.documentElement;
    if (!mast || !root || !root.style || !root.style.setProperty) return;
    var update = function () {
      root.style.setProperty("--mast-offset", Math.ceil(mast.getBoundingClientRect().height) + "px");
    };
    update();
    if (win.ResizeObserver) {
      this.mastObserver = new win.ResizeObserver(update);
      this.mastObserver.observe(mast);
    } else { win.addEventListener("resize", update); }
  };

  /* Поворот экрана восстанавливает раскладку без копий ссылок и переключателя темы. */
  App.prototype.initLayout = function () {
    var self = this, win = this.win, mobile = win.matchMedia("(max-width: 760px)");
    var memory = this.$("overview-memory"), cpu = this.$("overview-cpu"), theme = this.$("theme-toggle");
    var more = this.$("nav-more"), tools = this.$("nav-tools"), restore = this.$("nav-restore");
    var prefs = {};
    function saved(key, fallback) {
      if (!(key in prefs)) {
        try { prefs[key] = win.localStorage.getItem("r2o.ui." + key); } catch (_) {}
      }
      return prefs[key] == null ? fallback : prefs[key] === "1";
    }
    function save(key, value) {
      prefs[key] = value ? "1" : "0";
      try { win.localStorage.setItem("r2o.ui." + key, prefs[key]); } catch (_) {}
    }
    function fold(value) {
      more.closest("nav").hidden = value;
      restore.hidden = !value;
    }
    function layout() {
      var compact = !self.monitorOnly && mobile.matches && !!tools.showPopover;
      more.hidden = !compact;
      tools.toggleAttribute("popover", compact);
      self.$(compact ? "nav-options" : "mast").appendChild(theme);
      var search = self.$("command-open");
      if (compact) tools.insertBefore(search, self.$("nav-options"));
      else self.$("rail-version").before(search);
      fold(compact && saved("menuFolded", false));
      memory.open = mobile.matches ? saved("memoryMobile", false) : saved("memory", true);
      cpu.open = saved(mobile.matches ? "cpuMobile" : "cpu", true);
    }
    layout();
    mobile.addEventListener("change", layout);
    [memory, cpu].forEach(function (card) {
      var summary = card.querySelector("summary"), tween = null, opening;
      function update() {
        var key = (card === memory ? "memory" : "cpu") + (mobile.matches ? "Mobile" : "");
        if (card.open !== saved(key, card === cpu || !mobile.matches)) save(key, card.open);
        if (!self.m) return;
        if (card === memory) self.renderOverviewMemory(self.m);
        else if (card.open) self.renderCpuHistory(self.currentCpu);
      }
      card.addEventListener("toggle", update);
      summary.addEventListener("click", function (event) {
        if (!Motion.on() || event.defaultPrevented) return;
        event.preventDefault();
        var start = card.getBoundingClientRect().height;
        opening = tween ? !opening : !card.open;
        if (tween) tween.kill();
        card.style.removeProperty("height");
        card.removeAttribute("data-folding");
        card.open = opening;
        if (opening && card === memory && self.m) self.renderOverviewMemory(self.m);
        var end = card.getBoundingClientRect().height;
        card.open = true;
        card.setAttribute("data-folding", "");
        // Соседние строки движутся вместе с границей карточки. Размеры читаем только при нажатии.
        tween = Motion.track(Motion.g.fromTo(card, { height: start }, {
          height: end, duration: .32, ease: "power2.inOut",
          onComplete: function () {
            card.open = opening;
            card.removeAttribute("data-folding");
            card.style.removeProperty("height");
            tween = null;
          }
        }));
      });
    });
    this.$("nav-fold").addEventListener("click", function () {
      tools.hidePopover();
      fold(true);
      save("menuFolded", true);
      restore.focus();
    });
    restore.addEventListener("click", function () {
      fold(false);
      save("menuFolded", false);
      more.focus();
    });
  };

  /* Экраны вместо длинной ленты: один активный раздел, глубокие ссылки
     сохраняются в hash, а рабочие данные продолжают обновляться во всех. */
  App.prototype.initRouter = function () {
    var self = this, doc = this.doc, win = this.win;
    this.screens = [].slice.call(doc.querySelectorAll("#app > section[data-screen]"));
    this.screenLinks = [].slice.call(doc.querySelectorAll(".index a[data-nav]"));
    var valid = {};
    this.screens.forEach(function (screen) { valid[screen.id] = screen; });
    this.validScreens = valid;
    doc.addEventListener("click", function (event) {
      var summary = event.target.closest(".family-card > summary, .box-card > summary, .meta-details > summary, .panel-disclosure > summary");
      if (!summary || !Motion.on() || event.defaultPrevented || event.target.closest("a,button,input")) return;
      event.preventDefault();
      var card = summary.parentElement;
      var start = card.getBoundingClientRect().height;
      var opening = card.__foldMotion ? !card.__opening : !card.open;
      if (card.__foldMotion) card.__foldMotion.kill();
      card.__opening = opening;
      card.style.removeProperty("height");
      card.setAttribute("data-open-motion", opening ? "opening" : "closing");
      card.open = true;
      var end = opening ? card.getBoundingClientRect().height : summary.offsetHeight + card.offsetHeight - card.clientHeight;
      card.__foldMotion = Motion.track(Motion.g.fromTo(card, { height: start, overflow: "hidden" }, {
        height: end, duration: .34, ease: "power3.out",
        onComplete: function () {
          card.open = opening;
          card.removeAttribute("data-open-motion");
          card.style.removeProperty("height");
          card.style.removeProperty("overflow");
          card.__foldMotion = null;
        }
      }));
    });
    var fromHash = function () {
      var id = (win.location.hash || "").replace(/^#/, "");
      if (id === "families") id = "boxes";
      return valid[id] ? id : "now";
    };
    doc.addEventListener("click", function (event) {
      var link = event.target.closest ? event.target.closest("a[href^='#']") : null;
      if (!link) return;
      var id = (link.getAttribute("href") || "").replace(/^#/, "");
      if (id === "app") {
        event.preventDefault();
        self.$("app").focus({ preventScroll: true });
        win.scrollTo(0, 0);
        return;
      }
      if (id === "families") id = "boxes";
      if (!valid[id]) return;
      event.preventDefault();
      if (id === "warp" && self.warp && !self.warp.installed()) {
        win.history.pushState(null, "", "#warp");
        self.warp.deepLink = true;
        self.warp.refresh();
        return;
      }
      self.showScreen(id);
      if (link.hasAttribute("data-experience")) self.selectCatalog("experience");
      else if (link.classList.contains("catalog-link")) self.selectCatalog("all", true);
      if (link.hasAttribute("data-memory-process")) {
        self.$("diagnostics-title").focus({ preventScroll: true });
        doc.dispatchEvent(new CustomEvent("r2o:memory-process", { detail: link.dataset.memoryProcess }));
      }
    });
    win.addEventListener("hashchange", function () { self.showScreen(fromHash(), { fromHash: true }); });
    this.showScreen(fromHash(), { instant: true, fromHash: true });
  };

  App.prototype.showScreen = function (id, options) {
    options = options || {};
    var doc = this.doc, win = this.win;
    if (!this.validScreens || !this.validScreens[id] || this.validScreens[id].hasAttribute("data-unavailable")) id = "now";
    var screen = this.validScreens[id];
    var previous = this.screen;
    var changed = previous !== id || options.instant;
    var tools = this.$("nav-tools");
    if (tools.hasAttribute("popover")) tools.hidePopover();
    var oldLink = doc.querySelector(".index a[aria-current='page']");
    var origin = oldLink && oldLink.getBoundingClientRect();
    var navX = oldLink ? parseFloat(oldLink.style.getPropertyValue("--motion-x")) || 0 : 0;
    var navY = oldLink ? parseFloat(oldLink.style.getPropertyValue("--motion-y")) || 0 : 0;
    if (this.navMotion) this.navMotion.progress(1);
    if (this.screenMotion) this.screenMotion.progress(1);
    this.screenMotion = null;
    this.screen = id;
    this.screenTitle = screen.getAttribute("data-title") || "Обзор";
    this.screenKicker = screen.getAttribute("data-kicker") || "Пульт";
    this.screens.forEach(function (item) { item.hidden = item !== screen; });
    this.screenLinks.forEach(function (link) {
      var current = link.getAttribute("data-nav") === id;
      if (current) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    });
    var kicker = this.$("screen-kicker"), title = this.$("screen-title");
    if (kicker) kicker.textContent = this.screenKicker;
    if (title) {
      var short = screen.dataset.shortTitle;
      if (short) title.replaceChildren(short, el(doc, "span", "", this.screenTitle.slice(short.length)));
      else title.textContent = this.screenTitle;
    }
    this.updateTitle();
    if (options.fromHash !== true && win.location.hash !== "#" + id && win.history && win.history.pushState) {
      win.history.pushState(null, "", "#" + id);
    }
    if (!changed) return;
    if (id === "boxes" && this.m && this.loadExclusions && this.exclusionText == null) this.loadExclusions();
    if (id === "diagnostics" && screen.refreshSystem) screen.refreshSystem();
    if (this.warp) this.warp.screenChanged();
    if (win.scrollTo) win.scrollTo(0, 0);
    if (options.fromHash === true) {
      var resetScroll = function () { if (win.scrollTo) win.scrollTo(0, 0); };
      if (win.requestAnimationFrame) win.requestAnimationFrame(resetScroll);
      else win.setTimeout(resetScroll, 0);
    }
    if (id === "telegram") {
      var body = this.$("telegram-body");
      if (body && body.__tgUi && body.__tgUi.scene && body.__tgUi.scene.__flow) {
        body.__tgUi.scene.__flow.attach();
      }
      if (this.m) this.renderTelegram(this.m, true);
    }
    if (global.R2oPanelMotion && previous !== id) global.R2oPanelMotion.enter(screen);
    if (Motion.on() && !options.instant) {
      var g = Motion.g;
      var link = doc.querySelector(".index a[aria-current='page']");
      if (link && origin && origin.width && link.offsetWidth && oldLink !== link) {
        var dest = link.getBoundingClientRect();
        link.setAttribute("data-nav-motion", "");
        this.navMotion = Motion.track(g.fromTo(link, {
          "--motion-x": (origin.left + navX - dest.left) + "px",
          "--motion-y": (origin.top + navY - dest.top) + "px"
        }, { "--motion-x": "0px", "--motion-y": "0px", duration: .19, ease: "power3.out",
          onComplete: function () {
            link.removeAttribute("data-nav-motion");
            link.style.removeProperty("--motion-x");
            link.style.removeProperty("--motion-y");
          }
        }));
      }
      this.animateScreen(screen);
    }
  };

  App.prototype.animateScreen = function (screen) {
    if (this.screenMotion) this.screenMotion.progress(1);
    this.screenMotion = null;
    if (this.doc.hidden || !Motion.on()) return;
    var g = Motion.g;
    var selector = screen.id === "now" ? ".status-panel, .resource-grid > *, .workload-card, .overview-side > *"
      : ".screen-head, .status-panel, .overview-metric, .metric-card, .card, .family-card, .recipe-panel, .box-card, .diag-card, .tg-proxy, .release-hero, .diag-history";
    var parts = Array.from(screen.querySelectorAll(selector));
    g.killTweensOf(screen);
    g.killTweensOf(parts);
    var timeline = g.timeline({ defaults: { ease: "power3.out", clearProps: "transform,opacity,visibility" } })
      .fromTo(screen, { opacity: .65, y: 4 }, { opacity: 1, y: 0, duration: .2 }, 0);
    if (parts.length) timeline.fromTo(parts, { y: 5 }, { y: 0, duration: .30, stagger: { amount: .06 } }, 0);
    this.screenMotion = Motion.track(timeline);
  };

  App.prototype.updateTitle = function () {
    var live = this.m && this.m.hunting ? "● " : "";
    this.doc.title = live + "R2O — " + (this.screenTitle || "Обзор");
  };

  App.prototype.navigate = function (id) {
    if (id === "families") id = "boxes";
    if (!this.validScreens || !this.validScreens[id]) return;
    if (this.doc.location.hash === "#" + id) this.showScreen(id, { instant: false });
    else this.doc.location.hash = "#" + id;
  };

  /* Командная палитра: единая точка входа в разделы и найденные сущности. */
  App.prototype.initCommand = function () {
    var self = this, doc = this.doc;
    var dialog = this.$("command"), input = this.$("command-input"), list = this.$("command-list");
    if (!dialog || !input || !list) return;
    this.commandDialog = dialog;
    this.commandInput = input;
    this.commandList = list;
    var opener = this.$("command-open");
    if (opener) opener.addEventListener("click", function () { self.openCommand(); });
    this.$("command-close").addEventListener("click", function () { dialog.close(); });
    input.addEventListener("input", function () {
      self.commandIndex = 0;
      self.renderCommand(input.value);
    });
    input.addEventListener("keydown", function (event) {
      if (event.isComposing) return;
      if (event.key === "ArrowDown") { event.preventDefault(); self.moveCommand(1); }
      else if (event.key === "ArrowUp") { event.preventDefault(); self.moveCommand(-1); }
      else if (event.key === "Enter") { event.preventDefault(); self.chooseCommand(); }
    });
    list.addEventListener("click", function (event) {
      var button = event.target.closest ? event.target.closest(".command-item") : null;
      if (!button) return;
      self.commandIndex = Number(button.getAttribute("data-index")) || 0;
      self.chooseCommand();
    });
    dialog.addEventListener("click", function (event) { if (event.target === dialog) dialog.close(); });
    dialog.addEventListener("close", function () { self.commandOpened = false; });
  };

  App.prototype.openCommand = function () {
    var dialog = this.commandDialog, input = this.commandInput;
    if (!dialog || !input) return;
    var tools = this.$("nav-tools");
    if (tools.hasAttribute("popover")) tools.hidePopover();
    this.commandOpened = true;
    this.commandIndex = 0;
    input.value = "";
    this.renderCommand("");
    if (typeof dialog.showModal === "function") {
      if (!dialog.open) dialog.showModal();
    } else if (!dialog.hasAttribute("open")) dialog.setAttribute("open", "");
    input.focus();
  };

  App.prototype.commandCatalog = function () {
    var self = this, m = this.m;
    var out = [];
    var maps = [
      { id: "now", title: "Обзор", meta: "Состояние движка и живые поиски", icon: "i-overview" },
      { id: "boxes", title: "Обходы", meta: "Семейства, коробки, планы и привязки", icon: "i-boxes" },
      { id: "telegram", title: "Telegram-прокси", meta: "Служба, маршруты DC1–DC5 и Workers", icon: "i-telegram" },
      { id: "warp", title: "WARP", meta: "Узлы Cloudflare и выборочная маршрутизация", icon: "i-warp" },
      { id: "updates", title: "Обновления", meta: "Выпуски, автообновление и заметки", icon: "i-updates" },
      { id: "diagnostics", title: "Система", meta: "Движок, политики, доступ и диагностика", icon: "i-diagnostics" }
    ];
    maps.forEach(function (item) {
      if (item.id === "warp" && !self.warp?.installed()) return;
      out.push({ kind: "route", route: item.id, title: item.title, meta: item.meta, icon: item.icon });
    });
    out.push({ kind: "experience", title: "Опыт Discovery", meta: "Планы, история и привязки", icon: "i-diagnostics" });
    var theme = this.$("theme-toggle");
    if (theme) {
      var light = theme.getAttribute("aria-pressed") === "true";
      out.push({ kind: "theme", title: light ? "Включить тёмную тему" : "Включить светлую тему",
        meta: "Оформление · Тема панели", icon: light ? "i-moon" : "i-sun" });
    }
    if (!m) return out;
    var families = {};
    m.groups.forEach(function (group) {
      var suffix = str(group.suffix) || "без суффикса";
      if (!families[suffix]) families[suffix] = [];
      families[suffix].push(group);
    });
    Object.keys(families).forEach(function (suffix) {
      var variants = families[suffix];
      var evidenceCount = variants.reduce(function (sum, group) {
        return sum + (num(group.evidence_count) || list(group.evidence).length);
      }, 0);
      var meta = "Семейство доменов · " + count(evidenceCount, "домен", "домена", "доменов");
      if (variants.length > 1) meta += " · " + count(variants.length, "вариант", "варианта", "вариантов");
      out.push({
        kind: "family", route: "boxes", filter: suffix,
        title: "*." + suffix,
        meta: meta,
        icon: "i-families"
      });
    });
    m.boxes.forEach(function (box, index) {
      var sigs = list(box.signals);
      var first = sigs.length ? (str(sigs[0].human) || str(sigs[0].kind)) : "приметы не записаны";
      out.push({
        kind: "box", route: "boxes", boxId: str(box.id),
        title: "Коробка " + (index + 1) + " · " + str(box.id),
        meta: first + " · " + count(list(box.bindings).length, "цель", "цели", "целей"),
        icon: "i-boxes"
      });
    });
    return out;
  };

  App.prototype.renderCommand = function (query) {
    var doc = this.doc, list = this.commandList, empty = this.$("command-empty");
    if (!list) return;
    var needle = normName(query || "");
    var items = this.commandCatalog().filter(function (item) {
      if (!needle) return true;
      return normName(item.title + " " + item.meta).indexOf(needle) >= 0 ||
        normName(item.filter || "").indexOf(needle) >= 0;
    }).slice(0, 14);
    this.commandItems = items;
    if (this.commandIndex >= items.length) this.commandIndex = Math.max(0, items.length - 1);
    list.replaceChildren();
    if (empty) empty.hidden = items.length > 0;
    list.hidden = !items.length;
    this.commandInput.setAttribute("aria-expanded", String(!list.hidden));
    items.forEach(function (item, index) {
      var button = el(doc, "li", "command-item");
      button.id = "command-option-" + index;
      button.setAttribute("role", "option");
      button.setAttribute("data-index", String(index));
      button.setAttribute("aria-selected", String(index === this.commandIndex));
      var svg = doc.createElementNS(SVG, "svg");
      svg.setAttribute("viewBox", "0 0 24 24");
      svg.setAttribute("aria-hidden", "true");
      var use = doc.createElementNS(SVG, "use");
      use.setAttribute("href", "#" + item.icon);
      svg.appendChild(use);
      var copy = el(doc, "span", "command-item-copy");
      add(copy, el(doc, "strong", "", item.title), el(doc, "small", "", item.meta));
      var key = el(doc, "kbd", "", item.kind === "route" ? "→" : "↵");
      add(button, svg, copy, key);
      list.appendChild(button);
    }, this);
    this.markCommand();
  };

  App.prototype.markCommand = function () {
    if (!this.commandList) return;
    var buttons = this.commandList.children;
    var active = buttons[this.commandIndex];
    if (active) this.commandInput.setAttribute("aria-activedescendant", active.id);
    else this.commandInput.removeAttribute("aria-activedescendant");
    for (var i = 0; i < buttons.length; i++) {
      var selected = i === this.commandIndex;
      buttons[i].setAttribute("aria-selected", String(selected));
      if (selected && buttons[i].scrollIntoView) buttons[i].scrollIntoView({ block: "nearest" });
    }
  };

  App.prototype.moveCommand = function (step) {
    if (!this.commandItems.length) return;
    this.commandIndex = (this.commandIndex + step + this.commandItems.length) % this.commandItems.length;
    this.markCommand();
  };

  App.prototype.chooseCommand = function () {
    var item = this.commandItems[this.commandIndex];
    if (!item) return;
    if (this.commandDialog) this.commandDialog.close();
    if (item.kind === "experience") { this.showScreen("boxes"); this.selectCatalog("experience"); return; }
    if (item.kind === "theme") { this.$("theme-toggle").click(); return; }
    if (item.kind === "route") { this.navigate(item.route); return; }
    if (item.kind === "family") {
      var self = this;
      this.selectCatalog("families", true);
      this.filter = normName(item.filter);
      var input = this.$("filter");
      if (input) input.value = item.filter;
      var clear = this.$("filter-clear");
      if (clear) clear.hidden = false;
      this.renderCatalog(true);
      this.navigate("boxes");
      this.win.setTimeout(function () { self.focusFamily(item.filter); }, 80);
      return;
    }
    if (item.kind === "box") {
      this.navigate("boxes");
      this.showBox(item.boxId);
    }
  };

  App.prototype.focusFamily = function (suffix) {
    var self = this, doc = this.doc;
    var locate = function () {
      var cards = doc.querySelectorAll("#families-body .family-card");
      for (var i = 0; i < cards.length; i++) {
        var name = cards[i].querySelector(".family-name");
        if (name && normName(name.textContent.replace("*.", "")) === normName(suffix)) {
          cards[i].open = true;
          cards[i].scrollIntoView({ block: "center", behavior: Motion.on() ? "smooth" : "auto" });
          return true;
        }
      }
      return false;
    };
    if (!locate()) {
      this.filter = "";
      var input = this.$("filter");
      if (input) input.value = "";
      this.renderCatalog(true);
      this.win.setTimeout(locate, 60);
    }
  };

  App.prototype.start = function () {
    var self = this, doc = this.doc, win = this.win;
    this.trackMastHeight();
    this.$("app").tabIndex = -1;
    var input = this.$("filter");
    var clear = this.$("filter-clear");
    input.addEventListener("input", function () {
      self.filter = input.value.trim().toLowerCase();
      if (clear) clear.hidden = !self.filter;
      var flip = Motion.on() && Motion.Flip;
      var state = flip ? Motion.Flip.getState(".family-card, .box-card") : null;
      self.renderCatalog(true);
      self.renderRecipes(self.m);
      if (state) {
        /* Оставшиеся карточки съезжаются; найденные проявляются на месте. */
        Motion.track(Motion.Flip.from(state, {
          targets: doc.querySelectorAll(".family-card, .box-card"),
          duration: 0.28, ease: "power3.inOut", absolute: false, nested: true, scale: true, simple: true,
          onEnter: function (els) { return Motion.g.fromTo(els, { autoAlpha: 0, y: 8 }, { autoAlpha: 1, y: 0, duration: 0.34, clearProps: "transform,opacity,visibility" }); }
        }));
      }
    });
    if (clear) clear.addEventListener("click", function () {
      input.value = "";
      self.filter = "";
      clear.hidden = true;
      self.renderCatalog(true);
      self.renderRecipes(self.m);
      input.focus();
    });
    var experience = this.$("discovery-recipes");
    if (experience) {
      experience.addEventListener("toggle", function () { self.renderRecipes(self.m); });
    }
    this.$("context-bar").addEventListener("click", function (event) {
      var link = event.target.closest("[data-catalog-jump]");
      if (!link) return;
      event.preventDefault();
      self.selectCatalog(link.dataset.catalogJump);
    });
    this.initExclusions();
    this.initExperienceTabs();
    doc.addEventListener("visibilitychange", function () {
      if (doc.hidden) {
        if (Motion.g) Motion.g.killTweensOf(self.$("update-state"));
        var state = self.$("update-state");
        if (state && state.style) { state.style.opacity = ""; state.style.transform = ""; }
      } else { self.poll(); if (self.status) self.pollUpdates(); }
    });
    doc.addEventListener("keydown", function (e) {
      if (!self.status || self.monitorOnly || e.isComposing || e.defaultPrevented || doc.querySelector("dialog[open]")) return;
      if (e.key === "Escape" && self.armed) { self.armed = null; self.renderActions(); }
      if ((e.ctrlKey || e.metaKey) && (e.key === "k" || e.key === "K")) {
        e.preventDefault();
        self.openCommand();
        return;
      }
      if (e.key === "/" && !e.ctrlKey && !e.altKey && !e.metaKey && doc.activeElement && doc.activeElement.tagName !== "INPUT" && doc.activeElement.tagName !== "TEXTAREA") {
        e.preventDefault();
        if (self.screen !== "boxes") self.showScreen("boxes", { instant: true });
        input.focus();
      }
    });
    // Resolve the role before following a deep link or polling private APIs.
    this.initView = function () {
      self.doc.body.toggleAttribute("data-monitor", self.monitorOnly);
      self.initLayout();
      if (self.monitorOnly) {
        var summary = doc.querySelector(".memory-summary-link");
        summary.removeAttribute("href");
        summary.removeAttribute("title");
        return;
      }
      self.initRouter();
      if (self.$("warp-install")) self.warp = new WarpPackage(self);
      self.initCommand();
      self.initUpdates();
      self.checkUpdates(false);
    };
    this.drawMark();
    this.poll();
    win.setInterval(function () { if (!doc.hidden) self.poll(true); }, POLL_MS);
    win.setInterval(function () { if (!doc.hidden && self.status) self.pollUpdates(true); }, POLL_MS);
    win.setInterval(function () { self.tick(); }, 1000);
  };

  App.prototype.poll = function (scheduled) {
    var self = this;
    if (this.inflight) return;
    var meta = this.m && this.m.snap.meta_protection;
    var metaBusy = meta && meta.enabled && (meta.checking || meta.list_refresh_requested ||
      (meta.running && meta.list_sync && meta.list_sync.active_source));
    var idle = this.m && !this.m.hunting &&
      (!this.m.snap.engine_running || this.m.linked) &&
      this.m.snap.control_state !== "running" && !this.pending && !this.failed && !metaBusy;
    if (scheduled && idle && Date.now() - this.lastPoll < IDLE_POLL_MS) return;
    this.lastPoll = Date.now();
    this.inflight = true;
    var ctrl = typeof AbortController === "function" ? new AbortController() : null;
    var timer = this.win.setTimeout(function () { if (ctrl) ctrl.abort(); }, 5000);
    var url = "/api/status" + (this.catalogRevision ? "?catalog_revision=" + encodeURIComponent(this.catalogRevision) : "");
    var denied = 0;
    this.win.fetch(url, { cache: "no-store", signal: ctrl ? ctrl.signal : undefined })
      .then(function (r) {
        if (r.status === 401 || r.status === 403) denied = r.status;
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(function (data) {
        if (data.catalog_unchanged === true) {
          if (!self.status || !self.status.knowledge || !data.knowledge ||
              !data.catalog_revision || data.catalog_revision !== self.status.catalog_revision) {
            throw new Error("catalog cache mismatch");
          }
          data.knowledge.boxes = self.status.knowledge.boxes;
          data.knowledge.groups = self.status.knowledge.groups;
        }
        self.catalogRevision = typeof data.catalog_revision === "string" ? data.catalog_revision : null;
        var monitor = !!(data.snapshot && data.snapshot.monitor_only);
        if (self.status && monitor !== self.monitorOnly) return self.win.location.reload();
        self.monitorOnly = monitor;
        if (!self.status && self.initView) self.initView();
        self.status = data;
        self.received = Date.now();
        self.lastOk = self.received;
        self.accessDenied = 0;
        self.failed = false;
        self.render();
      })
      .catch(function () {
        self.catalogRevision = null;
        self.accessDenied = denied;
        self.failed = true;
        self.renderEngineStatus(self.m);
        if (self.m) self.renderNow(self.m);
        else {
          self.$("now-title").textContent = "Состояние неизвестно";
          self.$("now-lede").textContent = "Ждём ответа панели…";
        }
        self.renderRecipes(self.m);
        self.renderDnsProtection(self.m);
        self.renderMetaProtection(self.m);
        self.renderLists(self.m);
        self.renderOverviewMemory(self.m);
        var staleBefore = bodyAttribute(self.doc, "data-stale");
        self.renderNotice();
        var staleAfter = bodyAttribute(self.doc, "data-stale");
        if (self.m && staleBefore !== staleAfter) self.renderTelegram(self.m);
      })
      .then(function () { self.win.clearTimeout(timer); self.inflight = false; });
  };

  /* Автообновление: состояние — update.json (GET /api/update), действия —
     команды router service. Установка перезапускает и панель. */
  App.prototype.initUpdates = function () {
    var self = this;
    if (!this.$("updates-body") || this.updatesInitialized) return;
    this.updatesInitialized = true;
    this.$("update-check").addEventListener("click", function () { return self.checkUpdates(true); });
    this.$("update-install").addEventListener("click", function () {
      if (self.$("update-install").disabled) return;
      self.ask({ title: "Установить обновление R2O?", text: "Роутер загрузит и проверит выпуск. Службы R2O кратковременно перезапустятся.", yes: "Установить" }, function () { self.updateCommand("install"); });
    });
    this.$("update-target").addEventListener("change", function () { self.renderUpdates(self.updateStatus); });
    this.$("update-source").addEventListener("change", function () { self.renderUpdates(self.updateStatus); });
    this.$("update-selected").addEventListener("click", function () {
      var target = self.$("update-target").value, source = self.$("update-source").value;
      self.ask({ title: "Установить выбранный выпуск?", text: target + ". Службы R2O перезапустятся.", yes: "Установить" },
        function () { self.updateCommand("install", "select/" + encodeURIComponent(target) + "/" + encodeURIComponent(source)); });
    });
    this.$("update-rollback").addEventListener("click", function () {
      self.ask({ title: "Вернуться к предыдущей версии?", text: "Службы R2O перезапустятся.", yes: "Откатить" },
        function () { self.updateCommand("install", "rollback"); });
    });
    this.$("update-cancel").addEventListener("click", function () {
      return self.updateRequest("/api/control/update-cancel", true).then(function (reply) {
        self.updateMessage(reply.ok ? "Запрошена отмена" : "Отмена недоступна");
      }).catch(function () { self.updateMessage("Нет связи с панелью"); });
    });
    this.$("update-auto").addEventListener("change", function () {
      return self.updateCommand(self.$("update-auto").checked ? "auto-on" : "auto-off");
    });
  };

  App.prototype.updateRequest = function (path, post) {
    var win = this.win, ctrl = typeof AbortController === "function" ? new AbortController() : null;
    var timer = win.setTimeout(function () { if (ctrl) ctrl.abort(); }, 5000);
    return win.fetch(path, {
      headers: post ? postHeaders(false) : undefined,
      method: post ? "POST" : "GET", cache: "no-store", credentials: "same-origin",
      signal: ctrl ? ctrl.signal : undefined
    }).then(function (r) {
      return r.json().then(function (data) { return { ok: r.ok, code: r.status, data: data || {} }; },
        function () { return { ok: false, code: r.status, data: {} }; });
    }).finally(function () { win.clearTimeout(timer); });
  };

  /* Без нажатия — только прочитать состояние: проверка по сети идёт ночью. */
  App.prototype.checkUpdates = function (force) {
    return force ? this.updateCommand("check") : this.pollUpdates();
  };

  var UPDATE_ACTIONS = {
    check: "Проверяем обновления…",
    install: "Идёт установка обновления",
    "auto-on": "Включаем автообновление…", "auto-off": "Выключаем автообновление…"
  };

  App.prototype.updateCommand = function (action, route) {
    var self = this;
    if (!this.$("updates-body") || this.updatePending) return Promise.resolve();
    this.updatePending = { action: action, at: Date.now() };
    this.updateMessage("");
    this.renderUpdates(this.updateStatus);
    return this.updateRequest("/api/control/update-" + (route || action), true).then(function (reply) {
      if (!reply.ok) {
        self.updatePending = null;
        self.updateMessage(reply.code === 409 ? "Служба выполняет другую команду. Повторите через минуту." :
          reply.code === 403 ? "Управление разрешено только с этой панели." : "Команда не выполнена.");
      }
    }).catch(function () {
      /* Ответ на установку теряется законно: панель перезапускается. */
      if (action !== "install") { self.updatePending = null; self.updateMessage("Нет связи с панелью. Повторите позже."); }
    }).finally(function () {
      self.renderUpdates(self.updateStatus);
      return self.pollUpdates();
    });
  };

  App.prototype.updateMessage = function (text) {
    var node = this.$("update-action");
    if (node) { node.textContent = text; node.hidden = !text; }
  };

  App.prototype.pollUpdates = function (scheduled) {
    var self = this;
    var body = this.$("updates-body");
    if (this.monitorOnly || this.doc.hidden || this.updateInflight || !body) return Promise.resolve();
    var controlState = this.m && this.m.snap.control_state;
    var showingInstall = body.dataset && body.dataset.install === "install";
    var idle = !this.updatePending && !this.updateFailed &&
      !showingInstall && !(this.updateStatus && (this.updateStatus.busy || updateApplying(this.updateStatus, controlState)));
    if (scheduled && idle && this.lastUpdatePoll !== null && Date.now() - this.lastUpdatePoll < UPDATE_IDLE_POLL_MS) return Promise.resolve();
    this.lastUpdatePoll = Date.now();
    this.updateInflight = true;
    return this.updateRequest("/api/update").then(function (reply) {
      if (!reply.ok) throw new Error("HTTP " + reply.code);
      var s = reply.data, pending = self.updatePending;
      self.updateFailed = false;
      self.updateStatus = s;
      var catalogKey = String(s.checked_utc || "initial");
      if (s.latest && num(s.latest.sequence) > 0 && catalogKey !== self.updateCatalogKey) {
        self.updateRequest("/api/update/catalog").then(function (reply) {
          if (!reply.ok) return;
          self.updateCatalogKey = catalogKey;
          self.updateCatalog = Array.isArray(reply.data.releases) ? reply.data.releases : [];
          self.renderUpdates(self.updateStatus);
        }).catch(function () {});
      }
      /* Команда завершена, когда служба снова свободна и состояние новее нажатия
         (установка — когда записан её итог). Тумблер завершается сразу. */
      if (pending && !s.busy && !updateApplying(s, controlState)) {
        var since = Math.floor(pending.at / 1000) - 5;
        var done = pending.action === "install" ? num(s.last_utc) >= since :
          pending.action === "check" ? num(s.checked_utc) >= since : true;
        var timeout = pending.action === "install" ? 30 * 60000 : 5 * 60000;
        if (done || Date.now() - pending.at > timeout) self.updatePending = null;
      }
      self.renderUpdates(s);
    }).catch(function () {
      self.updateFailed = true;
      self.renderUpdates(self.updateStatus);
    }).finally(function () { self.updateInflight = false; });
  };

  function activationTimedOut(s, controlState) {
    return !s.busy && s.install_stage === 2 && s.last_ok === true && controlState === "timeout";
  }

  function updateApplying(s, controlState) {
    return ["installing", "staging", "activating", "health"].indexOf(s.busy) !== -1 ||
      ((s.install_stage === 2 || s.install_stage === 3) && s.last_ok === true &&
        !activationTimedOut(s, controlState) && Math.abs(Date.now() / 1000 - num(s.last_utc)) < 900);
  }

  App.prototype.renderUpdates = function (status) {
    if (!this.$("updates-body")) return;
    if (status) this.updateStatus = status;
    var self = this, s = status || {}, pending = this.updatePending;
    var absent = !!s.absent, latest = s.latest || null, current = str(s.current);
    var controlState = this.m && this.m.snap.control_state;
    var interrupted = activationTimedOut(s, controlState);
    var busy = str(s.busy), action = updateApplying(s, controlState) ? "install" : busy === "checking" ? "check" : pending && pending.action;
    var newer = latest && latest.release_id && latest.release_id !== current;
    var failedInstall = interrupted || (s.last_ok === false && num(s.last_utc) > 0 &&
      (Number.isInteger(s.install_stage) || str(s.last_release)) && num(s.last_utc) >= num(s.checked_utc) - 5);
    var tone = "", reason = "", text;
    if (absent) { text = "Автообновление не подключено"; reason = "Эта установка обновляется командой установки."; }
    else if (action === "install" || action === "check") {
      text = UPDATE_ACTIONS[action];
      if (this.updateFailed) reason = "Связь с панелью прервалась. Ждём нового ответа роутера.";
    }
    else if (this.updateFailed && !s.current && !s.never && !latest) { text = "Нет связи с панелью"; tone = "warn"; }
    else if (s.never) text = "Обновления ещё не проверялись";
    else if (failedInstall) {
      text = "Не удалось установить обновление";
      tone = "warn";
      reason = interrupted ? "Пакет подготовлен. Активация не завершилась вовремя. Повторите установку." : str(s.last_message);
    }
    else if (s.check_ok === false) { text = "Не удалось проверить обновления"; tone = "warn"; reason = str(s.check_error); }
    else if (newer) text = "Доступна версия " + (str(latest.version) || latest.release_id);
    else text = "Установлена последняя версия";
    function write(id, value) { var node = self.$(id); if (node.textContent !== value) node.textContent = value; return node; }
    var body = this.$("updates-body");
    if (body.setAttribute) body.setAttribute("data-mode", absent ? "absent" : "ready");
    write("update-current", absent ? "без автообновления" : current || "не определена");
    var state = this.$("update-state"), changed = state.textContent !== text;
    write("update-state", text);
    if (state.parentElement) state.parentElement.setAttribute("data-tone", tone);
    var lamp = this.$("update-lamp");
    if (lamp) lamp.setAttribute("data-tone", tone || (action || newer ? "live" : !absent && s.check_ok === true ? "ok" : "idle"));
    if (changed && !this.doc.hidden && Motion.on()) {
      if (global.R2oPanelMotion) global.R2oPanelMotion.reveal(state);
    }
    write("update-reason", reason).hidden = !reason;
    write("update-checked", num(s.checked_utc) > 0 ? "проверено " + localTime(num(s.checked_utc) * 1000) : "проверки ещё не было");
    this.$("update-release").hidden = !newer;
    var empty = this.$("update-empty");
    if (empty) {
      empty.hidden = !!newer || action === "install" || !!(this.updateCatalog && this.updateCatalog.length);
      empty.textContent = absent ? "Автообновление не подключено. Эта установка обновляется командой установки."
        : tone || action === "check" ? "Список выпусков пока недоступен."
        : s.never ? "Проверьте обновления, чтобы увидеть описание нового выпуска."
          : "Новых выпусков нет. Установленная версия актуальна.";
    }
    write("update-version", newer ? "Что изменилось в " + (str(latest.version) || latest.release_id) : "");
    var install = this.$("update-install");
    install.hidden = !newer;
    install.disabled = !!action || absent;
    write("update-install", failedInstall ? "Повторить установку" : "Установить сейчас");
    this.$("update-check").disabled = !!action || absent;
    this.$("update-check").setAttribute("data-variant", "ghost");
    write("update-warning", action === "install" ? "Закрытие вкладки не отменяет установку. Службы кратковременно перезапустятся." :
      "Настройки и каталог сохранятся. Службы R2O кратковременно перезапустятся.").hidden = !newer && action !== "install";
    var stages = ["Загрузка и проверка выпуска", "Проверка пакета", "Активация версии", "Запуск и проверка служб"];
    var progress = this.$("update-progress");
    var rail = this.$("install-steps");
    if (!rail) {
      rail = el(this.doc, "ol", "install-steps");
      rail.id = "install-steps";
      rail.setAttribute("aria-label", "Этапы установки");
      ["Загрузка", "Пакет", "Активация", "Запуск"].forEach(function (label) {
        rail.appendChild(el(self.doc, "li", "", label));
      });
      progress.before(rail);
      this.$("update-progress-text").setAttribute("role", "status");
    }
    var stage = s.install_stage;
    if (action === "install" && pending && num(s.last_utc) < Math.floor(pending.at / 1000) - 5 &&
        busy !== "installing" && busy !== "staging") stage = 0;
    if (action === "install" && !Number.isInteger(stage)) stage = 0;
    var showStage = Number.isInteger(stage) && stage >= 0 && stage <= stages.length;
    progress.hidden = !showStage;
    rail.hidden = !showStage;
    Array.from(rail.children).forEach(function (item, index) {
      item.dataset.phase = index < stage ? "done" : index === stage ?
        (action === "install" ? "active" : "error") : "waiting";
      if (showStage && index === stage && action === "install") item.setAttribute("aria-current", "step");
      else item.removeAttribute("aria-current");
    });
    progress.max = stages.length;
    progress.value = showStage ? stage : 0;
    progress.setAttribute("aria-label", "Завершено этапов установки");
    body.dataset.install = failedInstall && !action ? "error" : action || (stage === stages.length ? "done" : "idle");
    var stepText = !showStage ? "" : stage === stages.length ? "4 из 4 · Службы запущены" :
      (stage + 1) + " из 4 · " + stages[stage] +
        (this.updateFailed && action === "install" ? " · ждём связи с роутером" : !action ? " · не завершён" : "");
    var phaseLabel = {
      check: "Проверка подписанного каталога", download: "Загрузка архива",
      verify: "Проверка подписи, SHA-256 и ABI", stage: "Подготовка выпуска",
      migrate: "Проверка форматов данных", activate: "Переключение версии",
      health: "Проверка готовности служб", commit: "Фиксация установленной версии"
    }[s.phase];
    if (action === "install" && phaseLabel) stepText = phaseLabel;
    var transfer = s.transfer;
    if (action === "install" && busy === "staging" && transfer && num(transfer.total) > 0) {
      var percent = Math.min(100, Math.floor(100 * num(transfer.bytes) / num(transfer.total)));
      progress.max = 100;
      progress.value = percent;
      progress.setAttribute("aria-label", "Загружено процентов");
      stepText = "Загрузка · " + percent + "% · " + str(transfer.source)
        + (num(transfer.speed) > 0 ? " · " + telegramBytes(transfer.speed) + "/с" : "")
        + (num(transfer.eta) > 0 ? " · осталось " + duration(transfer.eta * 1000) : "");
    }
    write("update-progress-text", stepText).hidden = !showStage;
    this.$("update-cancel").hidden = busy !== "staging";
    var describedRelease = this.renderUpdateSelection(s, action, write);
    var notes = str(describedRelease && describedRelease.notes) || "Описание изменений не опубликовано.";
    if (global.R2oMarkdown) global.R2oMarkdown.render(this.$("update-notes-text"), notes);
    else write("update-notes-text", notes);

    var auto = this.$("update-auto");
    if (!(pending && /^auto-/.test(pending.action))) auto.checked = !absent && s.auto !== false;
    auto.disabled = absent || !!action || !!pending;
    write("update-schedule", absent ? "Недоступно" : "03:00–05:00");
    write("night-note", absent ? "Автообновление не подключено." : s.auto === false ?
      "Ночью выполняется только проверка. Установку можно запустить вручную." :
      "По времени роутера. Новые версии устанавливаются в этом окне.");
    var result = !absent && num(s.last_utc) > 0 && str(s.last_message) ?
      "Последний результат: " + str(s.last_message) + " · " + localTime(num(s.last_utc) * 1000) : "";
    write("update-result", result).hidden = !result;
    var nav = write("nav-updates", absent ? "" : newer ? "новая" : action ? "…" : tone ? "!" : "");
    nav.setAttribute("data-tone", tone || "idle");
    if (this.m) this.renderOverview(this.m);
  };

  App.prototype.renderUpdateSelection = function (s, action, write) {
    var releases = this.updateCatalog || [], target = this.$("update-target"), source = this.$("update-source");
    var previous = str(s.previous), history = Array.isArray(s.history) ? s.history : [];
    var current = releases.find(function (release) { return release.release_id === s.current; });
    var latest = s.latest || {};
    if (current) write("update-current", current.title || current.version || current.release_id);
    write("release-count", String(releases.length)).hidden = !releases.length;
    var previousRelease = releases.find(function (release) { return release.release_id === previous; });
    write("update-previous", previous ? (previousRelease ? previousRelease.title || previous : previous) : "").hidden = !previous;
    var rollback = this.$("update-rollback");
    rollback.hidden = !previous;
    rollback.disabled = !!action;
    this.$("update-selection").hidden = !releases.length;
    if (releases.length) {
      var options = releases.map(function (release) {
        return [release.release_id, (release.title || release.version || release.release_id)
          + (release.release_id === s.current ? " · текущий" : "")];
      });
      this.updateOptions(target, options);
      var chosen = releases.find(function (release) { return release.release_id === target.value; }) || releases[0];
      var labels = { github: "GitHub", r2: "Зеркало R2O", "gh-proxy": "gh-proxy.com", ghproxy: "ghproxy.net", ghfast: "ghfast.top" };
      var sources = (chosen.sources || []).filter(function (name) { return Object.hasOwn(labels, name); });
      this.updateOptions(source, [["auto", "Автоматически"]].concat(sources.map(function (name) { return [name, labels[name]]; })));
      write("update-target-meta", [chosen.version, chosen.created_utc && localTime(chosen.created_utc * 1000),
        chosen.commit && str(chosen.commit).slice(0, 8), chosen.size && telegramBytes(chosen.size), chosen.architecture].filter(Boolean).join(" · "));
      var manual = this.$("update-selected");
      manual.hidden = chosen.release_id === latest.release_id && source.value === "auto" && latest.release_id !== s.current;
      manual.disabled = !!action || chosen.release_id === s.current;
      write("update-selected", chosen.release_id === s.current ? "Эта версия установлена" : "Установить выбранную версию");
      target.disabled = !!action;
      source.disabled = !!action;
      this.$("update-release").hidden = false;
      write("update-version", "Изменения в " + (chosen.title || chosen.version || chosen.release_id));
    }
    this.$("update-history").hidden = !history.length;
    var list = this.$("update-history-list"), key = JSON.stringify(history);
    if (list.__r2oKey !== key) {
      list.__r2oKey = key;
      var doc = this.doc;
      list.replaceChildren.apply(list, history.slice().reverse().map(function (item) {
        var entry = el(doc, "li", "upd-meta");
        entry.append(el(doc, "time", "", localTime(item.utc * 1000)), el(doc, "b", "", item.release_id), el(doc, "span", "", item.message));
        return entry;
      }));
    }
    return chosen || latest;
  };

  App.prototype.updateOptions = function (select, options) {
    var key = JSON.stringify(options), value = select.value, doc = this.doc;
    if (select.__r2oKey === key) return;
    select.__r2oKey = key;
    select.replaceChildren.apply(select, options.map(function (item) {
      var option = el(doc, "option", "", item[1]);
      option.value = item[0];
      return option;
    }));
    if (options.some(function (item) { return item[0] === value; })) select.value = value;
  };

  App.prototype.telegramState = function (m) {
    if (!m) return "stopped";
    var snap = m.snap, stats = snap.telegram_stats;
    var st = TG[snap.telegram_status] ? snap.telegram_status : (snap.telegram_configured ? "stopped" : "not_configured");
    if ((st === "local" || st === "connecting") && snap.telegram_running !== false &&
        stats && stats.listener_ready !== false && stats.active_connections > 0 &&
        list(stats.active_sessions).some(function (session) {
          return session && session.telegram_response_seen === true;
        })) return "connected";
    var routeFailure = (st === "connected" || st === "local") && stats && global.R2oTelegramFlow &&
      global.R2oTelegramFlow.hasCurrentRouteFailure(stats);
    return routeFailure ? "unavailable" : st;
  };

  var MEMORY_COMPONENT_NAMES = {
    datapath: "Datapath", controller: "Controller", telegram: "Telegram", panel: "Panel", manager: "Manager",
    "meta-dns": "Meta DNS", "telegram-watchdog": "Telegram Watchdog",
    "firewall-watchdog": "Firewall Watchdog", "log-maintenance": "Журнал", warp: "WARP"
  };
  var MEMORY_NUMBER = new Intl.NumberFormat("ru", { maximumFractionDigits: 1, minimumFractionDigits: 1 });
  function memoryBytes(value) {
    return value >= 1073741824 ? MEMORY_NUMBER.format(value / 1073741824) + " ГиБ"
      : value > 0 && value < 104857 ? Math.round(value / 1024) + " КиБ"
      : MEMORY_NUMBER.format(value / 1048576) + " МиБ";
  }
  function memoryValue(element, value, empty, instant) {
    var format = function (bytes) { return bytes === null ? empty : memoryBytes(bytes); };
    if (global.R2oPanelMotion) global.R2oPanelMotion.countTo(element, value, format, instant);
    else if (element.firstChild.data !== format(value)) element.firstChild.data = format(value);
  }
  function memoryComponent(doc, id, monitor) {
    var item = el(doc, "li", "memory-component");
    var link = el(doc, "a", "memory-component-link");
    if (!monitor) link.href = id === "warp" ? "#warp" : "#diagnostics";
    if (id !== "warp") link.dataset.memoryProcess = "r2o-" + id;
    var iconWrap = el(doc, "span", "memory-component-icon");
    var svg = svgEl(doc, "svg", { viewBox: "0 0 24 24", "aria-hidden": "true" });
    var known = Object.hasOwn(MEMORY_COMPONENT_NAMES, id);
    svg.appendChild(svgEl(doc, "use", { href: "#i-" + (known ? id : "memory") }));
    var label = known ? MEMORY_COMPONENT_NAMES[id] : id;
    var name = el(doc, "span", "memory-component-name", label);
    if (!monitor) link.title = id === "warp" ? "Открыть WARP" : "Открыть диагностику памяти · " + label;
    var instances = el(doc, "small", "memory-instances", "×1");
    name.appendChild(instances);
    var value = el(doc, "span", "memory-component-value", "—");
    var track = el(doc, "span", "memory-track"), fill = el(doc, "span", "memory-fill");
    track.setAttribute("aria-hidden", "true");
    item.appendChild(add(link, add(iconWrap, svg), name, value, add(track, fill)));
    var segment = svgEl(doc, "circle", { cx: 80, cy: 80, r: 70, pathLength: 100 }, "memory-arc");
    var detail = doc.getElementById("memory-detail");
    var description = el(doc, "span", "visually-hidden");
    link.appendChild(description);
    function highlight(on) {
      var active = on && !segment.hasAttribute("data-empty");
      if (active && detail.dataset.memory !== id) {
        var old = doc.querySelector(".memory-arc[data-highlight]");
        if (old) old.removeAttribute("data-highlight");
        detail.dataset.memory = id;
      }
      segment.toggleAttribute("data-highlight", active);
      if (detail.dataset.memory !== id) return;
      detail.hidden = !active;
      if (active) {
        detail.firstElementChild.textContent = segment.dataset.percent;
        detail.lastElementChild.textContent = label;
      }
    }
    link.addEventListener("pointerenter", function () { highlight(true); });
    link.addEventListener("pointerleave", function () { highlight(false); });
    link.addEventListener("focus", function () { highlight(true); });
    link.addEventListener("blur", function () { highlight(false); });
    item.dataset.memory = segment.dataset.memory = id;
    return { item: item, label: label, value: value, instances: instances, fill: fill, description: description, segment: segment, highlight: highlight };
  }
  App.prototype.renderOverviewMemory = function (m) {
    var doc = this.doc, target = this.$("memory-components"), stack = this.$("memory-stack");
    if (!target || !stack) return;
    var report = m && m.snap.memory, components = list(report && report.components);
    var total = this.failed ? null : num(report && report.total_rss_bytes);
    var brief = this.$("memory-brief");
    var label = total === null ? "—" : memoryBytes(total);
    if (total !== null && !report.complete) label = "≈ " + label;
    if (brief.textContent !== label) brief.textContent = label;
    if (!this.$("overview-memory").open) return;
    var key = JSON.stringify([this.failed, report]);
    if (this.memoryKey === key) return;
    this.memoryKey = key;
    var noteText = this.failed ? "Связь с панелью прервана." : total === null ? "Данные о памяти процессов недоступны."
      : (report.complete ? "" : "Показан доступный RSS. ") + "Общие страницы могут учитываться несколько раз.";
    var note = this.$("memory-note");
    if (note.textContent !== noteText) note.textContent = noteText;
    memoryValue(this.$("memory-total-value"), total, "—", false);
    if (!this.memoryComponents) this.memoryComponents = new Map();
    var views = this.memoryComponents, current = new Set(), offset = 0, failed = this.failed;
    components.forEach(function (component, index) {
      var id = component.id;
      current.add(id);
      var view = views.get(id);
      if (!view) {
        view = memoryComponent(doc, id, m.snap.monitor_only);
        views.set(id, view);
      }
      if (target.children[index] !== view.item) target.insertBefore(view.item, target.children[index] || null);
      if (stack.children[index] !== view.segment) stack.insertBefore(view.segment, stack.children[index] || null);
      var value = !failed && component.state !== "stopped" ? num(component.rss_bytes) : null;
      var partial = value !== null && component.state === "unavailable";
      var state = failed ? "unavailable" : partial ? "partial" : component.state;
      var instant = view.identity !== component.identity || view.item.dataset.state !== state;
      if (view.item.dataset.state !== state) {
        view.segment.dataset.state = view.item.dataset.state = state;
        if (partial) view.value.title = "RSS доступен для части процессов";
        else view.value.removeAttribute("title");
      }
      view.identity = component.identity;
      view.instances.hidden = failed || !(component.instances > 1);
      if (!view.instances.hidden && view.instances.firstChild.data !== "×" + component.instances)
        view.instances.firstChild.data = "×" + component.instances;
      memoryValue(view.value, value, state === "stopped" ? "Остановлен" : "Нет данных", instant);
      var share = total > 0 && value > 0 ? Math.min(value / total, 1) : 0;
      if (view.share !== share) {
        view.fill.style.setProperty("--memory-share", share);
        var gap = Math.min(.85, share * 24);
        view.segment.setAttribute("stroke-dasharray", (share * 100 - gap) + " 100");
        view.segment.toggleAttribute("data-empty", !share);
        var pct = share && share < .001 ? "< 0,1" : (share * 100).toFixed(1).replace(/\.0$/, "").replace(".", ",");
        view.segment.dataset.percent = pct + "%";
        view.description.textContent = share ? " · " + pct + "% от суммы RSS" : "";
        if (view.segment.hasAttribute("data-highlight")) view.highlight(true);
        view.share = share;
      }
      if (view.offset !== offset) {
        view.segment.setAttribute("stroke-dashoffset", -100 * offset);
        view.offset = offset;
      }
      offset += share;
    });
    views.forEach(function (view, id) {
      if (current.has(id)) return;
      view.highlight(false);
      view.item.remove();
      view.segment.remove();
      views.delete(id);
    });
  };

  App.prototype.renderOverview = function (m) {
    var doc = this.doc;
    this.renderOverviewMemory(m);
    var metrics = this.$("overview-metrics");
    if (!metrics) return;
    var st = this.telegramState(m);
    var info = TG[st] || TG.stopped;
    var stages = list(m.snap.stages);
    var broken = stages.filter(function (stage) { return !stage.built; }).length;
    var update = this.updateStatus || {};
    var newer = update.latest && update.latest.release_id && update.latest.release_id !== str(update.current);
    var bindings = 0;
    m.boxes.forEach(function (box) { bindings += list(box.bindings).length; });
    var services = this.$("overview-services");
    if (services) {
      var updateState = newer ? "доступна " + (str(update.latest.version) || update.latest.release_id) :
        update.absent ? "не подключено" : update.never || !update.checked_utc ? "не проверялось" : "актуальна";
      var updateTone = newer ? "live" : update.check_ok === false || update.last_ok === false ? "warn" : "";
      var diagState = broken ? "требует внимания" : "цепочка собрана";
      var serviceKey = JSON.stringify([st, info.word, updateState, updateTone, broken, m.snap.telegram_stats]);
      if (services.__r2oKey !== serviceKey) {
        services.__r2oKey = serviceKey;
        services.replaceChildren();
        [
          { route: "telegram", icon: "i-telegram", title: "Telegram-прокси", note: info.note, state: info.word, tone: st === "connected" || st === "local" ? "live" : info.lamp === "bad" ? "bad" : info.lamp === "warn" ? "warn" : "" },
          { route: "updates", icon: "i-updates", title: "Обновления", note: updateState, state: newer ? "новая" : "проверка", tone: updateTone },
          { route: "diagnostics", icon: "i-diagnostics", title: "Система", note: broken ? count(broken, "звено", "звена", "звеньев") + " без подтверждения" : "все звенья на месте", state: broken ? "!" + broken : "ок", tone: broken ? "warn" : "ok" }
        ].forEach(function (item) {
          var card = el(doc, "a", "service-card");
          card.href = "#" + item.route;
          if (item.tone) card.setAttribute("data-tone", item.tone);
          var icon = el(doc, "span", "service-icon");
          var svg = doc.createElementNS(SVG, "svg");
          svg.setAttribute("viewBox", "0 0 24 24");
          svg.setAttribute("aria-hidden", "true");
          var use = doc.createElementNS(SVG, "use");
          use.setAttribute("href", "#" + item.icon);
          svg.appendChild(use);
          icon.appendChild(svg);
          var copy = el(doc, "span", "service-copy");
          add(copy, el(doc, "strong", "", item.title), el(doc, "small", "", item.note));
          var state = el(doc, "span", "service-state", item.state);
          var arrow = doc.createElementNS(SVG, "svg");
          arrow.setAttribute("class", "service-arrow");
          arrow.setAttribute("viewBox", "0 0 24 24");
          arrow.setAttribute("aria-hidden", "true");
          var arrowUse = doc.createElementNS(SVG, "use");
          arrowUse.setAttribute("href", "#i-arrow");
          arrow.appendChild(arrowUse);
          add(card, icon, copy, state, arrow);
          services.appendChild(card);
        });
      }
    }

    var catalog = this.$("overview-catalog");
    if (catalog) {
      var catalogKey = JSON.stringify([m.groups.length, m.boxes.length, bindings, m.k.catalog_at]);
      if (catalog.__r2oKey !== catalogKey) {
        catalog.__r2oKey = catalogKey;
        catalog.replaceChildren();
        var grid = el(doc, "dl", "catalog-grid");
        var catalogAt = parseTime(m.k.catalog_at);
        var catalogAge = catalogAt ? this.serverNow() - catalogAt : null;
        var catalogAgeText = catalogAge === null ? "—"
          : catalogAge < 45000 ? "сейчас"
            : catalogAge < 3600000 ? Math.max(1, Math.round(catalogAge / 60000)) + " мин"
              : Math.round(catalogAge / 3600000) + " ч";
        [
          ["Семейства", String(m.groups.length)],
          ["Коробки", String(m.boxes.length)],
          ["Цели", String(bindings)],
          ["Обновлён", catalogAgeText]
        ].forEach(function (item) {
          var cell = el(doc, "div", "catalog-cell");
          add(cell, el(doc, "dt", "", item[0]), el(doc, "dd", "", item[1]));
          grid.appendChild(cell);
        });
        var actions = el(doc, "div", "catalog-actions");
        var link = el(doc, "a", "catalog-link");
        link.href = "#boxes";
        link.title = "Семейства / коробки";
        add(link, el(doc, "span", "", "Обходы"),
          el(doc, "span", "", m.groups.length + " / " + m.boxes.length));
        var experience = el(doc, "a", "catalog-link");
        experience.href = "#boxes";
        experience.setAttribute("data-experience", "");
        add(experience, el(doc, "span", "", "Опыт Discovery"), catalogGlyph(doc, "experience-arrow", "i-arrow"));
        actions.append(link, experience);
        catalog.append(grid, actions);
      }
    }

    var workload = this.$("workload-meta");
    if (workload) {
      var text = m.hunting ? (m.hunting - m.queued.length) + " в работе" + (m.queued.length ? " · " + m.queued.length + " ждут" : "") : "очередь пуста";
      var now = this.serverNow();
      var recent = m.running.some(function (s) {
        var at = searchResultTime(s);
        return at && now - at < SEARCH_RESULT_MS;
      });
      if (!m.hunting && recent) text = "Последние результаты";
      if (workload.textContent !== text) workload.textContent = text;
    }
    var tm = this.$("telegram-meta");
    if (tm) {
      var metaWord = st === "local" ? "Работает"
        : st === "connected" ? "Подключён"
          : st === "firewall_error" ? "Ошибка firewall"
          : st === "connecting" ? "Подключение"
            : st === "unavailable" ? "Нет маршрута" : info.word;
      var tgKey = JSON.stringify([st, metaWord]);
      if (tm.__r2oKey !== tgKey) {
        tm.__r2oKey = tgKey;
        tm.replaceChildren();
        var chip = el(doc, "span", "meta-chip", metaWord);
        chip.setAttribute("data-tone", st === "connected" || st === "local" ? "live" : info.lamp === "bad" ? "bad" : info.lamp === "warn" ? "warn" : "");
        tm.appendChild(chip);
      }
    }
  };

  App.prototype.serverNow = function () {
    var taken = this.status && parseTime(this.status.snapshot && this.status.snapshot.taken);
    return taken ? taken + (Date.now() - this.received) : Date.now();
  };

  var CONTROL_RESULT = {
    done: { tone: "ok", text: "Команда службы выполнена." },
    failed: { tone: "bad", text: "Команда службы завершилась ошибкой." },
    timeout: { tone: "bad", text: "Команда службы не завершилась вовремя и была прервана." }
  };

  App.prototype.render = function () {
    var m = model(this.status, this.received, Date.now());
    var cs = str(m.snap.control_state);
    if (cs !== "running") this.engineCommand = null;
    if (this.lastControl === "running" && CONTROL_RESULT[cs]) {
      if (this.lastAction === "Исключения" && this.$("exclusion-message")) {
        this.exclusionRetry = cs !== "done";
        if (this.exclusionRetry) this.syncExclusionButtons();
        this.$("exclusion-message").textContent = cs === "done" ? "Исключения применены." :
          "Список сохранён, но применить его не удалось. Проверьте службу и повторите сохранение.";
      }
      this.flash = { tone: CONTROL_RESULT[cs].tone, text: CONTROL_RESULT[cs].text, what: this.lastAction || "", at: Date.now() };
    }
    this.lastControl = cs;
    var initial = !this.m;
    this.m = m;
    if (initial && this.screen === "boxes" && this.loadExclusions && this.exclusionText == null) this.loadExclusions();
    this.renderMast(m);
    this.renderNotice();
    this.renderNow(m);
    if (this.monitorOnly) return this.renderOverviewMemory(m);
    this.renderRecipes(m);
    this.renderCatalog(false);
    this.renderTelegram(m);
    this.renderDnsProtection(m);
    this.renderMetaProtection(m);
    this.renderLists(m);
    this.renderDiagnostics(m);
    this.renderOverview(m);
    this.renderNav(m);
    if (!this.arrived) {
      this.arrived = true;
      if (Motion.on()) {
        var d = this.doc;
        var rows = [].slice.call(d.querySelectorAll("#searches > li")).slice(0, 4);
        var cells = [].slice.call(d.querySelectorAll("#overview-metrics .meter-icon"));
        var intro = Motion.g.timeline({ defaults: { ease: "power4.out", clearProps: "transform,opacity,visibility" } })
          .from("#now-title", { y: 22, autoAlpha: 0, duration: 0.45 })
          .from("#now-lede", { y: 10, autoAlpha: 0, duration: 0.35 }, "-=0.32");
        if (cells.length) intro.from(cells, { y: 5, autoAlpha: 0, duration: 0.24, stagger: 0.035 }, "-=0.38");
        intro.from(".resource-grid > *", { y: 8, autoAlpha: .2, duration: .32, stagger: .045 }, "-=.35");
        if (rows.length) intro.from(rows, { y: 12, autoAlpha: 0, duration: 0.35, stagger: 0.05 }, "-=0.22");
      }
    }
  };

  /* ─── Мачта ─── */

  App.prototype.renderMast = function (m) {
    var host = this.$("host");
    host.textContent = str(m.snap.panel_listen);
    this.updateTitle();
    this.renderActions();
  };

  App.prototype.renderEngineStatus = function (m) {
    var state = this.$("engine-state");
    var lamp = state.querySelector(".lamp");
    var transition = ENGINE_TRANSITIONS[this.pending || this.engineCommand];
    var text = state.querySelector(".mast-state-text");
    var label = this.failed ? "Статус движка неизвестен" : transition || m.state;
    var detail = this.failed ? "" : m.stateDetail;
    lamp.setAttribute("data-tone", this.failed ? "warn" : transition ? "live" : m.lamp);
    var stateKey = label + "|" + detail;
    if (text.__r2oKey !== stateKey) {
      text.__r2oKey = stateKey;
      if (detail) {
        var prefix = "Движок ";
        var suffix = el(this.doc, "small", "", detail);
        if (label.startsWith(prefix)) text.replaceChildren(el(this.doc, "span", "", prefix), label.slice(prefix.length) + " ", suffix);
        else text.replaceChildren(label + " ", suffix);
      } else text.textContent = label;
    }
  };

  App.prototype.renderActions = function () {
    var doc = this.doc, m = this.m;
    var box = this.$("engine-actions");
    if (!m) return;
    this.renderEngineStatus(m);
    if (this.monitorOnly) return;
    var snap = m.snap;
    var busy = snap.control_state === "running" || !!this.pending;
    var key = JSON.stringify([snap.controls_enabled, m.engine, busy, this.pending, this.armed, snap.mode]);
    if (box.__r2oKey === key) return;
    box.__r2oKey = key;
    var focused = doc.activeElement && box.contains(doc.activeElement) ? doc.activeElement.getAttribute("data-control") : null;
    var buttons = [];
    if (!snap.controls_enabled) {
      buttons.push(el(doc, "span", "tag", "Управление отключено в конфигурации"));
    } else {
      if (m.engine) {
        if (this.armed === "stop") {
          buttons.push(this.button("stop", "Остановить движок?", "stop", "confirm", busy));
          buttons.push(this.button("cancel", "Отмена", null, "ghost", false));
        } else {
          /* «Очистить подобранное» стоит там, где прежде была «Восстановить
             правила»: правила и без кнопки ставит сторож (S99r2o heal каждые
             60 с), а снять найденное замером руками было нечем. Вариант
             danger, и нажатие само ничего не делает — спрашивает диалог. */
          buttons.push(this.button("clear-found", "Очистить подобранное", "erase", "danger", busy, "Очистить"));
          buttons.push(this.button("restart", "Перезапустить", "restart", null, busy));
          buttons.push(this.button("stop", "Остановить", "stop", "danger", busy));
        }
      } else {
        buttons.push(this.button("start", "Запустить движок", "play", "primary", busy || snap.mode === "off"));
      }
    }
    var flipState = Motion.on() && Motion.Flip && box.children.length ? Motion.Flip.getState(box.children) : null;
    var oldIcons = {};
    for (var oi = 0; oi < box.children.length; oi++) {
      var op = box.children[oi].querySelector && box.children[oi].querySelector("svg path");
      if (op) oldIcons[box.children[oi].getAttribute("data-flip-id")] = op.getAttribute("d");
    }
    box.replaceChildren.apply(box, buttons);
    if (flipState) {
      /* Кнопки перетекают: «Остановить» ↔ «Остановить движок?», «стоп» ↔ «запуск». */
      Motion.track(Motion.Flip.from(flipState, {
        targets: box.children, duration: 0.25, ease: "power3.inOut", scale: false, simple: true,
        onEnter: function (els) { return Motion.g.fromTo(els, { autoAlpha: 0, scale: 0.85 }, { autoAlpha: 1, scale: 1, duration: 0.35, clearProps: "transform,opacity,visibility" }); }
      }));
      if (global.MorphSVGPlugin) {
        for (var ni = 0; ni < box.children.length; ni++) {
          var np = box.children[ni].querySelector && box.children[ni].querySelector("svg path");
          var was = oldIcons[box.children[ni].getAttribute("data-flip-id")];
          if (np && was && was !== np.getAttribute("d")) Motion.g.from(np, { morphSVG: was, duration: 0.3, ease: "power2.inOut" });
        }
      }
    }
    if (focused) {
      var again = box.querySelector('[data-control="' + focused + '"]') || box.querySelector("button");
      if (again) again.focus();
    }
  };

  App.prototype.button = function (action, label, iconName, variant, disabled, shortLabel) {
    var self = this, doc = this.doc;
    var b = el(doc, "button", "btn");
    b.type = "button";
    b.setAttribute("data-control", action);
    b.setAttribute("data-flip-id", action === "start" || action === "stop" ? "power" : action);
    if (variant) b.setAttribute("data-variant", variant);
    if (this.pending === action) b.setAttribute("data-busy", "true");
    if (iconName) add(b, icon(doc, this.pending === action ? "restart" : iconName));
    if (shortLabel) {
      add(b, el(doc, "span", "btn-label-long", label));
      b.setAttribute("aria-label", label);
    } else {
      add(b, el(doc, "span", "", label));
    }
    b.setAttribute("aria-label", label);
    b.title = label;
    if (disabled) b.disabled = true;
    b.addEventListener("click", function () { self.act(action); });
    return b;
  };

  var META_PRODUCTS = {
    facebook: "Facebook", instagram: "Instagram", whatsapp: "WhatsApp", messenger: "Messenger",
    threads: "Threads", quest: "Meta Quest", fbcdn: "Meta CDN"
  };

  function bindMetaSwitch(button, app) {
    var track = button.querySelector(".meta-switch-track"), grip, skipClick = false;
    function usable() { return !button.disabled && button.getAttribute("aria-disabled") !== "true"; }
    function toggle() { if (usable()) app.act(button.dataset.control); }
    function finish() {
      grip = null;
      track.style.removeProperty("--meta-progress");
      button.removeAttribute("data-held");
    }
    button.addEventListener("pointerdown", function (event) {
      if (!usable() || grip || event.button !== 0) return;
      skipClick = false;
      grip = { id: event.pointerId, start: event.clientX, rect: track.getBoundingClientRect() };
      button.setPointerCapture(event.pointerId);
    });
    button.addEventListener("pointermove", function (event) {
      if (!grip || event.pointerId !== grip.id) return;
      if (!grip.moved && Math.abs(event.clientX - grip.start) < (event.pointerType === "touch" ? 8 : 4)) return;
      grip.moved = true;
      grip.position = Math.max(0, Math.min(1, (event.clientX - grip.rect.left) / grip.rect.width));
      button.setAttribute("data-held", "");
      track.style.setProperty("--meta-progress", grip.position);
    });
    button.addEventListener("pointerup", function (event) {
      if (!grip || event.pointerId !== grip.id) return;
      var checked = button.getAttribute("aria-checked") === "true";
      var changed = grip.moved && (grip.position > .5) !== checked;
      skipClick = grip.moved;
      finish();
      if (changed) toggle();
    });
    button.addEventListener("lostpointercapture", finish);
    button.addEventListener("keydown", function (event) {
      if (!grip || event.key !== "Escape") return;
      button.releasePointerCapture(grip.id);
      skipClick = true;
      finish();
    });
    button.addEventListener("click", function (event) {
      if (!skipClick || event.detail === 0) toggle();
      skipClick = false;
    });
  }

  function showMetaSwitch(button, value, available, busy, action) {
    var checked = String(value), previous = button.getAttribute("aria-checked");
    button.setAttribute("aria-checked", checked);
    button.setAttribute("aria-disabled", String(busy));
    button.disabled = !available;
    button.dataset.control = action;
    if (previous !== null && previous !== checked && Motion.on()) {
      Motion.g.fromTo(button.querySelector(".meta-switch-thumb"), { "--meta-pop-x": 1.23, "--meta-pop-y": .82 }, {
        "--meta-pop-x": 1, "--meta-pop-y": 1, duration: .34, ease: "back.out(2)", overwrite: true,
        clearProps: "--meta-pop-x,--meta-pop-y"
      });
    }
  }

  function metaFamilyCard(doc, app, key) {
    var card = el(doc, "div", "meta-unit");
    var details = el(doc, "details", "meta-details meta-family card");
    var head = el(doc, "summary", "meta-family-head");
    var brand = el(doc, "span", "meta-icon"), copy = el(doc, "span", "meta-copy");
    var title = el(doc, "strong", "", META_PRODUCTS[key]);
    var subtitle = el(doc, "span", "meta-subtitle");
    var score = el(doc, "span", "meta-score");
    var chevron = icon(doc, "chevron"), body = el(doc, "div", "meta-detail-body");
    var button = el(doc, "button", "meta-switch meta-switch-small");
    button.type = "button";
    button.setAttribute("role", "switch");
    button.setAttribute("aria-label", "Защита " + META_PRODUCTS[key]);
    add(button, add(el(doc, "span", "meta-switch-track"), el(doc, "span", "meta-switch-thumb")));
    button.firstElementChild.setAttribute("aria-hidden", "true");
    bindMetaSwitch(button, app);
    card.dataset.family = key;
    brand.setAttribute("aria-hidden", "true");
    add(brand, key === "fbcdn" ? icon(doc, "boxes") : el(doc, "span", "meta-mark meta-mark-" + key));
    title.setAttribute("translate", "no");
    chevron.setAttribute("class", "meta-chevron");
    add(head, brand, add(copy, title, subtitle), chevron);
    add(card, add(details, head, body), button);
    return { card: card, details: details, subtitle: subtitle, score: score, body: body, button: button };
  }

  var META_SOURCE_NAMES = {
    "meta-ranges": "IPv4 Meta · AS32934",
    "geosite-meta": "Домены Meta · V2Fly",
    "meta-tickcount": "Домены Meta · Tickcount",
    "meta-itdog": "Домены Meta · ITDog",
    "meta-whatsapp": "Домены WhatsApp · amartinawi",
    "meta-tachyon": "Домены Meta · Tachyon",
    "meta-tachyon-quest": "Домены Meta Quest · Tachyon",
    "meta-tickcount-ip": "Подсети Meta · Tickcount",
    "meta-tachyon-ip": "Подсети Meta · Tachyon",
    "meta-rezmoss-ip": "Подсети Meta · Rezmoss",
    "meta-itdog-ip": "Подсети Meta · ITDog"
  };
  function metaSourceName(id) {
    var network = /^meta-as(\d+)-v([46])$/.exec(id);
    return network ? "IPv" + network[2] + " Meta · AS" + network[1] : META_SOURCE_NAMES[id] || id;
  }

  function metaFailureLabel(detail) {
    if (/certificate not valid for name|certificate is only valid for|not valid for name/i.test(detail)) {
      return "Сертификат не соответствует имени";
    }
    if (/тайм-аут|timed? out/i.test(detail)) return "Истекло время ожидания";
    if (/connection reset|сброс/i.test(detail)) return "Соединение сброшено";
    if (/вне подтверждённых префиксов/i.test(detail)) return "Адрес вне подтверждённых сетей Meta";
    if (/нет адресов|не вернули адреса/i.test(detail)) return "DNS не вернул адреса";
    if (/ожидает проверки/i.test(detail)) return "Ожидает проверки";
    return "Проверка не прошла";
  }

  function metaCheckLabel(stage, elapsed) {
    var labels = {
      preparing: "Подготовка проверки…",
      stored: "Проверяем сохранённые адреса…",
      resolving: "Подбираем DNS-адреса…",
      verifying: "Проверяем сертификаты TLS…",
      applying: "Применяем DNS-записи…"
    };
    var label = labels[stage] || "Проверяем DNS и TLS…";
    if (!Number.isFinite(elapsed) || elapsed <= 0) return label;
    var seconds = Math.floor(elapsed);
    var minutes = Math.floor(seconds / 60);
    return label + " · " + (minutes ? minutes + " мин " : "") + (seconds % 60) + " с";
  }

  function metaObservation(doc, tagName, host, facts, label, tone, details, key) {
    var row = el(doc, tagName, "meta-observation");
    var status = el(doc, "span", "meta-observation-result", label);
    status.dataset.tone = tone;
    add(row, el(doc, "strong", "meta-observation-host", host), status);
    if (facts) add(row, el(doc, "span", "meta-observation-facts", facts));
    if (details && details !== label) {
      var disclosure = el(doc, "details", "meta-technical panel-disclosure");
      disclosure.dataset.key = key;
      var summary = el(doc, "summary", "", "Технические подробности");
      if (host) summary.setAttribute("aria-label", "Технические подробности для " + host);
      add(row, add(disclosure, summary,
        el(doc, "p", "meta-technical-text", details)));
    }
    return row;
  }

  App.prototype.renderMetaProtection = function (m) {
    var doc = this.doc, self = this, button = this.$("meta-protection-switch");
    if (!button) return;
    var snapshot = m ? m.snap : {}, status = snapshot.meta_protection || {}, enabled = status.enabled === true;
    var known = typeof status.enabled === "boolean", available = known && snapshot.controls_enabled && !this.failed;
    var busy = !!this.pending || snapshot.control_state === "running";
    var requesting = this.pending === "meta-lists-refresh" || status.list_refresh_requested === true;
    var saving = this.pending && this.pending !== "meta-lists-refresh" && /^meta[-/]/.test(this.pending);
    var sync = status.list_sync || {}, activeSource = status.running ? str(sync.active_source) : "";
    var checking = status.checking === true;
    var disabled = list(status.disabled_products);
    if (!this.metaCards) {
      this.metaCards = {};
      bindMetaSwitch(button, this);
      this.$("meta-lists-refresh").addEventListener("click", function () { self.act("meta-lists-refresh"); });
      Object.keys(META_PRODUCTS).forEach(function (key) {
        var view = metaFamilyCard(doc, self, key);
        self.metaCards[key] = view;
        self.$(key === "fbcdn" ? "meta-protection-cdn" : "meta-protection-families").append(view.card);
      });
    }
    showMetaSwitch(button, enabled, available, busy, enabled ? "meta-protection-off" : "meta-protection-on");
    var summary = this.failed ? "Нет связи с панелью" : !known ? "Нет данных контроллера"
      : saving ? "Сохраняем настройку…"
      : !enabled ? "Защита выключена" : checking ? "Проверяем DNS и TLS…"
      : !status.running ? "Планировщик остановлен"
      : status.error ? "Проверка завершилась с ошибкой"
      : status.checked_at ? "Защита включена" : "Ожидаем первую проверку";
    var state = this.$("meta-protection-state"), lamp = this.$("meta-protection-lamp");
    if (state.textContent !== summary) state.textContent = summary;
    lamp.dataset.tone = saving || checking ? "live" : !enabled ? "" : this.failed || !status.running || status.error ? "warn" : status.checked_at ? "ok" : "live";
    this.$("meta-protection-families").hidden = !enabled;
    this.$("meta-protection-infrastructure").hidden = !enabled;
    if (!enabled) return;
    var refresh = this.$("meta-lists-refresh");
    refresh.disabled = !available || busy || requesting || !!activeSource || checking;
    this.$("meta-protection-sync").hidden = !requesting && !activeSource && !checking;
    var progress = this.$("meta-protection-progress");
    var percent = sync.total > 0 ? Math.min(100, Math.max(0, Math.floor(100 * sync.processed / sync.total))) : 0;
    progress.hidden = !activeSource;
    if (activeSource) progress.value = percent;
    var phase = activeSource ? "Загрузка базы · " + percent + "%"
      : checking ? metaCheckLabel(status.check_stage, status.check_elapsed_seconds)
      : requesting ? "Ожидаем загрузку базы…" : "";
    var phaseLine = this.$("meta-protection-sync-state");
    if (phaseLine.textContent !== phase) phaseLine.textContent = phase;
    var rows = list(status.families), searches = list(status.searches);
    var checked = function (epoch) { return epoch ? new Date(epoch * 1000).toLocaleString() : "Ещё не проверено"; };
    var metric = function (stats, label, value) { stats.append(el(doc, "dt", "", label), el(doc, "dd", "", value)); };
    Object.keys(this.metaCards).forEach(function (key) {
      var view = self.metaCards[key];
      var active = disabled.indexOf(key) === -1;
      showMetaSwitch(view.button, active && known, available, busy, "meta-product/" + key + "/" + (active ? "off" : "on"));
      var row = rows.find(function (family) { return family.product === key; }) || {};
      var jobs = searches.filter(function (search) { return search.product === key; });
      var signature = JSON.stringify([row, jobs, known, enabled, active]);
      if (view.signature === signature) return;
      view.signature = signature;
      var total = row.checked || 0, verified = row.verified_domains || 0;
      var tone = !active || !enabled || !total ? "" : verified === total ? "ok" : verified ? "warn" : "bad";
      view.details.dataset.tone = tone;
      view.subtitle.textContent = !known ? "Нет данных" : !active ? "Защита выключена"
        : !enabled ? "Общая защита выключена"
        : tone === "ok" ? "TLS подтверждён" : tone === "warn" ? "TLS частично"
        : tone === "bad" ? "TLS не подтверждён" : "Нет проверок";
      if (tone) {
        view.score.textContent = verified + "/" + total;
        view.subtitle.append(" ", view.score);
      }
      if (view.details.__foldMotion) view.details.__foldMotion.progress(1);
      var focused = doc.activeElement && doc.activeElement.parentElement;
      var focusedKey = focused && view.body.contains(focused) && focused.classList.contains("meta-technical")
        ? focused.dataset.key : "";
      section(view.body, signature, function () {
        var stats = el(doc, "dl", "meta-product-stats");
        metric(stats, "Домены в базе / в трафике", (row.domains || 0) + " / " + (row.observed || 0));
        metric(stats, "Домены с ответом DNS", (row.dns_ok || 0) + " / " + total);
        metric(stats, "Подтверждены IPv4 / IPv6", (row.ipv4 || 0) + " / " + (row.ipv6 || 0));
        metric(stats, "IP без подтверждения", row.unverified || 0);
        if (enabled && active) metric(stats, "DNS-записи R2O", row.pinned || 0);
        metric(stats, "Последняя проверка", checked(row.checked_at));
        var content = [stats];
        if (row.local_dns) {
          var dns = el(doc, "div", "meta-product-section");
          content.push(add(dns, el(doc, "h3", "", "Локальный DNS"),
            metaObservation(doc, "div", row.local_dns.host, "", row.local_dns.status, "", "", "")));
        }
        var aliases = list(row.dns_aliases);
        if (aliases.length) {
          var dnsAliases = el(doc, "div", "meta-product-section");
          var paths = el(doc, "ul", "meta-observations");
          aliases.forEach(function (path) {
            add(paths, metaObservation(doc, "li", path.service, list(path.targets).join(" → "),
              path.family === 6 ? "CNAME · IPv6" : "CNAME · IPv4", "", "", ""));
          });
          content.push(add(dnsAliases, el(doc, "h3", "", "DNS-алиасы"), paths));
        }
        if (row.last_failure) {
          var issue = el(doc, "div", "meta-product-section"), failure = row.last_failure;
          content.push(add(issue, el(doc, "h3", "", "Последний сбой"),
            metaObservation(doc, "div", failure.host, checked(failure.at),
              metaFailureLabel(str(failure.detail)), "warn", str(failure.detail), "last-failure")));
        }
        var samples = list(row.sample);
        if (samples.length) {
          var checks = el(doc, "div", "meta-product-section");
          var records = el(doc, "ul", "meta-observations");
          samples.forEach(function (item) {
            var address = item.address || {}, result = str(address.result);
            var confirmed = result.indexOf("TLS подтверждён") === 0 &&
              (typeof address.verified_at !== "number" ||
                (address.verified_at > 0 && address.verified_at === address.checked_at));
            var http = /\bHTTP ([1-5]\d{2})\b/.exec(result);
            var facts = [address.ip, address.asn && "AS" + address.asn, confirmed && http && "HTTP " + http[1]];
            add(records, metaObservation(doc, "li", item.host, facts.filter(Boolean).join(" · "),
              confirmed ? "TLS подтверждён" : metaFailureLabel(result), confirmed ? "ok" : "warn",
              confirmed ? "" : result, "sample:" + item.host + ":" + address.ip));
          });
          content.push(add(checks, el(doc, "h3", "", "Примеры проверок"), records));
        }
        if (jobs.length) {
          var discovery = el(doc, "div", "meta-product-section");
          var searchesList = el(doc, "ul", "meta-observations");
          jobs.forEach(function (job) {
            add(searchesList, metaObservation(doc, "li", job.host, "",
              job.phase || "Проверяем", "live", [job.plan, job.application, job.last_result].filter(Boolean).join("\n"),
              "discovery:" + job.host));
          });
          content.push(add(discovery, el(doc, "h3", "", "Подбор Discovery"), searchesList));
        }
        return content;
      });
      if (focusedKey) {
        var replacement = [].slice.call(view.body.querySelectorAll(".meta-technical")).find(function (node) {
          return node.dataset.key === focusedKey;
        });
        if (replacement) replacement.querySelector("summary").focus({ preventScroll: true });
      }
    });
    var sources = this.$("meta-protection-sources"), feed = list(sync.sources || status.sources);
    var sourcesKey = JSON.stringify([feed, activeSource]);
    if (sourcesKey === this.metaSourcesKey) return;
    this.metaSourcesKey = sourcesKey;
    var downloaded = feed.filter(function (source) {
      return source.origin === "downloaded" || (!source.origin && source.synced_at > 0);
    }).length;
    var bundled = feed.some(function (source) { return source.origin === "bundled"; });
    this.$("meta-protection-source-count").textContent = feed.length
      ? "Скачано " + downloaded + " из " + feed.length + (bundled ? " · Есть встроенная база" : "")
      : "Данные об источниках ещё не получены";
    var sourceDetails = sources.parentElement;
    if (sourceDetails.__foldMotion) sourceDetails.__foldMotion.progress(1);
    sources.replaceChildren.apply(sources, feed.map(function (source) {
      var origin = source.origin || (source.synced_at ? "downloaded" : "missing");
      var label = source.id === activeSource ? "Скачивается"
        : origin === "downloaded" ? source.error ? "Сохранённая копия" : "Скачан и проверен"
        : origin === "bundled" ? "Встроенная база"
        : source.error ? "Ошибка загрузки" : "Ещё не скачан";
      var state = el(doc, "span", "meta-source-status", label);
      state.dataset.tone = source.id === activeSource ? "live" : source.error || source.stale ? "warn"
        : origin === "downloaded" ? "ok" : "";
      var info = [
        source.entries > 0 && count(source.entries, "запись", "записи", "записей"),
        source.synced_at && checked(source.synced_at),
        source.stale && "Нужно обновить",
        source.error
      ].filter(Boolean).join(" · ");
      var row = add(el(doc, "li", "meta-source"), el(doc, "strong", "", metaSourceName(source.id)), state);
      if (info) add(row, el(doc, "span", "meta-subtitle", info));
      return row;
    }));
  };

  App.prototype.renderLists = function (m) {
    var self = this, b = this.$("lists-refresh");
    if (!b) return;
    var s = m ? m.snap : {}, on = s.controls_enabled === true && !this.failed;
    if (!this.listsBound) {
      this.listsBound = true;
      b.addEventListener("click", function () { self.act("lists-refresh"); });
    }
    var r = this.pending === "lists-refresh"
      || (s.control_state === "running" && this.lastAction === "Обновление базы IP РФ");
    b.disabled = !on || !!this.pending || s.control_state === "running";
    var p = this.$("lists-refresh-spinner");
    if (p) p.hidden = !r;
    var sync = this.$("lists-refresh-sync");
    if (sync) sync.hidden = !r;
    var state = this.$("lists-refresh-state");
    if (state) state.textContent = r ? "Обновление базы IP РФ…" : "";
    var card = b.closest(".overview-lists");
    if (card) card.setAttribute("aria-busy", r ? "true" : "false");
  };

  var ENDPOINTS = {
    start: "start", stop: "stop", restart: "restart", "clear-found": "clear-found",
    "telegram-enable": "telegram-enable", "telegram-disable": "telegram-disable",
    "telegram-mtproto-enable": "telegram-mtproto-enable",
    "telegram-mtproto-disable": "telegram-mtproto-disable",
    "telegram-check": "telegram-check",
    "telegram-check-extended": "telegram-check-extended",
    "meta-protection-on": "meta-protection-on", "meta-protection-off": "meta-protection-off",
    "meta-lists-refresh": "meta-lists-refresh",
    "lists-refresh": "lists-refresh"
  };

  /* ОПЕРАЦИИ, КОТОРЫЕ СПРАШИВАЮТ ДИАЛОГОМ.
     Второго нажатия кнопки (приём «Остановить движок?») здесь мало: то
     нажатие защищает от промаха, а здесь надо сказать, ЧТО именно исчезнет и
     что обратно это не вернуть. В подпись кнопки такой текст не влезает. */
  var CONFIRM = {
    "clear-found": {
      title: "Очистить подобранное?",
      text: "Будут удалены планы, привязки и история Discovery. "
          + "Подбор начнётся заново. Пользовательские настройки сохранятся.",
      yes: "Очистить"
    }
  };

  /* Спрашивает и зовёт done() только на согласие. Нативный <dialog> даёт Esc,
     ::backdrop и ловушку фокуса; где его нет — обычный confirm(), потому что
     необратимая операция обязана спросить ХОТЬ ЧЕМ-ТО, а не пройти молча. */
  App.prototype.ask = function (what, done) {
    var doc = this.doc, dlg = this.$("ask");
    if (!dlg || typeof dlg.showModal !== "function") {
      if (this.win.confirm(what.title + "\n\n" + what.text)) done();
      return;
    }
    var title = this.$("ask-title"), text = this.$("ask-text");
    var scope = this.$("exclusion-scope");
    if (scope) {
      scope.hidden = !what.scope;
      if (what.scope) {
        this.$("exclude-by-name").textContent = what.scope.host;
        this.$("exclude-by-ip").textContent = what.scope.ip;
        scope.querySelector("[value=host]").checked = true;
      }
    }
    if (title) title.textContent = what.title;
    if (text) text.textContent = what.text;
    var yes = dlg.querySelector('[data-ask="yes"]');
    var no = dlg.querySelector('[data-ask="no"]');
    if (yes) yes.replaceChildren(doc.createTextNode(what.yes));
    var agreed = false;
    function close() { agreed = false; dlg.close(); }
    function accept() { agreed = true; dlg.close(); }
    /* Слушатели снимаются на закрытии: диалог один на все операции, и
       оставленный слушатель применил бы прошлое согласие к новой. */
    function onClose() {
      if (yes) yes.removeEventListener("click", accept);
      if (no) no.removeEventListener("click", close);
      dlg.removeEventListener("close", onClose);
      if (agreed) done(what.scope && scope && scope.querySelector("[value=ip]").checked);
    }
    if (yes) yes.addEventListener("click", accept);
    if (no) no.addEventListener("click", close);
    dlg.addEventListener("close", onClose);
    dlg.showModal();
    if (no && no.focus) no.focus();   /* фокус на отказе, не на необратимом */
  };

  function normalizeWorkerInput(value) {
    var domain = str(value).trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\.?\/?$/, "");
    if (!domain || domain.length > 253) return null;
    var labels = domain.split("."), tld = labels[labels.length - 1];
    if (labels.length < 2 || tld.length < 2 || !/[a-z]/.test(tld)) return null;
    for (var i = 0; i < labels.length; i++) {
      if (labels[i].length < 1 || labels[i].length > 63 ||
          !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(labels[i])) return null;
    }
    return domain;
  }

  App.prototype.renderWorkerDialog = function () {
    var dialog = this.workerDialog;
    if (!dialog) return;
    var listNode = dialog.querySelector("[data-worker-list]");
    var input = dialog.querySelector("[data-worker-input]");
    var addButton = dialog.querySelector("[data-worker-add]");
    var saveButton = dialog.querySelector("[data-worker-save]");
    var note = dialog.querySelector("[data-worker-note]");
    if (!this.workerDomains) {
      input.disabled = addButton.disabled = saveButton.disabled = true;
      listNode.replaceChildren();
      note.textContent = "";
      return;
    }
    var editable = !!(this.m && this.m.snap.controls_enabled) && !this.pending;
    input.disabled = !editable || this.workerDomains.length >= 8;
    addButton.disabled = !editable || this.workerDomains.length >= 8;
    saveButton.disabled = !editable;
    listNode.replaceChildren();
    if (!this.workerDomains.length) {
      listNode.appendChild(el(this.doc, "li", "tg-worker-empty", "Пока нет добавленных доменов"));
    }
    var self = this;
    this.workerDomains.forEach(function (domain, index) {
      var row = el(self.doc, "li", "tg-worker-row");
      var name = el(self.doc, "span", "", domain);
      var remove = el(self.doc, "button", "tg-worker-remove", "Удалить");
      remove.type = "button";
      remove.disabled = !editable;
      remove.setAttribute("aria-label", "Удалить " + domain);
      remove.addEventListener("click", function () {
        self.workerDomains.splice(index, 1);
        self.renderWorkerDialog();
      });
      row.append(name, remove);
      listNode.appendChild(row);
    });
    if (note) {
      note.textContent = this.m && !this.m.snap.controls_enabled
        ? "Управление отключено в конфигурации. Список доступен только для просмотра."
        : this.workerDomains.length >= 8 ? "Добавлено 8 из 8 доменов." : "Можно вставить домен или ссылку на Worker. Чтобы добавить один домен, сразу нажмите «Сохранить».";
    }
  };

  App.prototype.openTelegramWorkers = function () {
    var self = this, doc = this.doc;
    if (this.pending) return;
    if (!this.workerDialog) {
      var dialog = this.workerDialog = el(doc, "dialog", "tg-worker-dialog");
      dialog.setAttribute("aria-labelledby", "tg-worker-title");
      var heading = el(doc, "h2", "", "Мои Workers");
      heading.id = "tg-worker-title";
      var intro = el(doc, "p", "tg-worker-intro", "Добавьте до 8 доменов Cloudflare Worker. После сохранения перезапустится Telegram-прокси.");
      var listNode = el(doc, "ul", "tg-worker-list");
      listNode.setAttribute("data-worker-list", "");
      var field = el(doc, "label", "tg-worker-field", "Домен Worker");
      var input = el(doc, "input", "");
      input.type = "text";
      input.autocomplete = "url";
      input.spellcheck = false;
      input.placeholder = "my-worker.example.com";
      input.setAttribute("data-worker-input", "");
      input.id = field.htmlFor = "tg-worker-domain";
      input.autocapitalize = "none";
      input.setAttribute("aria-describedby", "tg-worker-note tg-worker-message");
      field.appendChild(input);
      var targetsLabel = el(doc, "label", "tg-worker-field", "D2O_TG_5222_TARGETS · переменная Text в Cloudflare");
      var targets = el(doc, "input", "");
      targets.id = targetsLabel.htmlFor = "tg-worker-targets";
      targets.readOnly = true;
      targets.setAttribute("data-worker-targets", "");
      targetsLabel.appendChild(targets);
      var copy = el(doc, "button", "btn", "Скопировать IP для TCP 5222");
      copy.type = "button";
      copy.disabled = true;
      copy.setAttribute("data-worker-copy", "");
      var targetsNote = el(doc, "p", "tg-worker-note");
      targetsNote.setAttribute("data-worker-map", "");
      targetsNote.setAttribute("aria-live", "polite");
      copy.addEventListener("click", function () {
        function copied() { targetsNote.textContent = "IP скопированы. Вставьте строку в переменную Worker и нажмите Deploy."; }
        function select() {
          targets.focus(); targets.select();
          try { if (doc.execCommand("copy")) { copied(); return; } } catch (_) {}
          targetsNote.textContent = "Адреса выделены. Скопируйте их вручную.";
        }
        var clipboard = self.win.navigator.clipboard;
        if (clipboard && clipboard.writeText) clipboard.writeText(targets.value).then(copied, select);
        else select();
      });
      var addButton = el(doc, "button", "btn", "Добавить домен");
      addButton.type = "button";
      addButton.setAttribute("data-worker-add", "");
      var note = el(doc, "p", "tg-worker-note", "");
      note.id = "tg-worker-note";
      note.setAttribute("data-worker-note", "");
      var message = el(doc, "p", "tg-worker-message", "");
      message.id = "tg-worker-message";
      message.setAttribute("aria-live", "polite");
      var cancel = el(doc, "button", "btn", "Отмена");
      cancel.type = "button";
      var save = el(doc, "button", "btn", "Сохранить");
      save.type = "button";
      save.setAttribute("data-variant", "primary");
      save.setAttribute("data-worker-save", "");
      var footer = el(doc, "div", "tg-worker-footer");
      footer.append(cancel, save);
      dialog.append(heading, intro, listNode, field, addButton, note, targetsLabel, copy, targetsNote, message, footer);
      doc.body.appendChild(dialog);
      dialog.addEventListener("close", function () {
        if (!dialog.open) self.workerLoad?.abort();
      });
      input.addEventListener("input", function () {
        if (input.hasAttribute("aria-invalid")) {
          input.removeAttribute("aria-invalid");
          message.textContent = "";
        }
      });
      function addDomain() {
        if (input.disabled) return false;
        var domain = normalizeWorkerInput(input.value);
        if (!domain || self.workerDomains.includes(domain)) {
          message.textContent = domain ? "Этот домен уже добавлен." : "Введите корректный домен, например my-worker.example.com.";
          input.setAttribute("aria-invalid", "true");
          input.focus();
          return;
        }
        if (self.workerDomains.length >= 8) { message.textContent = "Можно добавить не больше 8 доменов."; return; }
        input.removeAttribute("aria-invalid");
        self.workerDomains.push(domain);
        input.value = "";
        message.textContent = "";
        self.renderWorkerDialog();
        input.focus();
        return true;
      }
      addButton.addEventListener("click", addDomain);
      input.addEventListener("keydown", function (event) {
        if (!event.isComposing && event.key === "Enter") { event.preventDefault(); addDomain(); }
      });
      cancel.addEventListener("click", function () { dialog.close(); });
      save.addEventListener("click", function () {
        if (input.value.trim() && !addDomain()) return;
        self.saveTelegramWorkers(message);
      });
    }
    var dialog = this.workerDialog;
    var message = dialog.querySelector(".tg-worker-message");
    var targetField = dialog.querySelector("[data-worker-targets]");
    var copyButton = dialog.querySelector("[data-worker-copy]");
    var mapNote = dialog.querySelector("[data-worker-map]");
    copyButton.disabled = true;
    targetField.value = "";
    mapNote.textContent = "";
    this.workerLoad?.abort();
    var load = this.workerLoad = new AbortController();
    this.workerDomains = null;
    var field = dialog.querySelector("[data-worker-input]");
    field.value = "";
    field.removeAttribute("aria-invalid");
    this.renderWorkerDialog();
    message.textContent = "Загружаем список…";
    if (typeof dialog.showModal === "function") dialog.showModal();
    this.win.fetch("/api/telegram/workers", { cache: "no-store", signal: load.signal })
      .then(function (reply) {
        return reply.json().then(function (body) {
          if (load.signal.aborted || !dialog.open) return;
          if (!reply.ok || !Array.isArray(body.domains)) throw new Error(body.message || "Не удалось загрузить домены");
          self.workerDomains = body.domains.slice(0, 8);
          var map = body.tcp_5222;
          if (map && Array.isArray(map.addresses)) {
            var date = new Date(map.date * 1000).toLocaleDateString("ru-RU");
            targetField.value = map.addresses.join(",");
            copyButton.disabled = map.stale || !targetField.value;
            mapNote.textContent = "Карта от " + date + ". " + (map.stale ? "Карта устарела." :
              map.addresses.length ? "Адресов для TCP 5222 — " + map.addresses.length + "." :
                "Telegram не указал адреса для TCP 5222.");
          } else { mapNote.textContent = "Карта адресов Telegram пока недоступна."; }
          message.textContent = "";
          self.renderWorkerDialog();
        });
      })
      .catch(function (error) {
        if (!load.signal.aborted && dialog.open) message.textContent = str(error && error.message) || "Не удалось загрузить список Workers.";
      });
  };

  App.prototype.saveTelegramWorkers = function (message) {
    var self = this;
    if (!this.workerDomains || this.pending || !(this.m && this.m.snap.controls_enabled)) return;
    this.pending = "telegram-workers";
    this.renderTelegram(this.m, true);
    this.renderWorkerDialog();
    this.win.fetch("/api/telegram/workers", {
      method: "POST", cache: "no-store", headers: postHeaders(true),
      body: JSON.stringify({ domains: this.workerDomains })
    }).then(function (reply) {
      return reply.json().catch(function () { return {}; }).then(function (body) {
        if (!reply.ok) throw new Error(str(body.message) || "Не удалось сохранить Workers.");
        self.workerDialog.close();
        self.flash = { tone: "info", text: str(body.message) || "Настройки Workers сохранены.", at: Date.now() };
      });
    }).catch(function (error) {
      message.textContent = str(error && error.message) || "Не удалось сохранить список Workers.";
    }).then(function () {
      self.pending = null;
      self.renderTelegram(self.m, true);
      self.renderWorkerDialog();
      self.renderNotice();
      self.poll();
      self.win.setTimeout(function () { self.poll(); }, 800);
    });
  };

  var CF_PROXY_MODES = {
    own: "Только свои",
    public: "Только публичные (Flowseal)",
    mixed: "Свои и публичные"
  };

  function proxyDomainStatus(domain, report) {
    var route = report.route || {};
    if (route.state === "healthy" && typeof route.mtproto_ms === "number") {
      return domain + " · MTProto подтверждён · DC" + report.dc + " · " +
        (typeof route.first_response_ms === "number" ? route.first_response_ms : route.mtproto_ms) + " мс до ответа";
    }
    return domain + " · DC" + report.dc + " · " + (str(route.reason) || "Ответ MTProto не получен");
  }

  App.prototype.openTelegramProxy = function () {
    if (this.pending || this.proxyDialog) return;
    var self = this, doc = this.doc;
    var dialog = this.proxyDialog = el(doc, "dialog", "tg-worker-dialog tg-proxy-dialog");
    dialog.setAttribute("aria-labelledby", "tg-proxy-title");
    var heading = el(doc, "h2", "", "Домены CF Proxy");
    heading.id = "tg-proxy-title";
    var form = el(doc, "form", "tg-proxy-form");
    var modeField = el(doc, "label", "tg-proxy-mode", "Источники доменов");
    var mode = el(doc, "select", "");
    mode.id = modeField.htmlFor = "tg-proxy-mode";
    mode.name = "mode";
    Object.keys(CF_PROXY_MODES).forEach(function (value) {
      var option = el(doc, "option", "", CF_PROXY_MODES[value]);
      option.value = value;
      mode.appendChild(option);
    });
    modeField.appendChild(mode);
    var ownSection = el(doc, "section", "tg-proxy-section");
    var ownHeader = el(doc, "div", "tg-proxy-section-head");
    var ownHeading = el(doc, "h3", "", "Свои домены");
    var own = el(doc, "ul", "tg-proxy-list");
    var empty = el(doc, "p", "tg-worker-empty", "Пока нет своих доменов");
    var publicSection = el(doc, "details", "tg-proxy-section tg-proxy-public");
    var publicTitle = el(doc, "summary", "tg-proxy-section-head");
    var publicCount = el(doc, "span", "tg-proxy-count");
    publicTitle.append(el(doc, "span", "", "Публичный пул Flowseal"), publicCount, icon(doc, "chevron"));
    var publicList = el(doc, "ul", "tg-proxy-list");
    var publicEmpty = el(doc, "p", "tg-worker-empty", "Публичный список пока недоступен.");
    publicSection.append(publicTitle, publicList, publicEmpty);
    var message = el(doc, "p", "tg-proxy-result", "Загружаем настройки…");
    message.id = "tg-proxy-result";
    message.setAttribute("role", "status");
    message.setAttribute("aria-live", "polite");
    var footer = el(doc, "div", "tg-worker-footer");
    function button(text, variant) {
      var result = el(doc, "button", "btn", text);
      result.type = "button";
      if (variant) result.setAttribute("data-variant", variant);
      return result;
    }
    var addDomain = button("Добавить", "ghost");
    addDomain.prepend(icon(doc, "plus"));
    var close = button("Отмена", "ghost");
    var save = button("Сохранить", "primary");
    save.type = "submit";
    ownHeader.append(ownHeading, addDomain);
    ownSection.append(ownHeader, own, empty);
    footer.append(close, save);
    form.append(modeField, ownSection, publicSection, message, footer);
    dialog.append(heading, form);
    doc.body.appendChild(dialog);
    var rows = [], publicChecks = [];
    var settings = null, checking = false, saving = false, publicKey = "";

    function snap() { return self.m ? self.m.snap : {}; }
    function configured() {
      var current = snap();
      return !!current.controls_enabled && current.control_state !== "running" && !self.pending;
    }
    function activeDomains() {
      var stats = snap().telegram_stats;
      return list(stats && stats.cf_domain_pool && stats.cf_domain_pool.domains);
    }
    function updateButtons() {
      var editable = !!settings && configured() && !saving;
      var canCheck = editable && !checking && snap().telegram_running;
      var active = activeDomains();
      mode.disabled = !editable;
      addDomain.disabled = !editable;
      save.disabled = !editable || checking;
      close.disabled = saving;
      empty.hidden = rows.length > 0;
      empty.textContent = mode.value === "own"
        ? "Добавьте свой домен. В этом режиме пул пуст." : "Пока нет своих доменов";
      publicSection.hidden = !settings || mode.value === "own";
      rows.forEach(function (entry) {
        entry.input.disabled = !editable;
        entry.remove.disabled = !editable;
        entry.check.disabled = !canCheck || active.indexOf(normalizeProxyInput(entry.input.value)) < 0;
      });
      publicChecks.forEach(function (b) { b.disabled = !canCheck; });
    }
    function setMessage(text, tone) {
      message.textContent = text;
      message.setAttribute("data-tone", tone || "idle");
    }
    function checkDomain(domain) {
      if (!domain || checking || !configured() || !snap().telegram_running) return;
      checking = true;
      setMessage(domain + " · проверяем MTProto…");
      updateButtons();
      self.win.fetch("/api/telegram/cf-proxy/check", {
        method: "POST", cache: "no-store", headers: postHeaders(true),
        body: JSON.stringify({ domain: domain })
      }).then(function (reply) {
        return reply.json().then(function (report) {
          if (!reply.ok) throw new Error(report.message || "Не удалось выполнить проверку");
          if (report.domain !== domain || !report.route) throw new Error("Прокси вернул результат для другого домена");
          setMessage(proxyDomainStatus(domain, report), report.route.state === "healthy" ? "ok" : "bad");
        });
      }).catch(function (error) {
        setMessage(domain + " · " + (str(error && error.message) || "Проверка не завершилась"), "bad");
      }).then(function () {
        checking = false;
        updateButtons();
      });
    }
    function addRow(domain) {
      var row = el(doc, "li", "tg-proxy-row");
      var input = el(doc, "input", "");
      input.type = "text";
      input.name = "domain";
      input.value = domain;
      input.maxLength = 263;
      input.placeholder = "proxy.example.com";
      input.autocapitalize = "none";
      input.spellcheck = false;
      input.setAttribute("aria-label", "Свой домен CF Proxy");
      var check = button("Проверить", "ghost"), remove = button("", "ghost");
      remove.classList.add("tg-proxy-remove");
      remove.setAttribute("aria-label", "Удалить домен");
      remove.title = "Удалить домен";
      remove.appendChild(icon(doc, "erase"));
      var controls = el(doc, "div", "tg-proxy-row-actions");
      controls.append(check, remove);
      row.append(input, controls);
      own.appendChild(row);
      var entry = { input: input, check: check, remove: remove };
      rows.push(entry);
      check.addEventListener("click", function () { checkDomain(normalizeProxyInput(input.value)); });
      remove.addEventListener("click", function () {
        rows.splice(rows.indexOf(entry), 1);
        row.remove();
        updateButtons();
        addDomain.focus();
      });
      input.addEventListener("input", function () {
        if (input.hasAttribute("aria-invalid")) {
          input.removeAttribute("aria-invalid");
          input.removeAttribute("aria-describedby");
          setMessage("");
        }
        updateButtons();
      });
      return input;
    }
    function renderPublic() {
      // Общий снимок пула содержит свои имена лишь в режиме «Свои и публичные».
      var domains = settings.mode === "own" ? [] : activeDomains().filter(function (domain) {
        return settings.mode === "public" || settings.domains.indexOf(domain) < 0;
      });
      var key = settings.mode + ":" + domains.join(",");
      if (key === publicKey) return;
      publicKey = key;
      publicChecks = [];
      publicList.replaceChildren();
      domains.forEach(function (domain) {
        var row = el(doc, "li", "tg-proxy-row");
        var check = button("Проверить", "ghost");
        check.setAttribute("aria-label", "Проверить " + domain);
        check.addEventListener("click", function () { checkDomain(domain); });
        row.append(el(doc, "span", "tg-proxy-domain", domain), check);
        publicList.appendChild(row);
        publicChecks.push(check);
      });
      publicCount.textContent = domains.length;
      publicEmpty.hidden = domains.length > 0;
    }
    dialog.__refreshDomains = function () {
      if (settings) renderPublic();
      updateButtons();
    };
    function normalizeProxyInput(value) {
      return normalizeWorkerInput(str(value).trim().replace(/\.+$/, ""));
    }
    addDomain.addEventListener("click", function () {
      var input = addRow("");
      updateButtons();
      input.focus();
    });
    mode.addEventListener("change", function () {
      if (mode.value === "public") publicSection.open = true;
      updateButtons();
    });
    close.addEventListener("click", function () { dialog.close(); });
    dialog.addEventListener("cancel", function (event) { if (saving) event.preventDefault(); });
    dialog.addEventListener("close", function () { self.proxyDialog = null; dialog.remove(); });
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      if (!settings || !configured() || checking || saving) return;
      var domains = [];
      for (var i = 0; i < rows.length; i++) {
        var input = rows[i].input;
        var domain = normalizeProxyInput(input.value);
        if (!domain) {
          input.setAttribute("aria-invalid", "true");
          input.setAttribute("aria-describedby", message.id);
          setMessage("Введите домен без порта и пути.", "bad");
          input.focus();
          return;
        }
        if (domains.indexOf(domain) < 0) domains.push(domain);
      }
      saving = true;
      self.pending = "telegram-cf-proxy";
      setMessage("Сохраняем настройки…");
      updateButtons();
      self.win.fetch("/api/telegram/cf-proxy", {
        method: "POST", cache: "no-store", headers: postHeaders(true),
        body: JSON.stringify({ mode: mode.value, domains: domains })
      }).then(function (reply) {
        return reply.json().then(function (body) {
          if (!reply.ok) throw new Error(body.message || "Не удалось сохранить настройки");
          self.flash = { tone: "info", text: body.message, at: Date.now() };
          dialog.close();
        });
      }).catch(function (error) {
        setMessage(str(error && error.message) || "Не удалось сохранить настройки", "bad");
      }).then(function () {
        saving = false;
        self.pending = null;
        updateButtons();
        self.renderNotice();
        self.poll();
      });
    });
    updateButtons();
    dialog.showModal();
    this.win.fetch("/api/telegram/cf-proxy", { cache: "no-store" }).then(function (reply) {
      return reply.json().then(function (body) {
        if (!reply.ok || !Array.isArray(body.domains) || !CF_PROXY_MODES[body.mode]) {
          throw new Error(body.message || "Не удалось загрузить список доменов");
        }
        settings = body;
        mode.value = body.mode;
        publicSection.open = body.mode === "public";
        body.domains.forEach(addRow);
        renderPublic();
        setMessage("");
        updateButtons();
      });
    }).catch(function (error) { setMessage(str(error && error.message) || "Не удалось загрузить настройки", "bad"); });
  };

  /* Неудавшаяся команда — короткое покачивание её кнопки рядом с текстом ошибки. */
  App.prototype.shake = function (action) {
    if (!Motion.on()) return;
    var b = this.doc.querySelector('[data-control="' + action + '"]');
    if (b) Motion.g.fromTo(b, { x: 0 }, { x: 7, duration: 0.6, ease: global.CustomWiggle ? "r2oShake" : "power1.inOut", clearProps: "transform" });
  };

  App.prototype.act = function (action, confirmed) {
    var self = this;
    if (action === "telegram-workers") { this.openTelegramWorkers(); return; }
    if (action === "telegram-cf-proxy") { this.openTelegramProxy(); return; }
    if (action === "telegram-mtproto-link") { this.openTelegramMtproto(); return; }
    if (action === "cancel") { this.armed = null; this.renderActions(); return; }
    if (CONFIRM[action] && !confirmed) {
      if (this.pending) return;
      this.ask(CONFIRM[action], function () { self.act(action, true); });
      return;
    }
    if (action === "stop" && this.armed !== "stop") {
      this.armed = "stop";
      this.renderActions();
      this.win.setTimeout(function () { if (self.armed === "stop") { self.armed = null; self.renderActions(); } }, 6000);
      return;
    }
    this.armed = null;
    var endpoint = ENDPOINTS[action] || (/^meta-product\/(facebook|instagram|whatsapp|messenger|threads|quest|fbcdn)\/(on|off)$/.test(action) ? action : null);
    if (!endpoint || this.pending) return;
    this.pending = action;
    this.renderActions();
    this.renderMetaProtection(this.m);
    this.renderLists(this.m);
    this.renderTelegram(this.m, true);
    this.win.fetch("/api/control/" + endpoint, { method: "POST", cache: "no-store", headers: postHeaders(false) })
      .then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (body) {
          if (body.action) self.lastAction = str(body.action);
          if (r.ok && ENGINE_TRANSITIONS[action]) self.engineCommand = action;
          if (!r.ok) self.shake(action);
          self.flash = {
            tone: r.ok ? "info" : "bad",
            text: str(body.message) || (r.ok ? "Команда принята" : "Команда не выполнена (HTTP " + r.status + ")"),
            what: str(body.action),
            at: Date.now()
          };
        });
      })
      .catch(function () {
        self.shake(action);
        self.flash = { tone: "bad", text: "Панель не ответила на команду. Состояние ниже — последнее полученное.", at: Date.now() };
      })
      .then(function () {
        self.pending = null;
        self.renderActions();
        self.renderMetaProtection(self.m);
        self.renderLists(self.m);
        self.renderNotice();
        self.poll();
        self.win.setTimeout(function () { self.poll(); }, 800);
      });
  };

  /* ─── Уведомление ─── */

  App.prototype.renderNotice = function () {
    var doc = this.doc, n = this.$("notice");
    var parts = null, tone = null;
    var now = Date.now();
    var stale = this.lastOk && now - this.lastOk > STALE_MS;
    doc.body.setAttribute("data-stale", String(!!(this.failed && (this.accessDenied || stale || !this.lastOk))));
    if (this.failed && this.accessDenied) {
      // Keep the original tab and its drafts. A new login restores polling on return.
      var login = this.accessDenied === 401;
      var link = el(doc, "a", "btn", login ? "Войти снова" : "Проверить доступ");
      link.href = "/";
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      tone = "bad";
      parts = [el(doc, "b", "", login ? "Для мониторинга нужно снова войти в панель." :
        "Доступ из этой сети закрыт. Проверьте настройки удалённого доступа."), link];
    } else if (this.failed && !this.lastOk) {
      tone = "bad"; parts = [el(doc, "b", "", "Панель не получает состояние."), " Повторяем запрос каждые две секунды."];
    } else if (this.failed && stale) {
      tone = "bad";
      parts = [el(doc, "b", "", "Нет ответа от панели."), " Показан снимок, полученный " + ago(now - this.lastOk) + "."];
    } else if (this.m && this.m.snap.control_state === "running" && !(this.flash && now - this.flash.at < 1500)) {
      tone = "info"; parts = [el(doc, "b", "", "Выполняется команда службы."), " Управление станет доступно, когда она завершится."];
    } else if (this.flash && now - this.flash.at < 8000) {
      tone = this.flash.tone;
      parts = [this.flash.what ? el(doc, "b", "", this.flash.what + ".") : null, " " + this.flash.text];
    } else if (this.m && this.m.snap.preview) {
      tone = "info"; parts = [el(doc, "b", "", "Демонстрационные данные."), " Это локальный стенд, а не роутер."];
    } else if (this.m && this.m.engine && !this.m.fresh) {
      tone = "warn"; parts = [el(doc, "span", "", "Цифры в обзоре показаны по последнему полученному снимку.")];
    }
    if (this.monitorOnly && this.m && !this.accessDenied) {
      var snap = this.m.snap;
      var tg = !this.failed && TG[snap.telegram_status];
      var badge = el(doc, "span", "meta-chip", "Telegram · " + (tg ? tg.word : "Нет данных"));
      badge.dataset.tone = tg ? tg.lamp : "idle";
      if (!parts) {
        tone = "info";
        parts = [el(doc, "b", "", "Только просмотр"), "Управление можно включить в «Системе» из домашней сети."];
      }
      parts.push(el(doc, "span", "monitor-version", releaseLabel(snap.version)), badge);
    }
    if (!parts) {
      if (n.hidden || n.__closing) return;
      if (Motion.on()) {
        n.__closing = true;
        Motion.g.to(n, { height: 0, paddingTop: 0, paddingBottom: 0, autoAlpha: 0, duration: 0.3, ease: "power2.in", onComplete: function () {
          n.__closing = false; n.hidden = true; n.replaceChildren(); Motion.g.set(n, { clearProps: "all" });
        } });
      } else { n.hidden = true; n.replaceChildren(); }
      return;
    }
    var key = tone + "|" + parts.map(function (x) { return x && x.textContent !== undefined ? x.textContent : String(x); }).join("");
    if (key === n.__r2oKey && !n.hidden && !n.__closing) return;
    n.__r2oKey = key;
    var appearing = n.hidden || n.__closing;
    if (n.__closing) { Motion.g.killTweensOf(n); n.__closing = false; Motion.g.set(n, { clearProps: "all" }); }
    n.hidden = false;
    n.setAttribute("data-tone", tone);
    n.replaceChildren();
    add.apply(null, [n].concat(parts));
    if (appearing && Motion.on()) Motion.g.from(n, { height: 0, paddingTop: 0, paddingBottom: 0, autoAlpha: 0, duration: 0.28, clearProps: "all" });
  };

  /* ─── Сейчас ─── */

  App.prototype.renderNow = function (m) {
    var doc = this.doc;
    var title = this.$("now-title");
    var unavailable = this.failed || m.engine && !m.fresh;
    var headline = unavailable ? ["Состояние ", "неизвестно"] : m.headline;
    var tone = unavailable ? "idle" : m.tone;
    var key = JSON.stringify(headline);
    if (title.__r2oKey !== key) {
      var previous = title.__r2oKey;
      title.__r2oKey = key;
      title.replaceChildren(doc.createTextNode(headline[0]), el(doc, "em", "", headline[1]));
      if (previous && discoveryMotion(title)) {
        title.animate([{ opacity: .5, transform: "translateY(3px)" }, { opacity: 1, transform: "none" }],
          { duration: 170, easing: "ease-out" });
      }
    }
    title.dataset.tone = tone;
    var lede = unavailable ? "Свежий снимок движка пока недоступен." : m.lede;
    if (this.$("now-lede").textContent !== lede) this.$("now-lede").textContent = lede;
    this.$("status-panel").dataset.tone = tone;
    var current = unavailable || !m.engine || !m.linked ? null : m;
    this.renderDiscoveryMetrics(current);

    if (!this.monitorOnly) this.renderSearches(m);
  };

  function discoveryMotion(node) {
    return !node.ownerDocument.hidden && !node.closest("[hidden]") &&
      typeof node.animate === "function" && !global.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  function searchKey(search) {
    return JSON.stringify([search.target, search.family, search.transport, search.ip, search.port]);
  }

  var DISCOVERY_SLOT_GROUP = 6;
  var DISCOVERY_SLOT_MAX = 64;

  function animateDiscoverySlots(cells, before) {
    cells.forEach(function (cell) {
      if (cell.__layout) {
        cell.__layout.cancel();
        cell.__layout = null;
      }
    });
    var after = cells.map(function (cell) { return cell.getBoundingClientRect(); });
    cells.forEach(function (cell, index) {
      var start = before[index], end = after[index];
      if (!end.width || !end.height) return;
      if (!start) {
        cell.__layout = cell.animate([
          { transform: "translateY(4px) scale(.72)", opacity: 0 },
          { transform: "none", opacity: cell.hasAttribute("data-preview") ? .62 : 1 }
        ], { duration: 340, delay: 95 + (index - before.length) % DISCOVERY_SLOT_GROUP * 30, easing: "ease-out", fill: "backwards" });
        return;
      }
      var dx = start.left - end.left, dy = start.top - end.top;
      var sx = start.width / end.width, sy = start.height / end.height;
      if (Math.abs(dx) < .5 && Math.abs(dy) < .5 && Math.abs(sx - 1) < .01 && Math.abs(sy - 1) < .01) return;
      cell.__layout = cell.animate([
        { transform: "translate(" + dx + "px, " + dy + "px) scale(" + sx + ", " + sy + ")" },
        { transform: "none" }
      ], { duration: 460, easing: "ease-in-out" });
    });
  }

  App.prototype.renderDiscoverySlots = function (active, limit) {
    var doc = this.doc, slots = this.$("discovery-slots");
    if (slots.__active === active && slots.__limit === limit) return;
    var hasPrevious = Number.isSafeInteger(slots.__active) && slots.__active >= 0
      && Number.isSafeInteger(slots.__limit) && slots.__limit > 0;
    var reachedLimit = hasPrevious && slots.__active < slots.__limit && active >= limit;
    slots.__active = active;
    slots.__limit = limit;

    var usable = Number.isSafeInteger(active) && active >= 0 && Number.isSafeInteger(limit) && limit > 0;
    slots.toggleAttribute("data-unavailable", !usable);
    var status = this.$("discovery-capacity-status");
    if (!usable) {
      status.textContent = "Нет данных";
      status.removeAttribute("data-full");
      slots.setAttribute("aria-label", "Загрузка слотов неизвестна");
      return;
    }

    var actual = Math.min(limit, DISCOVERY_SLOT_MAX);
    var filled = Math.min(active, limit) * actual / limit;
    var group = Math.floor(filled / DISCOVERY_SLOT_GROUP);
    var count = Math.min(DISCOVERY_SLOT_MAX, Math.max(actual, group ? (group + 1) * DISCOVERY_SLOT_GROUP : actual));
    var moving = hasPrevious && discoveryMotion(slots);
    var before = moving && slots.__visible !== count
      ? Array.from(slots.children).slice(0, slots.__visible).map(function (cell) { return cell.getBoundingClientRect(); })
      : null;
    slots.__visible = count;
    var free = Math.max(0, limit - active);
    status.textContent = active > limit ? "Активны " + active + " при лимите " + limit
      : free ? "Свободно " + free : "Все " + limit + " заняты";
    status.toggleAttribute("data-full", free === 0);
    slots.title = count > actual ? "Пунктиром показаны ячейки вне текущего лимита" : "";
    var occupancy = active > limit ? status.textContent : "Занято " + active + " из " + limit + " слотов замеров";
    slots.setAttribute("aria-label", occupancy + (slots.title ? ". " + slots.title : ""));
    slots.style.setProperty("--slot-columns", String(Math.min(count, 18)));
    slots.toggleAttribute("data-compact", count > DISCOVERY_SLOT_GROUP);
    slots.toggleAttribute("data-dense", count > DISCOVERY_SLOT_GROUP * 2);
    while (slots.children.length < count) {
      var cell = el(doc, "span", "discovery-slot");
      add(cell, el(doc, "span", "discovery-slot-fill"), el(doc, "span", "discovery-slot-signal"));
      slots.appendChild(cell);
    }
    var pulsesLeft = moving ? 16 : 0;
    Array.from(slots.children).forEach(function (cell, index) {
      cell.hidden = index >= count;
      if (cell.hidden && cell.__layout) {
        cell.__layout.cancel();
        cell.__layout = null;
      }
      var fill = Math.max(0, Math.min(1, filled - index));
      var style = cell.firstElementChild.style;
      var previous = Number(style.getPropertyValue("--slot-fill"));
      var signal = cell.lastElementChild;
      if (previous !== fill) style.setProperty("--slot-fill", String(fill));
      cell.toggleAttribute("data-occupied", fill > 0);
      cell.toggleAttribute("data-preview", index >= actual && index < count);
      if (cell.hidden || fill === 0) {
        if (signal.__animation) signal.__animation.cancel();
        signal.__animation = null;
        return;
      }
      if (!pulsesLeft || (!reachedLimit && fill <= previous)) return;
      pulsesLeft--;
      if (signal.__animation) signal.__animation.cancel();
      signal.__animation = signal.animate(reachedLimit ? [
        { transform: "scale(.84)", opacity: 0 },
        { transform: "scale(1)", opacity: .95, offset: .34 },
        { transform: "scale(1)", opacity: 0 }
      ] : [
        { transform: "translateX(-70%)", opacity: 0 },
        { opacity: 1, offset: .26 },
        { transform: "translateX(68%)", opacity: 0 }
      ], { duration: reachedLimit ? 440 : 500, delay: reachedLimit ? 180 + Math.min(index % 16, 9) * 43 : 0, easing: "ease-out" });
    });
    if (before) animateDiscoverySlots(Array.from(slots.children).slice(0, count), before);
  };

  function renderDiscoveryReading(value, next, limit, moving) {
    var previous = value.__number, previousLimit = value.__limit;
    if (previous === next && previousLimit === limit) return;
    value.__number = next;
    value.__limit = limit;

    var reading = value.firstElementChild;
    if (reading.__animation) {
      reading.__animation.cancel();
      reading.__animation = null;
    }
    if (value.__outgoing) {
      value.__outgoing.__animation.cancel();
      value.__outgoing.remove();
      value.__outgoing = null;
    }

    var animate = moving && next !== null;
    var direction = (previous === next ? limit - previousLimit : next - previous) < 0 ? -1 : 1;
    var timing = { duration: 360, easing: "ease-out" };
    if (animate && Number.isFinite(previous)) {
      var outgoing = reading.cloneNode(true);
      outgoing.classList.add("metric-reading-outgoing");
      outgoing.firstElementChild.removeAttribute("class");
      outgoing.setAttribute("aria-hidden", "true");
      value.appendChild(outgoing);
      value.__outgoing = outgoing;
      outgoing.__animation = outgoing.animate([
        { opacity: 1, transform: "translateY(0)" },
        { opacity: 0, transform: "translateY(" + -direction * 85 + "%)" }
      ], timing);
      outgoing.__animation.onfinish = function () {
        outgoing.remove();
        if (value.__outgoing === outgoing) value.__outgoing = null;
      };
    }

    reading.firstElementChild.textContent = next === null ? "—" : String(next);
    if (next >= 10000) reading.title = String(next);
    else reading.removeAttribute("title");
    if (reading.children[1]) reading.children[1].textContent = limit === null ? "" : " / " + limit;
    if (animate) {
      var animation = reading.animate([
        { opacity: .25, transform: "translateY(" + direction * 85 + "%)" },
        { opacity: 1, transform: "translateY(0)" }
      ], timing);
      reading.__animation = animation;
      animation.onfinish = function () {
        if (reading.__animation === animation) reading.__animation = null;
      };
    }
  }

  // Историю отдаёт роутер. Не соединяем точки через пропущенные интервалы.
  App.prototype.renderCpuHistory = function (used) {
    var plot = this.$("cpu-plot");
    if (!plot) return;
    var now = this.received;
    if (!this.cpuHistory) this.cpuHistory = [];
    var samples = this.cpuHistory;
    var history = this.status && this.status.snapshot && this.status.snapshot.cpu_history;
    // Полный снимок заменяет старую шкалу даже после перезапуска панели.
    plot.cpuEnd = null;
    if (Array.isArray(history)) {
      samples.length = 0;
      plot.cpuEnd = now;
      for (var i = 0; i + 1 < history.length; i += 2) {
        var age = history[i], value = history[i + 1];
        if (!Number.isInteger(age) || age < 0 || age > 300000 ||
            !Number.isInteger(value) || value < 0 || value > 100) continue;
        if (!samples.length || now - age > samples[samples.length - 1].at)
          samples.push({ at: now - age, value: value });
      }
    } else {
      // Совместимость с предыдущей версией API.
      if (used === null || (samples.length && samples[samples.length - 1].at > now)) samples.length = 0;
      while (samples.length && samples[0].at < now - 300000) samples.shift();
      if (used !== null) {
        if (samples.length && samples[samples.length - 1].at === now) samples.pop();
        samples.push({ at: now, value: used });
        if (samples.length > 300) samples.shift();
      }
    }
    if (!plot.refresh) {
      var ranges = this.$("cpu-ranges"), svg = this.$("cpu-chart");
      var line = svg.querySelector(".cpu-path"), area = svg.querySelector(".cpu-area");
      var axis = plot.nextElementSibling, last = plot.querySelector(".cpu-last");
      var cursor = plot.querySelector(".cpu-cursor"), span = 60000, points = [];
      function changeRange(event) {
        var button = event.target.closest("button[data-seconds]");
        if (!button || button.getAttribute("aria-pressed") === "true") return;
        for (var option of ranges.children) option.setAttribute("aria-pressed", String(option === button));
        span = Number(button.dataset.seconds) * 1000;
        axis.firstElementChild.textContent = span === 60000 ? "−60 с" : "−5 мин";
        axis.children[1].textContent = span === 60000 ? "−30 с" : "−2,5 мин";
        plot.refresh();
        if (discoveryMotion(svg)) svg.animate([{ opacity: .35 }, { opacity: 1 }], { duration: 180 });
      }
      ranges.addEventListener("click", changeRange);
      var pointerX = null, keyboardAt = null;
      function updateCursor() {
        var index = points.length - 1;
        plot.tabIndex = points.length ? 0 : -1;
        plot.setAttribute("aria-valuemax", String(Math.max(0, index)));
        if (!points.length) {
          keyboardAt = pointerX = null;
          cursor.hidden = true;
          plot.setAttribute("aria-valuenow", "0");
          plot.setAttribute("aria-valuetext", "Нет замеров CPU");
          return;
        }
        if (keyboardAt !== null) {
          index = Math.max(0, points.findIndex(function (p) { return p.at >= keyboardAt; }));
          keyboardAt = points[index].at;
        } else if (pointerX !== null) {
          while (index > 0 && Math.abs(points[index - 1].x - pointerX) < Math.abs(points[index].x - pointerX)) index--;
        }
        var nearest = points[index];
        var label = new Date(nearest.at).toLocaleTimeString("ru-RU") + " · " + nearest.value + "%";
        plot.setAttribute("aria-valuenow", String(index));
        plot.setAttribute("aria-valuetext", label);
        cursor.hidden = keyboardAt === null && pointerX === null;
        if (cursor.hidden) return;
        cursor.style.left = nearest.x / 5 + "%";
        cursor.toggleAttribute("data-right", nearest.x > 250);
        cursor.firstElementChild.textContent = label;
      }
      plot.addEventListener("focus", function () {
        if (points.length && pointerX === null) keyboardAt = points[points.length - 1].at;
        updateCursor();
      });
      plot.addEventListener("blur", function () { keyboardAt = null; updateCursor(); });
      plot.addEventListener("keydown", function (event) {
        if (!points.length) return;
        var index = Number(plot.getAttribute("aria-valuenow"));
        switch (event.key) {
          case "Home": index = 0; break;
          case "End": index = points.length - 1; break;
          case "ArrowLeft": case "ArrowDown": index--; break;
          case "ArrowRight": case "ArrowUp": index++; break;
          case "Escape": keyboardAt = pointerX = null; updateCursor(); return;
          default: return;
        }
        event.preventDefault();
        pointerX = null;
        keyboardAt = points[Math.min(points.length - 1, Math.max(0, index))].at;
        updateCursor();
      });
      function pointAt(event) {
        keyboardAt = null;
        var rect = plot.getBoundingClientRect();
        pointerX = (event.clientX - rect.left) * 500 / rect.width;
        updateCursor();
      }
      plot.addEventListener("pointerdown", pointAt);
      plot.addEventListener("pointermove", pointAt);
      plot.addEventListener("pointerup", function (event) {
        if (event.pointerType === "touch" && points.length) keyboardAt = points[Number(plot.getAttribute("aria-valuenow"))].at;
      });
      ["pointerleave", "pointercancel"].forEach(function (name) {
        plot.addEventListener(name, function () { pointerX = null; updateCursor(); });
      });
      var previousTime = 0, previousSpan, slide, dot;
      plot.refresh = function () {
        cursor.hidden = true;
        var gap = plot.cpuEnd === null ? IDLE_POLL_MS + POLL_MS : 3000;
        var end = plot.cpuEnd === null ? (samples.length ? samples[samples.length - 1].at : 0) : plot.cpuEnd;
        points = samples.filter(function (p) { return end - p.at <= span; }).map(function (p) {
          return { at: p.at, value: p.value, x: Math.round(5000 * (1 - (end - p.at) / span)) / 10 };
        });
        var path = "", fill = "", start, prev;
        var peak = points.reduce(function (max, p) { return Math.max(max, p.value); }, 0);
        var max = Math.max(25, Math.ceil(peak / 25) * 25);
        function closeArea() { if (prev) fill += "V100H" + start + "Z"; }
        points.forEach(function (p) {
          var y = 100 - p.value * 100 / max, part;
          if (!prev || p.at - prev.at > gap) {
            closeArea();
            start = p.x;
            part = "M" + p.x + " " + y + "h0";
          } else {
            var half = (prev.x + p.x) / 2;
            part = "C" + half + " " + prev.y + " " + half + " " + y + " " + p.x + " " + y;
          }
          path += part;
          fill += part;
          p.y = y;
          prev = p;
        });
        closeArea();
        area.setAttribute("d", fill);
        line.setAttribute("d", path);
        last.hidden = !prev;
        if (prev) {
          last.style.top = prev.y + "%";
          last.style.right = "calc(" + (100 - prev.x / 5) + "% - 4px)";
        }
        var elapsed = end - previousTime;
        if (slide) slide.cancel();
        if (dot) dot.cancel();
        updateCursor();
        if (prev && pointerX === null && keyboardAt === null && previousSpan === span && elapsed > 0 && elapsed <= gap && discoveryMotion(svg)) {
          slide = svg.querySelector(".cpu-series").animate([
            { transform: "translateX(" + (100 * elapsed / span) + "%)" }, { transform: "translateX(0)" }
          ], { duration: 360, easing: "ease-out" });
          dot = last.animate([{ opacity: 0 }, { opacity: 0, offset: .8 }, { opacity: 1 }], { duration: 420 });
        }
        previousTime = end;
        previousSpan = span;
        plot.dataset.ceiling = prev ? max + "%" : "";
        svg.setAttribute("aria-label", prev ? "Нагрузка CPU за последние " + span / 1000 +
          " с. Замеров " + points.length + ", максимум " + peak + "%, последнее значение " + prev.value + "%" : "Нет замеров CPU");
      };
    }
    plot.refresh();
  };

  App.prototype.renderDiscoveryMetrics = function (m) {
    var doc = this.doc, root = this.$("overview-metrics"), monitor = this.monitorOnly;
    var meas = m && m.k.measurements || {};
    var limit = num(meas.limit), active = num(meas.active);
    function percent(value) {
      return num(value) !== null && value >= 0 && value <= 100 ? Math.round(value) : null;
    }
    var used = percent(meas.cpu_usage_pct), busiest = percent(meas.busiest_core_usage_pct);
    this.currentCpu = used;
    var cpu = this.$("overview-cpu");
    if (!cpu || cpu.open) this.renderCpuHistory(used);
    var reserve = percent(meas.scheduler_cpu_reserve_pct ?? meas.free_pct);
    var queued = num(meas.discovery_queued) ?? (m ? m.queued.length : null);
    var finishing = num(meas.worker_threads_finishing);
    var reason = str(meas.limited_by);
    var values = m ? [m.hunting, active, queued, num(m.k.confirms), num(m.k.probes_used), num(m.k.client_unfit)] : [];
    var key = JSON.stringify([values, limit, used, busiest, reserve, finishing, reason]);
    if (!root.children.length) {
      [["Поиски"], ["Замеры"], ["В очереди"], ["Подтверждения", "boxes"], ["Зонды", "diagnostics"], ["План не подошёл", "diagnostics"]]
        .forEach(function (item, index) {
          var jump = !monitor && (index === 0 || index === 2);
          var card = el(doc, jump ? "button" : !monitor && item[1] ? "a" : "div", "metric-card");
          if (jump) {
            card.type = "button";
            card.title = index === 2 ? "Перейти к очереди" : "Перейти к живым поискам";
            card.setAttribute("aria-controls", "searches");
            card.addEventListener("click", function () {
              var list = doc.getElementById("searches");
              var title = doc.getElementById("workload-title");
              var target = list.parentNode;
              if (list.__live) {
                doc.getElementById("live-query").value = "";
                list.__live.query = "";
                var filter = doc.querySelector(index === 2 ? "[data-live=queue]" : "[data-live=all]");
                filter.click();
                filter.focus({ preventScroll: true });
              } else {
                if (index === 2) target = list.querySelector(".queue-list") || target;
                title.focus({ preventScroll: true });
              }
              target.scrollIntoView({ block: "start", behavior: Motion.on() ? "smooth" : "auto" });
            });
          }
          if (!monitor && item[1]) card.href = "#" + item[1];
          if (index === 3) card.title = "Подтверждённые привязки за время работы контроллера";
          if (index === 4) card.title = "Зонды за время работы контроллера";
          var value = el(doc, "span", "metric-value");
          var reading = el(doc, "span", "metric-reading");
          reading.appendChild(el(doc, "span", "metric-number", "—"));
          if (index === 1) reading.appendChild(el(doc, "span", "metric-limit"));
          value.appendChild(reading);
          var glyph = svgEl(doc, "svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, "meter-icon");
          var symbol = ["search", "timer", "queue", "verified", "probes", "reject"][index];
          glyph.appendChild(svgEl(doc, "use", { href: "#i-" + symbol }));
          add(card, glyph, value, el(doc, "span", "metric-label", item[0]));
          if (index === 3) {
            var flash = el(doc, "span", "discovery-confirmation");
            flash.setAttribute("aria-hidden", "true");
            card.appendChild(flash);
          }
          root.appendChild(card);
        });
    }
    if (root.__r2oKey === key) return;
    root.__r2oKey = key;

    var moving = discoveryMotion(root);
    Array.from(root.children).forEach(function (card, index) {
      var value = card.querySelector(".metric-value");
      var next = values[index] == null || index === 1 && !limit ? null : values[index];
      var previous = value.__number;
      value.dataset.tone = next > 0 ? ["live", "", "warn", "ok", "", "warn"][index] : "";
      renderDiscoveryReading(value, next, index === 1 && next !== null ? limit : null, moving);
      if (moving && index === 3 && Number.isFinite(previous) && next > previous) {
        var flash = card.querySelector(".discovery-confirmation");
        if (flash.__animation) flash.__animation.cancel();
        flash.__animation = flash.animate([{ opacity: .13 }, { opacity: 0 }], { duration: 360, easing: "ease-out" });
      }
    });

    this.renderDiscoverySlots(active, limit);
    var note = this.$("discovery-limit-note");
    var details = [];
    if (reason) details.push("Ограничение допуска · " + reason);
    if (finishing > 0) details.push("Потоки завершаются · " + finishing);
    note.textContent = details.join(". ");
    note.hidden = !details.length;
    [["discovery-cpu-value", used], ["discovery-cpu-core", busiest], ["discovery-cpu-reserve", reserve]]
      .forEach(function (reading) {
        var node = doc.getElementById(reading[0]);
        var valueText = reading[1] === null ? "—" : reading[1] + "%";
        if (node.textContent !== valueText) node.textContent = valueText;
        if (reading[0] === "discovery-cpu-value") {
          if (cpu) doc.getElementById("cpu-brief").textContent = valueText;
        } else {
          node.parentElement.style.setProperty("--load", (reading[1] ?? 0) / 100);
        }
      });
    this.$("discovery-cpu-fill").style.transform = "scaleX(" + (used ?? 0) / 100 + ")";
  };

  function searchResultTime(search) {
    /* Завершённый поиск уходит из «Живых поисков» независимо от исхода:
       неудачный подбор тоже результат, а не вечно идущая задача. */
    return parseTime(search.completed_at);
  }

  function httpResult(search) {
    var http = search.direct_http;
    if (!http || !http.status) return "";
    var label = { "application-refused": "Запрос отклонён", "protocol-response": "Ответ протокола",
      "http-incomplete": "Неполный ответ", "filter-evidence": "Признаки фильтрации",
      "http-challenge": "Проверка доступа" }[http.result];
    return label ? "HTTP " + http.status + " · " + label : "";
  }

  function searchNoBypass(search) {
    if (search.direct_http) return false;
    var text = [search.application, search.last_result, search.phase,
      search.question, search.reason, search.details, search.detail, search.note]
      .map(str).join(" ");
    return /обходить нечего|обходить не нужно|триггер проходит как есть/i.test(text);
  }

  // При массовом подборе только раскрытая строка получает полную анимированную карточку.
  var LIVE_PAGE = 6;
  function liveGroup(s) {
    return searchResultTime(s) || s.phase === TRACK[6].phases[0] ? "done" : s.phase === DISCOVERY_QUEUED ? "queue" : "active";
  }

  function livePage(items, state) {
    var counts = { all: 0, active: 0, queue: 0, done: 0 };
    var query = state.query.trim().toLowerCase();
    var found = items.filter(function (s) {
      if (query && ![targetLabel(s.target), s.target, s.ip].join(" ").toLowerCase().includes(query)) return false;
      var group = liveGroup(s);
      counts.all++;
      counts[group]++;
      return state.scope === "all" || group === state.scope;
    });
    var pages = Math.max(1, Math.ceil(found.length / LIVE_PAGE));
    var opened = found.findIndex(function (s) { return searchKey(s) === state.open; });
    var page = opened < 0 ? Math.min(state.page, pages - 1) : Math.floor(opened / LIVE_PAGE);
    var first = page * LIVE_PAGE;
    return { rows: found.slice(first, first + LIVE_PAGE), first: first, page: page, pages: pages,
      total: found.length, counts: counts, open: opened < 0 ? null : state.open };
  }

  function liveClock(row, now) {
    var duration = row.__since ? clock((row.__finished || now) - row.__since) : "—";
    if (row.__time.textContent !== duration) row.__time.textContent = duration;
  }

  App.prototype.renderLivePage = function (listNode, items) {
    var doc = this.doc, self = this;
    var tools = this.$("live-tools"), pager = this.$("live-pager"), query = this.$("live-query");
    var back = this.$("live-prev"), next = this.$("live-next"), info = this.$("live-page");
    var filters = Array.from(tools.querySelectorAll("button"));
    if (!listNode.__live) {
      listNode.__live = { scope: "all", page: 0, open: null, query: "" };
      if (listNode.__heightMotion) listNode.__heightMotion.kill();
      listNode.style.removeProperty("height");
      listNode.style.removeProperty("overflow");
      Array.from(listNode.children).forEach(function (row) { if (row.__exitMotion) row.__exitMotion.kill(); });
      listNode.replaceChildren();
      listNode.__r2oKey = "compact";
      listNode.classList.add("live-list");
      query.value = "";
      tools.hidden = pager.hidden = false;
    }
    var state = listNode.__live;
    if (!tools.__bound) {
      tools.__bound = true;
      function change(patch) {
        if (!listNode.__live) return;
        Object.assign(listNode.__live, { open: null, page: 0 }, patch);
        self.renderSearches(self.m);
      }
      filters.forEach(function (button) {
        button.addEventListener("click", function () { change({ scope: button.dataset.live }); });
      });
      query.addEventListener("input", function () { change({ query: query.value }); });
      back.addEventListener("click", function () { change({ page: Math.max(0, listNode.__live.page - 1) }); });
      next.addEventListener("click", function () { change({ page: listNode.__live.page + 1 }); });
    }
    // Сохраняем порядок существующих целей при опросе, новые добавляем в конец.
    var pool = new Map(items.map(function (s) { return [searchKey(s), s]; }));
    if (state.open && !pool.has(state.open) && state.inspected) {
      pool.set(state.open, state.inspected);
      state.archived = true;
    } else state.archived = false;
    var ordered = (state.keys || []).filter(function (key) { return pool.has(key); });
    var known = new Set(ordered);
    pool.forEach(function (_, key) { if (!known.has(key)) ordered.push(key); });
    state.keys = ordered;
    var view = livePage(ordered.map(function (key) { return pool.get(key); }), state);
    listNode.classList.toggle("live-multiple", view.pages > 1);
    state.page = view.page;
    state.open = view.open;
    state.inspected = pool.get(state.open);
    filters.forEach(function (button) {
      button.setAttribute("aria-pressed", String(button.dataset.live === state.scope));
      var badge = button.firstElementChild, amount = String(view.counts[button.dataset.live]);
      if (badge.textContent !== amount) badge.textContent = amount;
    });
    var old = new Map(Array.from(listNode.children).map(function (row) { return [row.__key, row]; }));
    var now = this.serverNow();
    view.rows.forEach(function (s, i) {
      var key = searchKey(s), row = old.get(key), group = liveGroup(s);
      if (!row) {
        row = el(doc, "li", "live-row");
        row.__key = key;
        var button = el(doc, "button", "live-head");
        button.type = "button";
        var who = el(doc, "span", "live-who"), status = el(doc, "span", "live-status");
        row.__host = el(doc, "b");
        row.__address = el(doc, "small");
        who.append(row.__host, row.__address);
        row.__phase = el(doc, "span");
        row.__track = el(doc, "i");
        row.__track.setAttribute("aria-hidden", "true");
        status.append(row.__phase, row.__track);
        row.__time = el(doc, "span", "live-time");
        button.append(who, status, row.__time, icon(doc, "chevron"));
        button.addEventListener("click", function () {
          state.open = state.open === key ? null : key;
          state.inspected = null;
          self.renderSearches(self.m);
          if (!button.isConnected) query.focus({ preventScroll: true });
        });
        row.appendChild(button);
      }
      old.delete(key);
      var opened = state.open === key;
      var track = trackFor(s.phase);
      var statusText = group === "queue" ? "Ждёт слота" : group === "done" ?
        (httpResult(s) ? "HTTP " + s.direct_http.status : searchNoBypass(s) ? "Напрямую" : s.outcome === "closed" ? "Не подтверждено" : s.outcome === "partial" ? "Частично" :
          s.outcome === "saved" ? "Сохранено" : "Завершено") :
        (track ? track.steps[track.at].label : searchText(s.phase) || "В работе");
      if (opened && state.archived) statusText = "Из прошлого снимка";
      var address = [shapeLabel(s.shape, s.transport), s.ip || familyLabel(s.family)].filter(Boolean).join(" · ");
      var host = targetLabel(s.target);
      if (row.__host.textContent !== host) row.__host.textContent = host;
      if (row.__address.textContent !== address) row.__address.textContent = address;
      if (row.__phase.textContent !== statusText) row.__phase.textContent = statusText;
      row.__since = parseTime(s.since);
      row.__finished = searchResultTime(s) || (state.archived && opened && state.lastSeen);
      row.__resultAt = group === "done" && !opened ? searchResultTime(s) : null;
      row.__shortResult = searchNoBypass(s);
      liveClock(row, now);
      row.dataset.state = group === "done" && (s.direct_http || ["closed","partial"].includes(s.outcome)) ? "warn" : group;
      row.firstChild.title = host + " · " + address + " · " + searchText(s.phase);
      row.firstChild.setAttribute("aria-expanded", String(opened));
      row.__track.style.setProperty("--step", String(group === "done" ? 1 : group === "queue" || !track ? 0 : (track.at + 1) / track.steps.length));
      if (opened) {
        if (!row.__detail) {
          var detail = el(doc, "ul", "live-detail");
          row.__detail = self.searchRow();
          detail.appendChild(row.__detail);
          row.appendChild(detail);
        }
        if (!state.archived) {
          state.lastSeen = now;
          self.updateSearch(row.__detail, s);
        }
      } else if (row.__detail) {
        row.lastChild.remove();
        row.__detail = null;
      }
      if (listNode.children[i] !== row) listNode.insertBefore(row, listNode.children[i] || null);
    });
    old.forEach(function (row) { row.remove(); });
    if (!view.total) listNode.appendChild(el(doc, "li", "quiet", "Нет подходящих поисков. Измените фильтр или запрос."));
    back.disabled = view.page === 0;
    next.disabled = view.page + 1 >= view.pages;
    var label = view.total ? (view.first + 1) + (view.rows.length > 1 ? "–" + (view.first + view.rows.length) : "") + " из " + view.total : "0 из 0";
    if (info.textContent !== label) info.textContent = label;
  };

  function resetLiveList(app, listNode) {
    if (!listNode.__live) return;
    listNode.__live = null;
    listNode.__r2oKey = null;
    listNode.classList.remove("live-list", "live-multiple");
    listNode.replaceChildren();
    app.$("live-tools").hidden = app.$("live-pager").hidden = true;
  }

  App.prototype.renderSearches = function (m) {
    var doc = this.doc, self = this;
    var listNode = this.$("searches");
    if (!m.linked || !m.engine) {
      resetLiveList(this, listNode);
      section(listNode, "absent:" + m.engine + ":" + m.linked, function () {
        var li = el(doc, "li", "quiet");
        add(li, el(doc, "b", "", "Поиски не измеряются."), m.engine
          ? " Контроллер не подключён к датапату, поэтому список поисков недоступен."
          : " Список обновится после запуска.");
        return [li];
      });
      return;
    }
    function resizeList(from) {
      if (!from || !Motion.on() || !listNode.offsetHeight) return;
      if (listNode.__heightMotion) listNode.__heightMotion.kill();
      listNode.style.removeProperty("height");
      var height = listNode.getBoundingClientRect().height;
      if (Math.abs(from - height) < 1) return;
      listNode.__heightMotion = Motion.track(Motion.g.fromTo(listNode, { height: from, overflow: "hidden" },
        { height: height, duration: .34, ease: "power3.out", clearProps: "height,overflow" }));
    }
    function showEmpty(outgoing) {
      section(listNode, "none", function () {
        var li = el(doc, "li", "quiet");
        li.textContent = "Результаты для сайтов сохраняются в каталоге, для DNS отображаются в карточке сервера.";
        return [li];
      });
      resizeList(outgoing);
    }
    var now = this.serverNow();
    var keepRows = new Map();
    for (var ci = 0; ci < listNode.children.length; ci++) {
      var child = listNode.children[ci];
      var limit = child.__shortResult ? SEARCH_NO_BYPASS_MS : SEARCH_RESULT_MS;
      if (child.__r2oKey && (child.__hover || child.__focus || child.__pinned ||
          (child.__resultAt && now - child.__resultAt < limit))) {
        keepRows.set(child.__r2oKey, true);
      }
    }
    var running = m.running.filter(function (s) {
      if (keepRows.has(searchKey(s))) return true;
      var resultAt = searchResultTime(s);
      var limit = searchNoBypass(s) ? SEARCH_NO_BYPASS_MS : SEARCH_RESULT_MS;
      return !resultAt || now - resultAt < limit;
    }).sort(function (a, b) { return (searchResultTime(b) || 0) - (searchResultTime(a) || 0); });
    var total = running.length + m.queued.length;
    var state = listNode.__live;
    if (total >= LIVE_PAGE || (state && (state.open || (total && (total > 2 || state.query ||
        state.scope !== "all" || listNode.parentNode.contains(doc.activeElement)))))) {
      var jobs = running.filter(function (s) { return liveGroup(s) === "active"; })
        .concat(m.queued, running.filter(function (s) { return liveGroup(s) === "done"; }));
      this.renderLivePage(listNode, jobs);
      return;
    }
    resetLiveList(this, listNode);
    var empty = !running.length && !m.queued.length;
    var outgoing = empty && listNode.__r2oKey === "live" ? listNode.getBoundingClientRect().height : 0;
    if (empty) {
      /* Если строк уже нет, а высота осталась от прошлого списка, пустое
         состояние нужно показать сразу: иначе остаётся пустая область. */
      if (!outgoing || !listNode.children.length) {
        showEmpty(outgoing);
        return;
      }
    }
    var idleHeight = 0;
    if (listNode.__r2oKey === "none" || (listNode.__r2oKey && listNode.__r2oKey.indexOf("absent:") === 0)) {
      idleHeight = listNode.getBoundingClientRect().height;
      listNode.replaceChildren();
    }
    listNode.__r2oKey = "live";
    var animate = Motion.on() && Motion.Flip;
    var stable = [];
    for (var si = 0; si < listNode.children.length; si++) if (!listNode.children[si].__leaving) stable.push(listNode.children[si]);
    var wantKeys = running.map(searchKey);
    if (m.queued.length) wantKeys.push("queue");
    var haveKeys = stable.map(function (r) { return r.__r2oKey; });
    var flipState = animate && stable.length && wantKeys.join("\n") !== haveKeys.join("\n") ? Motion.Flip.getState(stable) : null;
    if (flipState) stable.forEach(function (r) { r.__oldTop = r.getBoundingClientRect().top; });
    var entered = [], moved = false;

    var keep = new Set(wantKeys);
    var anchor = listNode.firstChild;
    function place(row) {
      /* Уходящая карточка сохраняет позицию, пока гаснет. */
      while (anchor && !keep.has(anchor.__r2oKey)) anchor = anchor.nextSibling;
      if (row === anchor) anchor = anchor.nextSibling;
      else { listNode.insertBefore(row, anchor); moved = true; }
    }
    running.forEach(function (s, index) {
      var key = wantKeys[index];
      var row = null;
      for (var i = 0; i < listNode.children.length; i++) {
        if (listNode.children[i].__r2oKey === key) { row = listNode.children[i]; break; }
      }
      if (!row) {
        row = self.searchRow();
        row.__r2oKey = key;
        entered.push(row);
      }
      if (row.__leaving) {
        row.__exitMotion.kill();
        row.__leaving = false;
        Motion.g.set(row, { clearProps: "transform,opacity,visibility" });
      }
      self.updateSearch(row, s);
      place(row);
    });
    var queue = null;
    for (var q = 0; q < listNode.children.length; q++) if (listNode.children[q].__r2oKey === "queue") queue = listNode.children[q];
    if (m.queued.length) {
      if (!queue) { queue = el(doc, "li", "queue"); queue.__r2oKey = "queue"; }
      this.updateQueue(queue, m.queued);
      place(queue);
    }
    var leaving = [];
    for (var j = listNode.children.length - 1; j >= 0; j--) {
      var gone = listNode.children[j];
      if (keep.has(gone.__r2oKey) || gone.__leaving) continue;
      if (animate) leaving.push(gone); else listNode.removeChild(gone);
    }
    if (!animate) {
      if (!listNode.children.length) showEmpty(outgoing);
      return;
    }
    if (!entered.length && !leaving.length && !moved) return;
    /* Ушедшая строка уезжает и гаснет; остальные плавно занимают её место. */
    leaving.forEach(function (row) {
      row.__leaving = true;
      row.__exitMotion = Motion.track(Motion.g.timeline({ onComplete: function () {
        if (row.parentNode !== listNode) return;
        var rest = [];
        for (var k = 0; k < listNode.children.length; k++) if (listNode.children[k] !== row && !listNode.children[k].__leaving) rest.push(listNode.children[k]);
        var st = rest.length ? Motion.Flip.getState(rest) : null;
        var height = listNode.getBoundingClientRect().height;
        listNode.removeChild(row);
        if (!listNode.children.length) showEmpty(height);
        if (st) Motion.track(Motion.Flip.from(st, { duration: 0.3, ease: "power3.inOut", scale: true, simple: true }));
      } })
        .to(row, { y: row.__resultAt ? -12 : -3, autoAlpha: 0, duration: .24, ease: "power2.in" }));
    });
    if (flipState) {
      /* Переставляемые строки «приподнимаются» и проезжают поверх соседних, не сквозь них. */
      var movers = stable.filter(function (r) { return !r.__leaving; });
      movers.forEach(function (r) { r.__goesUp = r.getBoundingClientRect().top < r.__oldTop - 1; });
      Motion.track(Motion.Flip.from(flipState, {
        duration: 0.34, ease: "power3.inOut", scale: true, simple: true, targets: movers,
        onStart: function () { movers.forEach(function (r) { r.classList.add("is-moving"); r.style.zIndex = r.__goesUp ? 3 : 2; }); },
        onComplete: function () { movers.forEach(function (r) { r.classList.remove("is-moving"); r.style.zIndex = ""; }); }
      }));
    }
    if (entered.length && listNode.offsetHeight) {
      resizeList(idleHeight);
      var arrival = Motion.g.timeline();
      arrival.fromTo(entered, { y: 9, opacity: .08 }, {
        y: 0, opacity: 1, duration: .36, ease: "power3.out", clearProps: "transform,opacity"
      }).fromTo(entered.map(function (row) { return row.__parts.visual; }), { opacity: 0, scale: .92 }, {
        opacity: 1, scale: 1, duration: .28, ease: "power2.out", clearProps: "transform,opacity"
      }, .06);
      Motion.track(arrival);
    }
  };

  App.prototype.updateQueue = function (li, queued) {
    var doc = this.doc;
    var key = JSON.stringify(queued.map(function (s) { return [s.target, s.family, s.transport, s.ip, s.port, s.since]; }));
    if (li.__r2oData !== key) {
      li.__r2oData = key;
      var head = el(doc, "p", "queue-head");
      add(head, el(doc, "b", "", "Ждут свободного слота замера: " + queued.length),
        " — замеры идут не больше, чем позволяет свободный процессор.");
      var ul = el(doc, "ul", "queue-list");
      queued.forEach(function (s) {
        var row = el(doc, "li"), wait = el(doc, "span", "queue-wait");
        wait.__since = parseTime(s.since);
        add(row, el(doc, "span", "queue-target", targetLabel(s.target)),
          tag(doc, shapeLabel(s.shape, s.transport)), tag(doc, familyLabel(s.family)), wait);
        ul.appendChild(row);
      });
      li.replaceChildren(head, ul);
    }
    var waits = li.querySelectorAll(".queue-wait"), now = this.serverNow();
    for (var i = 0; i < waits.length; i++) waits[i].textContent = waits[i].__since ? "ждёт " + clock(now - waits[i].__since) : "";
  };

  var SEARCH_MARKS = {
    queued: "M12 6v6l3 2", running: "M4 12h3l2-4 3 8 3-7 2 3h3",
    saved: "m6.5 12 3.5 3.5 7.5-8", partial: "M7 12h10",
    /* Обход не нужен: щит с галочкой, а не красный крест. */
    clear: "M12 3 4 6v5c0 5 3.4 8.4 8 10 4.6-1.6 8-5 8-10V6l-8-3Zm-3 9 2.3 2.3L15.5 10",
    failed: "m8 8 8 8m0-8-8 8"
  };
  var SEARCH_RESULTS = new Map([
    ["Установлено транспортное соединение", "Соединение установлено"],
    ["Подтверждён ответ сервера", "Сервер ответил на проверку"],
    ["Получен прикладной ответ", "Сервис ответил на проверку"],
    ["Истекло время ожидания ответа", "Ответ не пришёл вовремя"]
  ]);

  /* Опыт Discovery: только фактически переданные контроллером строки.
     Ни одна подпись здесь не означает гарантию работы на новом потоке. */
  var RECIPE_STATES = {
    confirmed: ["свежее подтверждение", "ok"],
    stale: ["история истекла", "mute"],
    vetoed: ["отклонён", "bad"],
    rejected: ["свежий отказ", "bad"],
    plan_missing: ["план не найден", "warn"],
    plan_changed: ["текст плана изменён", "warn"],
    disabled: ["план выключен", "mute"]
  };
  var RECIPE_RESULTS = {
    application: "полный прикладной обмен",
    handshake: "рукопожатие",
    transport_ack: "TCP ACK",
    protocol_response: "ответ протокола",
    transport_rejected: "транспортный отказ",
    rejected: "доказанный отказ",
    unknown: "неопределённый исход",
    local_error: "локальная ошибка",
    cancelled: "отменено"
  };
  var RECIPE_FAMILIES = {
    measured_split: "измеренный разрез",
    tcp_order: "порядок TCP",
    tls_record: "границы записей TLS",
    pad64: "pad64",
    fake: "fake",
    seqovl: "seqovl",
    composite: "composite",
    raw: "RAW",
    quic: "QUIC",
    http: "HTTP",
    dns: "DNS",
    voice: "голос",
    other: "другое",
    unknown: "не определено"
  };
  var RECIPE_MODEL_FLAGS = [
    [1, "разрез"], [2, "pad64"], [4, "fake"], [8, "seqovl"], [16, "порядок"],
    [32, "QUIC split"], [64, "QUIC deny"], [128, "slice"], [256, "scope"],
    [512, "guard"], [1024, "OOB"], [2048, "IP-фрагменты"], [4096, "UDP length"],
    [8192, "составной"], [16384, "RAW"], [32768, "poison"]
  ];
  var RECIPE_SKIPS = {
    unsupported_family: "семейство плана не поддерживает перенос параметров",
    missing_client_hello: "нет ClientHello",
    invalid_descriptor: "дескриптор не построен",
    inapplicable_scope: "область не подходит",
    unsupported_tls_mode: "режим TLS не поддерживает эти параметры плана",
    insufficient_evidence: "есть только рукопожатие"
  };
  var RECIPE_REJECTIONS = {
    empty: "нет сохранённых параметров планов",
    unknown_route: "маршрут не измерен",
    incompatible_scope: "несовместимая область",
    no_fresh_success: "нет свежего успеха",
    negative_evidence: "есть свежий отказ",
    inapplicable: "не удалось применить"
  };

  function recipeAnchor(anchor) {
    return { start: "начало SNI", middle: "середина SNI", end: "конец SNI" }[str(anchor)] || str(anchor) || "разрез";
  }
  function recipeOrder(order) {
    return { forward: "прямой порядок", reverse: "обратный порядок", mixed: "смешанный порядок" }[str(order)] || str(order) || "порядок не указан";
  }
  function signedOffset(value) {
    var n = num(value);
    if (n === null) return "±?";
    return n > 0 ? "+" + n : String(n);
  }
  function recipeDescription(row) {
    var overlap = num(row.measured_overlap_bytes);
    if (overlap !== null) return "Измеренное наложение TCP · " + overlap + " байт";
    var variant = num(row.queue_variant);
    if (num(row.descriptor_version) === 2 && variant !== null) return "Вариант перебора №" + (variant + 1);
    var parts = [recipeAnchor(row.anchor) + " " + signedOffset(row.offset), recipeOrder(row.order)];
    if (num(row.pace_us) !== null) parts.push(num(row.pace_us) ? num(row.pace_us) + " мкс" : "без паузы");
    return parts.join(" · ");
  }
  function reasonTags(doc, values, labels) {
    var out = [];
    Object.keys(labels).forEach(function (key) {
      var n = num(values && values[key]);
      if (n) out.push(tag(doc, labels[key] + ": " + n, "mute"));
    });
    return out;
  }
  function recipeFamilyLabel(family) {
    return RECIPE_FAMILIES[str(family)] || str(family) || "не определено";
  }
  function recipeModelTags(doc, model) {
    var flags = num(model && model.flags) || 0;
    var out = [];
    RECIPE_MODEL_FLAGS.forEach(function (item) {
      if (flags & item[0]) out.push(tag(doc, item[1], "mute"));
    });
    var split = num(model && model.split_count);
    if (split > 1) out.push(tag(doc, "разрезов: " + split, "mute"));
    return out;
  }
  function modelSummaryText(model) {
    var flags = num(model && model.flags) || 0;
    var bits = [];
    RECIPE_MODEL_FLAGS.forEach(function (item) {
      if (item[0] !== 8192 && flags & item[0]) bits.push(item[1]);
    });
    var split = num(model && model.split_count);
    if (split > 1) bits.push("разрезов: " + split);
    return bits.join(" · ");
  }
  function isEchBinding(binding) {
    var shape = num(binding && binding.shape);
    return !!str(binding && binding.ech_origin) || shape === 6 || shape === 10 || shape === 13;
  }
  var PROOF_ORIGINS = {
    1: "Зонд Discovery", 2: "Клиентское соединение", 3: "STUN",
    4: "Проверка голосового транспорта", 5: "Рукопожатие зонда", 6: "Рукопожатие при повторе"
  };

  /* Совместимость берётся из привязок, статистика проверок — из истории. */
  function discoveryPlanSummary(m, history) {
    var plans = [];
    var planById = new Map();
    var bindingCount = 0;
    list(m && m.boxes).forEach(function (box) {
      var bindings = new Map();
      list(box && box.bindings).forEach(function (binding) {
        if (!binding || binding.enabled === false) return;
        var id = str(binding.plan_id);
        if (!bindings.has(id)) bindings.set(id, []);
        bindings.get(id).push(binding);
      });
      list(box && box.plans).forEach(function (plan) {
        var model = plan && plan.model;
        var name = str(model && model.family) || str(plan && plan.family) || "unknown";
        var id = str(plan && plan.id);
        var own = bindings.get(id) || [];
        var ech = 0, lastConfirmedAt = 0;
        var compatibility = new Set(), origins = new Set();
        own.forEach(function (bd) {
          if (isEchBinding(bd)) ech++;
          var confirmed = parseTime(bd.confirmed);
          if (confirmed && confirmed > lastConfirmedAt) lastConfirmedAt = confirmed;
          var context = [familyLabel(bd.family), bd.transport === 17 ? "UDP" : "TCP", shapeLabel(bd.shape, bd.transport)];
          if (bd.port) context.push("порт " + bd.port);
          if (bd.tcp_profile === 1 || bd.tcp_profile === 2) {
            context.push(bd.tcp_profile === 2 ? "с TS" : "без TS");
          }
          compatibility.add(context.filter(Boolean).join(" · "));
          origins.add(PROOF_ORIGINS[bd.verified_by] || "Источник не записан");
        });
        bindingCount += own.length;
        var entry = {
          box: box, plan: plan, family: name, bindings: own.length, echBindings: ech,
          lastConfirmedAt: lastConfirmedAt, history: 0, lastState: "", lastAt: 0,
          compatibility: Array.from(compatibility), origins: Array.from(origins),
          targets: own.map(function (bd) { return str(bd.target); }).filter(Boolean),
          repeatedChecks: 0, parameterizedChecks: 0
        };
        plans.push(entry);
        planById.set(id, planById.has(id) ? null : entry);
      });
    });
    history.forEach(function (row) {
      var saved = planById.get(str(row && row.plan_id));
      if (saved && row.program_match !== false) {
        saved.history++;
        saved.repeatedChecks += Math.max(0, (num(row.successes) || 0) - 1);
        if (row.recipe && !row.recipe_vetoed && row.state === "confirmed") saved.parameterizedChecks++;
        var at = num(row.confirmed_at) || 0;
        if (!saved.lastState || at >= saved.lastAt) {
          saved.lastState = str(row.state);
          saved.lastAt = at;
        }
      }
    });
    return { plans: plans, bindings: bindingCount };
  }

  function experienceUsageNode(doc, r) {
    var d = (r && r.diagnostics) || {};
    var facts = el(doc, "dl", "experience-session");
    [["Учтена история", d.ranked_searches], ["Изменён первый план", d.changed_first],
      ["Поиск по параметрам", d.recipe_lookups], ["Параметры выбраны", d.recipe_selected]].forEach(function (item) {
      if (num(item[1]) !== null) facts.appendChild(add(el(doc, "div"), el(doc, "dt", "", item[0]), el(doc, "dd", "", item[1])));
    });
    if (!facts.childElementCount) return experienceReasonNode(doc, "Контроллер не передаёт счётчики использования истории.");
    return add(el(doc, "div", "experience-usage"), el(doc, "h4", "", "С начала работы контроллера"), facts);
  }

  function experienceFamiliesNode(doc, families) {
    var columns = ["c-family", "c-saved", "c-coverage", "c-outcomes"];
    var table = experienceTable(doc, "experience-family-table", columns,
      ["Семейство", "Каталог и история", "Поддержка опыта", "Текущий сеанс"]);
    families.forEach(function (f) {
      var saved = [count(f.plans, "план", "плана", "планов"),
        count(f.bindings, "привязка", "привязки", "привязок"),
        count(f.history, "запись истории", "записи истории", "записей истории")];
      var coverage = {
        scoped_tcp: f.history_ranking ? "История TCP влияет на порядок проб" : "История TCP с точной областью",
        runtime_only: "Исходы текущего сеанса",
        separate_protocol: "Отдельный учёт протокола"
      }[f.history_source] || "Семейство не определено";
      var observed = f.outcomes;
      var result = [f.history_source === "separate_protocol" ? "См. учёт протокола" : "Проб пока нет"];
      if (observed) {
        result = [count(observed.events, "исход", "исхода", "исходов") + " · " +
          count(observed.probes, "проба", "пробы", "проб")];
        var labels = { applied: "применение", transport_established: "транспорт",
          transport_ack: "TCP ACK", handshake: "рукопожатие",
          protocol_response: f.family === "quic" ? "QUIC-ответ" : "ответ протокола",
          application: "полный обмен", transport_rejected: "отказ транспорта", rejected: "отказ",
          unknown: "неопределённо", local_error: "локальная ошибка", cancelled: "отменено" };
        var details = Object.keys(labels).filter(function (key) { return labels[key] && observed[key]; })
          .map(function (key) { return labels[key] + " " + observed[key]; });
        if (details.length) result.push(details.join(" · "));
      }
      var row = el(doc, "tr");
      var cells = [[recipeFamilyLabel(f.family)], [saved.join(" · "),
        count(f.recipe_rows, "исход с параметрами", "исхода с параметрами", "исходов с параметрами")],
        [coverage, f.recipe_supported === true ? "Поддерживает параметры для совместимого плана" : "Параметры для переноса не сохраняются"], result];
      cells.forEach(function (parts, index) {
        var cell = el(doc, "td", columns[index], parts[0]);
        if (parts[1]) cell.appendChild(el(doc, "small", "", parts[1]));
        row.appendChild(cell);
      });
      table.append(row);
    });
    return table.wrap;
  }

  function experienceReasonNode(doc, text) {
    return el(doc, "p", "experience-reason", text);
  }

  function experienceTable(doc, className, columns, headers) {
    var wrap = el(doc, "div", "recipe-table-wrap");
    var table = el(doc, "table", "recipe-table experience-table " + className);
    table.setAttribute("role", "table");
    var cg = el(doc, "colgroup");
    columns.forEach(function (column) { cg.appendChild(el(doc, "col", column)); });
    table.appendChild(cg);
    var thead = el(doc, "thead"), row = el(doc, "tr");
    thead.setAttribute("role", "rowgroup");
    row.setAttribute("role", "row");
    headers.forEach(function (header) {
      var cell = el(doc, "th", "", header);
      cell.scope = "col";
      row.appendChild(cell);
    });
    thead.appendChild(row);
    var body = el(doc, "tbody");
    body.setAttribute("role", "rowgroup");
    add(table, thead, body);
    wrap.appendChild(table);
    return {
      wrap: wrap,
      append: function (entry) {
        entry.setAttribute("role", "row");
        Array.from(entry.cells).forEach(function (cell, index) {
          cell.setAttribute("role", "cell");
          if (index) {
            var label = el(doc, "span", "experience-field-label", headers[index]);
            label.setAttribute("aria-hidden", "true");
            cell.prepend(label);
          }
        });
        body.appendChild(entry);
      }
    };
  }

  function experiencePlanButton(doc, planId, box, app) {
    var button = el(doc, "button", "experience-plan-link", planId || "План");
    button.type = "button";
    button.title = "Показать коробку с этим планом";
    button.addEventListener("click", function () { app.showBox(box.id); });
    return button;
  }

  // Одинаковая структура строк во всех трёх представлениях. Подробности
  // остаются доступны с клавиатуры и не занимают место в сводке.
  function experienceList(doc, type) {
    return el(doc, "div", "experience-list experience-" + type);
  }
  function experienceItem(doc, group, options) {
    var row = el(doc, "details", "experience-item panel-disclosure");
    row.dataset.key = "experience:" + options.key;
    row.dataset.plan = options.id;
    row.dataset.units = String(options.units ?? 1);
    var heading = el(doc, "summary", "experience-row");
    var name = el(doc, "span", "experience-name");
    add(name, el(doc, "b", "", options.id || "Без плана"), el(doc, "small", "", options.subtitle));
    add(heading, catalogGlyph(doc, "experience-icon", options.icon), name);
    options.values.forEach(function (item) {
      var field = el(doc, "span", "experience-value");
      add(field, el(doc, "small", "", item[0]), el(doc, "b", "", item[1]));
      if (item[2]) field.title = item[2];
      heading.appendChild(field);
    });
    var badge = tag(doc, options.status[0], options.status[1]);
    heading.appendChild(badge);
    var body = el(doc, "div", "experience-more");
    var fields = el(doc, "dl", "experience-facts");
    options.facts.forEach(function (pair) {
      if (!pair || pair[1] == null || pair[1] === "") return;
      var value = el(doc, "dd");
      add(value, String(pair[1]));
      fields.appendChild(add(el(doc, "div"), el(doc, "dt", "", pair[0]), value));
    });
    body.appendChild(fields);
    if (options.box && options.box.id) {
      var button = experiencePlanButton(doc, options.id, options.box, options.app);
      button.textContent = "Открыть коробку · " + options.box.id;
      button.appendChild(catalogGlyph(doc, "experience-arrow", "i-arrow"));
      body.appendChild(button);
    }
    add(row, heading, body);
    group.appendChild(row);
  }
  function experiencePlansNode(doc, summary, app) {
    var group = experienceList(doc, "plans");
    summary.plans.forEach(function (entry) {
      var plan = entry.plan || {}, id = str(plan.id);
      var family = recipeFamilyLabel(entry.family), proto = str(plan.proto).toUpperCase();
      if (proto && family.toUpperCase().includes(proto)) proto = "";
      var status = RECIPE_STATES[entry.lastState];
      experienceItem(doc, group, {
        app: app, box: entry.box, id: id, icon: "i-boxes", key: "plan:" + entry.box.id + ":" + id,
        subtitle: [proto, family].filter(Boolean).join(" · "),
        values: [["Привязки", entry.bindings], ["Подтверждения", num(plan.successes) ?? "—"]],
        status: plan.enabled === false ? ["Выключен", "mute"] : ["Включён", "ok"],
        facts: [
          ["Совместимость", entry.compatibility.join(" / ") || "Нет активных привязок"],
          ["Параметры", modelSummaryText(plan.model)],
          ["Источники", entry.origins.join(" · ")],
          ["Привязки ECH", entry.echBindings],
          ["Последний исход", status ? status[0] : entry.lastState || "История пуста"],
          ["Повторные успехи", entry.repeatedChecks],
          ["Свежие записи с параметрами", entry.parameterizedChecks],
          ["Последнее подтверждение привязки", entry.lastConfirmedAt ? localTime(entry.lastConfirmedAt) : ""]
        ]
      });
    });
    return group;
  }

  function experienceHistoryNode(doc, history, rows, app, m) {
    var group = experienceList(doc, "history");
    var recipes = new Map(), owners = new Map(), models = new Map();
    rows.forEach(function (r) { if (str(r.id)) recipes.set(str(r.id), r); });
    list(m && m.boxes).forEach(function (box) {
      list(box && box.plans).forEach(function (plan) {
        var id = str(plan.id);
        if (!id) return;
        owners.set(id, owners.has(id) ? null : box);
        models.set(id, plan.model);
      });
    });
    var duplicates = new Map();
    history.slice().sort(function (a, b) { return (num(b.confirmed_at) || 0) - (num(a.confirmed_at) || 0); })
      .forEach(function (row) {
        var id = str(row.plan_id), hash = str(row.plan_hash), scope = row.scope || {};
        var context = [shapeLabel(scope.shape, 6), familyLabel(scope.family)];
        if (num(scope.port) !== null) context.push("порт " + scope.port);
        if (scope.profile === 1 || scope.profile === 2) context.push(scope.profile === 2 ? "TCP TS" : "TCP без TS");
        var at = num(row.confirmed_at), rejection = num(row.last_reject_at);
        var state = str(row.state), info = RECIPE_STATES[state] || [state || "Нет данных", "mute"];
        var shortState = { confirmed: "Подтверждён", rejected: "Отказ", stale: "Срок истёк", disabled: "Выключен",
          plan_missing: "Не найден", plan_changed: "Изменён", vetoed: "Отклонён" }[state];
        var flags = [];
        if (row.family_source === "tag") flags.push("семейство по тегу");
        else if (!row.family_source && !row.family) flags.push("нет тега");
        if (row.program_match === false) flags.push("текст изменён");
        if (row.plan_enabled === false) flags.push("план выключен");
        if (row.recipe_vetoed) flags.push("параметры отклонены");
        var newer = rejection && (!at || rejection > at);
        var recipe = recipes.get(str(row.recipe));
        var key = JSON.stringify([id, hash, row.recipe, scope, at]);
        var index = duplicates.get(key) || 0;
        duplicates.set(key, index + 1);
        experienceItem(doc, group, {
          app: app, box: owners.get(id), id: id || hash, icon: "i-timer", key: "history:" + key + ":" + index,
          subtitle: (id ? recipeFamilyLabel(row.family) : "План отсутствует") +
            (num(row.average_ms) !== null ? " · " + row.average_ms + " мс" : ""),
          values: [["Успешно", num(row.successes) ?? "—"], ["Подтверждено", at ? ago(app.serverNow() - at * 1000) : "—", at && localTime(at * 1000)]],
          status: newer ? ["Есть отказ", "warn"] : row.recipe_vetoed ? ["Параметры отклонены", "bad"] : [shortState || info[0], info[1]],
          facts: [
            ["Состояние", info[0]], ["Область", context.filter(Boolean).join(" · ")],
            ["Маршрут", str(scope.route) || "Не указан"], ["Привязки", num(row.bindings)],
            ["В среднем за проверку", num(row.average_probes) === null ? "" : count(row.average_probes, "проба", "пробы", "проб")],
            ["Модель", modelSummaryText(row.model || models.get(id))], ["Запись", str(row.recipe)],
            ["Параметры", recipe && recipeDescription(recipe)], ["Подтверждение", at ? localTime(at * 1000) : ""],
            ["Отказ для одной из целей", rejection ? localTime(rejection * 1000) : ""], ["Уточнения", flags.join(" · ")]
          ]
        });
      });
    return group;
  }

  function experienceBindingsNode(doc, summary, app, withoutPlan) {
    var group = experienceList(doc, "bindings");
    var plans = summary.plans.filter(function (entry) { return entry.bindings > 0; });
    plans.sort(function (a, b) { return (b.lastConfirmedAt || 0) - (a.lastConfirmedAt || 0); });
    plans.forEach(function (entry) {
      var id = str(entry.plan.id), at = num(entry.lastConfirmedAt);
      experienceItem(doc, group, {
        app: app, box: entry.box, id: id, icon: "i-manager", units: entry.bindings, key: "bindings:" + entry.box.id + ":" + id,
        subtitle: recipeFamilyLabel(entry.family), values: [["Привязки", entry.bindings], ["Из них ECH", entry.echBindings]],
        status: at ? [ago(app.serverNow() - at), "live"] : ["Нет даты", "mute"],
        facts: [
          ["Последнее подтверждение", at ? localTime(at) : "Нет даты"],
          ["Совместимость", entry.compatibility.join(" / ")], ["Источники", entry.origins.join(" · ")],
          ["Цели", entry.targets.join(" · ")]
        ]
      });
    });
    var wrap = el(doc, "div");
    if (plans.length) {
      add(wrap, el(doc, "p", "experience-reason", "По планам, от последнего подтверждения к более ранним."), group);
    }
    if (withoutPlan) {
      wrap.appendChild(experienceReasonNode(doc, "Без текущего плана в каталоге · " +
        count(withoutPlan, "привязка", "привязки", "привязок")));
    }
    return wrap;
  }

  function searchVisual(doc) {
    var wrap = el(doc, "div", "search-visual");
    wrap.setAttribute("aria-hidden", "true");
    var svg = svgEl(doc, "svg", { viewBox: "0 0 48 48" }, "status-mark");
    var ring = { cx: 24, cy: 24, r: 19, pathLength: 100 };
    wrap.__glyph = svgEl(doc, "path", { pathLength: 1, transform: "translate(12 12)" }, "status-mark-glyph");
    wrap.__code = el(doc, "span", "search-stage-code", "—");
    svg.append(svgEl(doc, "circle", ring, "status-mark-rail"), svgEl(doc, "circle", ring, "status-mark-arc"), wrap.__glyph);
    wrap.append(svg, wrap.__code);
    return wrap;
  }

  App.prototype.searchRow = function () {
    var doc = this.doc, self = this;
    var li = el(doc, "li", "search");
    li.__parts = {
      visual: searchVisual(doc),
      target: el(doc, "h2", "search-target"),
      meta: el(doc, "div", "search-meta"),
      clock: el(doc, "div", "search-clock"),
      phase: el(doc, "p", "search-phase"),
      question: el(doc, "p", "search-question"),
      call: el(doc, "div", "search-call"),
      callIcon: el(doc, "span", "search-call-icon"),
      plan: el(doc, "details", "search-plan-details"),
      planSummary: el(doc, "span", "search-plan-summary"),
      planBody: el(doc, "div", "search-plan-body"),
      track: el(doc, "div", "track"),
      trackNote: el(doc, "p", "track-note")
    };
    var p = li.__parts;
    p.plan.hidden = true;
    p.phase.setAttribute("role", "status");
    var planHead = el(doc, "summary");
    planHead.appendChild(li.__parts.planSummary);
    add(li.__parts.plan, planHead, li.__parts.planBody);
    li.__parts.track.setAttribute("aria-hidden", "true");
    li.__parts.fill = el(doc, "span", "track-fill");
    li.__parts.puck = el(doc, "span", "track-puck");
    li.__parts.sweep = el(doc, "span", "search-sweep");
    li.__parts.sweepInner = el(doc, "span", "");
    li.__parts.sweep.appendChild(li.__parts.sweepInner);
    p.question.hidden = true;
    p.callIcon.setAttribute("aria-hidden", "true");
    var callFill = el(doc, "span", "search-call-fill");
    callFill.setAttribute("aria-hidden", "true");
    p.call.append(callFill, p.callIcon, p.phase, p.clock, p.question);
    add(li, p.visual, p.target, p.meta, p.call, p.plan, p.sweep, p.track, p.trackNote);
    function releaseHold() {
      if (li.__hover || li.__focus || li.__pinned) return;
      if (li.__resultAt) li.__resultAt = self.serverNow();
    }
    li.addEventListener("mouseenter", function () { li.__hover = true; });
    li.addEventListener("mouseleave", function () { li.__hover = false; releaseHold(); });
    li.addEventListener("focusin", function () { li.__focus = true; });
    li.addEventListener("focusout", function () { li.__focus = false; releaseHold(); });
    p.plan.addEventListener("toggle", function () {
      li.__pinned = p.plan.open;
      if (!li.__pinned) releaseHold();
    });
    return li;
  };

  function searchText(value) {
    return str(value).replace(/запасной перебор(?: d2o\b)?/gi, function (text) {
      return text.charAt(0) === "З" ? "Перебор вариантов" : "перебор вариантов";
    }).replace(/\b(?:d2o|d2k)\b/gi, "R2O");
  }

  function searchSource(value) {
    var text = searchText(value);
    if (text === "рецепт перебора из истории" || text === "переносимый рецепт из истории исходов") return "Параметры плана из истории";
    if (text === "свой план каталога" || text === "готовый план узнанной коробки") return "План каталога";
    if (text === "выведен из замера") return "План по замеру";
    if (text === "перебор вариантов") return "Перебор вариантов";
    return text;
  }

  var SEARCH_PLAN_METHODS = {
    split: "Разрез", "payload-pad64": "Заполнение", "payload-pad": "Заполнение", seqovl: "Наложение TCP",
    fake: "Ложные пакеты", quicsplit: "Разрез QUIC", quicdeny: "Ограничение QUIC",
    ipfrag: "Фрагментация IP", udplen: "Изменение длины UDP", oob: "Внеполосные данные TCP"
  };

  function searchPlanMethods(summary) {
    var methods = new Set();
    summary.split(" · ").forEach(function (directive) {
      var op = directive.trim().split(/\s+/, 1)[0];
      if (Object.hasOwn(SEARCH_PLAN_METHODS, op)) methods.add(SEARCH_PLAN_METHODS[op]);
    });
    return Array.from(methods).slice(0, 3).join(" · ");
  }

  function updateSearchMark(doc, row, parts, track, state) {
    var key = state + ":" + (track ? track.at + ":" + track.voice : "");
    if (parts.markKey === key) return;
    var moved = parts.markKey !== undefined;
    parts.markKey = key;
    row.dataset.callState = state;
    row.style.setProperty("--call-progress", state === "saved" ? 1 : track ? track.at / track.steps.length : 0);
    parts.visual.__code.hidden = !track || !track.voice;
    parts.visual.__code.textContent = track && track.voice ? "голос" : "";
    var glyph = parts.visual.__glyph;
    glyph.setAttribute("d", SEARCH_MARKS[state]);
    var running = state === "queued" || state === "running";
    var stageIcon = running && track && (track.voice ? VOICE_ICONS : TRACK_ICONS)[track.at];
    var icon = svgEl(doc, "svg", { viewBox: stageIcon ? "0 0 16 16" : "0 0 24 24" });
    icon.appendChild(svgEl(doc, "path", { d: stageIcon || SEARCH_MARKS[state] }));
    parts.callIcon.replaceChildren(icon);
    if (parts.markMotion) parts.markMotion.revert();
    if (parts.sweepMotion) parts.sweepMotion.revert();
    if (!Motion.on() || !moved) return;
    var timeline = Motion.g.timeline().fromTo(parts.callIcon, { opacity: .2, y: 3 },
      { opacity: 1, y: 0, duration: .22, ease: "power2.out", clearProps: "transform,opacity" });
    if (!running) timeline.fromTo(glyph, { strokeDashoffset: 1 },
      { strokeDashoffset: 0, duration: .24, ease: "power2.out", clearProps: "strokeDashoffset" }, 0);
    if (state === "failed") timeline.to(parts.call, { keyframes: { x: [-2, 2, -1, 0] }, duration: .2, clearProps: "transform" }, 0);
    parts.markMotion = Motion.track(timeline);
    if (state === "saved") {
      var width = row.clientWidth || 640;
      parts.sweepMotion = Motion.track(Motion.g.timeline()
        .fromTo(parts.sweepInner, { x: -width * .35, opacity: 0 }, { x: width * .1, opacity: .7, duration: .14, ease: "power2.out" })
        .to(parts.sweepInner, { x: width * 1.1, opacity: 0, duration: .28, ease: "power2.in" }));
    }
  }

  App.prototype.updateSearch = function (li, s) {
    var doc = this.doc, p = li.__parts;
    p.target.textContent = targetLabel(s.target);
    var source = searchSource(s.source);
    var metaKey = JSON.stringify([s.shape, s.transport, s.family, s.ip, s.port, source]);
    if (p.meta.__r2oKey !== metaKey) {
      p.meta.__r2oKey = metaKey;
      var addr = s.ip ? (s.family === 6 ? "[" + s.ip + "]" : s.ip) + (s.port ? ":" + s.port : "") : "";
      p.meta.replaceChildren();
      add(p.meta,
        tag(doc, shapeLabel(s.shape, s.transport)),
        tag(doc, familyLabel(s.family)),
        addr ? el(doc, "span", "mono", addr) : null,
        source ? el(doc, "span", "", source) : null);
    }
    var phase = searchText(s.phase) || "этап не указан";
    var since = parseTime(s.since);
    if (li.dataset.outcome && !s.outcome) {
      li.__since = since;
      p.plan.open = false;
    }
    else if (since) li.__since = li.__since ? Math.min(li.__since, since) : since;
    li.__finished = parseTime(s.completed_at);
    var nextResultAt = searchResultTime(s);
    /* Новое время завершения с сервера — новый отсчёт. Одинаковое значение
       не сбрасывает продление, полученное наведением или раскрытием. */
    if (nextResultAt !== li.__serverResultAt) {
      li.__serverResultAt = nextResultAt;
      li.__resultAt = nextResultAt;
    }
    var counters = [];
    if (num(s.attempts)) counters.push(count(s.attempts, "кандидат", "кандидата", "кандидатов"));
    if (num(s.probes)) counters.push(count(s.probes, "зонд", "зонда", "зондов"));
    li.__counters = counters.join(" · ");
    this.updateClock(li);

    var savedResult = s.outcome === "saved", partialResult = s.outcome === "partial", failedResult = s.outcome === "closed";
    var noBypass = searchNoBypass(s);
    li.__shortResult = noBypass;
    var verifiedLevel = s.verified ? num(s.verify_level) : null;
    /* Прямой отказ TCP — это недоступный узел, а не неудачный обход:
       план не мог проявиться, если соединение вообще не установилось. */
    var unreachable = failedResult && /i\/o timeout|timed out|истёк срок соединения|не удалось подключить|не установили TCP/i.test(
      str(s.last_result) + " " + str(s.application));
    var phaseText = httpResult(s) || (noBypass ? "Обход не требуется" : savedResult ? (verifiedLevel === 3 ? "Соединение подтверждено" : "План сохранён") :
      partialResult ? "Проверено частично" : failedResult ? (unreachable ? "Узел не отвечает" : "Обход не подтверждён") :
      phase === "проверяем рецепт синтеза" ? "Проверяем план по сохранённым параметрам" :
      phase === "проверяем выведенный план" ? "Проверяем план" : phase.charAt(0).toUpperCase() + phase.slice(1));
    if (p.phase.textContent !== phaseText) {
      if (p.phase.textContent && Motion.on()) {
        if (p.phaseMotion) p.phaseMotion.kill();
        p.phase.textContent = phaseText;
        p.phaseMotion = Motion.track(Motion.g.fromTo(p.phase, { y: 2, opacity: .55 },
          { y: 0, opacity: 1, duration: .16, ease: "power2.out", clearProps: "transform,opacity" }));
      } else {
        p.phase.textContent = phaseText;
      }
    }
    var exactApplied = s.probe_applied === true;
    var savedId = str(s.plan_id);
    var appliedId = exactApplied ? str(s.applied_plan_id) : "";
    var planId = savedId || appliedId;
    var candidate = str(s.plan) || str(s.candidate) || planId;
    li.dataset.outcome = str(s.outcome);
    var application = searchText(s.application);
    var lastResult = searchText(s.last_result);
    var reportedResult = SEARCH_RESULTS.get(lastResult.replace(/\.$/, ""));
    var checked = ["", "Соединение установлено", "Сервер ответил на проверку", "Сервис ответил на проверку"];
    var findings = [
      ["Применение", exactApplied ? "Применён для проверки" :
        s.probe_applied === false && (s.completed_at || candidate || application) ? "Не подтверждено" : ""],
      ["Прямое подключение", unreachable ? "не установилось" : ""],
      ["Результат проверки", httpResult(s) || reportedResult || checked[verifiedLevel]],
      ["Состояние пробы", application === reportedResult ? "" : application],
      ["Подробности зонда", reportedResult || lastResult === application ? "" : lastResult]
    ].filter(function (fact) { return !!fact[1]; });
    p.plan.hidden = !candidate && !findings.length;
    if (!p.plan.hidden) {
      var owner = planId && list(this.m && this.m.boxes).find(function (box) {
        return list(box.plans).some(function (entry) { return entry.id === planId; });
      });
      var saved = owner && owner.plans.find(function (entry) { return entry.id === planId; });
      var raw = saved ? str(saved.text) : candidate === planId ? "" : candidate;
      var methods = raw.includes("\n") ? describePlan(raw) : [];
      var short = raw.includes("\n") ? planShort(raw) : [];
      var gist = short.length ? short.slice(0, 3).join(" · ") + (short.length > 3 ? " · ещё " + count(short.length - 3, "шаг", "шага", "шагов") : "")
        : saved && saved.human || searchPlanMethods(raw) ||
        (candidate ? "Состав плана и параметры проверки" : "Подробности проверки");
      var label = savedResult ? "Сохранено" : partialResult ? "Частичный обход" :
        exactApplied ? "Исполнен на пробе" : !candidate ? "Проверка" : s.completed_at ? "Кандидат" : "Проверяем";
      p.plan.dataset.label = label;
      if (p.planSummary.textContent !== gist) p.planSummary.textContent = gist;
      var planKey = JSON.stringify([candidate, planId, savedId, label, s.transport, saved, owner && owner.id, findings]);
      if (p.planBody.__key !== planKey) {
        p.planBody.__key = planKey;
        p.planBody.replaceChildren();
        if (findings.length) {
          var evidence = el(doc, "dl", "search-findings");
          findings.forEach(function (fact) { add(evidence, el(doc, "dt", "", fact[0]), el(doc, "dd", "", fact[1])); });
          p.planBody.appendChild(evidence);
        }
        if (candidate) {
          var facts = el(doc, "dl", "candidate-facts");
          function fact(label, value) { add(facts, el(doc, "dt", "", label), el(doc, "dd", "", value)); }
          if (savedId) fact("План каталога", savedId);
          else if (appliedId) fact("План пробы", appliedId);
          fact("Транспорт", saved && saved.proto ? str(saved.proto).toUpperCase() : shapeLabel(s.shape, s.transport));
          if (owner) fact("Коробка", str(owner.id));
          p.planBody.appendChild(facts);
        }
        if (methods.length > 2) add(p.planBody, planExplanation(doc, raw));
        if (raw && raw !== gist) p.planBody.appendChild(el(doc, "pre", "candidate-source", raw));
      }
      var planHead = p.plan.querySelector("summary");
      if (planHead) {
        planHead.dataset.label = label;
        planHead.dataset.mark = planId ? label + " · " + planId : label;
        planHead.setAttribute("aria-label", planHead.dataset.mark + ". " + gist);
      }
    }
    var classifying = s.phase === TRACK[2].phases[0] && !!str(s.question);
    p.question.hidden = !classifying;
    var qText = classifying ? "Что проверяем: " + str(s.question) : "";
    if (p.question.textContent !== qText) p.question.textContent = qText;
    var tr = trackFor(s.phase);
    if (savedResult) tr = { steps: TRACK, at: TRACK.length - 1, voice: false };
    if (partialResult) tr = { steps: TRACK, at: TRACK.length - 2, voice: false };
    if (failedResult && (!tr || /^подбор заверш/i.test(phase) || (tr.steps === TRACK && tr.at === TRACK.length - 1))) {
      /* Провал не должен выглядеть как дойденное «Подтверждено»: без
         сохранённого этапа показываем последнюю реальную проверку. */
      tr = p.lastTrack || { steps: TRACK, at: 5, voice: false };
    }
    p.lastTrack = tr;
    var stageKey = tr ? (tr.voice ? "voice" : String(tr.at)) : "idle";
    li.setAttribute("data-stage", stageKey);
    li.setAttribute("data-voice", String(!!tr && tr.voice));
    var done = savedResult || (!s.outcome && phase === TRACK[TRACK.length - 1].phases[0]);
    var state = httpResult(s) ? "partial" : noBypass ? "clear" : done ? "saved" : partialResult ? "partial" : failedResult ? "failed" : stageKey === "0" ? "queued" : "running";
    updateSearchMark(doc, li, p, tr, state);
    li.setAttribute("data-done", String(done));
    if (p.trackNote) {
      var noteText = tr ? tr.steps[tr.at].label : "этап не распознан";
      if (p.trackNote.textContent !== noteText) p.trackNote.textContent = noteText;
    }
    if (!tr) { p.track.hidden = true; return; }
    p.track.hidden = false;
    var trackKey = (tr.voice ? "v" : "t");
    if (p.track.__r2oKey !== trackKey) {
      p.track.__r2oKey = trackKey;
      p.track.replaceChildren(p.fill, p.puck);
      var icons = tr.voice ? VOICE_ICONS : TRACK_ICONS;
      tr.steps.forEach(function (step, index) {
        var node = el(doc, "span", "track-step");
        var iconNode = svgEl(doc, "svg", { viewBox: "0 0 16 16", "aria-hidden": "true" }, "track-icon");
        iconNode.appendChild(svgEl(doc, "path", { d: icons[index] || "M3 8h10" }));
        node.appendChild(iconNode);
        node.appendChild(el(doc, "span", "track-label", step.label));
        p.track.appendChild(node);
      });
      p.track.style.setProperty("--steps", String(tr.steps.length));
    }
    var steps = p.track.querySelectorAll(".track-step");
    var paint = function (cur, target) {
      for (var i = 0; i < steps.length; i++) {
        steps[i].setAttribute("data-state", i === target && cur >= target - 0.02 ? "now" : i < cur + 0.02 ? "past" : "next");
      }
    };
    var oldAt = p.track.__r2oAt;
    p.track.__r2oAt = tr.at;
    if (p.track.__tween && (oldAt !== tr.at || !Motion.on())) p.track.__tween.kill();
    if (oldAt !== undefined && oldAt !== tr.at && Motion.on()) {
      /* Маркер переезжает к новому этапу; точки загораются, когда он их проходит. */
      var displayed = parseFloat(p.track.style.getPropertyValue("--at"));
      var pos = { at: Number.isFinite(displayed) ? displayed : oldAt };
      p.track.__tween = Motion.track(Motion.g.to(pos, { at: tr.at, duration: .46, ease: "power2.inOut", onUpdate: function () {
        p.track.style.setProperty("--at", String(pos.at));
        paint(pos.at, tr.at);
      } }));
      if (p.arrival) p.arrival.kill();
      p.arrival = Motion.track(Motion.g.fromTo(p.puck, { "--ring-scale": 1, "--ring-alpha": 0 },
        { "--ring-scale": 1.72, "--ring-alpha": 0, duration: .38, delay: .39, ease: "sine.out",
          keyframes: { "0%": { "--ring-alpha": .72 }, "100%": { "--ring-alpha": 0, "--ring-scale": 1.72 } },
          clearProps: "--ring-scale,--ring-alpha" }));
    } else if (!p.track.__tween || !p.track.__tween.isActive()) {
      p.track.style.setProperty("--at", String(tr.at));
      paint(tr.at, tr.at);
    }
  };

  App.prototype.updateClock = function (li) {
    var doc = this.doc, p = li.__parts;
    var text = li.__since ? clock((li.__finished || this.serverNow()) - li.__since) : "—";
    if (!p.clock.firstChild) add(p.clock, el(doc, "strong"), el(doc, "span"));
    p.clock.firstChild.textContent = text;
    p.clock.firstChild.title = li.__since ? "С " + localTime(li.__since) : "";
    p.clock.lastChild.textContent = li.__counters || "идёт";
  };

  App.prototype.tick = function () {
    var rows = this.$("searches").children;
    var now = this.serverNow(), expired = false;
    for (var i = 0; i < rows.length; i++) {
      var limit = rows[i].__shortResult ? SEARCH_NO_BYPASS_MS : SEARCH_RESULT_MS;
      if (!rows[i].__leaving && rows[i].__resultAt && !rows[i].__hover && !rows[i].__focus && !rows[i].__pinned &&
          now - rows[i].__resultAt >= limit) expired = true;
      if (rows[i].__time) {
        liveClock(rows[i], now);
        if (rows[i].__detail && !rows[i].__finished) this.updateClock(rows[i].__detail);
      } else if (rows[i].__parts) this.updateClock(rows[i]);
      else if (rows[i].__r2oKey === "queue") this.updateQueue(rows[i], this.m ? this.m.queued : []);
    }
    if (expired && this.m) this.renderSearches(this.m);
    var staleBefore = bodyAttribute(this.doc, "data-stale");
    this.renderNotice();
    var staleAfter = bodyAttribute(this.doc, "data-stale");
    if (this.m && staleBefore !== staleAfter) this.renderTelegram(this.m);
  };

  /* ─── Каталог: семейства и коробки ─── */

  App.prototype.matches = function (text) {
    return !this.filter || normName(text).indexOf(this.filter) >= 0;
  };

  App.prototype.boxMatches = function (box, index) {
    var self = this;
    return this.matches(box.id) || this.matches("Коробка " + (index + 1)) ||
      list(box.plans).some(function (p) { return self.matches(p.id); });
  };

  // В конфигурации и в SNI используем одно и то же ASCII-имя.
  function exclusionNames(text) {
    return text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").split("\n").map(function (line, i) {
      var item = line.split("#", 1)[0].trim();
      if (!/[^\x00-\x7F]/.test(item)) return line;
      var name = item.replace(/^\*?\./, "");
      try {
        if (/[\s\\/:@?%[\]]/.test(name)) throw new Error();
        var host = new URL("https://" + name).hostname;
        if (!/[a-z]/i.test(host)) throw new Error();
        return line.replace(item, host);
      } catch (_) { throw new Error("Проверьте домен в строке " + (i + 1) + "."); }
    }).join("\n");
  }

  function exclusionKey(line) {
    var item = line.split("#", 1)[0].trim().toLowerCase();
    if (!/[a-z]/.test(item) || /[/:]/.test(item)) return item;
    return item.replace(/^\*?\./, "").replace(/\.$/, "");
  }

  function mergeExclusions(current, files) {
    var seen = new Set(), added = 0, repeated = 0, lines = [];
    current = exclusionNames(current);
    current.split("\n").forEach(function (line) { seen.add(exclusionKey(line)); });
    files.forEach(function (text) {
      exclusionNames(text).split("\n").forEach(function (line) {
        var item = exclusionKey(line);
        if (!line.trim()) return;
        if (item && seen.has(item)) { repeated++; return; }
        if (item) { seen.add(item); added++; }
        lines.push(line);
      });
    });
    if (added) current += (current && !current.endsWith("\n") ? "\n" : "") + lines.join("\n") + "\n";
    return { list: current, added: added, repeated: repeated };
  }

  App.prototype.initExclusions = function () {
    var self = this, card = this.$("user-exclusions"), field = this.$("exclusion-text");
    if (!card) return;
    var message = this.$("exclusion-message"), save = this.$("exclusion-save");
    var file = this.$("exclusion-file"), upload = this.$("exclusion-import"), download = this.$("exclusion-export");
    var doc = this.doc, get = function (id) { return self.$("exclusion-" + id); };
    var address = get("address"), comment = get("comment"), form = get("form"), error = get("error");
    var search = get("search"), rows = get("list"), mode = get("mode"), reload = get("reload");
    var editing = -1, page = 0, pageSize = 5, raw = false, busy = false, writable = false;
    var entries = [], saved, indexedText;

    // The TXT draft remains authoritative, including blank lines and standalone comments.
    function indexDraft() {
      entries = [];
      if (!saved || self.exclusionText !== indexedText) {
        indexedText = self.exclusionText;
        saved = new Set((indexedText || "").split("\n").map(function (line) { return line.trim(); }));
      }
      field.value.split("\n").forEach(function (line, i) {
        var hash = line.indexOf("#"), name = (hash < 0 ? line : line.slice(0, hash)).trim();
        if (!name) return;
        var note = hash < 0 ? "" : line.slice(hash + 1).trim();
        entries.push({ name: name, note: note, line: i, changed: !saved.has(line.trim()) });
      });
      get("count").textContent = count(entries.length, "правило", "правила", "правил");
      get("count").hidden = self.exclusionText == null;
      get("dirty").hidden = field.value === (self.exclusionText || "").replace(/\r\n?/g, "\n");
    }
    function renderRows() {
      var query = search.value.trim().toLowerCase(), host = query;
      try { host = exclusionNames(query); } catch (_) {}
      var matches = query ? entries.filter(function (item) {
        var name = item.name.toLowerCase();
        return name.includes(query) || name.includes(host) || item.note.toLowerCase().includes(query);
      }) : entries;
      var total = matches.length;
      page = Math.max(0, Math.min(page, Math.ceil(total / pageSize) - 1));
      var start = page * pageSize, end = Math.min(start + pageSize, total);
      var fragment = doc.createDocumentFragment();
      matches.slice(start, end).forEach(function (item) {
        var type = item.name.includes("/") ? "Подсеть" : /:|^[\d.]+$/.test(item.name) ? "IP" : "Домен";
        var kind = el(doc, "span", "exclusion-type", type);
        kind.dataset.kind = type;
        var copy = add(el(doc, "div", "exclusion-copy"), el(doc, "strong", "", item.name));
        if (item.note) copy.appendChild(el(doc, "span", "", item.note));
        var row = add(el(doc, "li", "exclusion-row"), kind, copy);
        if (item.changed) {
          row.dataset.changed = "";
          copy.appendChild(el(doc, "span", "visually-hidden", "Не сохранено"));
        }
        if (writable) ["edit", "erase"].forEach(function (action) {
          var button = add(el(doc, "button", "btn"), icon(doc, action));
          button.type = "button";
          button.dataset.action = action;
          button.dataset.line = item.line;
          button.title = action === "edit" ? "Изменить" : "Удалить";
          button.setAttribute("aria-label", button.title + " " + item.name);
          row.appendChild(button);
        });
        fragment.appendChild(row);
      });
      rows.replaceChildren(fragment);
      get("empty").hidden = !!total || self.exclusionText == null;
      get("empty").textContent = query ? "Совпадений нет. Измените запрос." :
        writable ? "Пока нет исключений. Добавьте адрес или импортируйте TXT." : "Список исключений пуст.";
      get("pages").hidden = total <= pageSize && !query;
      get("range").textContent = total ? (start + 1) + "–" + end + " из " + total : "";
      get("prev").disabled = page === 0;
      get("next").disabled = end === total;
      get("prev").hidden = get("next").hidden = total <= pageSize;
      syncButtons();
    }
    function entryPending() { return editing >= 0 || !!(address.value || comment.value); }
    self.exclusionEntryPending = entryPending;
    function syncButtons() {
      var partial = entryPending();
      get("cancel").hidden = !partial;
      get("cancel").disabled = busy;
      get("add").disabled = busy || !writable || !address.value.trim();
      upload.disabled = busy || !writable || partial;
      var changes = !get("dirty").hidden || self.exclusionRetry;
      save.toggleAttribute("data-changes", !!changes);
      save.disabled = upload.disabled || !changes;
      reload.textContent = get("dirty").hidden ? "Обновить список" : "Отменить правки";
      mode.disabled = busy || field.disabled || partial;
      rows.querySelectorAll("button").forEach(function (button) { button.disabled = busy || partial; });
    }
    function controls(wait) {
      busy = wait;
      writable = !!(self.exclusionText != null && self.m && self.m.snap.controls_enabled);
      field.disabled = download.disabled = busy || self.exclusionText == null;
      field.readOnly = !writable;
      address.disabled = comment.disabled = busy || !writable;
      reload.disabled = busy;
      if (!busy) {
        indexDraft();
        if (!raw) { renderRows(); return; }
      }
      syncButtons();
    }
    this.exclusionControls = controls;
    this.syncExclusionButtons = syncButtons;
    function resetEntry() {
      editing = -1;
      form.reset();
      get("add").querySelector("span").textContent = "Добавить в список";
      get("add").querySelector("svg").removeAttribute("hidden");
      address.removeAttribute("aria-invalid");
      error.textContent = "";
      syncButtons();
    }
    function reveal(line) {
      search.value = "";
      page = Math.floor(entries.findIndex(function (item) { return item.line === line; }) / pageSize);
      renderRows();
    }
    function showEditor(textMode) {
      raw = textMode;
      get("editor").hidden = raw;
      get("raw").hidden = !raw;
      mode.textContent = raw ? "К списку" : writable ? "Править текстом" : "Текстовый вид";
      if (!raw) { search.value = ""; indexDraft(); renderRows(); }
    }
    mode.onclick = function () {
      showEditor(!raw);
      (raw ? field : search).focus();
    };
    field.oninput = function () { indexDraft(); syncButtons(); message.textContent = ""; };
    search.oninput = function () { page = 0; renderRows(); };
    get("prev").onclick = function () { page--; renderRows(); };
    get("next").onclick = function () { page++; renderRows(); };
    form.oninput = function () {
      address.removeAttribute("aria-invalid");
      error.textContent = "";
      syncButtons();
    };
    get("cancel").onclick = function () { resetEntry(); address.focus(); };
    form.onkeydown = function (event) {
      if (event.key === "Escape" && !busy && entryPending()) { event.preventDefault(); resetEntry(); address.focus(); }
    };
    rows.onclick = function (event) {
      var button = event.target.closest("button[data-line]");
      if (!button || button.disabled) return;
      var i = Number(button.dataset.line), lines = field.value.split("\n");
      if (button.dataset.action === "edit") {
        var item = entries.find(function (entry) { return entry.line === i; });
        editing = i;
        address.value = item.name;
        comment.value = item.note;
        get("add").querySelector("span").textContent = "Готово";
        get("add").querySelector("svg").setAttribute("hidden", "");
        syncButtons();
        address.focus();
        return;
      }
      lines.splice(i, 1);
      field.value = lines.join("\n");
      indexDraft();
      renderRows();
      message.textContent = self.unsavedExclusions() ? "Правило удалено из черновика. Сохраните изменения." : "";
      (rows.querySelector("button") || search).focus({ preventScroll: true });
    };
    async function preview(list) {
      var reply = await self.win.fetch("/api/exclusions", {
        method: "POST", cache: "no-store", headers: postHeaders(true),
        body: JSON.stringify({ preview: true, list: list, previous: self.exclusionText })
      });
      var body = await reply.json();
      if (!reply.ok || !body.valid) throw new Error(body.message || "Не удалось проверить список.");
    }
    form.onsubmit = async function (event) {
      event.preventDefault();
      if (get("add").disabled || self.pending) return;
      var name = address.value.trim(), note = comment.value.trim();
      self.exclusionLoading = true;
      controls(true);
      var duplicate, i = editing;
      try {
        if (/[#\s]/.test(name)) throw new Error("Введите один адрес. Комментарий укажите отдельно.");
        name = exclusionNames(name);
        var key = exclusionKey(name);
        duplicate = entries.find(function (item) {
          return item.line !== editing && exclusionKey(item.name) === key;
        });
        if (duplicate) throw new Error("Уже в списке. Нажмите «Отмена», чтобы изменить эту запись.");
        var lines = field.value.split("\n");
        if (i < 0) i = lines.length - (lines[lines.length - 1] ? 0 : 1);
        lines[i] = name + (note ? " # " + note : "");
        if (editing < 0) lines.push("");
        var draft = exclusionNames(lines.join("\n"));
        await preview(draft);
        field.value = draft;
        resetEntry();
        message.textContent = self.unsavedExclusions() ? "Изменения в черновике. Нажмите «Сохранить», чтобы применить их." : "";
      } catch (e) {
        address.setAttribute("aria-invalid", "true");
        error.textContent = e.message;
      } finally {
        self.exclusionLoading = false;
        controls(false);
        if (duplicate || !error.textContent) reveal(duplicate ? duplicate.line : i);
        address.focus({ preventScroll: true });
      }
    };
    upload.onclick = function () { file.click(); };
    file.onchange = async function () {
      var files = Array.from(file.files);
      file.value = "";
      if (!files.length || upload.disabled || self.pending || self.exclusionLoading) return;
      self.exclusionLoading = true;
      controls(true);
      message.textContent = "Проверяем файлы…";
      try {
        if (files.reduce(function (n, f) { return n + f.size; }, 0) > 65536)
          throw new Error("Выберите файлы общим размером до 64 КиБ.");
        var texts = [];
        for (var f of files) {
          var bytes = await f.arrayBuffer();
          try { texts.push(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); }
          catch (_) { throw new Error("Сохраните файл «" + f.name + "» в UTF-8."); }
        }
        var merged = mergeExclusions(field.value, texts);
        if (!merged.added) {
          message.textContent = "В файлах нет новых записей.";
          return;
        }
        await preview(merged.list);
        search.value = "";
        page = Math.floor(entries.length / pageSize);
        field.value = merged.list;
        message.textContent = "Добавлено записей — " + merged.added + ", пропущено повторов — " + merged.repeated + ". Проверьте список и нажмите «Сохранить».";
      } catch (error) {
        message.textContent = "Импорт отменён. " + error.message;
      } finally {
        self.exclusionLoading = false;
        controls(false);
      }
    };
    download.onclick = function () {
      var link = self.doc.createElement("a");
      link.href = URL.createObjectURL(new Blob([field.value], { type: "text/plain;charset=utf-8" }));
      link.download = "r2o-exclusions.txt";
      link.click();
      self.win.setTimeout(function () { URL.revokeObjectURL(link.href); }, 1000);
    };
    function load() {
      if (self.exclusionLoading || self.pending || !self.m) return;
      self.exclusionLoading = true;
      controls(true);
      message.textContent = "Загружаем список…";
      self.win.fetch("/api/exclusions", { cache: "no-store" }).then(function (reply) {
        return reply.json().then(function (body) {
          if (!reply.ok || typeof body.list !== "string") throw new Error(body.message || "Не удалось получить список");
          self.exclusionText = body.list;
          field.value = body.list;
          search.value = "";
          page = 0;
          resetEntry();
          message.textContent = !self.m || !self.m.snap.controls_enabled ? "Доступен только просмотр." : "";
        });
      }).catch(function (error) {
        message.textContent = error.message || "Не удалось получить список.";
      }).finally(function () { self.exclusionLoading = false; controls(false); });
    }
    this.loadExclusions = load;
    card.addEventListener("toggle", function () {
      if (card.open && self.exclusionText == null) load();
    });
    this.$("exclusion-reload").onclick = function () {
      if (self.unsavedExclusions()) {
        self.ask({ title: "Загрузить сохранённый список?", text: "Правки в черновике будут потеряны.", yes: "Загрузить" }, load);
      } else load();
    };
    save.onclick = function () {
      var list;
      try { list = exclusionNames(field.value); }
      catch (error) { message.textContent = error.message; return; }
      self.ask({ title: "Применить исключения?",
        text: "R2O удалит привязки к исключённым доменам и адресам. Если движок работает, он перезапустится.",
        yes: "Применить" }, function () { self.saveExclusions({ list: list, previous: self.exclusionText }); });
    };
  };

  App.prototype.unsavedExclusions = function () {
    return this.exclusionText != null && (this.exclusionEntryPending() ||
      this.$("exclusion-text").value !== this.exclusionText.replace(/\r\n?/g, "\n"));
  };

  App.prototype.saveExclusions = async function (edit) {
    var field = this.$("exclusion-text"), message = this.$("exclusion-message");
    if (this.pending || this.exclusionLoading || !this.m.snap.controls_enabled) return;
    this.pending = "exclusions";
    this.exclusionControls(true);
    try {
      var reply = await this.win.fetch("/api/exclusions", {
        method: "POST", cache: "no-store", headers: postHeaders(true), body: JSON.stringify(edit)
      });
      var body = await reply.json();
      if (!reply.ok) throw new Error(body.message || "Не удалось сохранить исключения.");
      field.value = this.exclusionText = body.list;
      this.exclusionRetry = false;
      this.lastControl = "running";
      this.lastAction = "Исключения";
      this.catalogRevision = null;
      this.flash = { tone: "info", text: body.message, at: Date.now() };
    } catch (error) {
      this.flash = { tone: "bad", text: error.message || "Не удалось сохранить исключения.", at: Date.now() };
    } finally {
      message.textContent = this.flash.text;
      this.pending = null;
      this.exclusionControls(false);
      this.renderNotice();
      this.poll();
    }
  };

  App.prototype.exclusionButton = function (cell, binding) {
    var self = this, endpoint = str(binding.endpoint || (binding.kind !== "name" && binding.target) || "");
    var ip = endpoint.replace(/^\[([^\]]+)\]:\d+$/, "$1").replace(/^([\d.]+):\d+$/, "$1");
    if (!/^([\d.]+|[a-fA-F\d.]*:[a-fA-F\d:.]+)$/.test(ip)) ip = "";
    var host = binding.kind === "name" && /^[a-z\d-]+(?:\.[a-z\d-]+)*\.[a-z][a-z\d-]*\.?$/i.test(binding.target) ? binding.target : "";
    if (!ip && !host) return;
    var button = el(this.doc, "button", "btn exclude-ip", "Не трогать");
    button.type = "button";
    button.setAttribute("aria-label", "Не трогать " + (host || ip));
    button.disabled = !this.m.snap.controls_enabled;
    if (ip && ip !== binding.target) cell.appendChild(el(this.doc, "small", "", ip));
    button.onclick = function () {
      if (self.unsavedExclusions()) {
        var card = self.$("user-exclusions");
        card.open = true;
        self.$("exclusion-message").textContent = "Сначала завершите редактирование и сохраните список или загрузите его заново.";
        self.$(self.$("exclusion-raw").hidden ? "exclusion-address" : "exclusion-text").focus();
        return;
      }
      self.ask({ title: "Не трогать " + (host || ip) + "?",
        text: (host ? (ip ? "" : "Правило охватит домен и его поддомены. ") : "Правило охватит все сайты на этом IP. ") +
          "R2O удалит соответствующие привязки и перезапустит работающий движок.",
        scope: host && ip ? { host: host, ip: ip } : null,
        yes: "Не трогать" }, function (byIp) {
          self.saveExclusions(host && !byIp ? { domain: host } : { endpoint: endpoint });
        });
    };
    cell.appendChild(button);
  };

  App.prototype.bindingMatches = function (binding) {
    return this.matches(binding.endpoint) || this.matches(binding.target) || this.matches(targetLabel(binding.target));
  };

  App.prototype.selectCatalog = function (view, quiet) {
    var bar = this.$("context-bar"), experience = this.$("discovery-recipes");
    this.catalogView = view;
    bar.querySelectorAll("[data-catalog-jump]").forEach(function (item) {
      if (item.dataset.catalogJump === view) item.setAttribute("aria-current", "location");
      else item.removeAttribute("aria-current");
    });
    this.$("catalog-families").hidden = view !== "all" && view !== "families";
    this.$("catalog-boxes").hidden = view !== "all" && view !== "boxes";
    experience.hidden = view !== "all" && view !== "experience";
    if (view === "experience") experience.open = true;
    this.renderCatalog(false);
    this.renderRecipes(this.m);
    if (quiet) return;
    var title = this.$({ all: "context-bar", families: "families-title", boxes: "boxes-list-title", experience: "recipes-heading" }[view]);
    if (title !== bar) title.focus({ preventScroll: true });
    if (bar.getBoundingClientRect().top < this.$("mast").getBoundingClientRect().bottom + 10 || this.win.scrollY > 160) {
      bar.scrollIntoView({ block: "start", behavior: Motion.on() ? "smooth" : "auto" });
    }
  };

  App.prototype.renderCatalog = function (force) {
    var m = this.m;
    if (!m) return;
    var key = JSON.stringify([this.catalogView, this.filter, m.linked, m.k.catalog_at, m.groups, m.boxes, this.status.snapshot.catalog_available]);
    if (!force && key === this.catalogKey) return;
    this.catalogKey = key;
    var self = this;
    var available = this.status.snapshot.catalog_available !== false || m.boxes.length > 0;
    this.renderFamilies(m, available);
    this.renderBoxes(m, available);

    var suffixes = new Set();
    var familyMatches = new Set();
    var active = 0;
    m.groups.forEach(function (group) {
      var suffix = str(group.suffix) || "без суффикса";
      suffixes.add(suffix);
      if (self.familyMatches(group)) familyMatches.add(suffix);
      if (m.linked && group.active) active++;
    });
    var boxes = 0, bindings = 0, bindingMatches = 0;
    m.boxes.forEach(function (box, index) {
      var all = list(box.bindings);
      var match = self.boxMatches(box, index);
      var hits = match ? all.length
        : all.filter(function (binding) { return self.bindingMatches(binding); }).length;
      if (hits || match) boxes++;
      bindings += all.length;
      bindingMatches += hits;
    });
    var catalogAt = parseTime(m.k.catalog_at);
    var labels = {
      "catalog-family-count": available ? suffixes.size : "—",
      "catalog-box-count": available ? m.boxes.length : "—",
      "catalog-binding-count": available ? bindings : "—",
      "catalog-status": !available ? "Каталог недоступен" : catalogAt ? "Обновлён " + localTime(catalogAt) : "",
      "families-meta": active ? (active === 1 ? "Применяется " : "Применяются ") +
        count(active, "вариант", "варианта", "вариантов") : ""
    };
    Object.keys(labels).forEach(function (id) {
      var node = self.$(id);
      var value = String(labels[id]);
      if (node && node.textContent !== value) node.textContent = value;
    });
    var c = this.$("filter-count");
    c.textContent = this.filter && this.catalogView !== "experience"
      ? "Найдено: " + count(familyMatches.size, "семейство", "семейства", "семейств") +
        " · " + count(boxes, "коробка", "коробки", "коробок") + " · " + count(bindingMatches, "привязка", "привязки", "привязок")
      : "";
    var clear = this.$("filter-clear");
    if (clear) clear.hidden = !this.filter;
  };

  App.prototype.familyMatches = function (g) {
    var self = this;
    return this.matches(g.suffix) || this.matches(g.plan_id) || list(g.evidence).some(function (e) { return self.matches(e); });
  };

  App.prototype.renderFamilies = function (m, available) {
    var doc = this.doc, self = this;
    var body = this.$("families-body");
    section(body, JSON.stringify([this.filter, m.linked, available, m.groups, m.boxes]), function () {
      var groups = m.groups.filter(function (g) { return self.familyMatches(g); });
      if (!m.groups.length) {
        var e = el(doc, "p", "empty");
        if (available) add(e, el(doc, "b", "", "Семейств пока нет. "),
          "Семейство появится, когда Discovery подтвердит общий обход на нескольких доменах суффикса.");
        else e.textContent = "Семейства недоступны вместе с каталогом.";
        return [e];
      }
      if (!groups.length) return [el(doc, "p", "empty", "Ни одно семейство не подходит под запрос.")];

      var bySuffix = {}, order = [];
      groups.forEach(function (g) {
        var suffix = str(g.suffix) || "без суффикса";
        if (!bySuffix[suffix]) {
          bySuffix[suffix] = [];
          order.push(suffix);
        }
        bySuffix[suffix].push(g);
      });
      order.sort();

      var cards = [];
      order.forEach(function (suffix) {
        var variants = bySuffix[suffix];
        var activeCount = variants.filter(function (g) { return !!(m.linked && g.active); }).length;
        var totalEvidence = variants.reduce(function (sum, g) {
          return sum + (num(g.evidence_count) || list(g.evidence).length);
        }, 0);
        var shapes = {}, paths = {}, echCount = 0;
        variants.forEach(function (g) {
          shapes[shapeLabel(g.shape, g.transport)] = true;
          if (g.probe_path && g.probe_path !== "/") paths[g.probe_path] = true;
          if (g.ech_origin) echCount++;
        });

        var fid = "fam:" + suffix;
        var card = el(doc, "details", "family-card");
        card.setAttribute("data-key", fid);
        card.setAttribute("data-flip-id", fid);
        card.setAttribute("data-active", String(activeCount > 0));
        if (self.filter && !self.matches(suffix)) card.open = true;

        var summary = el(doc, "summary", "family-summary");
        var glyph = catalogGlyph(doc, "family-glyph", "i-families");
        var main = el(doc, "div", "family-main");
        var name = el(doc, "div", "family-name");
        add(name, el(doc, "span", "", "*."), suffix);
        var ctx = el(doc, "div", "family-ctx");
        if (variants.length > 1) {
          ctx.appendChild(tag(doc, count(variants.length, "вариант", "варианта", "вариантов"), "mute"));
        }
        Object.keys(shapes).forEach(function (shape) { ctx.appendChild(tag(doc, shape)); });
        if (echCount) ctx.appendChild(tag(doc, "ECH: " + echCount, "mute"));
        if (Object.keys(paths).length) {
          ctx.appendChild(tag(doc, count(Object.keys(paths).length, "путь", "пути", "путей"), "mute"));
        }
        add(main, name, ctx);

        var stat = el(doc, "span", "family-stat");
        add(stat, el(doc, "b", "", String(totalEvidence)),
          " " + plural(totalEvidence, "домен", "домена", "доменов"));
        var stampText = activeCount === 0 ? "Не подтверждено"
          : activeCount === variants.length ? "Применяется"
            : activeCount + " из " + variants.length;
        var stamp = el(doc, "span", "family-status", stampText);
        stamp.setAttribute("data-active", String(activeCount > 0));
        if (!activeCount) stamp.title = "Решение сохранено, но применение к семейству сейчас не подтверждено";
        var chevron = svgEl(doc, "svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, "family-chevron");
        chevron.appendChild(svgEl(doc, "path", { d: "m7 10 5 5 5-5" }));
        add(summary, glyph, main, stat, stamp, chevron);

        var wrap = el(doc, "div", "family-body");
        var inner = el(doc, "div", "family-body-inner");
        if (variants.length > 1) {
          inner.appendChild(el(doc, "p", "family-variants-note",
            "Один суффикс подтверждён в нескольких контекстах. Варианты разделены по форме, пути, ECH и плану; привязки не смешиваются."));
        }
        variants.forEach(function (g, index) {
          var block = el(doc, "div", variants.length > 1 ? "family-variant" : "family-single");
          if (variants.length > 1) {
            var head = el(doc, "div", "family-variant-head");
            head.appendChild(el(doc, "b", "family-variant-title", "Вариант " + (index + 1)));
            head.appendChild(tag(doc, shapeLabel(g.shape, g.transport)));
            head.appendChild(tag(doc, familyLabel(g.family)));
            if (g.probe_path && g.probe_path !== "/") head.appendChild(tag(doc, "путь " + g.probe_path));
            if (g.ech_origin) head.appendChild(tag(doc, "ECH: " + g.ech_origin));
            if (g.plan_id) head.appendChild(tag(doc, "план " + str(g.plan_id).slice(0, 8), "mute"));
            else head.appendChild(tag(doc, "план не записан", "mute"));
            head.appendChild(el(doc, "span", "family-variant-state", m.linked && g.active ? "применяется" : "не подтверждено"));
            block.appendChild(head);
          }

          var grid = el(doc, "div", "family-grid");
          var ev = list(g.evidence);
          var dead = [], seen = {};
          list(g.exceptions).forEach(function (x) {
            var nm = str(x && typeof x === "object" ? x.name : x);
            if (!nm || seen[nm]) { if (nm) seen[nm].n++; return; }
            seen[nm] = { name: nm, reason: str(x && x.reason) || "общий план не подошёл", n: 1 };
            dead.push(seen[nm]);
          });
          var evidence = el(doc, "div", "family-block");
          var evidenceTotal = num(g.evidence_count) || ev.length;
          evidence.appendChild(el(doc, "h4", "", "Подтверждено на " +
            count(evidenceTotal, "домене", "доменах", "доменах")));
          var tree = el(doc, "ul", "family-tree");
          ev.forEach(function (d) { tree.appendChild(el(doc, "li", "", d)); });
          dead.forEach(function (x) {
            var li = el(doc, "li", "ex");
            add(li, x.name, el(doc, "small", "", " — " + x.reason.toLowerCase() + (x.n > 1 ? " (планов: " + x.n + ")" : "")));
            tree.appendChild(li);
          });
          if (!ev.length && !dead.length) tree.appendChild(el(doc, "li", "", "Домены-доказательства не записаны."));
          evidence.appendChild(tree);

          var side = el(doc, "div", "family-block");
          side.appendChild(el(doc, "h4", "", "План и коробки"));
          var plan = el(doc, "div", "family-plan");
          if (g.plan_id) {
            plan.appendChild(el(doc, "code", "", str(g.plan_id)));
            var owners = [];
            m.boxes.forEach(function (b, bi) {
              if (list(b.plans).some(function (p) { return p.id === g.plan_id; })) owners.push({ id: str(b.id), n: bi + 1 });
            });
            if (owners.length) {
              var links = el(doc, "span", "family-boxes", owners.length > 1 ? "в коробках " : "в коробке ");
              owners.forEach(function (o, oi) {
                if (oi) links.appendChild(doc.createTextNode(" · "));
                var b = el(doc, "button", "family-box", String(o.n));
                b.type = "button";
                b.setAttribute("aria-label", "Показать коробку " + o.n);
                b.addEventListener("click", function () { self.showBox(o.id); });
                links.appendChild(b);
              });
              plan.appendChild(links);
            }
          } else {
            plan.appendChild(el(doc, "span", "box-dates", "План не записан."));
          }
          side.appendChild(plan);
          add(grid, evidence, side);
          block.appendChild(grid);
          inner.appendChild(block);
        });
        wrap.appendChild(inner);
        card.append(summary, wrap);
        card.addEventListener("toggle", function () {
          if (card.__restoring) { card.__restoring = false; return; }
          if (!card.open || !Motion.on()) return;
          var bits = card.querySelectorAll(".family-tree li, .family-plan > *, .family-variant-head > *");
          if (bits.length) Motion.g.fromTo(bits, { y: 7, autoAlpha: 0 }, { y: 0, autoAlpha: 1, duration: 0.32, stagger: 0.025, ease: "power3.out", clearProps: "all" });
        });
        cards.push(card);
      });
      return cards;
    });
  };

  /* Переход от семейства к коробке: переключаем раздел, находим запись,
     раскрываем её и подсвечиваем. */
  App.prototype.showBox = function (id) {
    var self = this, doc = this.doc;
    if (this.screen !== "boxes") {
      this.showScreen("boxes", { instant: true });
    }
    if (this.catalogView && this.catalogView !== "all") this.selectCatalog("boxes", true);
    var find = function () {
      var cards = doc.querySelectorAll("#boxes-body .box-card");
      for (var i = 0; i < cards.length; i++) if (cards[i].getAttribute("data-key") === "box:" + id) return cards[i];
      return null;
    };
    var open = function () {
      var card = find();
      if (!card) {
        if (!self.filter) return;
        self.filter = "";
        var input = self.$("filter");
        if (input) input.value = "";
        var clear = self.$("filter-clear");
        if (clear) clear.hidden = true;
        self.renderCatalog(true);
        self.win.setTimeout(open, 30);
        return;
      }
      card.open = true;
      card.classList.add("is-target");
      var summary = card.querySelector(".box-summary");
      if (summary && summary.focus) summary.focus({ preventScroll: true });
      card.scrollIntoView({ block: "start", behavior: Motion.on() ? "smooth" : "auto" });
      if (Motion.on()) {
        Motion.g.fromTo(card, { boxShadow: "0 0 0 3px rgba(185,138,82,.32)" },
          { boxShadow: "0 0 0 0 rgba(185,138,82,0)", duration: 1.2, ease: "power2.out", clearProps: "boxShadow" });
      }
      self.win.setTimeout(function () { card.classList.remove("is-target"); }, 1600);
    };
    if (find()) open();
    else {
      /* Фильтр мог скрыть нужную коробку: сначала показываем весь каталог. */
      if (this.filter) {
        this.filter = "";
        var input = this.$("filter");
        if (input) input.value = "";
        this.renderCatalog(true);
      }
      this.win.setTimeout(open, 40);
    }
  };

  App.prototype.renderBoxes = function (m, available) {
    var doc = this.doc, self = this;
    var body = this.$("boxes-body");
    section(body, JSON.stringify([this.filter, m.linked, available, m.boxes, m.groups]), function () {
      if (!available) {
        var na = el(doc, "p", "empty");
        add(na, el(doc, "b", "", "Каталог недоступен. "), "Сохранённые коробки и планы появятся после чтения каталога.");
        return [na];
      }
      if (!m.boxes.length) {
        var e = el(doc, "p", "empty");
        add(e, el(doc, "b", "", "Каталог пуст. "),
          "Коробка появится, когда R2O подтвердит блокировку, измерит её поведение и найдёт обход. Подбор начинается по живому трафику.");
        return [e];
      }
      var out = [];
      m.boxes.forEach(function (b, bi) {
        var binds = list(b.bindings);
        var visible = [], covered = [];
        var match = self.boxMatches(b, bi);
        binds.forEach(function (bd) {
          if (!match && !self.bindingMatches(bd)) return;
          var g = m.linked ? coveredBy(bd, m.groups) : null;
          (g ? covered : visible).push({ bd: bd, g: g });
        });
        if (!match && !visible.length && !covered.length) return;
        out.push(self.boxNode(b, bi, visible, covered, binds.length));
      });
      if (!out.length) return [el(doc, "p", "empty", "Коробки и цели по запросу не найдены.")];
      return out;
    });
  };

  /* ─── Опыт Discovery ─── */

  App.prototype.initExperienceTabs = function () {
    var doc = this.doc, bar = this.$("experience-tabs");
    if (!bar) return;
    var tabs = Array.from(bar.querySelectorAll("[role=tab]"));
    var transition;
    function select(tab) {
      if (tab.getAttribute("aria-selected") === "true") return;
      if (transition) transition.kill();
      var pane;
      tabs.forEach(function (item) {
        var selected = item === tab;
        var panel = doc.getElementById(item.getAttribute("aria-controls"));
        panel.style.removeProperty("opacity");
        panel.style.removeProperty("transform");
        item.tabIndex = selected ? 0 : -1;
        item.setAttribute("aria-selected", String(selected));
        panel.hidden = !selected;
        if (selected) pane = panel;
      });
      bar.style.setProperty("--experience-tab", tabs.indexOf(tab));
      if (Motion.on()) {
        transition = Motion.track(Motion.g.timeline({ defaults: { duration: .18, ease: "power2.out" } }));
        transition.fromTo(pane, { opacity: .7, y: 5 },
          { opacity: 1, y: 0, clearProps: "opacity,transform" }, 0);
      }
    }
    bar.addEventListener("click", function (event) {
      var tab = event.target.closest("[role=tab]");
      if (tab) select(tab);
    });
    bar.addEventListener("keydown", function (event) {
      var index = tabs.indexOf(event.target);
      if (index < 0) return;
      switch (event.key) {
        case "ArrowRight": index = (index + 1) % tabs.length; break;
        case "ArrowLeft": index = (index - 1 + tabs.length) % tabs.length; break;
        case "Home": index = 0; break;
        case "End": index = tabs.length - 1; break;
        default: return;
      }
      event.preventDefault();
      select(tabs[index]);
      tabs[index].focus();
    });
  };

  App.prototype.renderRecipes = function (m) {
    var doc = this.doc, self = this;
    var root = this.$("discovery-recipes");
    if (!root) return;
    var r = m && m.k ? m.k.recipes : null;
    var brief = this.$("experience-preview");
    var total = num(r && r.history_records) ?? list(r && r.history).length;
    var label = m && m.linked && !this.failed && r && r.schema === 2 && !["disabled", "unavailable"].includes(r.state)
      ? count(total, "запись", "записи", "записей") + " в истории" : "";
    if (brief && brief.textContent !== label) brief.textContent = label;
    if (!root.open || root.hidden) return;
    var rows = list(r && r.rows);
    var history = list(r && r.history);
    var declared = str(r && r.state);
    var families = list(r && r.families);
    var summaryData = discoveryPlanSummary(m, history);
    var state;
    if (!m || !m.linked || this.failed) state = "unavailable";
    else if (!r || typeof r !== "object") state = "incompatible";
    else if (num(r.schema) !== 2) state = "incompatible";
    else if (declared === "disabled" || declared === "unavailable") state = declared;
    else state = (rows.length || history.length || summaryData.plans.length) ? "ok" : "empty";

    var historyTotal = num(r && r.history_records);
    if (historyTotal === null) historyTotal = history.length;
    var savedPlans = summaryData.plans.length;
    var bindings = num(r && r.active_bindings);
    if (bindings === null) bindings = summaryData.bindings;
    var bindingsWithoutPlan = Math.max(0, bindings - summaryData.bindings);
    var historyTruncated = historyTotal > history.length;

    var message = {
      unavailable: "Данные об опыте Discovery сейчас недоступны.",
      incompatible: "Эта версия контроллера не передаёт данные об опыте Discovery.",
      disabled: "Discovery выключен. Данные об опыте появятся после запуска."
    }[state] || "";
    var summary = this.$("recipes-summary");
    var listNode = this.$("recipes-list");
    summary.hidden = !message;
    if (summary.textContent !== message) summary.textContent = message;
    listNode.hidden = Boolean(message);
    var familyNode = this.$("experience-families");
    familyNode.hidden = Boolean(message) || !families.length;
    this.renderRecipeDiagnostics(m, r, state);
    if (message) return;

    var d = (r && r.diagnostics) || {};
    var minute = Math.floor(this.serverNow() / 60000);
    var planKey = summaryData.plans.map(function (entry) {
      return [entry.box.id, entry.plan, entry.family, entry.bindings, entry.echBindings,
        entry.lastConfirmedAt, entry.history, entry.lastState, entry.compatibility, entry.origins, entry.targets,
        entry.repeatedChecks, entry.parameterizedChecks];
    });
    var panesChanged = false;
    function pane(name, total, key, build) {
      var value = self.$("experience-count-" + name);
      value.dataset.total = String(total);
      if (!self.filter && value.textContent !== String(total)) value.textContent = String(total);
      if (section(self.$("experience-panel-" + name), JSON.stringify(key), build)) panesChanged = true;
    }
    function empty(text) { return el(doc, "p", "empty", text); }

    if (!familyNode.hidden) section(familyNode, JSON.stringify(families), function () {
      var details = el(doc, "details", "experience-families panel-disclosure");
      details.dataset.key = "experience-families";
      var heading = el(doc, "summary");
      add(heading, catalogGlyph(doc, "experience-icon", "i-families"),
        el(doc, "b", "", "Статистика по семействам планов"), el(doc, "small", "", families.length));
      return [add(details, heading, experienceFamiliesNode(doc, families))];
    });
    pane("plans", savedPlans, planKey, function () {
      return [savedPlans ? experiencePlansNode(doc, summaryData, self) : empty("Сохранённых планов пока нет.")];
    });
    pane("history", historyTotal, [history, historyTotal, rows, planKey,
      d.ranked_searches, d.changed_first, d.recipe_lookups, d.recipe_selected, minute], function () {
      var content = [];
      if (history.length) {
        if (historyTruncated) content.push(experienceReasonNode(doc, "В панели показано " +
          history.length + " из " + historyTotal + " записей истории."));
        content.push(experienceHistoryNode(doc, history, rows, self, m));
      } else if (historyTotal) {
        content.push(empty("Подробности записей истории сейчас недоступны."));
      } else {
        content.push(empty("История результатов пока пуста."));
      }
      if (historyTotal || num(d.ranked_searches) || num(d.recipe_lookups)) content.unshift(experienceUsageNode(doc, r));
      return content;
    });
    pane("bindings", bindings, [bindings, planKey, minute], function () {
      return [bindings ? experienceBindingsNode(doc, summaryData, self, bindingsWithoutPlan)
        : empty("Подтверждённых привязок пока нет.")];
    });
    if (this.experienceFilterKey !== this.filter || panesChanged) {
      this.experienceFilterKey = this.filter;
      var matching = new Set();
      summaryData.plans.forEach(function (entry) {
        if (self.filter && (self.matches(entry.box.id) || entry.targets.some(function (target) { return self.matches(target); }))) {
          matching.add(str(entry.plan.id));
        }
      });
      listNode.querySelectorAll(".experience-list").forEach(function (group) {
        var visible = 0;
        group.querySelectorAll(".experience-item").forEach(function (item) {
          item.hidden = !!self.filter && !matching.has(item.dataset.plan) && !self.matches(item.textContent);
          if (!item.hidden) visible += Number(item.dataset.units);
        });
        var panel = group.closest("[role=tabpanel]");
        var badge = doc.getElementById(panel.getAttribute("aria-labelledby")).querySelector("strong");
        badge.textContent = self.filter ? visible + " / " + badge.dataset.total : badge.dataset.total;
        var none = group.querySelector(".experience-none");
        if (!none && !visible) {
          none = el(doc, "p", "experience-none empty", "По этому запросу ничего не найдено.");
          group.appendChild(none);
        }
        if (none) none.hidden = !!visible;
      });
    }
  };

  App.prototype.renderRecipeDiagnostics = function (m, r, state) {
    var doc = this.doc, self = this;
    var node = this.$("recipes-diagnostics");
    if (!node) return;
    var d = r && r.diagnostics;
    if (state === "unavailable" || state === "incompatible" || state === "disabled" || !d || typeof d !== "object") {
      node.hidden = true;
      node.__r2oKey = null;
      node.replaceChildren();
      return;
    }
    var events = list(m && m.searches).filter(function (s) {
      return s && (s.completed_at || s.outcome);
    }).sort(function (a, b) {
      return (parseTime(b.completed_at) || 0) - (parseTime(a.completed_at) || 0);
    }).slice(0, 4);
    var eventsKey = events.map(function (s) {
      return [s.target, s.family, s.transport, s.phase, s.outcome, s.completed_at, s.last_result, s.application, s.probe_applied, s.verified];
    });
    var key = JSON.stringify([d, eventsKey, Math.floor(self.serverNow() / 60000)]);
    node.hidden = false;
    section(node, key, function () {
      var details = el(doc, "details", "card meta-details experience-diagnostics");
      details.setAttribute("data-key", "experience-diagnostics");
      var total = num(d.events) || 0;
      var summary = el(doc, "summary", "meta-family-head");
      var copy = el(doc, "span", "meta-copy");
      add(copy, el(doc, "strong", "", "Техническая диагностика"),
        el(doc, "span", "meta-subtitle",
          count(total, "проверка", "проверки", "проверок") + " с запуска контроллера"));
      var chevron = svgEl(doc, "svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, "meta-chevron");
      chevron.appendChild(svgEl(doc, "use", { href: "#i-chevron" }));
      add(summary, catalogGlyph(doc, "recipe-glyph", "i-diagnostics"), copy, chevron);
      details.appendChild(summary);
      var body = el(doc, "div", "experience-diagnostics-body");

      var levels = el(doc, "dl", "catalog-overview-metrics recipe-levels");
      [
        ["План исполнен", num(d.applied) || 0, "Попытки, в которых план был применён."],
        ["Транспорт подтверждён", num(d.transport_established) || 0, "Транспортное подтверждение, не ответ приложения."],
        ["Полный прикладной обмен", num(d.application) || 0, "Подтверждённый ответ приложения."]
      ].forEach(function (item) {
        var cell = el(doc, "div");
        cell.title = item[2];
        add(cell, el(doc, "dt", "", item[0]), el(doc, "dd", "", String(item[1])));
        levels.appendChild(cell);
      });
      body.appendChild(levels);

      var resultTags = [];
      [
        ["application", "полный обмен"],
        ["handshake", "рукопожатие"],
        ["transport_ack", "TCP ACK"],
        ["protocol_response", "ответ протокола"],
        ["transport_rejected", "транспортный отказ"],
        ["rejected", "доказанный отказ"],
        ["unknown", "неопределённо"],
        ["local_error", "локальная ошибка"],
        ["cancelled", "отменено"]
      ].forEach(function (item) {
        var n = num(d[item[0]]);
        if (n) resultTags.push(tag(doc, item[1] + ": " + n, item[0] === "application" ? "ok" : item[0] === "rejected" || item[0] === "local_error" || item[0] === "transport_rejected" ? "warn" : "mute"));
      });
      if (resultTags.length) {
        var resultWrap = el(doc, "div", "recipe-reasons");
        resultTags.forEach(function (item) { resultWrap.appendChild(item); });
        body.appendChild(resultWrap);
      }

      if (str(d.last_result)) {
        var last = el(doc, "p", "experience-reason");
        add(last, el(doc, "b", "", "Последний результат: "),
          RECIPE_RESULTS[str(d.last_result)] || str(d.last_result));
        if (str(d.last_family)) last.appendChild(doc.createTextNode(" · " + (RECIPE_FAMILIES[str(d.last_family)] || str(d.last_family))));
        body.appendChild(last);
      }
      if (str(d.recipe_last_rejection)) {
        var rejected = el(doc, "p", "experience-reason");
        add(rejected, el(doc, "b", "", "Последний отказ при подборе по параметрам: "),
          RECIPE_REJECTIONS[str(d.recipe_last_rejection)] || str(d.recipe_last_rejection));
        body.appendChild(rejected);
      }
      var skipTags = reasonTags(doc, d.recipe_skipped, RECIPE_SKIPS);
      if (skipTags.length) {
        body.appendChild(el(doc, "p", "experience-reason", "Почему параметры плана не сохранены"));
        var skipWrap = el(doc, "div", "recipe-reasons");
        skipTags.forEach(function (item) { skipWrap.appendChild(item); });
        body.appendChild(skipWrap);
      }
      var rejectTags = reasonTags(doc, d.recipe_rejections, RECIPE_REJECTIONS);
      if (rejectTags.length) {
        body.appendChild(el(doc, "p", "experience-reason", "Почему параметры плана не выбраны"));
        var rejectWrap = el(doc, "div", "recipe-reasons");
        rejectTags.forEach(function (item) { rejectWrap.appendChild(item); });
        body.appendChild(rejectWrap);
      }

      body.appendChild(el(doc, "h4", "recipe-table-title", "Последние завершения"));
      if (!events.length) {
        body.appendChild(el(doc, "p", "experience-reason", "В текущем окне панели завершённых проверок нет. Счётчики относятся ко всему сеансу контроллера."));
      } else {
        var ul = el(doc, "ul", "recipe-events");
        events.forEach(function (s) {
          var li = el(doc, "li");
          li.appendChild(el(doc, "span", "r-target", targetLabel(s.target)));
          li.appendChild(tag(doc, familyLabel(s.family)));
          li.appendChild(tag(doc, shapeLabel(s.shape, s.transport)));
          var result = searchText(s.last_result) || searchText(s.application) || str(s.phase) || "результат не записан";
          var outcome = str(s.outcome);
          var label = httpResult(s) || (outcome === "saved" ? "план сохранён" : outcome === "partial" ? "частичный обход" : outcome === "closed" ? "без сохранения" : result);
          li.appendChild(el(doc, "span", "", label));
          var at = parseTime(s.completed_at);
          var time = el(doc, "span", "r-time", at ? ago(self.serverNow() - at) : "");
          if (at) time.title = localTime(at);
          li.appendChild(time);
          ul.appendChild(li);
        });
        body.appendChild(ul);
      }
      details.appendChild(body);
      return [details];
    });
  };

  function svgEl(doc, tag, attrs, cls) {
    var n = doc.createElementNS(SVG, tag);
    for (var k in attrs) n.setAttribute(k, attrs[k]);
    if (cls) n.setAttribute("class", cls);
    return n;
  }

  function boxFacts(binds) {
    var protos = {}, v6 = false, recheck = 0, off = 0;
    binds.forEach(function (bd) {
      protos[shapeLabel(bd.shape, bd.transport)] = true;
      if (bd.family === 6) v6 = true;
      if (bd.recheck) recheck++;
      if (bd.enabled === false) off++;
    });
    return { protos: Object.keys(protos), v6: v6, recheck: recheck, off: off };
  }

  function catalogGlyph(doc, className, symbol) {
    var glyph = el(doc, "span", className);
    glyph.setAttribute("aria-hidden", "true");
    var svg = svgEl(doc, "svg", { viewBox: "0 0 24 24" });
    svg.appendChild(svgEl(doc, "use", { href: "#" + symbol }));
    glyph.appendChild(svg);
    return glyph;
  }

  App.prototype.boxNode = function (b, bi, visible, covered, total) {
    var doc = this.doc, self = this;
    var card = el(doc, "details", "box-card");
    card.setAttribute("data-key", "box:" + str(b.id));
    card.setAttribute("data-flip-id", "box:" + str(b.id));
    if (this.filter) card.open = true;
    var sigs = list(b.signals);
    var first = sigs.length ? (str(sigs[0].human) || str(sigs[0].kind)) : "приметы не записаны";
    var facts = boxFacts(list(b.bindings));
    var nPlans = list(b.plans).length;

    var summary = el(doc, "summary", "box-summary");
    var glyph = catalogGlyph(doc, "box-number", "i-boxes");
    var main = el(doc, "div", "box-main");
    var name = el(doc, "div", "box-name", "Коробка " + (bi + 1));
    name.appendChild(el(doc, "code", "", str(b.id)));
    add(main, name, el(doc, "p", "box-signal", first + (sigs.length > 1 ? " · ещё " + (sigs.length - 1) : "")));

    var meta = el(doc, "div", "box-meta");
    facts.protos.forEach(function (p) { meta.appendChild(tag(doc, p)); });
    if (facts.v6) meta.appendChild(tag(doc, "IPv6"));
    if (facts.recheck) meta.appendChild(tag(doc, "перепроверяется: " + facts.recheck, "live"));
    if (facts.off) meta.appendChild(tag(doc, "выключено: " + facts.off, "mute"));
    var updated = parseTime(b.updated);
    if (updated) meta.appendChild(el(doc, "span", "box-when", ago(this.serverNow() - updated)));

    var countBox = el(doc, "div", "box-count");
    add(countBox, el(doc, "strong", "", count(total, "цель", "цели", "целей")),
      el(doc, "span", "", count(nPlans, "план", "плана", "планов")));
    var chevron = svgEl(doc, "svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, "box-chevron");
    chevron.appendChild(svgEl(doc, "path", { d: "m7 10 5 5 5-5" }));
    add(summary, glyph, main, meta, countBox, chevron);

    var wrap = el(doc, "div", "box-body");
    var inner = el(doc, "div", "box-body-inner");
    var columns = el(doc, "div", "box-columns");
    var aside = el(doc, "div", "box-aside");
    var mainCol = el(doc, "div", "box-main-col");

    var dates = [];
    var created = parseTime(b.created);
    if (created) dates.push("найдена " + localTime(created));
    if (updated && updated !== created) dates.push("обновлена " + localTime(updated));
    if (dates.length) aside.appendChild(el(doc, "p", "box-dates", dates.join(" · ")));

    var sigWrap = el(doc, "div");
    sigWrap.appendChild(el(doc, "h4", "", "Поведение"));
    if (sigs.length) {
      var sl = el(doc, "ul", "signal-list");
      sigs.forEach(function (s) {
        var li = el(doc, "li", "", str(s.human) || str(s.kind));
        if (num(s.seen)) li.appendChild(el(doc, "small", "", "×" + s.seen));
        sl.appendChild(li);
      });
      sigWrap.appendChild(sl);
    } else {
      sigWrap.appendChild(el(doc, "p", "box-dates", "Приметы не записаны"));
    }
    aside.appendChild(sigWrap);

    var plansWrap = el(doc, "div");
    plansWrap.appendChild(el(doc, "h4", "", "Планы"));
    var plans = el(doc, "div", "plans");
    list(b.plans).forEach(function (p, pi) {
      var d = el(doc, "details", "plan panel-disclosure");
      d.setAttribute("data-key", "plan:" + str(b.id) + ":" + (p.id || pi));
      d.setAttribute("data-enabled", String(p.enabled !== false));
      var sum = el(doc, "summary");
      var short = planShort(p.text);
      var gist = short.length
        ? short.slice(0, 3).join(" · ") + (short.length > 3 ? " · ещё " + count(short.length - 3, "шаг", "шага", "шагов") : "")
        : str(p.human) || planGist(p.text) || str(p.id);
      add(sum,
        tag(doc, str(p.proto).toUpperCase() || "—"),
        el(doc, "span", "plan-gist", gist),
        el(doc, "span", "plan-wins", count(num(p.successes) || 0, "успех", "успеха", "успехов")));
      var planText = str(p.text).replace(/d2k-plan/g, "r2o-plan");
      var pre = el(doc, "pre", "", (p.id ? "# " + p.id + (p.enabled === false ? " (выключен)" : "") + "\n" : "") + planText);
      pre.tabIndex = 0;
      pre.setAttribute("aria-label", "Текст плана " + (str(p.id) || String(pi + 1)));
      var explanation = planExplanation(doc, p.text);
      var confirmed = list(b.bindings).filter(function (bd) { return p.id && bd.plan_id === p.id && parseTime(bd.confirmed); });
      if (explanation && confirmed.length) {
        explanation.appendChild(el(doc, "p", "plan-proof", "Цели с подтверждением: " + confirmed.length));
      }
      add(d, sum, explanation, pre);
      plans.appendChild(d);
    });
    if (!list(b.plans).length) plans.appendChild(el(doc, "p", "box-dates", "Планов нет"));
    plansWrap.appendChild(plans);
    aside.appendChild(plansWrap);

    var shown = visible.length + covered.length;
    mainCol.appendChild(el(doc, "h4", "", shown === total
      ? count(total, "цель", "цели", "целей") : "Найдено " + shown + " из " + total));
    if (visible.length) {
      var tableWrap = el(doc, "div", "table-scroll");
      var table = el(doc, "table", "bindings");
      table.setAttribute("role", "table");
      var cg = el(doc, "colgroup");
      ["c-target", "c-proto", "c-level", "c-wins", "c-when"].forEach(function (c) { cg.appendChild(el(doc, "col", c)); });
      table.appendChild(cg);
      var thead = el(doc, "thead"), hr = el(doc, "tr");
      thead.setAttribute("role", "rowgroup");
      hr.setAttribute("role", "row");
      ["Цель", "Протокол", "Доказательство", "Успехи", "Подтверждено"].forEach(function (h) { hr.appendChild(el(doc, "th", "", h)); });
      thead.appendChild(hr);
      var tb = el(doc, "tbody");
      tb.setAttribute("role", "rowgroup");
      var now = self.serverNow();
      visible.sort(function (a, c) { return (parseTime(c.bd.confirmed) || 0) - (parseTime(a.bd.confirmed) || 0); });
      visible.forEach(function (v) {
        var bd = v.bd;
        var tr = el(doc, "tr");
        tr.setAttribute("role", "row");
        tr.setAttribute("data-enabled", String(bd.enabled !== false));
        var t = el(doc, "td", "t", targetLabel(bd.target));
        if (bd.kind === "addr") t.appendChild(el(doc, "small", "", "адрес"));
        self.exclusionButton(t, bd);
        var proto = el(doc, "td", "n c-proto", shapeLabel(bd.shape, bd.transport) + " · " + familyLabel(bd.family));
        var lv = el(doc, "td", "c-level");
        add(lv, tag(doc, str(bd.level_name) || "не измерено", (bd.level || 0) >= 3 ? "ok" : (bd.level || 0) > 0 ? "warn" : "mute"));
        if (bd.recheck) add(lv, " ", tag(doc, "перепроверяется", "live"));
        if (bd.enabled === false) add(lv, " ", tag(doc, "выключено", "mute"));
        var nw = num(bd.successes) || 0;
        var wins = el(doc, "td", "n c-wins", String(nw));
        var c = parseTime(bd.confirmed);
        var when = el(doc, "td", "n c-when", c ? ago(now - c) : "—");
        if (c) when.title = localTime(c);
        proto.setAttribute("data-tail", count(nw, "успех", "успеха", "успехов") + " · " + (c ? ago(now - c) : "время неизвестно"));
        [t, proto, lv, wins, when].forEach(function (cell) { cell.setAttribute("role", "cell"); });
        add(tr, t, proto, lv, wins, when);
        tb.appendChild(tr);
      });
      add(table, thead, tb);
      tableWrap.appendChild(table);
      mainCol.appendChild(tableWrap);
    } else if (!covered.length) {
      mainCol.appendChild(el(doc, "p", "box-dates", "Привязанных целей нет"));
    }
    if (covered.length) {
      var det = el(doc, "details", "covered panel-disclosure");
      det.setAttribute("data-key", "covered:" + str(b.id));
      det.open = Boolean(this.filter);
      det.appendChild(el(doc, "summary", "",
        (visible.length ? "Ещё " : "") + count(covered.length, "цель покрыта", "цели покрыты", "целей покрыты") + " семействами"));
      var ul = el(doc, "ul");
      covered.forEach(function (v) {
        var row = el(doc, "li", "", targetLabel(v.bd.target) + " → *." + v.g.suffix);
        self.exclusionButton(row, v.bd);
        ul.appendChild(row);
      });
      det.appendChild(ul);
      mainCol.appendChild(det);
    }
    add(columns, aside, mainCol);
    inner.appendChild(columns);
    wrap.appendChild(inner);
    add(card, summary, wrap);
    card.addEventListener("toggle", function () {
      if (card.__restoring) { card.__restoring = false; return; }
      if (!card.open || !Motion.on()) return;
      var bits = card.querySelectorAll(".box-aside > *, .bindings tbody tr, .covered");
      if (bits.length) Motion.g.fromTo(bits, { y: 8, autoAlpha: 0 }, { y: 0, autoAlpha: 1, duration: 0.32, stagger: 0.018, ease: "power3.out", clearProps: "all" });
    });
    return card;
  };

  /* ─── Telegram ─── */

  var TG = {
    connected: { word: "Подключён", lamp: "ok", on: true, note: "Прокси работает. Получен подтверждённый ответ Telegram." },
    connecting: { word: "Подключается", lamp: "warn", on: true, note: "Прокси запускается и проверяет доступные маршруты." },
    local: { word: "Локальный прокси", lamp: "warn", on: true, note: "Прокси работает. Сейчас нет подтверждённых сессий Telegram." },
    firewall_error: { word: "Ошибка firewall", lamp: "bad", on: true, note: "Прокси запущен. Не удалось активировать перехват." },
    unavailable: { word: "Маршрут недоступен", lamp: "bad", on: true, note: "Прокси работает, но активный маршрут Telegram недоступен." },
    stopped: { word: "Остановлен", lamp: "idle", on: false, note: "Прокси выключен. Служба не запущена." },
    not_configured: { word: "Не настроен", lamp: "idle", on: false, note: "Прокси не настроен. Для C11 укажите TG_MODE=local в конфигурации." }
  };

  function releaseLabel(version) {
    var text = str(version);
    return /^R2O(\s|$)/i.test(text) ? text : "R2O " + text;
  }

  App.prototype.openTelegramMtproto = function () {
    if (this.mtprotoDialog) return;
    var self = this, doc = this.doc;
    var dialog = this.mtprotoDialog = el(doc, "dialog", "tg-worker-dialog tg-mtproto-dialog");
    var heading = el(doc, "h2", "", "Подключение по MTProto");
    heading.id = "tg-mtproto-title";
    dialog.setAttribute("aria-labelledby", heading.id);
    var address = el(doc, "p", "tg-mtproto-address");
    var status = el(doc, "p", "tg-worker-message", "Загружаем ссылку…");
    status.setAttribute("role", "status");
    var canvas = el(doc, "canvas", "tg-mtproto-qr");
    canvas.setAttribute("role", "img");
    canvas.setAttribute("aria-label", "QR-код подключения к Telegram-прокси");
    canvas.hidden = true;
    var actions = el(doc, "div", "tg-worker-footer tg-mtproto-actions");
    var close = el(doc, "button", "btn", "Закрыть");
    close.type = "button";
    close.setAttribute("data-variant", "ghost");
    close.addEventListener("click", function () { dialog.close(); });
    actions.appendChild(close);
    dialog.append(heading, address, canvas, status, actions);
    doc.body.appendChild(dialog);
    dialog.addEventListener("close", function () {
      self.mtprotoDialog = null;
      dialog.remove();
    });
    dialog.showModal();
    this.win.fetch("/api/telegram/mtproto-link", { method: "POST", cache: "no-store", headers: postHeaders(false) }).then(function (response) {
      return response.json().then(function (payload) {
        if (!response.ok) throw new Error(payload.message);
        return payload;
      });
    }).then(function (payload) {
      if (self.mtprotoDialog !== dialog) return;
      var link = str(payload.link), rows = list(payload.qr), length = rows.length;
      if (!/^tg:\/\/proxy\?server=[0-9a-fA-F.:%]+&port=\d+&secret=dd[0-9a-f]{32}$/.test(link)
          || length < 21 || length > 57
          || !rows.every(function (row) { return /^[01]+$/.test(row) && row.length === length; })) {
        throw new Error("Служба вернула некорректную ссылку");
      }
      address.textContent = str(payload.address);
      var scale = Math.floor(256 / (length + 8));
      canvas.width = canvas.height = (length + 8) * scale;
      var context = canvas.getContext("2d");
      context.fillStyle = "#fff";
      context.fillRect(0, 0, canvas.width, canvas.height);
      context.fillStyle = "#000";
      rows.forEach(function (row, y) {
        for (var x = 0; x < length; x++) {
          if (row[x] === "1") context.fillRect((x + 4) * scale, (y + 4) * scale, scale, scale);
        }
      });
      canvas.hidden = false;
      status.textContent = "Подключите телефон к Wi‑Fi роутера и отсканируйте код.";
      var open = el(doc, "a", "btn", "Открыть в Telegram");
      open.setAttribute("data-variant", "primary");
      open.href = link;
      actions.prepend(open);

      var field = el(doc, "input", "tg-mtproto-link");
      field.type = "text";
      field.readOnly = true;
      field.value = link;
      field.hidden = true;
      field.setAttribute("aria-label", "Ссылка MTProto");
      dialog.insertBefore(field, actions);

      var copy = el(doc, "button", "btn", "Скопировать ссылку");
      copy.type = "button";
      function copied() {
        field.hidden = true;
        status.textContent = "Ссылка скопирована.";
      }
      function copySelection() {
        if (self.mtprotoDialog !== dialog) return;
        field.hidden = false;
        field.focus();
        field.select();
        try {
          if (doc.execCommand("copy")) {
            copied();
            copy.focus();
            return;
          }
        } catch (_) {
          // Keep the link selected when the browser blocks copying.
        }
        status.textContent = "Ссылка выделена. Скопируйте её вручную.";
      }
      copy.addEventListener("click", function () {
        var clipboard = self.win.navigator.clipboard;
        if (clipboard && typeof clipboard.writeText === "function") {
          clipboard.writeText(link).then(copied, copySelection);
        } else {
          copySelection();
        }
      });
      actions.insertBefore(copy, close);
    }).catch(function (error) {
      status.textContent = str(error && error.message) || "Не удалось загрузить ссылку.";
    });
  };

  function telegramIcon(doc, name) {
    var svg = svgEl(doc, "svg", { viewBox: "0 0 24 24", "aria-hidden": "true" });
    svg.appendChild(svgEl(doc, "use", { href: "#i-" + name }));
    return svg;
  }

  function proxyScene(doc) {
    var root = el(doc, "div", "tg-proxy");
    var hero = el(doc, "section", "tg-hero");
    var intro = el(doc, "div", "tg-intro");
    var mark = el(doc, "span", "tg-service-icon");
    mark.appendChild(icon(doc, "send"));
    var copy = el(doc, "div", "tg-hero-copy");
    var titleRow = el(doc, "div", "tg-title-row");
    var badge = el(doc, "span", "tg-status", "Остановлен");
    badge.setAttribute("data-tg-state-badge", "");
    badge.setAttribute("role", "status");
    titleRow.append(el(doc, "h3", "tg-title", "Локальный прокси"), badge);
    var note = el(doc, "p", "tg-note");
    note.setAttribute("data-tg-state-note", "");
    copy.append(titleRow, note);
    intro.append(mark, copy);

    var modes = el(doc, "section", "tg-modes");
    modes.setAttribute("aria-label", "Входы Telegram-прокси");
    [["transparent", "Прозрачный режим", "Клиенты в сети роутера"],
      ["mtproto", "MTProto", "По ссылке или QR-коду"]].forEach(function (entry) {
      var row = el(doc, "div", "tg-mode");
      var label = el(doc, "label", "tg-mode-label");
      var details = el(doc, "span", "tg-mode-copy");
      var status = el(doc, "span", "tg-mode-status", entry[2]);
      status.setAttribute("data-tg-mode-status-" + entry[0], "");
      details.append(el(doc, "strong", "", entry[1]), status);
      if (entry[0] === "transparent") {
        var port = el(doc, "span", "tg-mode-port", " · порт ");
        var number = el(doc, "b");
        number.setAttribute("data-tg-port", "");
        port.appendChild(number);
        status.appendChild(port);
      }
      var checkbox = el(doc, "input", "tg-mode-switch");
      checkbox.type = "checkbox";
      checkbox.setAttribute("role", "switch");
      checkbox.setAttribute("data-tg-mode-" + entry[0], "");
      label.append(details, checkbox);
      row.appendChild(label);
      if (entry[0] === "mtproto") {
        var share = el(doc, "div", "tg-mode-share");
        share.setAttribute("data-tg-mode-share", "");
        row.appendChild(share);
      }
      modes.appendChild(row);
    });

    var settings = el(doc, "section", "tg-settings");
    settings.appendChild(el(doc, "h3", "", "Настройки Cloudflare"));
    [["workers", "CF Workers", "boxes"], ["proxy", "CF Proxy", "reapply"]].forEach(function (item) {
      var card = el(doc, "article", "tg-setting-card");
      var mark = el(doc, "span", "tg-setting-mark");
      mark.appendChild(icon(doc, item[2]));
      var title = el(doc, "h4", "", item[1]);
      var status = el(doc, "span", "tg-setting-status");
      var controls = el(doc, "div", "tg-setting-actions");
      status.setAttribute("data-tg-setting-" + item[0], "");
      controls.setAttribute("data-tg-setting-action-" + item[0], "");
      card.append(mark, title, status, controls);
      settings.appendChild(card);
    });

    var stats = el(doc, "section", "tg-stats");
    [
      ["Сессии", "data-tg-active-count", "datapath"],
      ["Подключения", "data-tg-accepted-count", "manager"],
      ["Ответы MTProto", "data-tg-confirmed-count", "verified"],
      ["Ошибки", "data-tg-failure-count", "reject"],
      ["Трафик ↑ / ↓", "data-tg-traffic", "probes"],
      ["Задержка p50 / p95", "data-tg-latency", "timer"]
    ].forEach(function (item) {
      var card = el(doc, "div", "tg-stat");
      var value = el(doc, "b", "tg-stat-value", "—");
      value.setAttribute(item[1], "");
      var label = el(doc, "span", "tg-stat-label", item[0]);
      label.prepend(telegramIcon(doc, item[2]));
      card.append(label, value);
      stats.appendChild(card);
    });

    var flowCard = el(doc, "section", "tg-flow-card");
    var flowHead = el(doc, "div", "tg-flow-head");
    flowHead.appendChild(el(doc, "h3", "", "Маршруты"));
    var views = el(doc, "div", "tg-views");
    views.setAttribute("role", "group");
    views.setAttribute("aria-label", "Вид маршрутов");
    var pause = el(doc, "button", "tg-pause");
    pause.type = "button";
    pause.setAttribute("aria-label", "Анимация карты");
    var pauseIcon = svgEl(doc, "svg", { viewBox: "0 0 24 24", "aria-hidden": "true" });
    var glyph = svgEl(doc, "path", {});
    pauseIcon.appendChild(glyph);
    pause.appendChild(pauseIcon);
    flowHead.append(views, pause);
    var flowStage = el(doc, "div", "tg-flow-stage");
    var canvas = el(doc, "canvas", "tg-flow-canvas");
    canvas.width = 960;
    canvas.height = 310;
    canvas.setAttribute("role", "img");
    canvas.setAttribute("aria-label", "Поток соединений: клиент → R2O → Telegram DC");
    flowStage.appendChild(canvas);
    var flowCaption = el(doc, "p", "tg-flow-caption", "Маршруты обновляются по живому трафику.");
    flowCaption.setAttribute("data-tg-flow-caption", "");
    var flowDetails = el(doc, "details", "tg-flow-details panel-disclosure");
    flowDetails.hidden = true;
    var flowSessions = el(doc, "ul", "tg-flow-sessions");
    flowDetails.append(el(doc, "summary", "", "Подробности соединений"), flowSessions);
    var footer = el(doc, "div", "tg-flow-footer");
    var route = el(doc, "span", "tg-transport");
    route.setAttribute("data-tg-route", "");
    footer.append(flowCaption, flowDetails);

    var routes = el(doc, "section", "tg-routes");
    routes.setAttribute("aria-label", "Сводка маршрутов");
    var routeHead = el(doc, "div", "tg-routes-head");
    routeHead.append(route, el(doc, "span", "tg-protocol", "MTProto → WS / HTTP/2"));
    routes.appendChild(routeHead);
    var routeGrid = el(doc, "div", "tg-route-grid");
    [
      ["cloudflare_worker", "Cloudflare Worker"],
      ["cloudflare_proxy", "Прокси Cloudflare"]
    ].forEach(function (item, index) {
      var card = el(doc, "article", "tg-route");
      card.setAttribute("data-tg-route-index", String(index));
      card.setAttribute("data-state", "idle");
      var head = el(doc, "div", "tg-route-head");
      head.append(el(doc, "span", "tg-route-dot"), el(doc, "strong", "", item[1]));
      var status = el(doc, "span", "tg-route-status", "резерв");
      status.setAttribute("data-tg-route-status", "");
      head.appendChild(status);
      var foot = el(doc, "div", "tg-route-foot");
      var count = el(doc, "span", "", "сессий: 0");
      count.setAttribute("data-tg-route-count", "");
      var confirmed = el(doc, "span", "", "ответов: 0");
      confirmed.setAttribute("data-tg-route-confirmed", "");
      foot.append(count, confirmed);
      card.append(head, foot);
      routeGrid.appendChild(card);
    });
    routes.appendChild(routeGrid);
    flowStage.id = "tg-map";
    routes.id = "tg-summary";
    routes.hidden = true;
    var paused = false;
    function setPaused(next) {
      paused = next;
      pause.setAttribute("aria-pressed", String(!paused));
      pause.title = paused ? "Возобновить анимацию" : "Приостановить анимацию";
      glyph.setAttribute("d", paused ? ICONS.play : "M8 5v14M16 5v14");
      if (root.__flow) root.__flow.setPaused(paused);
    }
    setPaused(false);
    pause.addEventListener("click", function () { setPaused(!paused); });
    [[flowStage, "Схема"], [routes, "Сводка"]].forEach(function (item, index) {
      var button = el(doc, "button", "", item[1]);
      button.type = "button";
      button.setAttribute("aria-controls", item[0].id);
      button.setAttribute("aria-pressed", String(!index));
      button.addEventListener("click", function () {
        if (!item[0].hidden) return;
        flowStage.hidden = pause.hidden = index === 1;
        routes.hidden = !flowStage.hidden;
        Array.from(views.children).forEach(function (tab) {
          tab.setAttribute("aria-pressed", String(tab === button));
        });
        if (root.__flow && !flowStage.hidden) root.__flow.attach();
      });
      views.appendChild(button);
    });
    flowCard.append(flowHead, flowStage, routes, footer);
    hero.append(intro, modes, stats);

    var diagnostics = el(doc, "details", "tg-check-details");
    diagnostics.open = true;
    var diagnosticSummary = el(doc, "summary", "", "Проверка DC1–DC5");
    diagnosticSummary.appendChild(icon(doc, "chevron"));
    var diagnosticState = el(doc, "p", "tg-check-state", "Активная проверка ещё не запускалась.");
    var diagnosticActions = el(doc, "div", "tg-diagnostic-actions");
    diagnosticActions.setAttribute("data-tg-diagnostic-actions", "");
    diagnosticState.setAttribute("data-tg-check-state", "");
    diagnosticState.setAttribute("role", "status");
    diagnosticState.setAttribute("aria-live", "polite");
    var diagnosticTime = el(doc, "p", "tg-check-time", "");
    diagnosticTime.setAttribute("data-tg-check-time", "");
    var diagnosticCenters = el(doc, "div", "tg-check-centers");
    diagnosticCenters.setAttribute("data-tg-check-centers", "");
    diagnostics.append(diagnosticSummary, diagnosticState, diagnosticTime, diagnosticActions, diagnosticCenters, telegramHistory(doc));

    var firewall = el(doc, "div", "tg-firewall");
    firewall.setAttribute("data-tg-firewall", "");
    firewall.hidden = true;
    settings.id = "tg-settings";
    flowCard.id = "tg-traffic";
    diagnostics.id = "tg-checks";
    var jumps = el(doc, "nav", "tg-jumps");
    jumps.setAttribute("aria-label", "Разделы Telegram");
    [[flowCard, "Карта", "manager"], [settings, "Настройки", "controller"], [diagnostics, "Проверка DC", "diagnostics"]].forEach(function (pair) {
      var target = pair[0], button = el(doc, "button", "btn", pair[1]);
      button.prepend(telegramIcon(doc, pair[2]));
      target.tabIndex = -1;
      button.type = "button";
      button.setAttribute("aria-controls", target.id);
      button.addEventListener("click", function () {
        if (target === diagnostics) diagnostics.open = true;
        if (target === flowCard && flowStage.hidden) views.firstElementChild.click();
        target.focus({ preventScroll: true });
        target.scrollIntoView({ block: "start", behavior: Motion.on() ? "smooth" : "auto" });
      });
      jumps.appendChild(button);
    });
    var config = el(doc, "div", "tg-config");
    config.append(settings, diagnostics, firewall);
    root.append(hero, jumps, flowCard, config);
    if (global.R2oTelegramFlow && global.R2oTelegramFlow.mountTelegramFlow) {
      root.__flow = global.R2oTelegramFlow.mountTelegramFlow(canvas);
    } else pause.hidden = true;
    return root;
  }

  function flashTelegramValue(node, value) {
    if (!node || node.textContent === value) return;
    node.textContent = value;
    if (Motion.on() && node.animate && !node.closest("[hidden]")) {
      node.animate([{ opacity: 0.6, transform: "translateY(2px)" }, { opacity: 1, transform: "none" }], { duration: 170 });
    }
  }

  function updateTelegramMetrics(ui, stats) {
    var scene = ui.scene;
    var rustStats = !!(stats && Number.isFinite(Number(stats.mtproto_success)));
    var active = stats ? String(Math.max(0, Number(stats.active_connections) || 0)) : "—";
    var total = stats ? String(Math.max(0, Number(stats.accepted_connections) || 0)) : "—";
    var confirmed = stats ? String(Math.max(0, Number(rustStats ? stats.mtproto_success : stats.wss_responses) || 0)) : "—";
    var failures = stats ? String(Math.max(0, Number(rustStats ? stats.mtproto_failure : stats.wss_failures) || 0)) : "—";
    var latencySamples = Number(stats && stats.client_response_latency_samples) || 0;
    var p50us = Number(stats && stats.client_response_latency_p50_us);
    var p95us = Number(stats && stats.client_response_latency_p95_us);
    var rustTtfb = stats && stats.ttfb && typeof stats.ttfb === "object"
      ? Object.values(stats.ttfb).filter(function (sample) { return Number(sample && sample.count) > 0; }) : [];
    var latency = latencySamples > 0 && Number.isFinite(p50us) && Number.isFinite(p95us)
      ? telegramMilliseconds(p50us / 1000).replace(/ мс$/, "") + " / " +
        telegramMilliseconds(p95us / 1000)
      : rustTtfb.length === 1 && Number.isFinite(Number(rustTtfb[0].p50_ms)) && Number.isFinite(Number(rustTtfb[0].p95_ms))
        ? telegramMilliseconds(rustTtfb[0].p50_ms).replace(/ мс$/, "") + " / " + telegramMilliseconds(rustTtfb[0].p95_ms)
        : "—";
    var hasTraffic = stats && Number.isFinite(Number(stats.bytes_from_clients)) && Number.isFinite(Number(stats.bytes_from_upstreams));
    var traffic = hasTraffic ? telegramBytes(stats.bytes_from_clients) + " / " + telegramBytes(stats.bytes_from_upstreams) : "—";
    flashTelegramValue(scene.querySelector("[data-tg-active-count]"), active);
    flashTelegramValue(scene.querySelector("[data-tg-accepted-count]"), total);
    flashTelegramValue(scene.querySelector("[data-tg-confirmed-count]"), confirmed);
    var failed = scene.querySelector("[data-tg-failure-count]");
    failed.toggleAttribute("data-errors", Number(failures) > 0);
    flashTelegramValue(failed, failures);
    flashTelegramValue(scene.querySelector("[data-tg-traffic]"), traffic);
    flashTelegramValue(scene.querySelector("[data-tg-latency]"), latency);
  }

  function updateTelegramRoutes(ui, stats, stale) {
    var flow = global.R2oTelegramFlow && global.R2oTelegramFlow.summarizeTelegramFlow
      ? global.R2oTelegramFlow.summarizeTelegramFlow(stats, stale ? "stale" : undefined) : null;
    var lanes = flow && Array.isArray(flow.lanes) ? flow.lanes : [];
    var labels = {
      idle: "резерв", selected: "активен", connecting: "подключение",
      connected: "готов", race: "гонка", cooldown: "пауза",
      failed: "отказ", cancelled: "отменён", skipped: "пропуск"
    };
    ui.routeCards.forEach(function (entry, index) {
      var lane = lanes[index];
      var status = lane ? lane.status : "idle";
      var counts = lane && lane.counts ? lane.counts : {};
      var selected = Number(counts.selected) || 0;
      var connecting = (Number(counts.connecting) || 0) + (Number(counts.race) || 0);
      var confirmed = lane && Number(lane.confirmed) || 0;
      var history = flow && flow.routeResponses ? flow.routeResponses[index] : null;
      entry.card.setAttribute("data-state", status);
      entry.card.setAttribute("data-tone",
        status === "selected" || status === "connected" ? "ok"
          : status === "failed" ? "bad"
            : status === "connecting" || status === "race" || status === "cooldown" ? "warn" : "idle");
      if (entry.status.textContent !== (labels[status] || "резерв")) {
        entry.status.textContent = labels[status] || "резерв";
      }
      flashTelegramValue(entry.count, !stats ? "сессий: —" : selected ? "сессий: " + selected
        : connecting ? "попыток: " + connecting : "сессий: 0");
      flashTelegramValue(entry.confirmed, !stats ? "ответов: —" : history === null
        ? "ответов: " + confirmed : "ответов за запуск: " + history);
    });
    if (ui.route) {
      var routeText = stats && flow ? flow.transportLabel : "Нет данных о маршрутах";
      if (flow && flow.state === "mixed") {
        routeText = lanes.filter(function (lane) { return lane.counts && lane.counts.selected; })
          .map(function (lane) { return lane.label; }).join(" · ") || routeText;
      }
      if (ui.route.textContent !== routeText) ui.route.textContent = routeText;
    }
    if (ui.flowCaption) {
      var caption = flow ? flow.caption : "Маршруты обновляются по живому трафику.";
      if (flow && flow.state === "mixed" && !flow.truncated) {
        var centers = flow.dcActivity.flatMap(function (entry, i) { return entry.active ? ["DC" + (i + 1)] : []; });
        var channels = lanes.filter(function (lane) { return lane.counts && lane.counts.selected; }).length;
        if (centers.length && channels > 1) {
          caption = count(channels, "маршрут", "маршрута", "маршрутов") + " · " + centers.join(", ") +
            (flow.mediaSessions ? " · " + count(flow.mediaSessions, "медиасессия", "медиасессии", "медиасессий") : "");
        }
      }
      var sessions = Array.isArray(stats && stats.active_sessions) ? stats.active_sessions : [];
      var lines = [false, true].flatMap(function (media) {
        var session = sessions.slice().reverse().find(function (entry) {
          return entry && entry.is_media === media && entry.wire;
        });
        if (!session) return [];
        var dc = flow && global.R2oTelegramFlow.telegramDcNumber(session.dc);
        var parts = [media ? "Медиа" : "Чат", dc ? "DC" + dc : "", session.wire,
          session.upstream_host, session.edge_ip].filter(Boolean);
        parts.push(session.telegram_response_seen ? "MTProto подтверждён" : "транспорт подключён");
        if (Number.isFinite(session.first_response_ms)) {
          parts.push("до первого ответа " + telegramMilliseconds(session.first_response_ms));
        }
        return [parts.join(" · ")];
      });
      if (ui.flowCaption.textContent !== caption) ui.flowCaption.textContent = caption;
      if (ui.flowDetails) {
        var list = ui.flowDetails.querySelector("ul");
        var key = JSON.stringify(lines);
        if (list.__r2oKey !== key) {
          list.__r2oKey = key;
          list.replaceChildren.apply(list, lines.map(function (line) {
            return el(list.ownerDocument, "li", "", line);
          }));
        }
        ui.flowDetails.hidden = !lines.length;
      }
    }
  }

  function telegramHistory(doc) {
    var block = el(doc, "details", "tg-history"), rows = el(doc, "ol", "tg-check-routes");
    var status = el(doc, "p", "tg-check-time"), refresh = el(doc, "button", "btn ghost", "Обновить");
    refresh.type = "button";
    status.setAttribute("role", "status");
    block.append(el(doc, "summary", "", "Завершённые сессии"), refresh, status, rows);
    async function load() {
      if (refresh.disabled) return;
      refresh.disabled = true;
      status.textContent = "Загружаем историю…";
      try {
        var reply = await doc.defaultView.fetch("/tunnel/history", { cache: "no-store" });
        if (!reply.ok) throw new Error();
        var history = await reply.json();
        if (!Array.isArray(history)) throw new Error();
        status.textContent = history.length ? "Последние сессии · " + history.length : "Завершённых сессий пока нет.";
        rows.replaceChildren();
        history.slice(-24).reverse().forEach(function (r) {
          var row = el(doc, "li", "tg-check-route");
          var names = { cloudflare_proxy: "CF Proxy", cloudflare_worker: "Worker", cloudflare_h2: "CF HTTP/2" };
          var route = names[r.route] || r.route || "Без маршрута";
          var end = { route_rejected: "Маршрут отклонён", cf_exhausted: "Маршруты Cloudflare недоступны",
            worker_required: "Для этого адреса нужен Worker", no_cf_routes: "Нет маршрутов Cloudflare",
            routing_cancelled: "Подбор маршрута прерван", dc_unavailable: "Нет адреса для DC",
            client_closed: "Клиент закрыл соединение", client_read_error: "Ошибка чтения от клиента",
            client_write_error: "Ошибка записи клиенту", upstream_closed: "Сервер закрыл соединение",
            upstream_idle_eof: "Сервер закрыл соединение после простоя",
            upstream_read_error: "Ошибка чтения от сервера", upstream_send_error: "Ошибка отправки серверу",
            task_failed: "Задача прервана", stalled: "Тайм-аут", released: "Сессия завершена" }[r.end] || r.end;
          var timeout = { first_response: "первый ответ", media_response: "ответ медиа",
            no_byte_progress: "нет передачи данных", session_idle: "нет активности" }[r.timeout] || r.timeout;
          var observer = { watching: "Ожидание MTProto", confirmed: "MTProto подтверждён",
            progress_only: "Только контроль передачи", invalid: "Ошибка разбора" }[r.observer];
          var title = [(r.dc ? "DC" + r.dc : "DC неизвестен") + (r.is_media ? " · медиа" : ""),
            route + (r.worker ? " №" + r.worker : ""), localTime(r.ended_at_ms)].join(" · ");
          row.append(el(doc, "strong", "tg-check-name", title),
            el(doc, "span", "", [end, timeout, r.socket_error, r.socket_errno && "errno " + r.socket_errno,
              r.ws_close_code && "WS " + r.ws_close_code].filter(Boolean).join(" · ")),
            el(doc, "span", "", ["↑ " + telegramBytes(r.bytes_from_clients), "↓ " + telegramBytes(r.bytes_from_upstreams),
              observer, r.last_progress_ms && "последняя передача за " + telegramMilliseconds(r.ended_at_ms - r.last_progress_ms) + " до конца",
              r.cf_ray && "CF-Ray " + r.cf_ray].filter(Boolean).join(" · ")));
          function target(record) {
            var ip = record.destination_ip;
            if (ip && ip.includes(":")) ip = "[" + ip + "]";
            return ip && ip + (record.destination_port ? ":" + record.destination_port : "");
          }
          var lookup = { address_not_listed: "Адреса нет в карте DC", ambiguous: "Несколько вариантов DC",
            port_not_allowed: "Порт не разрешён картой", media_mismatch: "Не совпал тип трафика",
            dc_mismatch: "DC не совпал с картой", cdn_endpoint: "Адрес CDN", invalid_handshake: "Не распознано рукопожатие",
            unconfirmed_dc: "DC не подтверждён", unsupported_worker_port: "Порт не поддерживается Worker" }[r.dc_lookup];
          var reason = { prefer_worker_5222: "Сначала Worker на 5222", require_worker_5222: "Только Worker на 5222",
            require_worker_443: "Только Worker на 443", cloudflare_only: "Только Cloudflare" }[r.route_reason];
          var details = [target(r), lookup, reason,
            r.attempts_dropped && "Пропущено ранних попыток " + r.attempts_dropped].filter(Boolean);
          if (details.length) row.append(el(doc, "span", "", details.join(" · ")));
          (r.attempts || []).forEach(function (attempt) {
            var name = names[attempt.transport];
            var result = { connected: "Соединение установлено", timeout: "Тайм-аут", connect_timeout: "Тайм-аут TCP",
              dns_error: "Ошибка DNS", transport_error: "Ошибка транспорта", cooldown: "На паузе",
              cancelled: "Отмена", busy: "Уже проверяется", capacity: "Достигнут лимит", http_error: "Ошибка HTTP",
              dns: "Ошибка DNS", tcp: "Ошибка TCP", tls: "Ошибка TLS", http: "Ошибка HTTP/2",
              mtproto: "Ошибка MTProto", memory: "Лимит памяти" }[attempt.result];
            row.append(el(doc, "span", "", ["+" + attempt.start_ms + " мс", name + (attempt.candidate ? " №" + attempt.candidate : ""),
              target(attempt), result, attempt.http_status && "HTTP " + attempt.http_status,
              attempt.duration_ms + " мс"].filter(Boolean).join(" · ")));
          });
          rows.appendChild(row);
        });
      } catch (_) {
        rows.replaceChildren();
        status.textContent = "История недоступна. Проверьте, запущен ли обновлённый прокси.";
      } finally {
        refresh.disabled = false;
      }
    }
    refresh.addEventListener("click", load);
    block.addEventListener("toggle", function () { if (block.open) load(); });
    return block;
  }

  function renderTelegramDiagnostics(root, report) {
    if (!root) return;
    report = report && typeof report === "object" ? report : { state: "never" };
    var firewall = root.parentNode.querySelector("[data-tg-firewall]");
    if (firewall) {
      var capabilities = report.firewall || {};
      var lines = ["ipv4", "ipv6"].flatMap(function (family) {
        var entry = capabilities[family];
        if (!entry) return [];
        var state = entry.state === "active" ? "перехват активен" : "перехват недоступен";
        return [el(root.ownerDocument, "p", "", family === "ipv4" ? "IPv4 — " + state : "IPv6 — " + state),
          el(root.ownerDocument, "p", "", str(entry.message))];
      });
      var firewallKey = JSON.stringify(capabilities);
      if (firewall.__r2oKey !== firewallKey) {
        firewall.__r2oKey = firewallKey;
        firewall.replaceChildren.apply(firewall, lines);
      }
      firewall.hidden = !lines.length;
    }
    var key = JSON.stringify(report);
    if (root.__r2oKey === key) return;
    var running = report.running === true || report.state === "running";
    root.dataset.check = running ? "running" : report.state || "never";
    if (running && !root.__r2oRunning) root.open = true;
    root.__r2oRunning = running;
    root.__r2oKey = key;
    var status = root.querySelector("[data-tg-check-state]");
    var checked = root.querySelector("[data-tg-check-time]");
    var centers = root.querySelector("[data-tg-check-centers]");
    var states = {
      healthy: "Для чатов и медиа подтверждён обмен MTProto resPQ во всех пяти DC.",
      partial: "resPQ подтверждён для части DC или типов трафика.",
      unavailable: "Маршрут с подтверждённым resPQ не найден.",
      unverified: "Ответ resPQ не подтверждён ни для одного дата-центра.",
      running: "Проверяются маршруты; успех засчитывается только после resPQ.",
      never: "Активная проверка ещё не запускалась.",
      error: str(report.message) || "Не удалось запустить проверку маршрутов."
    };
    var phases = {
      worker: "Cloudflare Worker", proxy: "настроенный прокси Cloudflare",
      fallback: "публичный резерв Cloudflare", extended: "расширенная проверка публичного пула"
    };
    if (status) {
      var result = states[report.state] || "Результат проверки не распознан.";
      var phase = phases[report.phase];
      if (running && phase) result = "Идёт проверка: " + phase + ". " + result;
      if (report.interrupted) result += " Проверка прервана, показаны полученные результаты.";
      if (status.textContent !== result) status.textContent = result;
    }
    if (checked) {
      checked.textContent = Number.isFinite(Number(report.checked_at)) && Number(report.checked_at) > 0
        ? "Проверено: " + new Date(Number(report.checked_at) * 1000).toLocaleString("ru-RU") : "";
    }
    if (!centers) return;
    var opened = Array.from(centers.querySelectorAll("details[open]"), function (detail) {
      return detail.getAttribute("data-dc");
    });
    var active = root.ownerDocument.activeElement;
    var focusDetail = active && active.closest("details[data-dc]");
    var focused = centers.contains(focusDetail) ? focusDetail.getAttribute("data-dc") : null;
    centers.replaceChildren();
    if (!Array.isArray(report.data_centers)) return;
    var dcStates = {
      healthy: "resPQ подтверждён", partial: "resPQ подтверждён частично", blocked: "маршруты заблокированы",
      unavailable: "нет подтверждённого маршрута", unverified: "не подтверждено"
    };
    var routeStates = {
      healthy: "resPQ подтверждён", blocked: "заблокирован",
      unavailable: "не прошёл", unverified: "не подтверждено"
    };
    var transports = {
      "cloudflare-worker": "Cloudflare Worker",
      "cloudflare-proxy": "Прокси Cloudflare", "cf-worker": "Cloudflare Worker",
      "cf-proxy": "Прокси Cloudflare", "cf-h2": "Cloudflare /api"
    };
    var timings = [["dns_ms", "DNS"], ["tcp_ms", "TCP"], ["tls_ms", "TLS"],
      ["websocket_ms", "WebSocket"], ["mtproto_ms", "resPQ"], ["first_response_ms", "всего до resPQ"]];
    report.data_centers.forEach(function (dc) {
      if (!dc || !Number.isInteger(Number(dc.dc)) || Number(dc.dc) < 1 || Number(dc.dc) > 5) return;
      var details = el(root.ownerDocument, "details", "tg-check-dc");
      details.setAttribute("data-dc", String(dc.dc));
      details.open = opened.indexOf(String(dc.dc)) !== -1;
      var label = "DC" + Number(dc.dc) + " · " + (dcStates[dc.state] || "статус неизвестен");
      if (running && dc.pending > 0) label += " · проверка идёт";
      details.dataset.result = dc.state || "unknown";
      var summary = el(root.ownerDocument, "summary", "", label);
      summary.appendChild(icon(root.ownerDocument, "chevron"));
      details.appendChild(summary);
      var list = el(root.ownerDocument, "ul", "tg-check-routes");
      (Array.isArray(dc.routes) ? dc.routes : []).forEach(function (route) {
        if (!route || typeof route !== "object") return;
        var item = el(root.ownerDocument, "li", "tg-check-route");
        var name = transports[route.transport] || str(route.transport) || "Маршрут";
        item.dataset.result = route.state || "unknown";
        var line = el(root.ownerDocument, "strong", "tg-check-name", name);
        line.appendChild(el(root.ownerDocument, "span", "tg-result", routeStates[route.state] || "статус неизвестен"));
        item.appendChild(line);
        var parts = [];
        if (route.extended) parts.push("расширенная проверка");
        if (typeof route.is_media === "boolean") parts.push(route.is_media ? "медиа" : "чат");
        if (route.wire) parts.push(str(route.wire));
        if (route.domain) parts.push(str(route.domain));
        if (route.sni && route.sni !== route.domain) parts.push("SNI " + str(route.sni));
        if (route.selected_ip) parts.push((route.telegram_dst ? "Cloudflare " : "") + str(route.selected_ip));
        if (route.telegram_dst) parts.push("цель Telegram " + str(route.telegram_dst));
        if (route.failed_stage) parts.push("сбой: " + str(route.failed_stage));
        if (route.http_status !== null && route.http_status !== undefined && Number.isFinite(Number(route.http_status))) {
          parts.push("HTTP " + Number(route.http_status));
        }
        if (parts.length) item.appendChild(el(root.ownerDocument, "span", "", parts.join(" · ")));
        var times = el(root.ownerDocument, "div", "tg-times");
        timings.forEach(function (timing) {
          if (route[timing[0]] !== null && route[timing[0]] !== undefined && Number.isFinite(Number(route[timing[0]]))) {
            times.appendChild(el(root.ownerDocument, "span", "", timing[1] + " " + telegramMilliseconds(route[timing[0]])));
          }
        });
        if (times.childElementCount) item.appendChild(times);
        if (route.reason) item.appendChild(el(root.ownerDocument, "small", "tg-check-reason", str(route.reason)));
        list.appendChild(item);
      });
      if (!list.children.length) list.appendChild(el(root.ownerDocument, "li", "", "Маршруты не перечислены."));
      details.appendChild(list);
      centers.appendChild(details);
      if (focused === String(dc.dc)) details.firstElementChild.focus({ preventScroll: true });
    });
  }

  App.prototype.renderTelegram = function (m, force) {
    if (!m) return;
    var doc = this.doc, snap = m.snap;
    var stats = snap.telegram_stats;
    var st = this.telegramState(m);
    var info = TG[st] || TG.stopped;
    var busy = snap.control_state === "running" || !!this.pending;
    var body = this.$("telegram-body");
    var stale = doc.body.getAttribute("data-stale") === "true";
    var key = JSON.stringify([st, snap.telegram_enabled, snap.telegram_configured, snap.telegram_running, snap.telegram_port, stats, snap.telegram_diagnostics,
      snap.telegram_transparent_enabled, snap.telegram_mtproto_enabled,
      snap.telegram_cf_proxy, snap.telegram_worker_domains, snap.telegram_worker_count,
      snap.controls_enabled, busy, this.pending, stale]);
    if (!force && body.__r2oKey === key) return;
    var focused = doc.activeElement && body.contains(doc.activeElement)
      ? doc.activeElement.getAttribute("data-control") : null;
    body.__r2oKey = key;
    var ui = body.__tgUi;
    if (!ui) {
      var scene = proxyScene(doc);
      ui = body.__tgUi = {
        scene: scene,
        badge: scene.querySelector("[data-tg-state-badge]"),
        note: scene.querySelector("[data-tg-state-note]"),
        port: scene.querySelector("[data-tg-port]"),
        route: scene.querySelector("[data-tg-route]"),
        flowCaption: scene.querySelector("[data-tg-flow-caption]"),
        flowDetails: scene.querySelector(".tg-flow-details"),
        routeCards: Array.prototype.map.call(
          scene.querySelectorAll("[data-tg-route-index]"),
          function (card) {
            return {
              card: card,
              status: card.querySelector("[data-tg-route-status]"),
              count: card.querySelector("[data-tg-route-count]"),
              confirmed: card.querySelector("[data-tg-route-confirmed]")
            };
          })
      };
      var self = this;
      ["transparent", "mtproto"].forEach(function (mode) {
        var checkbox = scene.querySelector("[data-tg-mode-" + mode + "]");
        checkbox.addEventListener("change", function () {
          var prefix = mode === "mtproto" ? "telegram-mtproto-" : "telegram-";
          self.act(prefix + (checkbox.checked ? "enable" : "disable"));
        });
      });
      body.replaceChildren(scene);
      if (ui.scene.__flow) ui.scene.__flow.attach();
    }
    if (ui.badge) {
      var badgeText = st === "not_configured" ? "Не настроен"
        : st === "unavailable" ? "Нет маршрута"
          : st === "firewall_error" ? "Ошибка firewall"
          : st === "connecting" ? "Подключение"
            : info.on ? "Работает" : "Остановлен";
      if (ui.badge.textContent !== badgeText) {
        ui.badge.textContent = badgeText;
        if (global.R2oPanelMotion) global.R2oPanelMotion.reveal(ui.badge);
      }
      var badgeTone = !info.on ? "idle" : info.lamp === "bad" ? "bad" : info.lamp === "warn" ? "warn" : "ok";
      ui.badge.setAttribute("data-tone", badgeTone);
    }
    var note = st === "connected" ? "Telegram подтвердил соединение" : info.note;
    if (ui.note && ui.note.textContent !== note) ui.note.textContent = note;
    if (ui.port) {
      var portText = String(snap.telegram_port || 1443);
      if (ui.port.textContent !== portText) ui.port.textContent = portText;
    }
    var proxy = snap.telegram_cf_proxy;
    var workers = list(snap.telegram_worker_domains);
    var active = stats && stats.cf_domain_pool && stats.cf_domain_pool.domains;
    function saved(domains) {
      return domains[0] + (domains.length > 1 ? " и ещё " + (domains.length - 1) : "");
    }
    var workersLabel = sceneStatus(snap.telegram_worker_count, snap.telegram_running);
    if (workers.length) {
      workersLabel = saved(workers) + " · Сохранено · Приоритет перед CF Proxy";
      if (!snap.telegram_running) workersLabel += " · Прокси остановлен";
      else if (stats && stats.workers && workers.length === 1) {
        var state = stats.workers[workers[0]];
        if (state) workersLabel += " · " + (state.state === "healthy" ? "MTProto подтверждён" :
          state.state === "unavailable" ? "Последняя попытка не удалась" : "Загружен прокси");
      }
    }
    var proxyCount = proxy && proxy.mode === "own" ? list(proxy.domains).length : (Array.isArray(active) ? active.length : null);
    var proxyLabel = proxy ? CF_PROXY_MODES[proxy.mode] + " · " + sceneStatus(proxyCount, snap.telegram_running) : "Настройки недоступны";
    function sceneStatus(size, running) {
      if (size === 0) return "Нет доменов";
      if (typeof size !== "number") return "Нет данных о доменах";
      return count(size, "домен", "домена", "доменов") + (running ? "" : " · Прокси остановлен");
    }
    if (proxy && list(proxy.domains).length) {
      proxyLabel = CF_PROXY_MODES[proxy.mode] + " · " + saved(proxy.domains) +
        (proxy.mode === "public" ? " · Свои отключены" : " · Сохранено");
    }
    ui.scene.querySelector("[data-tg-setting-workers]").textContent = workersLabel;
    ui.scene.querySelector("[data-tg-setting-proxy]").textContent = proxyLabel;
    var transparentOn = snap.telegram_transparent_enabled === undefined
      ? !!snap.telegram_enabled : !!snap.telegram_transparent_enabled;
    var mtprotoOn = !!snap.telegram_mtproto_enabled;
    var available = str(stats && stats.mtproto_address);
    var modeToggle = ui.scene.querySelector("[data-tg-mode-transparent]");
    var mtprotoToggle = ui.scene.querySelector("[data-tg-mode-mtproto]");
    if (ui.port) ui.port.parentElement.hidden = !transparentOn;
    modeToggle.checked = transparentOn;
    mtprotoToggle.checked = mtprotoOn;
    modeToggle.disabled = mtprotoToggle.disabled = busy || !snap.controls_enabled || !snap.telegram_configured;
    var mtprotoStatus = ui.scene.querySelector("[data-tg-mode-status-mtproto]");
    var modeStatusText = mtprotoOn ? available || "Ожидает запуска" : "По ссылке или QR-коду";
    if (mtprotoStatus.textContent !== modeStatusText) mtprotoStatus.textContent = modeStatusText;
    var share = ui.scene.querySelector("[data-tg-mode-share]");
    var showShare = snap.controls_enabled && mtprotoOn && !!available;
    share.hidden = !showShare;
    if (showShare && !share.firstChild) {
      share.appendChild(this.button("telegram-mtproto-link", "Ссылка и QR", null, "ghost", false));
    }
    // Обновление счётчиков не должно заменять кнопки под курсором или в фокусе.
    var actionKey = JSON.stringify([busy, this.pending, snap.controls_enabled, snap.telegram_configured, proxy && proxy.mode]);
    if (ui.actionKey !== actionKey) {
      ui.actionKey = actionKey;
      var workerSettings = this.button("telegram-workers", "Настроить", null, "ghost", busy);
      workerSettings.setAttribute("aria-label", "Настроить CF Workers");
      var proxySettings = this.button("telegram-cf-proxy", "Настроить", null, "ghost", busy);
      proxySettings.setAttribute("aria-label", "Настроить CF Proxy");
      ui.scene.querySelector("[data-tg-setting-action-workers]").replaceChildren(workerSettings);
      ui.scene.querySelector("[data-tg-setting-action-proxy]").replaceChildren(proxySettings);
      var checks = [];
      if (snap.controls_enabled) {
        checks.push(this.button("telegram-check", "Проверить DC1–DC5", "check", "primary", busy || !snap.telegram_configured));
        if (proxy && proxy.mode !== "own") {
          checks.push(this.button("telegram-check-extended", "С проверкой публичных доменов", null, null, busy || !snap.telegram_configured));
        }
      }
      var checkActions = ui.scene.querySelector("[data-tg-diagnostic-actions]");
      checkActions.replaceChildren.apply(checkActions, checks);
    }
    body.setAttribute("data-state", st);
    ui.scene.setAttribute("data-state", st);
    if (ui.scene.__flow) ui.scene.__flow.update(stats, stale ? "stale" : undefined);
    updateTelegramRoutes(ui, stats, stale);
    updateTelegramMetrics(ui, stats);
    renderTelegramDiagnostics(ui.scene.querySelector(".tg-check-details"), snap.telegram_diagnostics);
    if (this.proxyDialog) this.proxyDialog.__refreshDomains();
    if (focused) {
      var again = Array.prototype.find.call(body.querySelectorAll("button[data-control]"),
        function (button) { return button.getAttribute("data-control") === focused; });
      if (again && again !== doc.activeElement) again.focus({ preventScroll: true });
    }
  };

  /* ─── Диагностика ─── */

  App.prototype.drawStages = function () {
    var body = this.$("diagnostics-body"), win = global;
    if (!Motion.on()) return;
    var run = function () {
      var paths = body.querySelectorAll(".stages svg path");
      if (paths.length) Motion.g.fromTo(paths, { drawSVG: "0%" }, { drawSVG: "100%", duration: 0.35, stagger: 0.05, ease: "power2.out", clearProps: "strokeDasharray,strokeDashoffset" });
    };
    if (body.__seen) { run(); return; }
    if (typeof win.IntersectionObserver !== "function" || body.__io) return;
    body.__io = new win.IntersectionObserver(function (entries) {
      if (!entries[entries.length - 1].isIntersecting) return;
      body.__seen = true; body.__io.disconnect(); run();
    }, { threshold: 0.2 });
    body.__io.observe(body);
  };

  App.prototype.renderDnsProtection = function (m) {
    var root = this.$("dns-protection-list");
    var summary = this.$("dns-protection-summary");
    var more = this.$("dns-protection-more");
    var extra = this.$("dns-protection-extra");
    var detail = this.$("dns-protection-detail");
    if (!root || !summary || !more || !extra || !detail) return;
    var configured = list(m && m.k.dns_services);
    var fresh = !this.failed && m && m.engine && m.linked && m.snap.live_fresh === true;
    var source = m && m.k.dns_source_status;
    var now = this.serverNow();
    var rows = configured.filter(function (row) { return row.scope === "router"; });
    var inventory = fresh && (source === "known" || source === "activity_unknown");
    var views = rows.map(function (row) {
      var active = inventory ? row.service_active : null;
      var connections = list(row.connections).map(function (connection) {
        var checked = parseTime(connection.checked_at);
        var stale = !inventory || (checked !== null && (now - checked > 360000 || checked > now + 5000));
        var phase = inventory && row.configured === true && active === true ? connection.availability : "unknown";
        if (phase === "recovered" && (connection.dns_answer_confirmed !== true || connection.dns_answer_via_plan !== true ||
            connection.plan_applied !== true || !connection.applied_plan_id || checked === null)) phase = "unknown";
        if (phase === "available" && (connection.dns_answer_confirmed !== true || checked === null)) phase = "unknown";
        if (phase !== "checking" && stale) phase = "unknown";
        return { connection: connection, checked: checked, stale: stale, phase: phase };
      });
      var phase = ["available", "recovered", "checking"].find(function (state) {
        return connections.some(function (entry) { return entry.phase === state; });
      }) || (connections.length && connections.every(function (entry) { return entry.phase === "unavailable"; })
        ? "unavailable" : "unknown");
      return { active: active, connections: connections, phase: phase };
    });
    var key = JSON.stringify([rows, views, inventory, source]);
    if (root.__r2oKey === key) return;
    root.__r2oKey = key;
    var confirmed = views.filter(function (view) { return view.phase === "available" || view.phase === "recovered"; }).length;
    var message = !inventory ? "Состояние неизвестно" : !rows.length ? "Профили не найдены"
      : count(rows.length, "профиль", "профиля", "профилей") + " · подтверждено " + confirmed;
    var note = !inventory ? "Текущее состояние системного DNS неизвестно."
      : !rows.length ? "В доступных настройках роутера зашифрованный DNS не найден."
        : source === "activity_unknown" ? "Журнал запросов недоступен. Доступность upstream проверяется отдельно."
          : "";
    if (summary.textContent !== message) summary.textContent = message;
    if (detail.textContent !== note) detail.textContent = note;
    detail.hidden = !note;
    var doc = this.doc;
    var protocols = { doh: "DoH", dot: "DoT", doq: "DoQ", doh3: "DoH3" };
    var failures = {
      configuration: "Настройки",
      local: "Роутер",
      network: "Сеть",
      certificate: "Сертификат",
      server: "Отказ сервера",
      dns_response: "Некорректный ответ"
    };
    var states = {
      unknown: ["Состояние неизвестно", "warn"],
      checking: ["Проверяется", "warn"],
      available: ["Доступен", "ok"],
      unavailable: ["Недоступен", "bad"],
      recovered: ["Восстановлен", "ok"]
    };
    function statusChip(phase) {
      var state = states[phase] || states.unknown;
      var badge = el(doc, "span", "meta-chip", state[0]);
      badge.dataset.tone = state[1];
      return badge;
    }
    function details(fields) {
      var result = el(doc, "dl", "dns-service-details");
      fields.forEach(function (field) {
        var entry = el(doc, "div", "");
        add(entry, el(doc, "dt", "", field[0]), el(doc, "dd", field[2] || "", field[1]));
        result.appendChild(entry);
      });
      return result;
    }
    function endpoint(row, address) {
      if (address.indexOf(":") >= 0 && address[0] !== "[") address = "[" + address + "]";
      var value = address + (row.port ? ":" + row.port : "");
      if ((row.protocol === "doh" || row.protocol === "doh3") && row.path && row.path !== "/") value += str(row.path);
      return value;
    }
    var openProfiles = new Set();
    var focusedProfile;
    [root, extra].forEach(function (group) {
      group.querySelectorAll(".dns-service-diagnostics").forEach(function (disclosure) {
        if (disclosure.open) openProfiles.add(disclosure.dataset.profile);
        if (doc.activeElement === disclosure.firstElementChild) focusedProfile = disclosure.dataset.profile;
      });
    });
    var summaryToFocus;
    var items = rows.map(function (row, index) {
      var view = views[index];
      var item = el(doc, "li", "card dns-service");
      var disclosure = el(doc, "details", "dns-service-diagnostics");
      var profile = str(row.profile_id || JSON.stringify([row.protocol, row.host, row.port, row.path]));
      disclosure.dataset.profile = profile;
      disclosure.open = openProfiles.has(profile);
      var heading = el(doc, "summary", "dns-service-summary");
      var protocol = protocols[row.protocol] || str(row.protocol);
      var singleConnection = view.connections.length === 1 ? view.connections[0] : null;
      if (singleConnection) protocol += " · IPv" + singleConnection.connection.family;
      var state = el(doc, "span", "dns-service-state");
      var latency = singleConnection && singleConnection.connection.answer_rtt_ms;
      if (typeof latency === "number" && (view.phase === "available" || view.phase === "recovered")) {
        state.appendChild(el(doc, "span", "dns-service-latency", latency + " мс"));
      }
      state.appendChild(statusChip(view.phase));
      add(heading, el(doc, "span", "dns-service-protocol", protocol),
        el(doc, "span", "dns-service-host", str(row.sni || row.host)), state, icon(doc, "chevron"));
      disclosure.appendChild(heading);
      if (profile === focusedProfile) summaryToFocus = heading;
      var body = el(doc, "div", "dns-service-body");
      var active = view.active;
      body.appendChild(el(doc, "p", "dns-service-active",
        active === true ? "Служба активна" : active === false ? "Служба выключена" : "Состояние службы неизвестно"));

      var paths = el(doc, "div", "dns-service-connections");
      if (!view.connections.length) {
        paths.appendChild(el(doc, "p", "dns-service-address", endpoint(row, str(row.host))));
        if (inventory && row.status_reason) paths.appendChild(el(doc, "p", "dns-service-reason", str(row.status_reason)));
      }
      view.connections.forEach(function (entry) {
        var connection = entry.connection, phase = entry.phase, last = connection.last_result;
        var path = el(doc, "div", "dns-service-connection");
        path.dataset.family = connection.family;
        if (view.connections.length > 1) {
          var header = el(doc, "div", "dns-service-connection-header");
          add(header, el(doc, "strong", "", "IPv" + connection.family), statusChip(phase));
          path.appendChild(header);
        }
        path.appendChild(el(doc, "p", "dns-service-address", endpoint(row, str(connection.resolved_ip))));
        var fields = [
          ["Ответ DNS", typeof connection.answer_rtt_ms === "number" && (phase === "available" || phase === "recovered")
            ? connection.answer_rtt_ms + " мс" : "—"],
          ["Последняя проверка", entry.checked === null ? "—" : localTime(entry.checked)]
        ];
        if (last && states[last.state] && phase !== last.state) {
          var lastTime = parseTime(last.checked_at);
          var lastText = states[last.state][0] + (typeof last.answer_rtt_ms === "number" ? " · " + last.answer_rtt_ms + " мс" : "");
          if (lastTime !== null) lastText += " · " + localTime(lastTime);
          fields.push(["Последний результат", lastText]);
        }
        if (connection.plan_applied === true && connection.applied_plan_id) {
          fields.push([phase === "recovered" ? "Применённый план" : "Последний план", str(connection.applied_plan_id), "dns-service-plan"]);
        }
        path.appendChild(details(fields));
        var showError = inventory && active === true && !entry.stale &&
          (phase === "unavailable" || phase === "unknown" && connection.failure);
        var message = showError || phase === "checking" ? connection.status_reason : last && phase !== last.state ? last.reason : "";
        if (message) {
          var reason = el(doc, "p", "dns-service-reason");
          if (showError && failures[connection.failure]) reason.appendChild(el(doc, "strong", "", failures[connection.failure]));
          reason.appendChild(doc.createTextNode((reason.firstChild ? " " : "") + str(message)));
          path.appendChild(reason);
        }
        paths.appendChild(path);
      });
      var usage = inventory ? row.usage_observed : null;
      var sent = inventory && typeof row.requests_sent === "number" ? row.requests_sent : 0;
      var sharedListenerUsed = inventory && active === true && row.shared_listener_observed === true;
      add(body, paths, details([
        ["Настройка", inventory && row.configured === true ? "Настроен" : "Неизвестно"],
        ["Запросы", sent > 0 ? "Отправлено " + str(sent) : usage === true ? "Подтверждены"
          : sharedListenerUsed ? "Видны на общем входе прокси" : usage === false ? "Не замечены"
          : row.parallel === true ? "Параллельный режим" : "Неизвестно"]
      ]));
      disclosure.appendChild(body);
      item.appendChild(disclosure);
      return item;
    });
    var visible = 3;
    var extraCount = Math.max(0, items.length - visible);
    more.hidden = extraCount === 0;
    if (extraCount) {
      var label = "Ещё " + count(extraCount, "профиль", "профиля", "профилей");
      var failed = views.slice(visible).filter(function (view) {
        return view.phase === "unavailable";
      }).length;
      if (failed) label += " · с ошибкой " + failed;
      if (more.firstElementChild.textContent !== label) more.firstElementChild.textContent = label;
    }
    root.replaceChildren.apply(root, items.slice(0, visible));
    extra.replaceChildren.apply(extra, items.slice(visible));
    if (summaryToFocus) summaryToFocus.focus({ preventScroll: true });
  };

  App.prototype.renderDiagnostics = function (m) {
    var doc = this.doc;
    var snap = m.snap;
    var body = this.$("diagnostics-body");
    var col = this.$("colophon");
    var meas = m.k.measurements || {};
    var key = JSON.stringify([snap.stages, snap.absent, snap.config_path, snap.config_exists, snap.mode, snap.state_dir,
      snap.state_dir_note, snap.queue_num, snap.unknown_keys, snap.engine_running, snap.controller_running,
      snap.live_fresh, m.linked, m.k.catalog_at, m.k.client_unfit, meas.cores, snap.controls_enabled, snap.control_state]);
    var redrawn = section(body, key, function () {
      var wrap = el(doc, "div", "diag");

      var left = el(doc, "div");
      left.appendChild(el(doc, "h3", "", "Цепочка движка"));
      var ul = el(doc, "ul", "stages");
      list(snap.stages).forEach(function (s) {
        var li = el(doc, "li");
        li.setAttribute("data-ok", String(!!s.built));
        add(li, icon(doc, s.built ? "check" : "cross"), el(doc, "b", "", str(s.title)), el(doc, "p", "", str(s.detail)));
        ul.appendChild(li);
      });
      list(snap.absent).forEach(function (s) {
        var li = el(doc, "li");
        li.setAttribute("data-absent", "true");
        add(li, icon(doc, "dash"), el(doc, "b", "", str(s.title) + " — не измеряется"), el(doc, "p", "", str(s.detail)));
        ul.appendChild(li);
      });
      if (!list(snap.stages).length && !list(snap.absent).length) ul.appendChild(el(doc, "li", "", "Сведений о цепочке нет."));
      left.appendChild(ul);

      var right = el(doc, "div");
      right.appendChild(el(doc, "h3", "", "Запуск и настройки"));
      var dl = el(doc, "dl", "facts");
      function fact(label, value, tone, mono) {
        var dd = el(doc, "dd", mono ? "mono" : "", value);
        if (tone) dd.setAttribute("data-tone", tone);
        add(dl, el(doc, "dt", "", label), dd);
      }
      fact("Режим", (MODES[snap.mode] || str(snap.mode) || "не указан") + (snap.mode ? " (MODE=" + snap.mode + ")" : ""));
      fact("Движок", snap.engine_running ? "процесс запущен" : "процесс не найден", snap.engine_running ? null : "bad");
      fact("Контроллер", snap.controller_running ? "процесс запущен" : "процесс не найден", snap.controller_running ? null : "bad");
      fact("Управление", snap.controls_enabled
        ? "включено; команды принимаются только со страницы этой панели"
        : "отключено в конфигурации", null);
      var last = { idle: "", running: "выполняется", done: "выполнена", failed: "завершилась ошибкой", timeout: "не завершилась вовремя" }[str(snap.control_state)];
      if (last) fact("Последняя команда", last, snap.control_state === "failed" || snap.control_state === "timeout" ? "warn" : null);
      if (m.panelUptime) fact("Панель запущена", duration(m.panelUptime * 1000) + " назад");
      fact("Связь с датапатом", m.linked ? "есть" : "нет", m.linked ? null : "bad");
      fact("Снимок движка", snap.live_fresh ? "свежий" : "устарел или отсутствует", snap.live_fresh ? null : "warn");
      fact("Конфигурация", str(snap.config_path) + (snap.config_exists ? "" : " — файла нет, действуют умолчания"),
        snap.config_exists ? null : "warn", true);
      fact("Каталог состояния", str(snap.state_dir) + " — " + str(snap.state_dir_note), null, true);
      if (m.k.catalog_at) fact("Файл каталога", str(m.k.catalog_at), null, true);
      if (num(snap.queue_num) !== null) fact("Очередь NFQUEUE", String(snap.queue_num), null, true);
      if (num(m.k.client_unfit) !== null) fact("План не подошёл клиенту", String(m.k.client_unfit), m.k.client_unfit ? "warn" : null);
      var unknown = list(snap.unknown_keys);
      if (unknown.length) fact("Непонятные ключи", unknown.join(", ") + " — эта сборка их не читает", "warn", true);
      right.appendChild(dl);

      add(wrap, left, right);
      return [wrap];
    });
    if (redrawn) this.drawStages();
    col.replaceChildren();
    add(col,
      el(doc, "span", "", releaseLabel(snap.version) + (snap.dirty ? " (изменённая сборка)" : "")),
      snap.commit ? el(doc, "span", "mono", str(snap.commit).slice(0, 12)) : null,
      parseTime(snap.built) ? el(doc, "span", "", "собран " + localTime(parseTime(snap.built))) : null,
      parseTime(snap.taken) ? el(doc, "span", "", "снимок " + localTime(parseTime(snap.taken))) : null);
    var railVersion = this.$("rail-version");
    if (railVersion) {
      var version = releaseLabel(snap.version) + (snap.dirty ? " · изменённая сборка" : "");
      if (railVersion.textContent !== version) railVersion.textContent = version;
    }
    var meta = this.$("diagnostics-meta");
    if (meta) {
      var metaKey = JSON.stringify([snap.version, snap.mode, m.linked, snap.live_fresh, list(snap.stages).filter(function (stage) { return !stage.built; }).length]);
      if (meta.__r2oKey !== metaKey) {
        meta.__r2oKey = metaKey;
        meta.replaceChildren();
        var versionChip = el(doc, "span", "meta-chip", "версия " + str(snap.version));
        meta.appendChild(versionChip);
        var modeChip = el(doc, "span", "meta-chip", "режим " + (MODES[snap.mode] || str(snap.mode) || "—"));
        meta.appendChild(modeChip);
        var bad = list(snap.stages).filter(function (stage) { return !stage.built; }).length;
        var chainChip = el(doc, "span", "meta-chip", bad ? bad + " " + plural(bad, "звено", "звена", "звеньев") + " без подтверждения" : "цепочка собрана");
        chainChip.setAttribute("data-tone", bad ? "warn" : "ok");
        meta.appendChild(chainChip);
        var linkChip = el(doc, "span", "meta-chip", m.linked ? "датапат на связи" : "нет связи с датапатом");
        linkChip.setAttribute("data-tone", m.linked ? "live" : "bad");
        meta.appendChild(linkChip);
      }
    }
  };

  /* ─── Навигация ─── */

  App.prototype.renderNav = function (m) {
    var self = this;
    var set = function (id, text, tone) {
      var n = self.$(id);
      if (!n) return;
      var changed = n.textContent !== text;
      n.textContent = text;
      if (tone) n.setAttribute("data-tone", tone); else n.removeAttribute("data-tone");
      if (changed && text && Motion.on()) {
        Motion.g.killTweensOf(n);
        Motion.g.fromTo(n, { scale: 1.35, opacity: .5 }, { scale: 1, opacity: 1, duration: .35, ease: "back.out(2.6)", clearProps: "transform,opacity" });
      }
    };
    var running = m.engine && m.linked && m.hunting;
    set("nav-now", running ? String(m.hunting) : "", running ? "live" : null);
    var suffixes = {};
    m.groups.forEach(function (group) { suffixes[str(group.suffix)] = true; });
    var learned = Object.keys(suffixes).length + m.boxes.length;
    set("nav-boxes", learned ? String(learned) : "");
    var tg = this.telegramState(m);
    set("nav-telegram", tg === "connected" ? "вкл" : tg === "local" ? "лок." : tg === "connecting" ? "…" : "выкл",
      tg === "connected" ? "live" : tg === "unavailable" ? "bad" : null);
  };

  /* Знак R2O и навигация появляются один раз при загрузке. */
  App.prototype.drawMark = function () {
    if (!Motion.on()) return;
    var d = this.doc;
    var marks = d.querySelectorAll(".brand-mark, .mast-mark");
    var links = d.querySelectorAll(".index a");
    Motion.g.timeline({ delay: 0.05, defaults: { ease: "power3.out" } })
      .from(marks, { scale: 0.78, autoAlpha: 0, duration: 0.4, stagger: 0.06, ease: "back.out(2)" })
      .from(links, { x: -7, autoAlpha: 0, duration: 0.36, stagger: 0.035 }, "-=0.3")
      .set([marks, links], { clearProps: "transform,opacity,visibility" });
  };

  var api = {
    model: model, livePage: livePage, coveredBy: coveredBy, trackFor: trackFor, shapeLabel: shapeLabel,
    planGist: planGist, plural: plural, duration: duration,
    App: App
  };
  if (typeof module === "object" && module.exports) module.exports = api;

  function styleSelect(select, doc) {
    var trigger = el(doc, "button", "select-trigger");
    var popup = el(doc, "div", "select-popup");
    if (typeof popup.showPopover !== "function") return;
    var label = select.getAttribute("aria-label") || select.labels[0]?.textContent.trim() || select.id;
    var typed = "", typedAt = 0;
    trigger.type = "button";
    trigger.id = select.id + "-trigger";
    trigger.setAttribute("aria-haspopup", "listbox");
    trigger.setAttribute("aria-expanded", "false");
    popup.id = select.id + "-options";
    popup.setAttribute("popover", "auto");
    popup.setAttribute("role", "listbox");
    popup.setAttribute("aria-label", label);
    trigger.setAttribute("aria-controls", popup.id);
    trigger.setAttribute("popovertarget", popup.id);
    select.after(trigger, popup);
    Array.from(select.labels).forEach(function (node) { node.htmlFor = trigger.id; });
    select.hidden = true;

    function sync() {
      var labelText = select.selectedOptions[0]?.textContent || "";
      trigger.textContent = labelText;
      trigger.setAttribute("aria-label", labelText ? label + ": " + labelText : label);
      trigger.disabled = select.disabled || !select.options.length;
    }

    function positionPopup() {
      var rect = trigger.getBoundingClientRect();
      if (!rect.width || rect.bottom <= 0 || rect.top >= global.innerHeight) return;
      var width = Math.min(Math.max(rect.width, 200), doc.documentElement.clientWidth - 16);
      popup.style.width = width + "px";
      popup.style.left = Math.max(8, Math.min(rect.left, doc.documentElement.clientWidth - width - 8)) + "px";
      var below = global.innerHeight - rect.bottom - 14;
      var above = rect.top - 14;
      var upward = below < Math.min(popup.scrollHeight, 320) && above > below;
      popup.style.maxHeight = Math.max(0, Math.min(320, upward ? above : below)) + "px";
      popup.style.top = (upward ? rect.top - 6 - popup.offsetHeight : rect.bottom + 6) + "px";
      return true;
    }

    function open() {
      if (trigger.disabled || popup.matches(":popover-open")) return;
      typed = "";
      popup.replaceChildren(...Array.from(select.options, function (option, index) {
        var item = el(doc, "button", "select-option", option.textContent);
        item.type = "button";
        item.disabled = option.disabled;
        item.tabIndex = -1;
        item.dataset.index = index;
        item.setAttribute("role", "option");
        item.setAttribute("aria-selected", String(option.selected));
        return item;
      }));
      popup.showPopover({ source: trigger });
      if (!positionPopup()) { popup.hidePopover(); return; }
      trigger.setAttribute("aria-expanded", "true");
      (popup.querySelector('[aria-selected="true"]:enabled') || popup.querySelector(":enabled"))?.focus({ preventScroll: true });
    }

    trigger.addEventListener("pointerdown", function (event) {
      if (popup.matches(":popover-open")) event.preventDefault();
    });
    trigger.addEventListener("click", function (event) {
      event.preventDefault();
      if (popup.matches(":popover-open")) {
        popup.hidePopover();
        trigger.focus();
      } else open();
    });
    trigger.addEventListener("keydown", function (event) {
      if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        event.preventDefault();
        open();
      }
    });
    popup.addEventListener("click", function (event) {
      var item = event.target.closest(".select-option");
      if (!item || item.disabled) return;
      var previous = select.selectedIndex;
      select.selectedIndex = Number(item.dataset.index);
      popup.hidePopover();
      sync();
      trigger.focus();
      if (select.selectedIndex !== previous) {
        select.dispatchEvent(new Event("input", { bubbles: true }));
        select.dispatchEvent(new Event("change", { bubbles: true }));
      }
    });
    popup.addEventListener("keydown", function (event) {
      var items = Array.from(popup.querySelectorAll(":enabled"));
      var index = items.indexOf(doc.activeElement);
      var next;
      switch (event.key) {
        case "ArrowDown": next = items[Math.min(index + 1, items.length - 1)]; break;
        case "ArrowUp": next = items[Math.max(index - 1, 0)]; break;
        case "Home": next = items[0]; break;
        case "End": next = items[items.length - 1]; break;
        case "Enter": case " ": items[index]?.click(); break;
        case "Escape": popup.hidePopover(); trigger.focus(); break;
        default:
          if (event.key.length !== 1 || event.key === " " || event.ctrlKey || event.metaKey || event.altKey) return;
          var now = Date.now();
          typed = (now - typedAt > 500 ? "" : typed) + event.key.toLowerCase();
          typedAt = now;
          next = items.slice(index + 1).concat(items.slice(0, index + 1)).find(function (item) {
            return item.textContent.trim().toLowerCase().startsWith(typed);
          });
      }
      event.preventDefault();
      next?.focus();
    });
    popup.addEventListener("focusout", function (event) {
      if (event.relatedTarget && !popup.contains(event.relatedTarget)) popup.hidePopover();
    });
    function keepAnchored(event) {
      if ((event.type === "resize" || !popup.contains(event.target)) && !positionPopup()) popup.hidePopover();
    }
    popup.addEventListener("toggle", function () {
      var visible = popup.matches(":popover-open");
      trigger.setAttribute("aria-expanded", String(visible));
      if (visible) {
        global.addEventListener("scroll", keepAnchored, true);
        global.addEventListener("resize", keepAnchored);
      } else {
        global.removeEventListener("scroll", keepAnchored, true);
        global.removeEventListener("resize", keepAnchored);
      }
    });
    select.addEventListener("change", sync);
    new MutationObserver(function () { popup.hidePopover(); sync(); })
      .observe(select, { childList: true, subtree: true, attributes: true });
    sync();
  }

  function initSystem(doc) {
    var get = function (id) { return doc.getElementById(id); };
    var access = get("system-access"), dialog = get("access-dialog");
    if (!access || !dialog || !global.fetch) return;
    var toggle = get("access-switch"), note = get("access-state"), form = get("access-form");
    var networks = get("access-networks");
    var policy = get("system-policies"), fields = get("policy-fields"), list = get("policy-list");
    var mode = get("policy-mode"), save = get("policy-save"), status = get("policy-note");
    var busy = false, loading = false;
    async function api(path, body) {
      var res = await global.fetch("/api/panel/" + path, body ?
        { method: "POST", redirect: "error", headers: postHeaders(true), body: JSON.stringify(body) } :
        { cache: "no-store" });
      if (res.status === 404 || res.status === 403 && !body) return null;
      var data = await res.json();
      if (!res.ok) throw new Error(data.message || "Не удалось применить настройки");
      return data;
    }
    var external = get("external-switch"), critical = get("external-dialog"), word = get("external-word");
    var externalNote = get("external-state"), result = get("access-result"), key = get("access-key");
    var changeLogin = get("external-auth");
    function render(data) {
      access.hidden = false;
      toggle.checked = external.disabled = !!data.enabled && !data.any_network;
      external.checked = !!data.any_network;
      toggle.disabled = false;
      note.toggleAttribute("data-keyless", toggle.checked && data.without_key === true);
      externalNote.toggleAttribute("data-keyless", external.checked && data.without_key === true);
      changeLogin.hidden = !external.checked;
      changeLogin.textContent = data.without_key ? "Включить ключ R2O" : "Отключить только ключ";
      note.textContent = toggle.checked ?
        (data.without_key ? "Вход без ключа · " : "Вход по ключу · ") + data.networks.split("\n").join(", ") :
        external.checked ? "Переход на список IP отключит полный доступ. Добавьте свой адрес в VPN, чтобы сохранить управление." : "Выключено";
      externalNote.textContent = external.checked ?
        (data.without_key ? "Без ключа. Любой, кто откроет панель, получит полное управление." : "Ключ R2O нужен во всех сетях, в том числе дома.") :
        toggle.checked ? "Сначала выключите доступ по списку IP." : "Вне домашней сети доступен только обзор. Он виден всем, кто может подключиться к панели.";
    }
    function bindAccess(prefix, button, popup, field, message) {
      var any = button === external;
      var entry = get(prefix + "-form"), checkbox = get(prefix + "-risk");
      var submit = get(prefix + "-confirm"), error = get(prefix + "-error");
      var withoutKey = get(prefix + "-without-key"), keyNote = get(prefix + "-key-note");
      var regularNote = keyNote.textContent, regularAction = submit.textContent;
      var changing = false;
      function updateKeyChoice() {
        if (changing) {
          keyNote.textContent = withoutKey.checked ?
            "Прежний ключ перестанет действовать. Любой, кто откроет панель, получит полное управление." :
            "Сохраните новый ключ. Он потребуется во всех сетях, в том числе дома.";
          submit.textContent = withoutKey.checked ? "Отключить ключ" : "Создать ключ";
          return;
        }
        keyNote.textContent = !withoutKey.checked ? regularNote : any ?
          "Любой, кто откроет панель, сможет изменить все настройки без ключа." :
          "Все устройства из указанных сетей смогут менять настройки без ключа.";
        submit.textContent = withoutKey.checked ? "Включить без ключа" : regularAction;
      }
      withoutKey.onchange = updateKeyChoice;
      function validate() {
        submit.disabled = busy || !checkbox.checked || (any ? field.value !== "ПОДТВЕРЖДАЮ" : !field.value.trim());
      }
      field.oninput = function () { error.textContent = ""; validate(); };
      checkbox.onchange = validate;
      button.onchange = async function () {
        button.checked = !button.checked;
        if (busy) return;
        if (button.checked) {
          busy = button.disabled = true;
          try { render(await api("access", { disable: true })); }
          catch (err) { message.textContent = err.message; }
          finally { busy = button.disabled = false; }
          return;
        }
        showAccess(false);
      };
      if (any) changeLogin.onclick = function () {
        if (!busy && button.checked) showAccess(true);
      };
      function showAccess(change) {
        changing = change;
        entry.reset();
        if (any) {
          withoutKey.closest("label").hidden = changing;
          if (changing) withoutKey.checked = !externalNote.hasAttribute("data-keyless");
          get("external-heading").textContent = changing ?
            (withoutKey.checked ? "Отключить только ключ R2O?" : "Включить ключ R2O?") :
            "Разрешить вход из любых сетей?";
        }
        updateKeyChoice();
        entry.hidden = false;
        result.hidden = true;
        error.textContent = "";
        dialog.setAttribute("aria-describedby", "access-warning");
        get("access-heading").textContent = external.checked ? "Заменить полный доступ списком VPN?" : "Разрешить доступ через VPN?";
        validate();
        popup.showModal();
      }
      get(prefix + "-cancel").onclick = function () { if (!busy) popup.close(); };
      popup.oncancel = function (event) { if (busy) event.preventDefault(); };
      popup.onclose = function () {
        if (popup.open) return;
        entry.reset();
        if (popup === dialog) {
          key.value = "";
          if (!result.hidden && external.checked) {
            global.location.reload();
            return;
          }
        }
        if (!dialog.open && !critical.open) (changing ? changeLogin : button).focus();
        changing = false;
      };
      entry.onsubmit = async function (event) {
        event.preventDefault();
        validate();
        if (submit.disabled) return;
        busy = field.readOnly = checkbox.disabled = withoutKey.disabled = true;
        error.textContent = "";
        validate();
        try {
          var params = any ? { any_network: true, accept_risk: true, confirm: field.value } :
            { networks: field.value.trim(), accept_risk: true };
          if (!any && external.checked) params.replace_any = true;
          if (changing) params.change_login = true;
          if (changing || withoutKey.checked) params.without_key = withoutKey.checked;
          var data = await api("access", params);
          render(data);
          if (data.without_key === true) {
            popup.close();
            return;
          }
          if (any) popup.close();
          form.hidden = true;
          dialog.setAttribute("aria-describedby", "access-instructions");
          get("access-heading").textContent = changing ? "Ключ R2O включён" : any ? "Вход из любых сетей включён" : "Удалённый доступ включён";
          get("access-close").textContent = any ? "Перейти ко входу" : "Готово";
          result.hidden = false;
          key.value = data.key;
          if (!dialog.open) dialog.showModal();
          key.focus();
          key.select();
        } catch (err) {
          error.textContent = err.message;
          field.focus();
        } finally {
          busy = field.readOnly = checkbox.disabled = withoutKey.disabled = false;
          validate();
        }
      };
    }
    bindAccess("access", toggle, dialog, networks, note);
    bindAccess("external", external, critical, word, externalNote);
    get("access-close").onclick = function () { dialog.close(); };
    global.addEventListener("pagehide", function () { key.value = ""; });
    get("legacy-off").onclick = async function () {
      try { await api("keendns", { disable: true }); this.hidden = true; }
      catch (err) { note.textContent = err.message; }
    };
    var rci = get("system-rci"), rciDialog = get("rci-dialog"), rciForm = get("rci-form");
    var token = get("rci-value"), editToken = get("rci-edit"), removeToken = get("rci-remove");
    var submitToken = get("rci-submit"), cancelToken = get("rci-cancel"), tokenError = get("rci-error");
    var tokenBusy = false, tokenState, tokenRequest = 0;
    function renderToken(data) {
      rci.hidden = !data;
      if (!data) return;
      tokenState = data;
      var state = get("rci-state"), saved = data.state === "saved", invalid = data.state === "invalid";
      var external = data.state === "external";
      state.textContent = saved ? "Сохранён" : invalid ? "Проверьте файл" : external ? "Задан в config" : data.error ? "Недоступен" : "Не задан";
      state.dataset.phase = saved ? "ready" : invalid || data.error ? "error" : "";
      get("rci-note").textContent = data.error || (external ? "R2O использует другой файл из R2O_RCI_TOKEN_FILE. Панель его не меняет." :
        invalid ? "Файл не читается или содержит неверные данные. Замените токен." :
        data.explicit && !saved ? "Без токена запросы к RCI отключены, пока в config указан путь к файлу." :
        "Для чтения журнала, настроек DNS и политик KeeneticOS 5.2 и новее.");
      editToken.hidden = external || !!data.error;
      editToken.textContent = saved || invalid ? "Заменить" : "Добавить токен";
      removeToken.hidden = !saved && !invalid;
    }
    async function loadToken() {
      if (tokenBusy || rciDialog.open) return;
      var request = ++tokenRequest;
      try {
        var data = await api("rci-token");
        if (request === tokenRequest) renderToken(data);
      } catch (err) {
        if (request === tokenRequest) renderToken({ error: err.message });
      }
    }
    function openToken(remove) {
      if (tokenBusy || rciDialog.open) return;
      tokenRequest++;
      rciForm.reset();
      tokenError.textContent = "";
      token.removeAttribute("aria-invalid");
      get("rci-heading").textContent = remove ? "Удалить токен RCI?" : removeToken.hidden ? "Добавить токен RCI" : "Заменить токен RCI";
      get("rci-help").textContent = remove ?
        (tokenState.explicit ? "Запросы к RCI отключатся, пока в config указан путь к файлу." : "R2O снова будет обращаться к RCI без токена.") +
          " Сам токен останется действующим в KeeneticOS." :
        "В KeeneticOS откройте «Управление пользователями» → «Токены доступа». Создайте отдельный токен для R2O и вставьте его сюда.";
      get("rci-entry").hidden = token.disabled = remove;
      submitToken.textContent = remove ? "Удалить" : "Сохранить";
      submitToken.dataset.variant = remove ? "danger" : "primary";
      rciDialog.showModal();
      (remove ? cancelToken : token).focus();
    }
    editToken.onclick = function () { openToken(false); };
    removeToken.onclick = function () { openToken(true); };
    token.oninput = function () { token.removeAttribute("aria-invalid"); tokenError.textContent = ""; };
    cancelToken.onclick = function () { rciDialog.close(); };
    rciDialog.oncancel = function (event) { if (tokenBusy) event.preventDefault(); };
    rciDialog.onclose = function () {
      if (rciDialog.open) return;
      rciForm.reset();
      if (removeToken.hidden) editToken.focus();
    };
    global.addEventListener("pagehide", function () { token.value = ""; });
    rciForm.onsubmit = async function (event) {
      event.preventDefault();
      if (tokenBusy) return;
      var remove = token.disabled;
      if (!remove && !/^[!-~]{1,1024}$/.test(token.value.trim())) {
        token.setAttribute("aria-invalid", "true");
        tokenError.textContent = "Вставьте только токен, без пробелов и названия заголовка.";
        token.focus();
        return;
      }
      tokenBusy = token.readOnly = submitToken.disabled = cancelToken.disabled = true;
      tokenError.textContent = "";
      try {
        var result = await api("rci-token", remove ? { remove: true } : { token: token.value.trim() });
        if (!result) throw new Error("Настройка токена недоступна");
        token.value = "";
        renderToken(result);
        if (!remove) get("rci-note").textContent = "R2O использует токен со следующего запроса к KeeneticOS.";
        rciDialog.close();
      } catch (err) {
        tokenError.textContent = err.message;
        if (!remove) token.focus();
      } finally {
        tokenBusy = token.readOnly = submitToken.disabled = cancelToken.disabled = false;
      }
    };
    function selected() {
      return Array.from(list.querySelectorAll("input:checked"), function (node) { return node.value; });
    }
    mode.onchange = list.onchange = function () {
      list.hidden = mode.value === "all";
      save.disabled = !list.hidden && !selected().length;
    };
    async function refresh(edit) {
      if (loading) return;
      loading = fields.disabled = get("policy-refresh").disabled = true;
      status.textContent = "Читаем политики…";
      try {
        var data = await api("policies", edit);
        if (!data) { policy.hidden = true; return; }
        policy.hidden = false;
        mode.value = data.mode;
        list.replaceChildren();
        data.policies.forEach(function (item) {
          var row = doc.createElement("label"), box = doc.createElement("input");
          box.type = "checkbox"; box.value = item.id; box.checked = data.selected.includes(item.id);
          var name = item.title || (item.id === "@default" ? "По умолчанию" : item.id);
          row.append(box, doc.createTextNode(name));
          if (item.title && item.id !== "@default") {
            var id = doc.createElement("small"); id.textContent = item.id; row.append(id);
          }
          list.append(row);
        });
        fields.disabled = data.manual;
        mode.onchange();
        status.textContent = data.manual ? "Приоритет у ONLY_MARK в конфигурации." :
          data.missing ? "Выбранная политика недоступна. Обработка приостановлена. Проверьте выбор." :
          edit ? "Сохранено. Применяем настройки движка…" : "Применение перезапустит работающий движок.";
      } catch (err) { policy.hidden = false; status.textContent = err.message; }
      finally { loading = get("policy-refresh").disabled = false; }
    }
    get("policy-refresh").onclick = function () { refresh(); };
    save.onclick = function () { refresh({ mode: mode.value, ids: list.hidden ? "" : selected().join(",") }); };
    get("diagnostics").refreshSystem = async function () {
      if (busy || dialog.open || critical.open) return;
      try {
        var data = await api("access");
        if (busy || dialog.open || critical.open) return;
        if (data) {
          render(data);
          if (data.keenetic) {
            loadToken();
            var legacy = await api("keendns");
            get("legacy-off").hidden = !legacy || !legacy.enabled;
          } else { renderToken(null); return; }
        }
      } catch (err) { access.hidden = false; note.textContent = err.message; }
      refresh();
    };
  }

  if (global && global.document && global.document.getElementById) {
    var boot = function () {
      var doc = global.document;
      initSystem(doc);
      doc.querySelectorAll(".panel-select:not([data-native-select])").forEach(function (select) { styleSelect(select, doc); });
      doc.querySelectorAll("button.brand, button.mast-brand").forEach(function (button) {
        button.addEventListener("click", async function () {
          if (button.hasAttribute("aria-busy")) return;
          button.setAttribute("aria-busy", "true");
          try {
            var gallery = await import("/assets/supporter-gallery.js");
            await gallery.openGallery(button);
          } catch (error) {
            console.error(error);
            global.alert("Не удалось открыть страницу R2O. Попробуйте ещё раз.");
          } finally {
            button.removeAttribute("aria-busy");
          }
        });
      });
      new App(doc, global).start();
    };
    if (global.document.readyState === "loading") global.document.addEventListener("DOMContentLoaded", boot);
    else boot();
  }
})(typeof window !== "undefined" ? window : this);
