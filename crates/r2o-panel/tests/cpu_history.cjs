"use strict";

// Без сервера и таймеров. Подменяем только элементы, в которые пишет график.
const { strict: assert } = require("node:assert");
const { test } = require("node:test");
const { App } = require("../assets/panel.js");

function chart() {
  const elements = new Map();
  function node(id) {
    if (!elements.has(id)) elements.set(id, {
      dataset: {}, style: {}, attrs: {}, events: {},
      setAttribute(key, value) { this.attrs[key] = value; },
      getAttribute(key) { return this.attrs[key]; },
      querySelector: node, closest() { return this; },
      addEventListener(name, callback) { this.events[name] = callback; },
      ownerDocument: { hidden: true }
    });
    return elements.get(id);
  }
  node("cpu-plot").nextElementSibling = { firstElementChild: {}, children: [{}, {}] };
  node("cpu-ranges").children = [60, 300].map(seconds => {
    const button = node(seconds);
    button.dataset.seconds = String(seconds);
    return button;
  });
  const app = { $: node };
  return {
    node, app,
    sample(at, value) {
      app.received = at;
      App.prototype.renderCpuHistory.call(app, value);
      return node(".cpu-path").attrs.d;
    }
  };
}

test("Нулевой замер отличим от отсутствующих и устаревших данных", () => {
  const { sample, node } = chart();
  assert.equal(sample(1000, null), "");
  assert.equal(node(".cpu-last").hidden, true);
  assert.match(sample(3000, 0), /^M500 100/);
  assert.equal(node(".cpu-last").hidden, false);
  assert.equal(sample(5000, null), "");
  assert.equal(node(".cpu-area").attrs.d, "");
  assert.doesNotMatch(sample(7000, 45), /C/);
});

test("Разрыв между снимками остаётся на графике и при смене масштаба", () => {
  const { sample, node } = chart();
  sample(2000, 12);
  assert.match(sample(4000, 15), /C/);
  assert.equal(sample(18000, 25).match(/M/g).length, 2);
  assert.equal(sample(70000, 31).match(/M/g).length, 2);
  node("cpu-ranges").events.click({ target: node(300) });
  assert.equal(node(".cpu-path").attrs.d.match(/M/g).length, 3);
  assert.match(node("cpu-chart").attrs["aria-label"], /300 с/);
  assert.equal(node(60).attrs["aria-pressed"], "false");
  assert.equal(node(300).attrs["aria-pressed"], "true");
});

test("История ограничена пятью минутами, повтор и перевод часов обработаны", () => {
  const { sample, app } = chart();
  for (let i = 0; i <= 350; i++) sample(2000 * i, 12);
  assert.equal(app.cpuHistory.length, 151);
  sample(700000, 28);
  assert.equal(app.cpuHistory.length, 151);
  assert.equal(app.cpuHistory.at(-1).value, 28);
  sample(500, 33);
  assert.equal(app.cpuHistory.length, 1);
});

test("Стрелки и Home/End перемещают курсор, обновление сохраняет выбранную точку", () => {
  const { sample, node } = chart();
  const plot = node("cpu-plot"), cursor = node(".cpu-cursor");
  cursor.firstElementChild = {};
  cursor.toggleAttribute = (name, value) => { cursor.attrs[name] = value; };
  const press = key => plot.events.keydown({ key, preventDefault() {} });
  sample(2000, 3);
  sample(4000, 17);
  sample(6000, 29);
  plot.events.focus();
  assert.equal(plot.attrs["aria-valuenow"], "2");
  press("ArrowLeft");
  assert.match(plot.attrs["aria-valuetext"], /17%$/);
  sample(8000, 85);
  assert.match(cursor.firstElementChild.textContent, /17%$/);
  press("Home");
  assert.match(plot.attrs["aria-valuetext"], /3%$/);
  press("End");
  assert.match(plot.attrs["aria-valuetext"], /85%$/);
  press("Escape");
  assert.equal(cursor.hidden, true);
  sample(10000, null);
  assert.equal(plot.tabIndex, -1);
  assert.equal(plot.attrs["aria-valuetext"], "Нет замеров CPU");
});

test("После паузы вкладки приходят реальные отсчёты, пропуски и новый запуск не соединяются", () => {
  const { sample, node, app } = chart();
  app.status = { snapshot: { cpu_history: [2000, 15, 0, 20] } };
  sample(2000, 99);
  app.status.snapshot.cpu_history = [14000, 15, 12000, 20, 10000, 0, 6000, 42, 4000, 81];
  const path = sample(14000, null);
  assert.deepEqual(app.cpuHistory.map(p => p.value), [15, 20, 0, 42, 81]);
  assert.equal(path.match(/M/g).length, 2);
  assert.equal(path.match(/C/g).length, 3);
  assert.equal(sample(14000, 13), path);
  app.status.snapshot.cpu_history = [90000, 42];
  assert.equal(sample(100000, 99), "");
  assert.equal(node(".cpu-last").hidden, true);
  node("cpu-ranges").events.click({ target: node(300) });
  assert.match(node(".cpu-path").attrs.d, /^M/);
  app.status.snapshot.cpu_history = [];
  assert.equal(sample(102000, 50), "");
  app.status.snapshot.cpu_history = [0, 0];
  assert.doesNotMatch(sample(104000, 99), /C/);
});
