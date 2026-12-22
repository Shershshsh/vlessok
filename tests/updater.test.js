import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');

async function mount() {
  const calls = [], logs = [], label = {};
  const ui = { next: '1.2.15', confirm: true, calls, logs, label };
  const button = ui.button = {
    dataset: {},
    querySelector: () => label,
    setAttribute() {},
    addEventListener(name, callback) { ui[name] = callback; },
  };
  const tauri = {
    app: { getVersion: async () => '1.2.14' },
    dialog: { ask: async () => ui.confirm },
    event: { listen: async (_, callback) => { ui.progress = callback; } },
    core: { invoke: async (name, args) => {
      calls.push([name, args?.version]);
      if (name === 'check_update') {
        if (ui.offline) throw 'offline';
        return ui.next;
      }
      assert.equal(name, 'install_update');
      ui.progress({ payload: 37 });
      ui.download = label.textContent;
      if (ui.corrupt) throw 'SHA-256';
    } },
  };
  const context = vm.createContext({
    window: { __TAURI__: tauri, addEventListener() {} },
    button, logs,
    setTimeout(fn, ms) { ui.start = fn; ui.delay = ms; },
    setInterval(fn, ms) { ui.poll = fn; ui.interval = ms; },
  });
  await vm.runInContext(source + '\naddLog = (msg) => logs.push(msg); setupUpdates(button);', context);
  return ui;
}

test('polling only announces an update, cancel leaves it available', async () => {
  const u = await mount();
  assert.equal(u.label.textContent, 'v1.2.14');
  assert.equal(u.delay, 15000);
  assert.equal(u.interval, 21600000);
  await u.start();
  await u.poll();
  assert.equal(u.logs.length, 1);
  assert.match(u.label.textContent, /1\.2\.15/);
  u.confirm = false;
  await u.click();
  assert.equal(u.calls.length, 2);
  assert.equal(u.button.dataset.available, 'true');
  u.confirm = true;
  await Promise.all([u.click(), u.click(), u.poll()]);
  assert.equal(u.calls.length, 3);
  assert.deepEqual(u.calls.at(-1), ['install_update', '1.2.15']);
  assert.match(u.download, /37%/);
});

test('offline checks are quiet in background and manual retry works', async () => {
  const u = await mount();
  u.offline = true;
  await u.start();
  assert.equal(u.logs.length, 0);
  await u.click();
  assert.match(u.logs.at(-1), /offline/);
  u.offline = false;
  u.next = null;
  await u.click();
  assert.match(u.logs.at(-1), /последняя версия/);
  assert.equal(u.button.disabled, false);
});

test('failed verification permits a fresh check', async () => {
  const u = await mount();
  await u.click();
  u.corrupt = true;
  await u.click();
  assert.match(u.logs.at(-1), /SHA-256/);
  assert.equal(u.button.disabled, false);
  assert.equal(u.label.textContent, 'v1.2.14');
  await u.click();
  assert.equal(u.calls.at(-1)[0], 'check_update');
});
