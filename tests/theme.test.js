import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
const source = readFileSync(new URL('../src/theme.js', import.meta.url), 'utf8');

function mount({ saved, systemLight = false, failStorage = false } = {}) {
  const events = {};
  const root = { dataset: {} };
  const labels = {};
  const icons = { '.theme-sun': {}, '.theme-moon': {} };
  const button = {
    setAttribute: (name, value) => { labels[name] = value; },
    querySelector: name => icons[name],
    addEventListener: (name, fn) => { events[name] = fn; }
  };
  const media = { matches: systemLight, addEventListener: (_, fn) => { events.media = fn; } };
  const context = {
    window: { matchMedia: () => media, addEventListener: (name, fn) => { events[name] = fn; } },
    document: { documentElement: root, getElementById: () => button },
    localStorage: {
      getItem() { if (failStorage) throw Error('unavailable'); return saved; },
      setItem(_, value) { if (failStorage) throw Error('unavailable'); saved = value; }
    }
  };
  runInNewContext(source, context);
  events.DOMContentLoaded();
  return { root, events, labels, icons, media, saved: () => saved, setSaved: v => { saved = v; } };
}

test('light system preference applies before interaction and updates the accessible button', () => {
  const t = mount({ systemLight: true });
  assert.equal(t.root.dataset.theme, 'light');
  assert.equal(t.labels['aria-pressed'], 'true');
  assert.equal(t.icons['.theme-sun'].hidden, true);
  assert.equal(t.icons['.theme-moon'].hidden, false);
});

test('user choice persists and takes priority over system preference', () => {
  const t = mount({ saved: 'dark', systemLight: true });
  assert.equal(t.root.dataset.theme, 'dark');
  t.events.click();
  assert.equal(t.saved(), 'light');
  assert.equal(t.root.dataset.theme, 'light');
  t.media.matches = false;
  t.events.media();
  assert.equal(t.root.dataset.theme, 'light');
});

test('a change from another window is reflected', () => {
  const t = mount({ saved: 'dark' });
  t.setSaved('light');
  t.events.storage({ key: 'vlessok.theme' });
  assert.equal(t.root.dataset.theme, 'light');
});

test('blocked storage does not prevent manual switching', () => {
  const t = mount({ failStorage: true });
  assert.equal(t.root.dataset.theme, 'dark');
  t.events.click();
  assert.equal(t.root.dataset.theme, 'light');
});
