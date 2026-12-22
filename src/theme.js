// Persist the explicit theme across both Tauri webviews.
(() => {
  const key = 'vlessok.theme';
  const media = window.matchMedia('(prefers-color-scheme: light)');
  function preference() {
    try {
      const value = localStorage.getItem(key);
      if (value === 'light' || value === 'dark') return value;
    } catch {}
    return media.matches ? 'light' : 'dark';
  }
  function apply(value) {
    document.documentElement.dataset.theme = value;
    const toggle = document.getElementById('btn-theme');
    if (!toggle) return;
    const light = value === 'light';
    toggle.setAttribute('aria-pressed', String(light));
    const label = light ? 'Включить тёмную тему' : 'Включить светлую тему';
    toggle.setAttribute('aria-label', label);
    toggle.title = label;
    toggle.querySelector('.theme-sun').hidden = light;
    toggle.querySelector('.theme-moon').hidden = !light;
  }
  apply(preference());
  window.addEventListener('DOMContentLoaded', () => {
    apply(preference());
    document.getElementById('btn-theme')?.addEventListener('click', () => {
      const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
      try { localStorage.setItem(key, next); } catch {}
      apply(next);
    });
  });
  window.addEventListener('storage', event => {
    if (event.key === key || event.key === null) apply(preference());
  });
  media.addEventListener('change', () => apply(preference()));
})();
