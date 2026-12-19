(() => {
  const key = 'originpilot.theme';
  const root = document.documentElement;
  const system = typeof window.matchMedia === 'function'
    ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  const normalize = (value) => ['system', 'light', 'dark'].includes(value) ? value : 'system';
  let stored;
  try { stored = window.localStorage.getItem(key); } catch { /* Storage can be blocked. */ }
  let choice = normalize(stored);

  function paint() {
    root.dataset.themePreference = choice;
    root.dataset.theme = choice === 'system' ? (system?.matches ? 'dark' : 'light') : choice;
    document.querySelectorAll('select[data-theme-control]').forEach((control) => {
      control.value = choice;
    });
  }

  // Runs in <head> before the stylesheet, without waiting for the API or application.
  paint();

  function systemChanged() {
    if (choice === 'system') paint();
  }
  if (system?.addEventListener) system.addEventListener('change', systemChanged);
  else system?.addListener?.(systemChanged);

  document.addEventListener('change', (event) => {
    if (!event.target?.matches?.('select[data-theme-control]')) return;
    choice = normalize(event.target.value);
    try { window.localStorage.setItem(key, choice); } catch { /* Keep the choice in this page. */ }
    paint();
  });
  window.addEventListener('storage', (event) => {
    try { if (event.storageArea !== window.localStorage) return; } catch { return; }
    if (event.key !== null && event.key !== key) return;
    choice = normalize(event.newValue);
    paint();
  });
})();
