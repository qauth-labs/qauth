// The dark mode switch of the ceremony pages: see scripts.ts. Shipped as written, so kept small.
(() => {
  const root = document.documentElement;
  if (!root.hasAttribute('data-theme-switch')) return;
  const key = 'qauth-ui-theme';
  const media = matchMedia('(prefers-color-scheme: dark)');
  const store = (value) => {
    try {
      if (value) localStorage.setItem(key, value);
      else localStorage.removeItem(key);
    } catch {
      // No storage: the choice holds for this page.
    }
  };
  const apply = (theme) =>
    theme
      ? root.setAttribute('data-theme', theme)
      : root.removeAttribute('data-theme');
  const isDark = () =>
    (root.getAttribute('data-theme') || (media.matches ? 'dark' : '')) ===
    'dark';
  try {
    const saved = localStorage.getItem(key);
    if (saved === 'light' || saved === 'dark') apply(saved);
  } catch {
    // No storage: the page follows the system.
  }
  const wire = () => {
    const toggle = document.querySelector('button[data-theme-toggle]');
    if (!toggle) return;
    const show = () => toggle.setAttribute('aria-pressed', String(isDark()));
    toggle.addEventListener('click', () => {
      const next = isDark() ? 'light' : 'dark';
      const own = next !== (media.matches ? 'dark' : 'light') && next;
      store(own);
      apply(own);
      show();
    });
    media.addEventListener('change', show);
    show();
    toggle.hidden = false;
  };
  if (document.readyState === 'loading')
    addEventListener('DOMContentLoaded', wire);
  else wire();
})();
