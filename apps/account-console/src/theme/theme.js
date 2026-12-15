// The account console's dark mode, before the first paint: see script.ts. Shipped as written, so
// kept small.
(() => {
  try {
    const saved = localStorage.getItem('qauth-ui-theme');
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.setAttribute('data-theme', saved);
    }
  } catch {
    // No storage: the page follows the system.
  }
})();
