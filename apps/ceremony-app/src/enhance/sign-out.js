// The sign-out screen's script: see scripts.ts. Shipped as written, so kept small.
(() => {
  const form = document.querySelector('form[action$="/answer"]');
  if (!form) return;
  // The accounts on this browser: the step's personal data, which needs the flow cookie.
  fetch(form.action.replace(/answer$/, 'personal'), {
    headers: { accept: 'application/json' },
  })
    .then((r) => r.json())
    .then(({ step, data }) => {
      const accounts = (data[step] || {}).accounts;
      if (!Array.isArray(accounts)) return;
      const current =
        accounts.find((account) => account && account.current) || {};
      if (typeof current.identifier == 'string') {
        for (const el of document.querySelectorAll(
          '[data-personal="identifier"]'
        )) {
          el.textContent = current.identifier;
          el.closest('[data-personal-line]')?.removeAttribute('hidden');
        }
      }
      // One account: signing out of all of them is signing out of this one.
      if (accounts.length == 1) {
        for (const el of document.querySelectorAll('[data-all-accounts]'))
          el.hidden = true;
      }
    })
    .catch(() => {
      // No personal data: the page stays as the server drew it.
    });
})();
