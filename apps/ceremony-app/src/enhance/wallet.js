// The wallet pages' script: see scripts.ts. Shipped as written, so kept small.
void (async () => {
  const form = document.querySelector('form[data-wallet]');
  if (!form) return;
  // The step's personal data, which sign-in.js reads with the flow cookie. None: another browser,
  // or no answer. The page then keeps its buttons, and answers nothing by itself.
  const own = await window.qauthPersonal;
  if (!own) return;
  // Signed in already, in the tab the wallet opened: the request goes on here with no press. Once:
  // refused, because that session has ended since, the page is drawn again and waits for a press.
  if (form.dataset.wallet == 'done') {
    const key = 'qauth-wallet-done';
    try {
      if (sessionStorage.getItem(key) == form.action) return;
      sessionStorage.setItem(key, form.action);
    } catch {
      // No storage to count in: the button stays.
      return;
    }
    return form.requestSubmit();
  }
  document.querySelector('[data-wallet-check]').hidden = true;
  const link = document.querySelector('[data-wallet-link]');
  const uri = own.invocation_uri;
  // The auth server refuses such a link too, and the page's policy never runs one.
  if (
    link &&
    uri &&
    !/^(javascript|data|vbscript|blob|file):$/.test(new URL(uri).protocol)
  ) {
    link.href = uri;
    link.hidden = false;
    document.querySelector('[data-wallet-no-link]').hidden = true;
  }
  const every = form.dataset.poll * 1000;
  let gone = 0;
  const poll = async () => {
    let wait = every;
    try {
      const r = await fetch(form.action.replace(/answer$/, 'wallet-status'), {
        headers: { accept: 'application/json' },
      });
      if (r.ok) {
        gone = 0;
        const { status } = await r.json();
        // The wallet brought the browser back in another tab: show where it stands now.
        if (status == 'moved') return location.reload();
        if (status == 'ready') {
          // sign-in.js sends it. An answer refused for now is sent again, later.
          form.requestSubmit();
          wait *= 5;
        }
      } else if (r.status == 410 && ++gone > 1) {
        // Ended. Once may be an answer in progress, which holds the interaction for a moment.
        return location.reload();
      }
    } catch {
      // No network for now: ask again.
    }
    setTimeout(poll, wait);
  };
  setTimeout(poll, every);
})();
