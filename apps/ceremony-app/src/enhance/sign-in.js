// The sign-in, consent and sign-up screens' script: see scripts.ts. Shipped as written, so kept small.
(() => {
  const forms = document.querySelectorAll('form[data-answer]');
  const first = document.querySelector('form[action$="/answer"]');
  if (!first) return;
  const json = 'application/json';
  const here = first.action;
  const key = 'qauth-notice';
  // Why the sign-in started again, which a JSON answer returned (#1081): shown
  // once, on the page the reload drew, of the same interaction.
  try {
    const [action, notice] = (sessionStorage.getItem(key) || '').split(' ');
    sessionStorage.removeItem(key);
    for (const el of document.querySelectorAll('[data-restart-notice]')) {
      if (action == here && el.dataset.restartNotice == notice) el.hidden = false;
    }
  } catch {
    // No storage: no notice.
  }
  // Who is signing in: the step's personal data, which needs the flow cookie.
  fetch(here.replace(/answer$/, 'personal'), { headers: { accept: json } })
    .then((r) => r.json())
    .then(({ step, data }) => {
      const own = data[step] || {};
      for (const el of document.querySelectorAll('[data-personal]')) {
        const value = own[el.dataset.personal];
        if (typeof value != 'string') continue;
        if (el.localName == 'input') el.value ||= value;
        else el.textContent = value;
        el.closest('[data-personal-line]')?.removeAttribute('hidden');
      }
    })
    .catch(() => {
      // No personal data: the page stays as the server drew it.
    });
  // "Send a new code": disabled until the read's resend_after has passed, then the wait goes.
  for (const button of document.querySelectorAll('[data-resend-after]')) {
    const wait = +button.dataset.resendAfter;
    if (!(wait > 0)) continue;
    button.disabled = true;
    setTimeout(() => {
      button.disabled = false;
      button.removeAttribute('aria-describedby');
      button.form.querySelector('[data-resend-wait]')?.setAttribute('hidden', '');
    }, wait * 1000);
  }
  let busy;
  for (const form of forms) {
    const alerts = form.querySelectorAll('[data-answer-alert]');
    const show = (status) => {
      for (const alert of alerts) alert.hidden = alert.dataset.answerAlert != status;
      busy = false;
    };
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (busy) return;
      busy = true;
      show();
      busy = true;
      try {
        const r = await fetch(form.action, {
          method: 'POST',
          headers: { 'content-type': json, accept: json },
          body: JSON.stringify(Object.fromEntries(new FormData(form))),
        });
        if (r.ok) {
          const result = await r.json();
          if (result.result == 'redirect') return location.assign(result.location);
          const notice = result.interaction?.notice;
          try {
            if (notice) sessionStorage.setItem(key, `${form.action} ${notice}`);
          } catch {
            // No storage: the reloaded page shows no notice.
          }
        } else if (r.status == 429) {
          let wait = +r.headers.get('retry-after');
          const unit = wait > 90 ? 'minute' : 'second';
          if (wait > 90) wait = Math.ceil(wait / 60);
          const text = form.querySelector('[data-wait]');
          if (wait > 0 && text) {
            text.textContent = new Intl.RelativeTimeFormat(document.documentElement.lang, {
              numeric: 'auto',
            }).format(wait, unit);
          }
          return show('429');
        } else if (r.status == 503) return show('503');
        // The next step, or anything else (an ended interaction, a stale view): the page as it is now.
        location.reload();
      } catch {
        show('503');
      }
    });
  }
})();
