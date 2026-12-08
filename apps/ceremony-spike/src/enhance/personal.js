// @ts-check
/**
 * Shows who is signing in on the password step, once JavaScript runs.
 *
 * Served as a file from 'self' (`/ui/assets/personal-<hash>.js`), so the
 * proxy's `script-src 'self'` runs it with no nonce. The page names the
 * personal read in `data-personal-read`; the request goes to the auth server's
 * path, so the browser sends the flow cookie, which the ceremony app's own
 * server never sees (ADR-019 Decision 6). Without JavaScript the line stays
 * hidden and the form works the same.
 */
const line = document.querySelector('[data-personal-read]');
if (line instanceof HTMLElement && line.dataset['personalRead']) {
  fetch(line.dataset['personalRead'], {
    credentials: 'same-origin',
    headers: { accept: 'application/json' },
  })
    .then((response) => (response.ok ? response.json() : null))
    .then((body) => {
      // The current step's personal data sits under its step name.
      const identifier = body?.data?.[body?.step]?.identifier;
      if (typeof identifier !== 'string') return;
      line.textContent = `Signing in as ${identifier}`;
      line.hidden = false;
    })
    .catch(() => undefined);
}
