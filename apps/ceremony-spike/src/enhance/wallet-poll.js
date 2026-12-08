// @ts-check
/**
 * The wallet QR page's poller, as a file from 'self'.
 *
 * The auth server's pending page (`apps/auth-server/src/app/routes/ui/
 * wallet-login.ts`) carries the same loop as an inline script under the
 * request's script nonce. The proxy's policy has no nonce, so the ceremony app
 * serves it as `/ui/assets/wallet-poll-<hash>.js` and the page hands it what
 * it needs in `data-*` attributes: no inline script, no inline data.
 */
const region = document.getElementById('wallet-status');
if (region instanceof HTMLElement) {
  const statusUrl = region.dataset['statusUrl'];
  const interval = Number(region.dataset['pollMs'] ?? '2000');
  const poll = () => {
    if (!statusUrl) return;
    fetch(statusUrl, { credentials: 'same-origin', headers: { accept: 'application/json' } })
      .then((response) => (response.ok ? response.json() : null))
      .then((body) => {
        if (!body || body.status === 'pending') {
          window.setTimeout(poll, interval);
          return;
        }
        if (body.status === 'complete' && typeof body.redirect_to === 'string') {
          window.location.assign(body.redirect_to);
          return;
        }
        region.textContent = typeof body.message === 'string' ? body.message : '';
      })
      .catch(() => window.setTimeout(poll, interval));
  };
  window.setTimeout(poll, interval);
}
