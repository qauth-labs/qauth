// The hosted bot challenge's page script: see scripts.ts. Shipped as written, so kept small.
(() => {
  const frame = document.querySelector('iframe[data-challenge-frame]');
  const form = document.querySelector('form[data-hosted-challenge]');
  if (!frame || !form) return;
  const token = form.elements.namedItem('captcha_token');
  const submit = form.querySelector('[type=submit]');
  const status = form.querySelector('[data-challenge-status]');
  const broken = document.querySelector('[data-challenge-broken]');
  const origin = new URL(frame.src).origin;
  const root = document.documentElement;
  let heard = false;
  const clear = () => {
    token.value = '';
    submit.disabled = true;
    status.hidden = true;
  };
  const fail = () => {
    clear();
    broken.hidden = false;
  };
  const start = () =>
    frame.contentWindow?.postMessage(
      {
        type: 'qauth-challenge:start',
        provider: frame.dataset.provider,
        siteKey: frame.dataset.siteKey,
        theme:
          (root.getAttribute('data-theme') ||
            (matchMedia('(prefers-color-scheme: dark)').matches
              ? 'dark'
              : '')) === 'dark'
            ? 'dark'
            : 'light',
      },
      origin
    );
  addEventListener('message', (event) => {
    // The frame alone, from the challenge host alone: any other window's message is dropped.
    if (event.source !== frame.contentWindow || event.origin !== origin) return;
    const data = event.data;
    if (typeof data !== 'object' || data === null) return;
    heard = true;
    if (data.type === 'qauth-challenge:ready') start();
    else if (data.type === 'qauth-challenge:token') {
      // A provider's token is printable ASCII, at most 4096 characters (the step's answer).
      if (typeof data.token !== 'string' || !/^[!-~]{1,4096}$/.test(data.token))
        return fail();
      token.value = data.token;
      broken.hidden = true;
      status.hidden = false;
      status.textContent = status.dataset.done;
      submit.disabled = false;
    } else if (data.type === 'qauth-challenge:expired') clear();
    else if (data.type === 'qauth-challenge:error') fail();
    else if (data.type === 'qauth-challenge:size') {
      const height = data.height;
      if (Number.isInteger(height) && height > 0 && height <= 720)
        frame.style.height = `${height}px`;
    }
  });
  // The frame may have loaded before this script ran, and said it was ready to no one.
  start();
  // A frame that never answers (refused by the policy, the challenge host down): the error state.
  setTimeout(() => heard || fail(), 15_000);
})();
