// The hosted bot challenge's frame: see scripts.ts. Shipped as written, so kept small.
(() => {
  if (parent === window) return;
  // The providers the frame renders (server/challenge-frame.ts names the same): the script each
  // loads, which calls qauthChallengeLoaded once its API is there.
  const PROVIDERS = {
    turnstile: {
      api: 'turnstile',
      src: 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=qauthChallengeLoaded',
    },
    hcaptcha: {
      api: 'hcaptcha',
      src: 'https://js.hcaptcha.com/1/api.js?render=explicit&recaptchacompat=off&onload=qauthChallengeLoaded',
      overlay: true,
    },
  };
  // hCaptcha draws a picture challenge over the page: the frame asks for this much room meanwhile.
  const OVERLAY_HEIGHT = 600;
  const widget = document.querySelector('[data-challenge-widget]');
  document.documentElement.style.background = 'transparent';
  document.body.style.margin = '0';
  let page;
  const tell = (message) => parent.postMessage(message, page);
  const fit = () =>
    tell({
      type: 'qauth-challenge:size',
      height: Math.ceil(widget.offsetHeight),
    });
  addEventListener('message', (event) => {
    const data = event.data;
    // The first start from the page that frames this one; the challenge host's policy names
    // the realm origins that may (frame-ancestors).
    if (
      page !== undefined ||
      event.source !== parent ||
      event.origin === 'null'
    )
      return;
    if (
      typeof data !== 'object' ||
      data === null ||
      data.type !== 'qauth-challenge:start'
    )
      return;
    page = event.origin;
    tell({ type: 'qauth-challenge:started' });
    const provider = Object.hasOwn(PROVIDERS, data.provider)
      ? PROVIDERS[data.provider]
      : null;
    if (
      !provider ||
      typeof data.siteKey !== 'string' ||
      !/^[A-Za-z0-9._-]{1,256}$/.test(data.siteKey)
    ) {
      tell({ type: 'qauth-challenge:error' });
      return;
    }
    const failed = () => tell({ type: 'qauth-challenge:error' });
    window.qauthChallengeLoaded = () => {
      try {
        window[provider.api].render(widget, {
          sitekey: data.siteKey,
          theme: data.theme === 'dark' ? 'dark' : 'light',
          callback: (token) =>
            tell({ type: 'qauth-challenge:token', token: String(token) }),
          'expired-callback': () => tell({ type: 'qauth-challenge:expired' }),
          'error-callback': failed,
          ...(provider.overlay
            ? {
                'open-callback': () =>
                  tell({
                    type: 'qauth-challenge:size',
                    height: OVERLAY_HEIGHT,
                  }),
                'close-callback': fit,
              }
            : {}),
        });
      } catch {
        failed();
      }
    };
    new ResizeObserver(fit).observe(widget);
    const script = document.createElement('script');
    script.src = provider.src;
    script.onerror = failed;
    document.head.append(script);
  });
  // Carries nothing: the page answers it with the start, to this frame's origin alone.
  parent.postMessage({ type: 'qauth-challenge:ready' }, '*');
})();
