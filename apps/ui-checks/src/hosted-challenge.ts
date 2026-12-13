/**
 * A hosted bot challenge (#1021, ADR-019 Decision 5), as the ceremony app's front serves it
 * (apps/ceremony-app/checks/serve.mts): the interaction pages of its two hosted providers, the
 * challenge host whose frame runs them, and stand-ins for the providers' scripts. The checks run
 * offline, so a provider's script is answered here with one that renders the way the provider's
 * does: Turnstile's hands its token over by itself, hCaptcha's once its box is checked. The stub
 * Interaction API takes each one's token alone (`HOSTED_CHALLENGE_TOKENS` of
 * apps/ceremony-app/checks/interaction-stub.mts).
 */
import type { Page } from '@playwright/test';

/** The challenge host the front serves the frame from, and the frame document on it. */
export const CHALLENGE_HOST = 'http://127.0.0.1:4434';
export const CHALLENGE_FRAME = `${CHALLENGE_HOST}/ui/challenge/`;

/** A hosted Turnstile challenge before a registration, and a hosted hCaptcha one before a password. */
export const HOSTED_TURNSTILE = '/ui/interaction/aG9zdGVkLXR1cm5zdGlsZS1zaWduLXVwLWludGVyYWM';
export const HOSTED_HCAPTCHA = '/ui/interaction/aG9zdGVkLWhjYXB0Y2hhLXNpZ24taW4taW50ZXJhY3Q';

/** The providers' script hosts, as the challenge host's policy names them. */
export const PROVIDER_HOSTS = [
  'https://challenges.cloudflare.com',
  'https://hcaptcha.com',
  'https://*.hcaptcha.com',
] as const;

/** The scripts the frame loads (`src/enhance/challenge-frame.js` of the ceremony app), by path. */
const SCRIPTS = {
  turnstile: 'https://challenges.cloudflare.com/turnstile/v0/api.js',
  hcaptcha: 'https://js.hcaptcha.com/1/api.js',
} as const;

/** The tokens the stand-ins hand over, which the stub takes. */
const TOKENS = {
  turnstile: 'ui-checks.turnstile-token',
  hcaptcha: 'ui-checks.hcaptcha-token',
} as const;

/** A provider's script: it defines the provider's API, then calls the frame's `onload`. */
function standIn(api: keyof typeof SCRIPTS): string {
  const token = JSON.stringify(TOKENS[api]);
  const render =
    api === 'turnstile'
      ? `setTimeout(() => options.callback(${token}), 50);`
      : `const box = document.createElement('button');
        box.type = 'button';
        box.textContent = 'I am human';
        box.addEventListener('click', () => options.callback(${token}));
        element.append(box);`;
  return `(() => {
    const onload = new URL(document.currentScript.src).searchParams.get('onload');
    window.${api} = {
      render(element, options) {
        ${render}
        return 'widget-1';
      },
    };
    window[onload]();
  })();`;
}

/** Answers the providers' scripts with their stand-ins, for `page` and its frames. */
export async function standInProviders(page: Page): Promise<void> {
  for (const api of ['turnstile', 'hcaptcha'] as const) {
    await page.route(
      (url) => url.href.startsWith(`${SCRIPTS[api]}?`),
      (route) => route.fulfill({ contentType: 'text/javascript', body: standIn(api) })
    );
  }
}
