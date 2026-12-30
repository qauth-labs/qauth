/**
 * The hosted bot challenge's frame (#1021, ADR-019 Decision 5): the one
 * document in which a hosted provider's script runs.
 *
 * A hosted provider's script never runs on the realm origin. The `captcha`
 * step's page frames this document from a challenge host of its own, the
 * origin `CEREMONY_CHALLENGE_ORIGIN` names, and the reference proxy serves
 * this path there alone, under a policy that names the provider's script
 * hosts (`deploy/reference/proxy/qauth/challenge.conf`). The document holds
 * nothing of the interaction: no id, no CSRF value, no personal data. Its
 * script (`enhance/challenge-frame.js`) takes the provider's name and site key
 * from the page that frames it, renders the provider's widget, and hands the
 * token back to that page alone (`enhance/hosted-challenge.js`).
 */

/** Where the challenge host serves the frame: this path, exactly. */
export const CHALLENGE_FRAME_PATH = '/ui/challenge/';

/**
 * The hosted providers whose widget the reference frame can render, by the
 * name the auth server's `BOT_CHALLENGE_HOSTED_NAME` gives them in the step's
 * params. `enhance/challenge-frame.js` holds the same names, with the script
 * each loads; `challenge-frame.test.ts` keeps the two lists alike. A hosted
 * provider of another name shows the step's error state.
 */
export const HOSTED_CHALLENGE_PROVIDERS = ['turnstile', 'hcaptcha'] as const;

export type HostedChallengeProvider =
  (typeof HOSTED_CHALLENGE_PROVIDERS)[number];

/** Whether the reference frame can render the hosted provider called `name`. */
export function isHostedChallengeProvider(
  name: string
): name is HostedChallengeProvider {
  return (HOSTED_CHALLENGE_PROVIDERS as readonly string[]).includes(name);
}

/**
 * `CEREMONY_CHALLENGE_ORIGIN`, checked: the origin of the challenge host, or
 * `undefined` when it is unset or blank, and a hosted challenge then shows its
 * error state. An `http` or `https` origin with no credentials, path, query or
 * fragment. A realm page is served over `https`, so in a deployment it is an
 * `https` one: the browser refuses to frame an `http` page there.
 *
 * @throws Error naming the problem; `node-entry.ts` then stops before
 *   listening.
 */
export function parseChallengeOrigin(
  raw: string | undefined
): string | undefined {
  const value = raw?.trim() ?? '';
  if (value === '') return undefined;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error('CEREMONY_CHALLENGE_ORIGIN is not a URL.');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error(
      'CEREMONY_CHALLENGE_ORIGIN must be an http or https origin.'
    );
  }
  if (url.username !== '' || url.password !== '') {
    throw new Error(
      'CEREMONY_CHALLENGE_ORIGIN must not carry a user name or password.'
    );
  }
  if (url.pathname !== '/' || url.search !== '' || url.hash !== '') {
    throw new Error(
      'CEREMONY_CHALLENGE_ORIGIN must be an origin, with no path, query or fragment (e.g. https://challenge.example.com).'
    );
  }
  return url.origin;
}

/** The URL of the frame on the challenge host of `origin`. */
export function challengeFrameUrl(origin: string): string {
  return `${origin}${CHALLENGE_FRAME_PATH}`;
}

/** `value` with the characters HTML gives a meaning to written as references. */
function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

/**
 * The frame's document: an empty page with the frame's script, in `locale`.
 * No stylesheet and no inline script or style: the script sets the little
 * style the page needs through the CSSOM, which the challenge host's policy
 * allows. `color-scheme` follows the page that frames it, so a dark page gets
 * no light box behind the widget.
 */
export function challengeFrameDocument(
  locale: string,
  scriptUrl: string
): string {
  return (
    '<!DOCTYPE html>' +
    `<html lang="${escapeHtml(locale)}">` +
    '<head><meta charset="utf-8">' +
    '<meta name="color-scheme" content="light dark">' +
    '<meta name="robots" content="noindex">' +
    '<title>Bot challenge</title>' +
    `<script src="${escapeHtml(scriptUrl)}" defer></script>` +
    '</head>' +
    '<body><div data-challenge-widget></div></body>' +
    '</html>'
  );
}
