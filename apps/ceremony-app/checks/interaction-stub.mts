/**
 * A stand-in for the Interaction API's step read, for the checks that run
 * the built ceremony app: the browser checks (`serve.mts`) and CI's
 * `ceremony-smoke` job, which runs this file in a container of its own.
 *
 * Three interactions are live, each of a realm with a full brand block (its
 * name and footer, a logo of the realm origin, brand colours, footer links):
 *
 * - the contract's example interaction (`EXAMPLE_INTERACTION_ID`), at its
 *   identifier step, in a realm with dark mode on;
 * - `DARK_MODE_OFF_ID`, the same step in a realm that turned dark mode off;
 * - `UNKNOWN_STEP_ID`, at a step no ceremony app has a screen for.
 *
 * Any other id has ended (`410`), as the API answers it.
 *
 * Node built-ins only, run with Node's type stripping. Run as a program, it
 * listens on `PORT` (default 4431) and `HOST` (default 127.0.0.1).
 */
import { createServer, type Server } from 'node:http';

/** The contract's example interaction id (`EXAMPLE_INTERACTION_ID`). */
export const INTERACTION_ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';

/** An interaction of a realm with dark mode off. */
export const DARK_MODE_OFF_ID = 'ZGFyay1tb2RlLW9mZi1yZWFsbS1pbnRlcmFjdGlvbi0';

/** An interaction at a step the ceremony app has no screen for. */
export const UNKNOWN_STEP_ID = 'dW5rbm93bi1zdGVwLWludGVyYWN0aW9uLWlkLW9mLTM';

/** Where the realm origin serves the stub's logos (`serve.mts`). */
export const LOGO_PATH = '/brand/logo.svg';
export const DARK_LOGO_PATH = '/brand/logo-dark.svg';

/** A realm's brand block, as the contract shapes it (`Brand`). */
function brand(darkMode: 'enabled' | 'disabled') {
  return {
    logo: {
      light: { url: LOGO_PATH, width: 160, height: 40 },
      dark: { url: DARK_LOGO_PATH, width: 160, height: 40 },
    },
    // Blue in place of the app's primary: the pages load the brand stylesheet.
    colors: { light: { primary: '#1d4ed8' }, dark: { primary: '#2563eb' } },
    font: 'system',
    links: {
      terms: 'https://example.com/terms',
      privacy: 'https://example.com/privacy',
      help: 'https://example.com/help',
    },
    strings: { en: { name: 'Example realm', footer: 'Example realm is run by Example Ltd.' } },
    darkMode,
  };
}

/** A step read of the example interaction, at `step`. */
function stepRead(step: string, darkMode: 'enabled' | 'disabled') {
  return {
    step,
    alternatives: [],
    params: {},
    csrf: 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0',
    brand: brand(darkMode),
    expiresAt: '2099-01-01T00:00:00Z',
  };
}

const INTERACTIONS: ReadonlyMap<string, unknown> = new Map([
  [INTERACTION_ID, stepRead('urn:qauth:ia:identifier:v1-rc.0', 'enabled')],
  [DARK_MODE_OFF_ID, stepRead('urn:qauth:ia:identifier:v1-rc.0', 'disabled')],
  [UNKNOWN_STEP_ID, stepRead('urn:qauth:ia:not_a_step:v1-rc.0', 'enabled')],
]);

const PREFIX = '/interaction/v1-rc.0/';

/** The stub's server, not yet listening. */
export function createInteractionStub(): Server {
  return createServer((request, response) => {
    const url = request.url ?? '';
    const interaction = url.startsWith(PREFIX)
      ? INTERACTIONS.get(url.slice(PREFIX.length))
      : undefined;
    if (request.method === 'GET' && interaction !== undefined) {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify(interaction));
      return;
    }
    response.writeHead(410, { 'content-type': 'application/problem+json' });
    response.end(
      JSON.stringify({
        type: 'https://docs.qauth.dev/reference/problem-types/#interaction-expired',
        title: 'Gone',
        status: 410,
        code: 'interaction_expired',
        trace_id: 'stub-api-trace',
      })
    );
  });
}

if (import.meta.main) {
  const server = createInteractionStub();
  server.listen(Number(process.env['PORT'] ?? 4431), process.env['HOST'] ?? '127.0.0.1');
  const stop = () => {
    server.close();
    server.closeAllConnections();
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}
