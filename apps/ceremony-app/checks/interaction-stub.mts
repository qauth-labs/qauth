/**
 * A stand-in for the Interaction API's step read, for the checks that run
 * the built ceremony app: the browser checks (`serve.mts`) and CI's
 * `ceremony-smoke` job, which runs this file in a container of its own.
 *
 * The contract's example interaction (`EXAMPLE_INTERACTION_ID`) is at its
 * identifier step; any other id has ended (`410`), as the API answers it.
 *
 * Node built-ins only, run with Node's type stripping. Run as a program, it
 * listens on `PORT` (default 4431) and `HOST` (default 127.0.0.1).
 */
import { createServer, type Server } from 'node:http';

/** The contract's example interaction id (`EXAMPLE_INTERACTION_ID`). */
export const INTERACTION_ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';

/** The example interaction, at its first step. */
const STEP = {
  step: 'urn:qauth:ia:identifier:v1-rc.0',
  alternatives: [],
  params: {},
  csrf: 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0',
  brand: { name: 'Example realm' },
  expiresAt: '2099-01-01T00:00:00Z',
};

/** The stub's server, not yet listening. */
export function createInteractionStub(): Server {
  return createServer((request, response) => {
    if (request.method === 'GET' && request.url === `/interaction/v1-rc.0/${INTERACTION_ID}`) {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify(STEP));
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
