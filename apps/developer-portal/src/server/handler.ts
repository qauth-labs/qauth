import { readdirSync } from 'node:fs';

import { staticMiddleware } from 'srvx/static';

import { newNonce, withSecurityHeaders } from './headers';
import { withAnswerNonce } from './request-nonce';

/**
 * The largest request body the portal reads. Server functions take small JSON
 * payloads (the largest, a client create or update, is a few KB), so 1 MiB
 * leaves ample room.
 */
export const MAX_REQUEST_BODY_BYTES = 1024 * 1024;

export interface PortalHandlerOptions {
  /** The client build's directory: `public/`, with its hashed files under `assets/`. */
  readonly publicDir: string;
  /** Start's own handler: pages, server functions, redirects, 404s. */
  readonly render: (request: Request) => Response | Promise<Response>;
  /** The origins beside the portal's own that its forms lead to (`headers.ts`). */
  readonly formTargets?: readonly string[];
  /** The `max-age` of `Strict-Transport-Security` (`settings.ts`); with none, no answer carries the header. */
  readonly hstsMaxAge: number | undefined;
  /** Where a request that failed is logged, with its cause. */
  readonly log: (message: string, error: unknown) => void;
  /** Makes each answer's script nonce. Defaults to {@link newNonce}. */
  readonly newNonce?: () => string;
}

/**
 * Answers one request of the portal: a file of the client build, or Start's
 * answer. `node-entry.ts` serves it with srvx. Every answer, a file, a refusal
 * and a failure among them, carries the security headers of `headers.ts`.
 */
export function createPortalHandler(
  options: PortalHandlerOptions
): (request: Request) => Promise<Response> {
  const { publicDir, render, formTargets = [], hstsMaxAge, log } = options;
  const makeNonce = options.newNonce ?? newNonce;
  // Vite gives everything under /assets a content hash in its name, so a hit can
  // be cached for good. Anything else in public/ keeps revalidating. A miss falls
  // through to Start, which renders the 404 page without any of these headers.
  const hashedAssets = staticMiddleware({
    dir: publicDir,
    maxAge: 31_536_000,
    immutable: true,
  });
  const otherFiles = staticMiddleware({ dir: publicDir });
  // public/'s other top-level entries (none today; Vite copies an app public/ dir
  // here if one is added), read once. Every other path goes straight to Start, so
  // rendering a page costs no filesystem lookups: probing public/ for `/login`
  // (login, login.html, login/index.html) cut SSR throughput under concurrency.
  const otherEntries = new Set(
    readdirSync(publicDir).filter((name) => name !== 'assets')
  );

  return async (request) => {
    const nonce = makeNonce();
    let response: Response;
    try {
      response = await withAnswerNonce(nonce, () => answer(request));
    } catch (error) {
      log('a request failed', error);
      response = new Response('The portal could not answer this request.', {
        status: 500,
        headers: {
          'content-type': 'text/plain; charset=utf-8',
          'cache-control': 'no-store',
        },
      });
    }
    return withSecurityHeaders(response, nonce, formTargets, hstsMaxAge);
  };

  async function answer(request: Request): Promise<Response> {
    // A body declared larger than the limit is refused before any handler
    // runs. `Connection: close` ends the connection after the response, so
    // the server does not go on reading the body it refused.
    if (
      Number(request.headers.get('content-length')) > MAX_REQUEST_BODY_BYTES
    ) {
      return new Response(null, {
        status: 413,
        headers: { Connection: 'close' },
      });
    }
    const next = async () => render(request);
    const { pathname } = new URL(request.url);
    if (pathname.startsWith('/assets/')) return hashedAssets(request, next);
    if (otherEntries.has(pathname.split('/')[1] ?? ''))
      return otherFiles(request, next);
    return next();
  }
}
