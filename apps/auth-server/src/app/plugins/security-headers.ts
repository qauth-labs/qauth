import helmet from '@fastify/helmet';
import type {
  FastifyInstance,
  FastifyPluginOptions,
  FastifyReply,
  FastifyRequest,
} from 'fastify';
import fp from 'fastify-plugin';

import { env } from '../../config/env';

declare module 'fastify' {
  interface FastifyInstance {
    /**
     * The security headers of an answer no hook runs for (#1854): a refusal of
     * the router, and what is written to the socket for a request that cannot
     * be read (`helpers/request-bounds.ts`). Set by
     * {@link securityHeadersPlugin}, so a server without the plugin has none.
     */
    securityHeadersOutsideHooks?: Readonly<Record<string, string>>;
  }
}

/**
 * Security headers & browser hardening (issue #113).
 *
 * Registers `@fastify/helmet` with a strict, nonce-based Content-Security-Policy
 * plus HSTS, X-Frame-Options, X-Content-Type-Options and Referrer-Policy.
 *
 * ## CSP design
 *
 * The server-rendered pages (issues #150, #112) link one stylesheet, the
 * design system's, and load its fonts, all same-origin files under
 * `/assets/ui/` (#472) that `style-src 'self'` and `font-src 'self'` allow.
 * A page that adds rules of its own ships an inline `<style>` block. Rather
 * than weaken the policy with `'unsafe-inline'`, `@fastify/helmet`'s
 * `enableCSPNonces` generates a fresh per-request nonce exposed on
 * `reply.cspNonce.style`; the page renderers stamp it onto each
 * `<style nonce>` tag. `script-src` stays `'self'` plus its own per-request
 * nonce, so an injected `<script>` (reflected or stored XSS) is refused by the
 * browser: it cannot carry the nonce. Exactly one page emits a script — the
 * wallet sign-in screen (#239), which has to poll for the wallet's
 * `direct_post` response — and it stamps `reply.cspNonce.script` onto that one
 * inline block. `'unsafe-inline'` is never listed.
 *
 * `'unsafe-inline'` is intentionally NOT listed for scripts. It IS effectively
 * neutralised for styles too: when a nonce is present, browsers ignore an
 * accompanying `'unsafe-inline'` style fallback, so only the nonced styles run.
 *
 * ## Which answers carry them (#1854)
 *
 * `@fastify/helmet` sets the headers in an `onRequest` hook, so when a request
 * arrives, not when its answer is sent. Two things follow. A hook of a child
 * scope does not run for what the root answers itself, such as the 404 of an
 * unknown path; and an `onRequest` hook that answers ends the chain, so one
 * that runs earlier answers without them. The plugin therefore belongs on the
 * root of each listener, ahead of every hook that may answer: `main.ts` and
 * `createAdminServer` register it there. A scope below it inherits the hooks,
 * and registering the plugin there again adds nothing, so an answer gets each
 * header once and its page the nonce its policy names.
 *
 * No hook runs at all for a refusal of the router or for a request that cannot
 * be read. Those answers take their headers from
 * `securityHeadersOutsideHooks`.
 *
 * ## Swagger UI exception
 *
 * Swagger UI at `/docs` bundles its own inline scripts and styles and cannot
 * use our nonce, so the strict CSP would break it. The routes under `/docs`
 * are served a relaxed policy instead. The exception is scoped to those routes
 * only: every other route keeps the strict policy, and so does the 404 of a
 * path under `/docs` that no route serves, such as `/docs` itself where the
 * Swagger UI is off.
 *
 * ## Environment-aware posture (ADR-008, kept compatible)
 *
 * Strict-by-default. HSTS can be turned off for local plain-HTTP dev via
 * `SECURITY_HSTS_ENABLED=false` (mirrors the existing `SESSION_COOKIE_SECURE`
 * gate); production MUST keep it on.
 */

/** Where the Swagger UI is served; its routes are excluded from the strict CSP. */
export const SWAGGER_PREFIX = '/docs';

/**
 * The strict policy, by directive. The answer to a request also names its
 * nonces, which `enableCSPNonces` appends to `script-src` and `style-src`.
 */
const STRICT_CSP_DIRECTIVES = {
  'default-src': ["'self'"],
  'base-uri': ["'self'"],
  // Inline <script> is allowed ONLY when carrying the per-request nonce
  // enableCSPNonces appends. One page emits one (the wallet sign-in
  // poller, #239); an injected <script> cannot guess the nonce, so it is
  // still refused outright — defence-in-depth behind html.ts escaping.
  'script-src': ["'self'"],
  // Inline <style> is allowed ONLY when carrying the per-request nonce
  // (appended by enableCSPNonces).
  'style-src': ["'self'"],
  'img-src': ["'self'", 'data:'],
  'font-src': ["'self'", 'data:'],
  'connect-src': ["'self'"],
  'form-action': ["'self'"],
  'object-src': ["'none'"],
  'frame-ancestors': ["'none'"],
};

/** Relaxed CSP for Swagger UI, which needs its own inline scripts/styles. */
const SWAGGER_CSP =
  "default-src 'self'; " +
  "base-uri 'self'; " +
  "script-src 'self' 'unsafe-inline'; " +
  "style-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data: https:; " +
  "font-src 'self' data:; " +
  "connect-src 'self'; " +
  "object-src 'none'; " +
  "frame-ancestors 'self'";

/**
 * Whether a route of the Swagger UI answers the request. It reads the URL the
 * route was registered with, never the request's own path, so no spelling of a
 * path gets another route the relaxed policy. A request no route serves has no
 * such URL.
 */
function isSwaggerRequest(request: FastifyRequest): boolean {
  const { url } = request.routeOptions;
  return (
    url !== undefined &&
    (url === SWAGGER_PREFIX || url.startsWith(`${SWAGGER_PREFIX}/`))
  );
}

/**
 * The headers `@fastify/helmet` sets on an answer, written out for the answers
 * its hooks do not run for. The policy names no nonce: these answers are
 * problem documents, with no page to stamp one on. `security-headers.test.ts`
 * holds the list to what the plugin sets on a route's answer, so a header that
 * changes there and not here fails it.
 */
function headersOutsideHooks(): Readonly<Record<string, string>> {
  return Object.freeze({
    'Content-Security-Policy': Object.entries(STRICT_CSP_DIRECTIVES)
      .map(([directive, sources]) => `${directive} ${sources.join(' ')}`)
      .join(';'),
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Origin-Agent-Cluster': '?1',
    'Referrer-Policy': 'no-referrer',
    ...(env.SECURITY_HSTS_ENABLED
      ? {
          'Strict-Transport-Security': `max-age=${env.SECURITY_HSTS_MAX_AGE}; includeSubDomains; preload`,
        }
      : {}),
    'X-Content-Type-Options': 'nosniff',
    'X-DNS-Prefetch-Control': 'off',
    'X-Download-Options': 'noopen',
    'X-Frame-Options': 'DENY',
    'X-Permitted-Cross-Domain-Policies': 'none',
    'X-XSS-Protection': '0',
  });
}

/**
 * Register security headers. Wrapped with `fastify-plugin` so the `cspNonce`
 * reply decorator and the global helmet hooks apply to the instance it is
 * registered on and every scope below it, not just this plugin's encapsulated
 * context. Where the instance or one above it has them already, it adds
 * nothing.
 */
export const securityHeadersPlugin = fp<FastifyPluginOptions>(
  async (fastify: FastifyInstance) => {
    if (fastify.hasPlugin('@fastify/helmet')) return;
    fastify.decorate('securityHeadersOutsideHooks', headersOutsideHooks());

    await fastify.register(helmet, {
      global: true,
      // Generates a fresh per-request nonce on `reply.cspNonce.{script,style}`
      // and appends `'nonce-<value>'` to the script-src/style-src directives.
      enableCSPNonces: true,
      contentSecurityPolicy: {
        useDefaults: false,
        directives: STRICT_CSP_DIRECTIVES,
      },
      // HSTS: one-year max-age, subdomains, preload (issue #113). Gated so local
      // plain-HTTP dev does not pin the host to HTTPS. Browsers ignore HSTS over
      // plain HTTP, so this is also harmless when accidentally left on in dev.
      strictTransportSecurity: env.SECURITY_HSTS_ENABLED
        ? {
            maxAge: env.SECURITY_HSTS_MAX_AGE,
            includeSubDomains: true,
            preload: true,
          }
        : false,
      // Clickjacking + MIME-sniffing protection.
      frameguard: { action: 'deny' },
      xContentTypeOptions: true,
      referrerPolicy: { policy: 'no-referrer' },
      // We are an API/auth server, not a cross-origin resource provider for
      // browser apps; keep COEP off so it never interferes with redirects, and
      // let CORS (registered separately) govern cross-origin reads.
      crossOriginEmbedderPolicy: false,
    });

    // Swagger UI exception: replace the strict CSP with the relaxed policy on
    // the Swagger UI's routes only. Helmet set the strict one when the request
    // arrived; the header this sets as the answer is sent takes its place.
    fastify.addHook(
      'onSend',
      async (
        request: FastifyRequest,
        reply: FastifyReply,
        payload: unknown
      ) => {
        if (isSwaggerRequest(request)) {
          reply.header('Content-Security-Policy', SWAGGER_CSP);
        }
        return payload;
      }
    );

    fastify.log.info('Security headers plugin registered');
  },
  {
    name: '@qauth-labs/security-headers',
  }
);

export default securityHeadersPlugin;
