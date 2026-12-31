import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { describe, expect, it } from 'vitest';

/**
 * Guards the two conditional security invariants recorded in `main.ts` (#323).
 *
 * Both Dependabot findings below were floored in `pnpm-workspace.yaml` rather than
 * fixed upstream, and both are inert only because of a design choice made in `main.ts`.
 * These assertions are source-level on purpose: `main.ts` calls `start()` at module
 * scope, so it cannot be imported and inspected as a value without booting a listener.
 */
/**
 * Locate `main.ts`. Walk up from the cwd so the lookup works whether the runner was
 * launched from the project directory or the workspace root.
 */
function resolveMainPath(): string {
  let dir = process.cwd();
  for (let depth = 0; depth < 8; depth += 1) {
    for (const candidate of [
      join(dir, 'src', 'main.ts'),
      join(dir, 'apps', 'auth-server', 'src', 'main.ts'),
    ]) {
      if (existsSync(candidate)) return candidate;
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw new Error(
    'Could not locate apps/auth-server/src/main.ts from cwd ' + process.cwd()
  );
}

const mainSource = readFileSync(resolveMainPath(), 'utf8');

/** Strip line and block comments so the assertions read code, not the comments about it. */
const mainCode = mainSource
  .replace(/\/\*[\s\S]*?\*\//g, '')
  .replace(/^\s*\/\/.*$/gm, '');

describe('main.ts security invariants', () => {
  it('installs a global Zod validator compiler so ajv (and thus fast-uri) never validates a request', () => {
    // fast-uri host confusion (CVE-2026-13676, CVE-2026-16221) reaches the tree via ajv.
    // Fastify only loads ajv when a route has no non-ajv validator compiler.
    expect(mainCode).toMatch(
      /server\.setValidatorCompiler\(\s*validatorCompiler\s*\)/
    );
  });

  it('serves HTTP/1.1, keeping the find-my-way HTTP/2 DoS (CVE-2026-47219) unreachable', () => {
    expect(mainCode).not.toMatch(/\bhttp2\b/);
    expect(mainCode).not.toMatch(/\bserverFactory\b/);
  });

  // Behaviour is tested in `app/helpers/request-bounds.test.ts`; these pin that
  // the server is actually built with it.
  it('bounds how long an unfinished request is held (REQUEST_TIMEOUT_MS)', () => {
    // Fastify's default of 0 holds a request whose body never finishes, with
    // everything buffered so far, for ever.
    expect(mainCode).toMatch(
      /\.\.\.requestDeadlineOptions\(\s*env\.REQUEST_TIMEOUT_MS\s*\)/
    );
  });

  it('answers an unknown route on the ROOT instance before its body is read', () => {
    // The default 404 belongs to the root, outside the scope the rate limiter
    // is registered in, and Fastify still parses its body.
    expect(mainCode).toMatch(
      /server\.addHook\(\s*'onRequest'\s*,\s*answerUnknownRouteBeforeBody\s*\)/
    );
  });

  // Behaviour is tested in `app/plugins/request-id.test.ts`; this pins that the
  // server is built with it. Fastify's own `requestIdHeader` takes any value
  // the caller sends, before it asks `genReqId`.
  it("bounds the caller's request id and names the header it is echoed in (#1863)", () => {
    expect(mainCode).toMatch(/requestIdHeader:\s*false\b/);
    expect(mainCode).toMatch(
      /genReqId:\s*callerRequestId\(\s*env\.REQUEST_ID_HEADER\s*\)/
    );
    expect(mainCode).toMatch(
      /server\.decorate\(\s*'requestIdEchoHeader'\s*,\s*env\.REQUEST_ID_HEADER\s*\)/
    );
  });

  // Behaviour is tested in `app/root-security-headers.test.ts`; this pins the
  // order here (#1854): the headers are set in an `onRequest` hook, so a hook
  // or a scope added before it answers without them, silently.
  it('registers the security headers on the ROOT instance before anything that answers', () => {
    const headers = mainCode.indexOf(
      'await server.register(securityHeadersPlugin)'
    );
    expect(headers).toBeGreaterThan(-1);
    expect(headers).toBeLessThan(mainCode.indexOf('server.addHook('));
    for (const registration of mainCode.matchAll(
      /server\.register\(\s*(\w+)/g
    )) {
      if (registration[1] === 'securityHeadersPlugin') continue;
      expect(registration.index, registration[1]).toBeGreaterThan(headers);
    }
  });

  it('gives the Swagger UI its prefix and its rate limit', () => {
    expect(mainCode).toMatch(
      /server\.register\(\s*swaggerUi,\s*swaggerUiOptions\(\{[^}]*enabled: env\.RATE_LIMIT_ENABLED,/
    );
  });

  // Behaviour is tested in `app/tls-key-exchange.test.ts`; this pins that the
  // boot runs it before any TLS connection opens (#1188).
  it('checks the hybrid TLS key exchange before the internal listener and the database', () => {
    const boot = mainCode.indexOf('bootTlsKeyExchange(');
    expect(boot).toBeGreaterThan(-1);
    expect(boot).toBeLessThan(mainCode.indexOf('internalListenerPlan(env)'));
    expect(boot).toBeLessThan(mainCode.indexOf('awaitDatabaseMigrations('));
  });

  // Behaviour is tested in the signer plugin's `ml-dsa-backend.test.ts`; this
  // pins that the boot registers the backend before the app, whose plugins
  // import the keys: a key imported under one backend fails closed at the
  // other's sign() (#248 F2), so the backend cannot change after that (#1196).
  it('selects the ML-DSA-65 backend before the database and before the app registers', () => {
    const boot = mainCode.indexOf('bootMlDsaBackend(');
    expect(boot).toBeGreaterThan(-1);
    expect(boot).toBeLessThan(mainCode.indexOf('awaitDatabaseMigrations('));
    expect(boot).toBeLessThan(mainCode.indexOf('server.register(app'));
  });

  // A hybrid deployment's signer refuses to start without the native binding
  // unless ML_DSA_BACKEND allows the TypeScript backend (#1197): the step has
  // to be told whether this process signs, and what the operator allowed.
  it("hands the ML-DSA-65 backend step the process's roles and ML_DSA_BACKEND", () => {
    expect(mainCode).toMatch(
      /bootMlDsaBackend\(\{[^}]*holdsSigner: holdsSigner\(env\.SERVICE_ROLES\),[^}]*setting: env\.ML_DSA_BACKEND,[^}]*\}\)/
    );
  });
});

/**
 * A deprecated config name still works, so nothing else tells the operator to
 * rename it before the deprecation window closes, and an experimental setting
 * may change in any release. `config/env.ts` collects the warnings (tested in
 * `env.test.ts`); this pins that `main.ts` logs them at boot.
 */
describe('main.ts boot warnings', () => {
  it("answers the router's refusals and unreadable requests with problem documents (#513)", () => {
    // Without them Fastify sends its own { error, code, message, statusCode }
    // envelope for a path that is not valid percent-encoding, an over-long
    // path parameter, a malformed request or a request timeout.
    expect(mainCode).toMatch(/frameworkErrors:\s*answerFrameworkError/);
    expect(mainCode).toMatch(/clientErrorHandler:\s*answerClientError/);
  });

  it("answers the root instance's own routes and callNotFound with problem documents (#513)", () => {
    // Swagger UI's static files are root routes: a missing one reaches the
    // root not-found handler, and a failure the root error handler. Fastify's
    // defaults answer its `{ message, error, statusCode }` envelope.
    expect(mainCode).toMatch(
      /server\.setNotFoundHandler\(\s*answerRouteNotFound\s*\)/
    );
    expect(mainCode).toMatch(/await server\.register\(\s*errorHandler\s*\)/);
    // Registered before the root's own routes, so they answer through it.
    expect(mainCode.indexOf('server.register(errorHandler)')).toBeLessThan(
      mainCode.indexOf('server.register(swagger')
    );
  });

  it('logs every env deprecation warning through the server logger', () => {
    expect(mainCode).toMatch(
      /for \(const \w+ of envDeprecationWarnings\)\s*\{\s*server\.log\.warn\(/
    );
  });

  it('logs every experimental key or value the deployment sets (ADR-018 §5)', () => {
    expect(mainCode).toMatch(
      /for \(const \w+ of envExperimentalWarnings\)\s*\{\s*server\.log\.warn\(/
    );
  });
});
