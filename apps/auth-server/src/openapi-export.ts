/**
 * Exports the auth-server's OpenAPI 3.1 spec, under one of two flag surfaces:
 *
 *   - `--surface default` writes `stable-surface/openapi.json`: the app as a
 *     default deployment serves it, every feature switch at its default. This
 *     is the stable surface of ADR-018 §5. CI regenerates it, fails on drift,
 *     and compares it with the latest release tag (`scripts/stable-surface/`,
 *     #451).
 *   - `--surface maximal` writes `apps/docs-site/public/openapi.json`: every
 *     switch that registers a route turned on. The docs site's API reference is
 *     built from it, the endpoint-coverage guard checks against it (#347), and
 *     the stable-surface check requires every operation it adds over the
 *     default export to be tagged `x-qauth-stability: experimental`.
 *
 * Each surface also writes one document per API family (#525,
 * `openapi-export-files.ts`): `openapi-admin.json`, `openapi-account.json` and
 * `openapi-developer.json`, under `docs/api-baseline/` for the default surface
 * and beside the whole document in `apps/docs-site/public/` for the maximal
 * one. The account and developer documents are cut from the public
 * listener's document, the admin one from the admin listener's, which the
 * maximal surface boots too (ADMIN_API_ENABLED, off by default, so the default
 * admin document lists no operation). The listeners serve the same documents
 * at `<prefix>/openapi.json`.
 *
 * Run both via `pnpm exec nx run auth-server:openapi-export` (see project.json),
 * or the default surface alone via `pnpm exec nx run auth-server:api-baseline`.
 *
 * ## Why this exists instead of hitting the live server
 *
 * The real `main.ts` only writes the spec as a side effect of listening on a
 * port, which means "export the spec" would otherwise require a live
 * Postgres + Redis + a listening process. This script boots the SAME Fastify
 * app (`./app/app`) far enough to generate the spec and nothing further:
 *
 *   - No `server.listen()` — the process never accepts a connection.
 *   - No live Postgres/Redis required. `fastify-plugin-db` and
 *     `fastify-plugin-cache` each run a connection probe in an `onReady` hook
 *     that only WARNS on failure (`libs/fastify/plugins/db/src/lib/fastify-plugin-db.ts`,
 *     `libs/fastify/plugins/cache/src/lib/fastify-plugin-cache.ts`) — neither
 *     throws, so `await server.ready()` resolves even against the
 *     unreachable, ephemeral URLs set below. This script does not start a
 *     Docker container. The default realm's boot step, which does need the
 *     database, is turned off (`defaultRealmBoot: false`); it registers no
 *     route, so the spec is the same.
 *
 * ## Two flag surfaces (why, not just what)
 *
 * A default-flag boot omits `POST /oid4vp/response` entirely — that route is
 * registered only when `WALLET_FEDERATION_ENABLED` is on
 * (`apps/auth-server/src/app/routes/oid4vp/response.ts`), and it additionally
 * requires `OID4VP_VERIFIER_PROFILE` to be set or the app refuses to boot
 * (fail-closed, #299). Exporting only under the defaults would leave Task 3's
 * endpoint-coverage guard checking a spec that never had that route to miss;
 * exporting only under the maximal surface would publish switch-gated routes
 * as if a default deployment served them. Hence one process per surface: the
 * env is parsed once, at import (see "Ordering" below), so one process cannot
 * boot the app twice under different flags.
 *
 * Each surface sets every switch that decides whether a route registers
 * (`WALLET_FEDERATION_ENABLED`, `METRICS_ENABLED`, `SSF_TRANSMITTER_ENABLED`,
 * `INTERACTION_UI_ENABLED`, `SERVICE_ROLES`, and the passkey app lists
 * `WEBAUTHN_APPLE_APP_IDS` and `WEBAUTHN_ANDROID_APPS`) explicitly, so a value in
 * the caller's shell cannot change which operations an export contains.
 * The maximal surface also turns on every built experimental item of the
 * registry (`@qauth-labs/shared-stability`), and the default surface none, or
 * the export refuses to write (ADR-018 §5, #477): an experimental item's
 * routes would otherwise be missing from both documents, and the
 * stable-surface check could not require their tag.
 * `oid4vp-1.0-base` is used because it is the profile that actually starts on
 * this deployment's crypto (EdDSA-only) — `haip-1.0` requires ES256 signing
 * and an unprovisioned certificate chain and refuses to boot; see
 * `deriveCryptoCapabilities` (`apps/auth-server/src/app/crypto-capabilities.ts`)
 * and `assertProfileWithinCryptoCapabilities`
 * (`libs/fastify/plugins/federation/src/lib/configured-providers.ts`).
 *
 * ## Ordering: env before import
 *
 * `apps/auth-server/src/config/env.ts` calls `parseEnv` (a
 * `schema.parse(process.env)`) at MODULE LOAD, not lazily. A static
 * `import './app/app'` at the top of this file would therefore evaluate the
 * env schema against an still-empty `process.env` before `main()` ever runs.
 * Every import that reaches `./config/env` is deferred behind a dynamic
 * `import()` inside `main()`, after `process.env` has been populated — the
 * "or spawn with the env set" alternative the brief allows, done by ordering
 * within one process instead.
 *
 * ## Key material
 *
 * All three private keys are generated fresh, in memory, for this run only —
 * NEVER written to disk and NEVER committed. `JWT_PRIVATE_KEY` /
 * `JWT_RS256_PRIVATE_KEY` must be PKCS#8 PEM (`jose`'s `importPKCS8` rejects
 * the PKCS#1 shape `openssl genrsa` produces by default), which is exactly
 * what `generateKeyPairSync(..., { format: 'pkcs8' })` emits. The ML-DSA seed
 * is a raw 32-byte value, base64url-encoded per `cryptoEnvSchema`'s format
 * check (`libs/server/config/src/lib/schemas/crypto.ts`).
 */
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { resolve } from 'node:path';

import type { ZodTypeProvider } from 'fastify-type-provider-zod';

// Types only, erased at run time: the modules themselves load after the
// environment is set (see "Ordering" above).
import type { OpenApiDocument } from './app/api-conventions/family-documents';
import { experimentalSurfaceProblem, type FlagSurface } from './openapi-export-surface';

const FLAG_SURFACES: readonly FlagSurface[] = ['default', 'maximal'];

/**
 * The repository root, resolved from this file's own location rather than
 * `process.cwd()` so the script behaves the same whether it is run via the Nx
 * target (`cwd: apps/auth-server`) or directly with `tsx` from any directory.
 * The files each surface writes under it are `EXPORT_LOCATIONS`
 * (`openapi-export-files.ts`); `stable-surface/surfaces.json` registers them.
 */
const REPO_ROOT = resolve(__dirname, '..', '..', '..');

/**
 * Where the maximal surface's admin listener says it is served. Only the
 * configuration's parsing reads it: the export listens on no port.
 */
const EXPORT_ADMIN_API_BASE_URL = 'http://127.0.0.1:3002';

/** Read `--surface default|maximal` (or `--surface=…`) from the command line. */
function parseFlagSurface(argv: readonly string[]): FlagSurface {
  const index = argv.findIndex((arg) => arg === '--surface' || arg.startsWith('--surface='));
  const value =
    index === -1
      ? undefined
      : argv[index].includes('=')
        ? argv[index].slice('--surface='.length)
        : argv[index + 1];
  if (!FLAG_SURFACES.includes(value as FlagSurface)) {
    throw new Error(
      `openapi-export: pass --surface ${FLAG_SURFACES.join('|')} (got ${value ?? 'nothing'})`
    );
  }
  return value as FlagSurface;
}

/**
 * Minimum number of OpenAPI paths the export must produce before it is
 * trusted enough to write (#347). A silently-empty or near-empty spec would
 * make Task 3's endpoint-coverage guard vacuous (nothing to compare against)
 * and the docs site's API reference blank.
 *
 * Applies to both surfaces. Chosen against the ACTUAL count observed at
 * scaffold time (28 paths under the full maximal-flag-surface environment,
 * #347 Task 1; the default surface has had 29 since #451) with headroom
 * UNDER it, not pinned to it: the threshold exists to catch "most routes
 * silently failed to register" (a dropped env flag, a plugin registration
 * that threw and was swallowed) — a catastrophic drop to a handful of paths
 * (`/health`, `/ready`, the `.well-known` routes) — not to fail the build
 * on every future single-route addition or rename.
 */
const MIN_EXPECTED_PATHS = 20;

/**
 * Generate a fresh Ed25519 private key, PKCS#8 PEM. No `JWT_PUBLIC_KEY` is set:
 * the key boot step, which would derive it (#359), is off in this export
 * (`defaultRealmBoot: false`), so the key variables only have to pass the
 * configuration's parsing, and nothing reads a public key.
 */
function generateEd25519PrivateKeyPem(): string {
  const { privateKey } = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return privateKey;
}

/** Generate a fresh RS256-capable RSA private key (>=2048-bit), PKCS#8 PEM. */
function generateRsaPrivateKeyPem(): string {
  const { privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return privateKey;
}

/** Generate a fresh FIPS 204 ML-DSA-65 seed: 32 random bytes, base64url (unpadded). */
function generateMlDsaSeedBase64Url(): string {
  return randomBytes(32).toString('base64url');
}

/**
 * Populate `process.env` with the given flag surface + ephemeral key material
 * this export needs, BEFORE anything that reads `config/env.ts` is imported
 * (see the module doc comment).
 */
function setEphemeralEnv(surface: FlagSurface): void {
  Object.assign(process.env, {
    NODE_ENV: 'development',

    // Bogus, unroutable endpoints. `DB_POOL_CONNECTION_TIMEOUT` /
    // `REDIS_CONNECTION_TIMEOUT` are lowered so the onReady connection probes
    // (which only warn — see the module doc comment) fail fast on
    // ECONNREFUSED instead of waiting out the default multi-second timeouts.
    DATABASE_URL: 'postgresql://user:pass@127.0.0.1:1/db',
    DB_POOL_CONNECTION_TIMEOUT: '200',
    DB_POOL_MIN: '1',
    REDIS_URL: 'redis://127.0.0.1:1',
    REDIS_CONNECTION_TIMEOUT: '200',

    JWT_ISSUER: 'https://auth.qauth.dev',
    JWT_PRIVATE_KEY: generateEd25519PrivateKeyPem(),
    JWT_RS256_PRIVATE_KEY: generateRsaPrivateKeyPem(),
    JWT_MLDSA_PRIVATE_KEY: generateMlDsaSeedBase64Url(),

    EMAIL_PROVIDER: 'mock',
    EMAIL_FROM_ADDRESS: 'noreply@qauth.dev',
    EMAIL_BASE_URL: 'https://auth.qauth.dev',

    RATE_LIMIT_ENABLED: 'false',

    // On by default, and pinned so the export boots as a default deployment
    // does. The metrics themselves are in neither export: they are served on
    // the internal listener only, as `GET /internal/metrics` (#500).
    METRICS_ENABLED: 'true',

    // Every role (#495), the default; pinned so that a caller's
    // `SERVICE_ROLES=api` cannot drop the browser routes from either export.
    SERVICE_ROLES: 'all',

    // No AuthMethod plugin (#600) in either export: a plugin's routes are the
    // sign-in pages' callbacks of one deployment, not part of QAuth's API, and
    // a caller's `AUTH_METHOD_PLUGINS` cannot add any.
    AUTH_METHOD_PLUGINS: '',

    // Where the admin listener says it is served, when the surface runs it.
    ADMIN_API_BASE_URL: EXPORT_ADMIN_API_BASE_URL,
  });

  // The committed documents are no release's: a caller's `QAUTH_VERSION`
  // cannot put a version into them (`openapiVersion()`, 0.0.0-dev).
  delete process.env['QAUTH_VERSION'];

  if (surface === 'default') {
    Object.assign(process.env, {
      WALLET_FEDERATION_ENABLED: 'false',
      // No app identifiers, so neither association file is registered (#467).
      WEBAUTHN_APPLE_APP_IDS: '',
      WEBAUTHN_ANDROID_APPS: '',
      // No SSF transmitter, so none of its routes is registered (#410).
      SSF_TRANSMITTER_ENABLED: 'false',
      // The plugin API stays off (#600): the default surface turns on no
      // experimental item.
      PLUGIN_API_ENABLED: 'false',
      // No hosted pages, so no account page is registered (#844).
      INTERACTION_UI_ENABLED: 'false',
      // No admin listener (#511), off by default: the admin document lists no
      // operation (#525). DPoP at its default too.
      ADMIN_API_ENABLED: 'false',
      DPOP_ENABLED: 'false',
      // No authorization challenge endpoint (#646), off by default.
      FIRST_PARTY_LOGIN_ENABLED: 'false',
    });
    return;
  }

  Object.assign(process.env, {
    // Wallet federation (ADR-004): all three are required together, or the app
    // refuses to boot (#299 and #379, both fail-closed). `POST /oid4vp/response`
    // is registered only when the flag is on — this is the whole reason the
    // export needs a non-default environment (see module doc comment).
    //
    // `OID4VP_SUBJECT_BINDING_CLAIMS` became load-bearing with #379's
    // subject-resolution boot gate: `oid4vp-1.0-base` defaults to
    // `asserted-lookup`, and `assertSubjectResolutionProvisioned` refuses to
    // start when that strategy has no binding claims, because an unchecked
    // asserted-lookup would let any valid credential authenticate any account
    // (ADR-009 §1). That gate landed without this script being updated, so the
    // export — and therefore any regeneration of `openapi.json` — has been
    // failing at boot ever since. The value is the EUDI PID mandatory attribute
    // set from `.env.example`; it affects no path in the emitted document, it
    // only has to be a configuration the app will start on.
    WALLET_FEDERATION_ENABLED: 'true',
    OID4VP_VERIFIER_PROFILE: 'oid4vp-1.0-base',
    OID4VP_SUBJECT_RESOLUTION: 'asserted-lookup',
    OID4VP_SUBJECT_BINDING_CLAIMS: 'family_name,given_name,birth_date',
    // The passkey association files (#467) are registered only when the
    // operator lists apps, and only while the RP ID is the realm host, which
    // it is with WEBAUTHN_RP_ID unset. Example identifiers in the documented
    // formats; they affect no path beyond the two routes.
    WEBAUTHN_RP_ID: '',
    WEBAUTHN_APPLE_APP_IDS: 'ABCDE12345.com.example.app',
    WEBAUTHN_ANDROID_APPS: JSON.stringify({
      'com.example.app': [
        'FA:C6:17:45:DC:09:03:78:6F:B9:ED:E6:2A:96:2B:39:9F:73:48:F0:BB:6F:89:9B:83:32:66:75:91:03:3B:9C',
      ],
    }),
    // The Shared Signals Framework transmitter (#410): its metadata and its
    // stream management routes are registered only when it is on.
    SSF_TRANSMITTER_ENABLED: 'true',
    // The plugin API (#600), a built experimental item: on, as every one is
    // here. With no plugin listed it registers no route.
    PLUGIN_API_ENABLED: 'true',
    // The hosted pages, with which the account pages register (#844).
    INTERACTION_UI_ENABLED: 'true',
    CEREMONY_APP_DEPLOYED: 'true',
    // The admin listener (#511), whose routes the admin document lists
    // (#525). It takes only DPoP-bound tokens, so it needs DPoP on (#520).
    ADMIN_API_ENABLED: 'true',
    DPOP_ENABLED: 'true',
    // The authorization challenge endpoint (#646), a built experimental item:
    // on, as every one is here. The boot refuses its switch unless NODE_ENV is
    // test until the endpoint drives the sign-in engine (ADR-017 Phasing,
    // #666), so this surface boots as the test suites do. NODE_ENV changes no
    // route or schema of either document.
    FIRST_PARTY_LOGIN_ENABLED: 'true',
    NODE_ENV: 'test',
  });
}

async function main(): Promise<void> {
  const surface = parseFlagSurface(process.argv.slice(2));
  setEphemeralEnv(surface);

  // Dynamic imports, not static ones: every one of these transitively
  // reaches `../config/env`, which validates `process.env` at import time.
  // Deferring them until after `setEphemeralEnv()` has run is what makes the
  // ordering in the module doc comment true. `./app/openapi-options` does not
  // reach the environment schema, but it reads QAUTH_VERSION when it loads,
  // which `setEphemeralEnv()` clears, so it and `./openapi-export-files`,
  // which imports it, wait too.
  const [
    { default: Fastify },
    { default: swagger },
    typeProviderZod,
    { app },
    { createAdminServer },
    { openapiOptions },
    { EXPERIMENTAL_SWITCHES, listEnabledExperimental },
    { exportFiles, writeExportFiles },
  ] = await Promise.all([
    import('fastify'),
    import('@fastify/swagger'),
    import('fastify-type-provider-zod'),
    import('./app/app'),
    import('./app/admin/listener'),
    import('./app/openapi-options'),
    import('./config/experimental-features'),
    import('./openapi-export-files'),
  ]);
  const { serializerCompiler, validatorCompiler } = typeProviderZod;

  // `EXPERIMENTAL_SWITCHES` has one reader per built server item, so its keys
  // are the items the server can turn on.
  const experimentalProblem = experimentalSurfaceProblem(
    surface,
    listEnabledExperimental().map((item) => item.id),
    Object.keys(EXPERIMENTAL_SWITCHES)
  );
  if (experimentalProblem !== null) {
    throw new Error(`openapi-export: ${experimentalProblem}`);
  }

  // No logger, no request-id/router options — this process never accepts a
  // request, so `main.ts`'s production Fastify constructor options do not
  // apply here. Only the swagger registration below is shared with
  // `main.ts` (via `openapiOptions`), and deliberately so — see
  // `./app/openapi-options.ts`.
  const server = Fastify({ logger: false }).withTypeProvider<ZodTypeProvider>();
  server.setValidatorCompiler(validatorCompiler);
  server.setSerializerCompiler(serializerCompiler);
  // The admin listener (#511), on the surface that turns it on, built as
  // `main.ts` builds it. The app installs the admin API on it and closes it
  // with itself (a `preClose` hook), so the `finally` below closes both.
  const adminServer = surface === 'maximal' ? createAdminServer() : undefined;

  // Everything from here on MUST close `server` on every exit path, success
  // or failure. The cache plugin connects with `lazyConnect: true` and
  // ioredis's default retry strategy; if registration or `ready()` throws
  // after that connection attempt has started and nothing calls
  // `server.close()` (which runs the cache plugin's `onClose` hook →
  // `redis.quit()`), the live reconnect timers keep the event loop open and
  // the process hangs instead of exiting with the logged failure. This
  // script is meant to run unattended (Task 3's guard, CI), so a hang is the
  // worst available outcome — worse than the failure itself.
  try {
    // Same shared `openapiOptions` `main.ts` registers — see
    // `./app/openapi-options.ts` for why this is a single source of truth
    // rather than each file's own copy (#347 fix round 3).
    await server.register(swagger, openapiOptions);

    // No database behind this boot, so no default realm step (#484).
    await server.register(app, {
      defaultRealmBoot: false,
      ...(adminServer === undefined ? {} : { adminListener: { server: adminServer } }),
    });
    await server.ready();

    const spec = server.swagger() as OpenApiDocument;
    const pathCount = Object.keys(spec.paths ?? {}).length;
    let adminSpec: OpenApiDocument | null = null;
    if (adminServer !== undefined) {
      await adminServer.ready();
      adminSpec = adminServer.swagger() as OpenApiDocument;
      if (Object.keys(adminSpec.paths ?? {}).length === 0) {
        throw new Error(
          'openapi-export: the admin listener registered no operation; refusing to write an empty admin document for the maximal surface'
        );
      }
    }

    if (pathCount < MIN_EXPECTED_PATHS) {
      // Thrown, not just logged-and-returned, so this failure goes through
      // the SAME `finally` below as every other failure — one close path,
      // not two.
      throw new Error(
        `openapi-export: refusing to write a near-empty spec — got ${pathCount} path(s), ` +
          `expected at least ${MIN_EXPECTED_PATHS} for the ${surface} surface. This usually means ` +
          'one of the env flags did not take effect (WALLET_FEDERATION_ENABLED / ' +
          'OID4VP_VERIFIER_PROFILE) or a route registration failed silently. Re-run with ' +
          'FASTIFY_DEBUG or inspect the app registration.'
      );
    }

    // Each file is written only when its bytes changed: a second run of the
    // same export writes nothing (#525).
    const files = exportFiles(surface, { combined: spec, admin: adminSpec });
    const written = writeExportFiles(REPO_ROOT, files);
    console.log(
      `openapi-export: ${pathCount} path(s) for the ${surface} surface; ` +
        (written.length === 0
          ? `${files.size} file(s) already current`
          : `wrote ${written.join(', ')}`)
    );
  } finally {
    // A `finally` block that itself throws REPLACES whatever error was
    // already propagating — the original cause (a registration bug, a
    // fail-closed profile assertion) is the useful one, and a close-time
    // rejection must never win over it. Caught and logged here, deliberately
    // not rethrown, so the original error (if any) keeps propagating to the
    // `main().catch()` below unchanged.
    try {
      await server.close();
    } catch (closeError) {
      console.error(
        'openapi-export: also failed to close the Fastify instance during cleanup ' +
          '(the error above/below, if any, is the original failure and takes precedence)',
        closeError
      );
    }
  }
}

main().catch((error) => {
  console.error('openapi-export: failed', error);
  process.exitCode = 1;
});
