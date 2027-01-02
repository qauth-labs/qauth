import { createHash, randomBytes } from 'node:crypto';

import type { DeliveryRoute } from '@qauth-labs/fastify-plugin-event-delivery';
import {
  buildPasswordCredentialData,
  EMAIL_ATTR_KEY,
  PASSWORD_PROVIDER_TYPE,
  SELF_REPORTED_SOURCE,
} from '@qauth-labs/fastify-plugin-federation';
import { bootRealmKeysWithKekEnv } from '@qauth-labs/fastify-plugin-signer';
import {
  prepublishRealmTokenKeys,
  rotateRealmTokenKeys,
} from '@qauth-labs/fastify-plugin-signer/src/testing/database-key-rotation';
import type {
  TokenKeyPrepublication,
  TokenKeyPrepublicationOptions,
  TokenKeyRotation,
  TokenKeyRotationOptions,
} from '@qauth-labs/fastify-plugin-signer/src/testing/key-rotation';
import { ServiceRoleBootError } from '@qauth-labs/server-config';
import {
  CEREMONY_PAGE_PREFIX,
  FLOW_COOKIE_NAME,
  INTERACTION_API_PREFIX,
  stepUrn,
  WALLET_LINK_START_PATH,
  WALLET_QR_CODE_LABEL,
  walletStatusPath,
} from '@qauth-labs/shared-interaction-contract';
import {
  type StartedPostgres,
  type StartedRedis,
  startPostgresContainer,
  startRedisContainer,
  truncateDomainTablesStatement,
} from '@qauth-labs/shared-testing';
import {
  normalizeEmail,
  normalizePassword,
  PASSWORD_NORMALIZATION_NFC,
} from '@qauth-labs/shared-validation';
import Fastify, {
  type FastifyInstance,
  type InjectOptions,
  type LightMyRequestResponse,
  type RouteOptions,
} from 'fastify';
import fp from 'fastify-plugin';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';

import type { AdminApiOptions } from '../app/admin/listener';
import type { AppOptions } from '../app/app';
import {
  DEFAULT_BODY_LIMIT_BYTES,
  REDIS_KEYS,
  WALLET_LOGIN_FLOW_TTL_MS,
} from '../app/constants';
import type { EventLogQueueLimits } from '../app/helpers/event-log-queue';
import { encodeQrCode, renderQrCodeSvg } from '../app/helpers/qr-code';
import {
  answerFrameworkError,
  answerRouteNotFound,
  answerUnknownRouteBeforeBody,
} from '../app/helpers/request-bounds';
import type { SandboxRealmTransaction } from '../app/helpers/sandbox-realm';
import type { InternalRouteModule } from '../app/internal/route-manifest';
import { signTestAccessToken } from './access-tokens';
import { parseOid4vpResponseAck } from './mock-wallet';

/**
 * TEST SUPPORT — booting the REAL auth-server against throwaway Postgres and Redis
 * (issue #240).
 *
 * The E2E suites in this app need the whole server, not a slice of it: the
 * wallet flow crosses an unauthenticated `direct_post` endpoint, a Redis-backed
 * flow record, a Postgres-backed account store, the OAuth authorization
 * endpoint and the token endpoint, and the properties worth asserting (a new
 * user is created, `acr` reaches the ID token, a password login does not grow
 * one) are only observable across all of them.
 *
 * ## Why the app is imported dynamically
 *
 * `src/config/env.ts` parses `process.env` at MODULE LOAD. A suite that wants a
 * deployment with — say — no `VerifierProfile` therefore has to set the
 * environment first and import the app after, with the module registry reset in
 * between. {@link bootAuthServer} does exactly that, which is also what makes
 * the fail-closed test (#296 Q1) expressible at all: it is a different
 * deployment, not a different request.
 *
 * ## Servers are shared, databases are not
 *
 * Files run side by side (`vitest.integration.config.mts`) on servers the
 * integration global setup starts once
 * (`libs/shared/testing/src/integration-global-setup.ts`): a Postgres server
 * per worker slot and one Redis server. Each file gets a database of its own
 * on its slot's Postgres server, copied from the migrated template, and a
 * pair of logical databases on the Redis server, so no file sees another's
 * rows or keys. Between tests the domain tables are truncated and the file's
 * Redis database is flushed (`FLUSHDB`, never `FLUSHALL`, which would empty
 * every file's), so a leaked row or a stale flow record cannot make the next
 * test pass.
 */

/** A running QAuth server plus everything needed to reset and stop it. */
export interface BootedAuthServer {
  /**
   * The Fastify instance, ready for `.inject(options)`. A request that names
   * no host is sent to the realm host, the host of `JWT_ISSUER` (#486); a test
   * that sets `headers.host` sends that one instead. The chain form,
   * `.inject().get(…)`, is not covered and goes to `localhost`.
   */
  readonly app: FastifyInstance;
  /**
   * The admin listener (#511), ready for `.inject(options)`, when the suite
   * asked for it with `adminListener`. It sends no host: the listener never
   * routes by host.
   */
  readonly admin?: FastifyInstance;
  /**
   * The internal listener (#496), listening on an ephemeral port of
   * INTERNAL_HOST, when the suite asked for it with `internalListener`. Its
   * URL is {@link internalUrl}: `https` with the internal TLS files, `http`
   * without.
   */
  readonly internal?: FastifyInstance;
  readonly internalUrl?: string;
  /** Close the server (and its pools), the admin and internal listeners with it. Databases survive. */
  close(): Promise<void>;
}

/** The databases shared by every deployment a suite boots. */
export interface E2eInfrastructure {
  readonly postgres: StartedPostgres;
  readonly redis: StartedRedis;
  /** Drop the suite's Postgres database and empty its Redis databases. */
  teardown(): Promise<void>;
}

/**
 * A Postgres database with QAuth's generated migrations applied, and a Redis
 * keyspace, both the suite's own on the servers the run shares.
 *
 * Call from `beforeAll` behind `requireDockerOrSkip()`.
 */
export async function startE2eInfrastructure(): Promise<E2eInfrastructure> {
  const [postgres, redis] = await Promise.all([
    startPostgresContainer({ schema: 'migrated' }),
    startRedisContainer(),
  ]);

  return {
    postgres,
    redis,

    async teardown(): Promise<void> {
      await redis.stop();
      await postgres.stop();
    },
  };
}

/** Per booted server: run its default realm boot step and key boot step again. */
const defaultRealmReboots = new WeakMap<
  FastifyInstance,
  () => Promise<unknown>
>();

/** Per booted server: run the key boot step for a realm, by name, with no key variables. */
const realmKeyBoots = new WeakMap<
  FastifyInstance,
  (
    realmName: string,
    tokenSigningKeyPem: string | undefined
  ) => Promise<unknown>
>();

/** Options of {@link provisionRealmKeys}. */
export interface ProvisionRealmKeysOptions {
  /**
   * An Ed25519 private key (PKCS#8 PEM) the realm signs its tokens with, as
   * `JWT_PRIVATE_KEY` gives the default realm its key: for a test that signs
   * a token with the realm's own key, such as one that changes a single
   * claim (#554). Without it, the realm's token key is generated.
   */
  readonly tokenSigningKeyPem?: string;
}

/**
 * Give a realm the server created after its boot (`realms.createWithPrimaryHost`)
 * its standard keys, as the key boot step gives the default realm, RS256
 * included (#485): the server signs a realm's tokens only with that realm's
 * keys (#491), and creating a realm row creates none.
 */
export async function provisionRealmKeys(
  app: FastifyInstance,
  realmName: string,
  options: ProvisionRealmKeysOptions = {}
): Promise<void> {
  const boot = realmKeyBoots.get(app);
  if (boot === undefined) {
    throw new Error(
      'provisionRealmKeys: the server was not booted by bootAuthServer'
    );
  }
  await boot(realmName, options.tokenSigningKeyPem);
}

/** The key variables of a realm given keys after boot: none, or its token key. */
function provisionedKeySettings(tokenSigningKeyPem: string | undefined) {
  return tokenSigningKeyPem === undefined
    ? {}
    : {
        ed25519: {
          privateKey: {
            value: tokenSigningKeyPem,
            variables: ['JWT_PRIVATE_KEY'],
          },
        },
      };
}

/** Per booted server: give a realm its standard keys inside a caller's transaction. */
const realmKeyProvisions = new WeakMap<
  FastifyInstance,
  (realmName: string, tx: SandboxRealmTransaction) => Promise<unknown>
>();

/**
 * The `provisionKeys` of `createSandboxRealm` for a server {@link bootAuthServer}
 * booted (#554): the key boot step for the new realm with no key variables,
 * run over the caller's transaction with the server's KEK, so the realm and
 * its keys commit together.
 */
export function realmKeyProvisioner(
  app: FastifyInstance
): (
  realm: { readonly name: string },
  tx: SandboxRealmTransaction
) => Promise<unknown> {
  const provision = realmKeyProvisions.get(app);
  if (provision === undefined) {
    throw new Error(
      'realmKeyProvisioner: the server was not booted by bootAuthServer'
    );
  }
  return (realm, tx) => provision(realm.name, tx);
}

/** Per booted server: rotate a realm's token keys, by name, with the server's KEK and database. */
const tokenKeyRotations = new WeakMap<
  FastifyInstance,
  (
    realmName: string,
    options: TokenKeyRotationOptions
  ) => Promise<TokenKeyRotation>
>();

/**
 * Rotate a realm's `token_signing` keys in the database of a server
 * {@link bootAuthServer} booted (#492): the key of the algorithm that
 * {@link prepublishRealmKeys} published, or else a new one (with its
 * ML-DSA-65 partner under hybrid signing), becomes active, and the active one
 * moves to `retired`, published until its retention ends, 14 days unless
 * `retiredRetentionMs` says otherwise. A new key is activated at once, without
 * the wait between publishing a key and activating it.
 *
 * The server's signer reads key lists at most once a minute, so it keeps
 * signing and verifying with what it read before. Boot another server on the
 * same databases to see the rotation, as a node that starts after it does.
 */
export async function rotateRealmKeys(
  app: FastifyInstance,
  realmName: string,
  options: TokenKeyRotationOptions = {}
): Promise<TokenKeyRotation> {
  const rotate = tokenKeyRotations.get(app);
  if (rotate === undefined) {
    throw new Error(
      'rotateRealmKeys: the server was not booted by bootAuthServer'
    );
  }
  return rotate(realmName, options);
}

/** Per booted server: publish a realm's `next` token key, by name, with the server's KEK and database. */
const tokenKeyPrepublications = new WeakMap<
  FastifyInstance,
  (
    realmName: string,
    options: TokenKeyPrepublicationOptions
  ) => Promise<TokenKeyPrepublication>
>();

/**
 * Publish a new `next` `token_signing` key of a realm in the database of a
 * server {@link bootAuthServer} booted (#494): the first half of a rotation.
 * The key is in the realm's JWKS from then on and signs nothing until
 * {@link rotateRealmKeys} activates it, which it does instead of creating a
 * key of its own.
 *
 * As for a rotation, the server's signer reads key lists at most once a
 * minute: boot another server on the same databases to see the key.
 */
export async function prepublishRealmKeys(
  app: FastifyInstance,
  realmName: string,
  options: TokenKeyPrepublicationOptions = {}
): Promise<TokenKeyPrepublication> {
  const prepublish = tokenKeyPrepublications.get(app);
  if (prepublish === undefined) {
    throw new Error(
      'prepublishRealmKeys: the server was not booted by bootAuthServer'
    );
  }
  return prepublish(realmName, options);
}

/**
 * Truncate every domain table and flush the suite's Redis database, through
 * the SERVER's own connections, then put the default realm and its keys back
 * as the boot steps made them.
 *
 * Deliberately not a second pool: the app already holds the only clients this
 * needs, and opening another would mean a test could reset a database the
 * server is not looking at.
 */
export async function resetE2eState(app: FastifyInstance): Promise<void> {
  // A task of the test before that still writes after its answer may meet the
  // TRUNCATE in a deadlock, which Postgres ends by refusing one of the two.
  for (let attempt = 1; ; attempt++) {
    try {
      await app.dbPool.query(truncateDomainTablesStatement());
      break;
    } catch (error) {
      if ((error as { code?: string }).code !== '40P01' || attempt === 5)
        throw error;
    }
  }
  // FLUSHDB, not FLUSHALL: the Redis server is shared with the files that run
  // at the same time, each in logical databases of its own.
  await app.redis.flushdb();
  // The truncation took the default realm and its hosts with it, and every
  // request is routed by host (#486): put back what the boot step made, and
  // forget the hosts the resolver cached.
  await defaultRealmReboots.get(app)?.();
  app.realmHostCache.clear();
}

/**
 * Give a realm a user profile schema with no field, by default the default
 * realm. A new realm's schema asks a person for their display name (#1094),
 * a page of its own once their account is made: a suite about another part of
 * a sign-up starts without it, as a realm from before that default is.
 * `display-name.integration.test.ts` is about the page and the default.
 */
export async function withoutProfileFields(
  app: FastifyInstance,
  realmName: string = E2E_REALM_NAME
): Promise<void> {
  const realm = await app.repositories.realms.findByName(realmName);
  const current =
    realm === undefined ? undefined : await app.policyStore.get(realm.id);
  if (realm === undefined || current === undefined) {
    throw new Error(`withoutProfileFields: no realm ${realmName}`);
  }
  await app.policyStore.update(
    realm.id,
    { userProfile: { fields: [] } },
    { expectedVersion: current.version }
  );
  app.realmHostCache.clear();
}

/** An Ed25519 key pair, PEM-encoded, for `JWT_PRIVATE_KEY` / `JWT_PUBLIC_KEY`. */
export interface PemKeyPair {
  readonly privateKey: string;
  readonly publicKey: string;
}

/** Mint the Ed25519 signing key the server issues tokens with. */
export async function generateJwtPem(): Promise<PemKeyPair> {
  const { generateKeyPairSync } = await import('node:crypto');
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return {
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

/**
 * The name of the default realm every booted deployment creates
 * (`DEFAULT_REALM_NAME` below), for a suite that seeds rows in it. Named here
 * so no test reads the setting: only the boot step does (#487).
 */
export const E2E_REALM_NAME = 'master';

/**
 * The environment every deployment needs regardless of what it is testing.
 *
 * Exported so the HAIP suite can build a deployment with no containers behind it
 * and still fail for the reason it is asserting rather than for a missing
 * variable.
 */
export const REQUIRED_TEST_ENVIRONMENT: Record<string, string> = Object.freeze({
  NODE_ENV: 'test',
  JWT_ISSUER: 'https://auth.example.com',
  SESSION_COOKIE_SECRET: 'e2e-session-cookie-secret-of-at-least-32-characters',
  // The key-encryption key (#462). The key boot step (#485) refuses to import
  // the key variables under the published development KEK.
  KEK: Buffer.alloc(32, 0xe2).toString('base64'),
  EMAIL_PROVIDER: 'mock',
  EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
  EMAIL_BASE_URL: 'https://auth.example.com',
  DEFAULT_REALM_NAME: E2E_REALM_NAME,
  ENABLE_SWAGGER: 'false',
  LOG_LEVEL: 'fatal',
  // Hybrid signing is on by default since 0.2.11 (#1195). With it on, a key
  // variable holding a lone Ed25519 key, as the suites pass, stops the boot,
  // and a spawned src/main.ts that signs ML-DSA refuses to start without the
  // native binding. The suites sign classical tokens with that key, as
  // before; a suite about hybrid signing turns it on, and a suite about the
  // default deployment leaves both out.
  HYBRID_SIGNING_ENABLED: 'false',
});

/** The environment every booted deployment starts from. */
export function baseEnvironment(
  infra: E2eInfrastructure,
  jwt: PemKeyPair
): Record<string, string> {
  return {
    ...REQUIRED_TEST_ENVIRONMENT,
    DATABASE_URL: infra.postgres.connectionString,
    REDIS_URL: infra.redis.connectionUrl,
    JWT_PRIVATE_KEY: jwt.privateKey,
    JWT_PUBLIC_KEY: jwt.publicKey,
    // The rate limits are sized for humans; an E2E drives dozens of requests a
    // second from one IP, and a 429 would look like a security refusal.
    LOGIN_RATE_LIMIT: '10000',
    OID4VP_RESPONSE_RATE_LIMIT: '10000',
    RATE_LIMIT_MAX: '10000',
    // Sign-up open (`accounts.allowSignUp`, off by default), for the suites
    // that register at the hosted flow. A suite about a closed realm sets
    // `ALLOW_SIGN_UP: 'false'`.
    ALLOW_SIGN_UP: 'true',
  };
}

/** What {@link bootAuthServer} may vary beyond the environment. */
export interface BootAuthServerOptions {
  /**
   * Receive the server's own log lines (pino NDJSON, level `warn` and up), for a
   * suite that asserts what the server logged — e.g. that a refusal raised no
   * database error. Without it the server is silent unless `E2E_DEBUG_LOG=1`.
   */
  readonly logStream?: { write(line: string): void };
  /**
   * The lowest level `logStream` receives; `warn` by default. A suite that
   * checks no log line holds a value (a plugin secret, #600) takes every
   * line with `debug`.
   */
  readonly logLevel?: 'debug' | 'info' | 'warn';
  /**
   * Run the default realm's boot step (#484), which needs the database. On by
   * default. A suite that boots against a database URL it never dials, to test
   * what registration accepts or refuses, turns it off.
   */
  readonly defaultRealmBoot?: boolean;
  /**
   * Routes to add beside the app's, for a suite that reads request state no
   * route shows, such as the realm the resolver put on the request (#486).
   * Each one needs a `config.surface`, as every route of the app does. It may
   * be async, to import an app module after the boot reset the registry, so
   * the module is the instance the app loaded.
   */
  readonly routes?: (app: FastifyInstance) => void | Promise<void>;
  /**
   * The event telemetry queue's sizes and times (#541), for a suite that
   * fills the queue or waits for a batch.
   */
  readonly eventTelemetryLimits?: Partial<EventLogQueueLimits>;
  /** Event delivery routes for the delivery role (#460), for a suite that watches it. */
  readonly eventDeliveryRoutes?: readonly DeliveryRoute[];
  /**
   * Called with each route as the app registers it, for a suite that lists
   * the routes a set of service roles registers (#495).
   */
  readonly onRoute?: (route: RouteOptions) => void;
  /**
   * Build the egress client with this factory (#481): `createTestEgressClient`
   * from `@qauth-labs/fastify-plugin-egress`, for a suite that serves a CIMD
   * document, a JWKS or an issuer from a local fixture server. Unset, the
   * server uses the production client, which refuses localhost.
   */
  readonly egressClientFactory?: AppOptions['egressClientFactory'];
  /**
   * Boot the admin listener beside the app (#511), installed by the app as
   * `main.ts` has it. Called once the boot reset the module registry, so it
   * may import app modules (an operation registry, a fixture route's
   * helpers) as the instances the app loaded. The listener is ready but not
   * listening: `BootedAuthServer.admin.inject()` reaches it.
   */
  readonly adminListener?: () => AdminApiOptions | Promise<AdminApiOptions>;
  /**
   * Boot the internal listener beside the app (#496), as `main.ts` has it:
   * from the environment's INTERNAL_* settings, its TLS files read at boot.
   * Called once the boot reset the module registry, so it may import app
   * modules. `modules` replaces the manifest's route modules (a fixture
   * route), and `reloadIntervalMs` how often the TLS files are read again.
   * The listener listens on an ephemeral port: `BootedAuthServer.internalUrl`.
   */
  readonly internalListener?: () =>
    | InternalListenerFixture
    | Promise<InternalListenerFixture>;
  /**
   * Call the signer service at SIGNER_URL as `main.ts` has it (#497): the
   * environment's internal TLS files are read at boot, and the app's remote
   * signer presents them. Unset, a process without the signer answers 503
   * to every key operation and reads no TLS file, so a suite of what a
   * split process refuses can name paths that do not exist.
   */
  readonly signerClient?: { readonly reloadIntervalMs?: number };
  /**
   * Replace the `import()` of an AuthMethod plugin package and the
   * first-party list (#600), so a suite boots with fixture plugins. The app
   * refuses it outside NODE_ENV=test.
   */
  readonly authMethodPlugins?: AppOptions['authMethodPlugins'];
  /**
   * The MFA policy the sign-in engines read (#653) while none is stored. The
   * app refuses it outside NODE_ENV=test.
   */
  readonly mfaPolicy?: AppOptions['mfaPolicy'];
  /**
   * Shorter refresh and staleness windows of the `kid` denylist (#551), for
   * a suite that watches a node refuse every token once it cannot read the
   * list. The app refuses it outside NODE_ENV=test.
   */
  readonly keyDenylistTiming?: AppOptions['keyDenylistTiming'];
  /**
   * The factor the approval page (#617) verifies with: the test factor. The
   * app refuses it outside NODE_ENV=test.
   */
  readonly approvalFactor?: AppOptions['approvalFactor'];
  /**
   * Routes in the account API's own scope (#1665). Called once the boot reset the
   * module registry, so it may import app modules. The app refuses it outside
   * NODE_ENV=test.
   */
  readonly accountFixtureRoutes?: () => Promise<
    NonNullable<AppOptions['accountFixtureRoutes']>
  >;
  /**
   * The OID4VP request key the default realm's key store holds from an
   * earlier boot (#546), as a PEM: the leaf key of the configured chain. The
   * harness boots once with `OID4VP_VERIFIER_SIGNING_KEY` set to it, which
   * imports it, closes that server, and boots this one without the variable,
   * as an operator removes it once it is imported. A reset imports it again
   * with the realm's other keys. The environment must not set the variable.
   */
  readonly oid4vpRequestSigningKey?: string;
}

/** What a suite gives the internal listener (#496). */
export interface InternalListenerFixture {
  readonly modules?: readonly InternalRouteModule[];
  readonly reloadIntervalMs?: number;
  /**
   * The port to listen on, such as the one a signer listened on before the
   * suite stopped it, so its callers find it again; an ephemeral one unless set.
   */
  readonly port?: number;
}

/**
 * Make `inject()` send `host` when a request names none (#486). Without it a
 * request goes to light-my-request's `localhost`, which names no realm, and
 * every route but `/health` answers 421. A `host` header still wins.
 */
function injectToRealmHost(server: FastifyInstance, host: string): void {
  const inject = server.inject.bind(server) as (...args: unknown[]) => unknown;
  const withHost = (options: InjectOptions | string): InjectOptions => {
    const given = typeof options === 'string' ? { url: options } : options;
    return { ...given, authority: given.authority ?? host };
  };
  server.inject = ((options?: InjectOptions | string, callback?: unknown) => {
    if (options === undefined) return inject();
    return callback === undefined
      ? inject(withHost(options))
      : inject(withHost(options), callback);
  }) as FastifyInstance['inject'];
}

/**
 * Boot the real auth-server under a given environment.
 *
 * Every variable NOT named in `environment` is cleared from `process.env` first,
 * so a deployment cannot inherit a previous test's configuration — which is the
 * failure mode that would make the fail-closed suite pass for the wrong reason.
 */
export async function bootAuthServer(
  environment: Record<string, string>,
  options: BootAuthServerOptions = {}
): Promise<BootedAuthServer> {
  const vitest = await import('vitest');

  const storedRequestKey = options.oid4vpRequestSigningKey;
  if (storedRequestKey !== undefined) {
    if (
      environment['OID4VP_VERIFIER_SIGNING_KEY'] !== undefined ||
      environment['OID4VP_VERIFIER_SIGNING_KEY_PATH'] !== undefined ||
      options.defaultRealmBoot === false
    ) {
      throw new Error(
        'bootAuthServer: oid4vpRequestSigningKey boots with the key in the store, so the environment sets no OID4VP_VERIFIER_SIGNING_KEY and the default realm boot runs'
      );
    }
    // The earlier boot that imported the key (#546): the key boot step stores
    // the variable's key, and the next boot finds it there.
    const importer = await bootAuthServer({
      ...environment,
      OID4VP_VERIFIER_SIGNING_KEY: storedRequestKey,
    });
    await importer.close();
  }

  for (const key of Object.keys(process.env)) {
    if (
      key.startsWith('OID4VP_') ||
      key.startsWith('WALLET_') ||
      key.startsWith('ACR_') ||
      key.startsWith('WEBAUTHN_') ||
      key === 'KEK' ||
      key.startsWith('KEK_') ||
      key.startsWith('DEFAULT_REALM_') ||
      key.startsWith('OTEL_') ||
      key.startsWith('EVENT_RETENTION_') ||
      key.startsWith('DPOP_') ||
      // The Authority Tree's switch (#1660), which needs DPoP on.
      key.startsWith('AUTHORITY_TREE_') ||
      key.startsWith('AGENT_LEDGER_') ||
      // The resources that get a bearer leaf (#1691).
      key.startsWith('AGENT_BEARER_') ||
      // The resources with a revocation window of their own (#1703).
      key.startsWith('AGENT_RESOURCE_') ||
      key.startsWith('ADMIN_API_') ||
      key.startsWith('SSF_') ||
      key.startsWith('EGRESS_') ||
      key.startsWith('EVENT_DELIVERY_') ||
      // The failed events in a row that disable a webhook subscription (#538).
      key.startsWith('WEBHOOK_') ||
      key.startsWith('INTERACTION_') ||
      // The ceremony app server's addresses and their cap (#982): set
      // together, so a boot that leaves them out must not inherit one.
      key.startsWith('CEREMONY_APP_') ||
      // The authorization challenge endpoint's switch and the first-party
      // backends' addresses and cap (#646), set together like the above.
      key.startsWith('FIRST_PARTY_') ||
      // The mail transport's seeds (#529): SMTP_PASSWORD or RESEND_API_KEY
      // left by one boot would seed the next one's realm.
      key.startsWith('SMTP_') ||
      key.startsWith('RESEND_') ||
      key.startsWith('JWT_') ||
      // A key variable too (#493): a boot that leaves it out boots without it.
      key === 'SESSION_COOKIE_SECRET' ||
      key.startsWith('PQC_') ||
      key === 'HYBRID_SIGNING_ENABLED' ||
      key === 'SIGNING_ALGORITHM_MODE' ||
      key === 'TRUST_PROXY' ||
      // The role switch (#495): a process without the signer refuses a key
      // variable another boot left behind, one more reason the JWT keys go.
      key === 'SERVICE_ROLES' ||
      key === 'SIGNER_URL' ||
      key === 'SIGNER_SAN' ||
      // The internal listener (#496): its address, its TLS files and its peers.
      key.startsWith('INTERNAL_') ||
      // The plugin runtime (#600): a boot that lists no plugin loads none.
      key === 'AUTH_METHOD_PLUGINS' ||
      key === 'PLUGIN_API_ENABLED' ||
      // The node list (#499): a boot that names no release is none, and one
      // that leaves out the rollout switch has it off.
      key === 'QAUTH_VERSION' ||
      key === 'CONFIG_DIGEST_ROLLOUT'
    ) {
      delete process.env[key];
    }
  }
  for (const [key, value] of Object.entries(environment))
    process.env[key] = value;

  // The app and its env module are re-imported per deployment; without this the
  // first import's parsed `env` would be reused for every later boot.
  vitest.vi.resetModules();

  const { app, defaultRealmBootSettings, realmSecretSeedSettings } =
    await import('../app/app');
  const { seedRealmSecrets } = await import('../app/helpers/realm-secrets');
  const { createAdminServer } = await import('../app/admin/listener');
  const { createInternalServer } = await import('../app/internal/listener');
  const { readInternalTlsFiles } = await import('../app/internal/tls-files');
  const { internalListenerPlan, signerClientTlsFiles } =
    await import('../app/service-roles');
  const { bootDefaultRealm } =
    await import('../app/helpers/default-realm-boot');
  const { keyVariableSettings } = await import('../app/helpers/key-variables');
  // The same module instances the app just loaded, since the registry was reset.
  const { env } = await import('../config/env');
  const { serializeRequestForLog } = await import('../config/logger');
  const { securityHeadersPlugin } =
    await import('../app/plugins/security-headers');
  const { callerRequestId } = await import('../app/plugins/request-id');

  // Silent by default: these suites drive dozens of requests and every refusal
  // logs its reason. `E2E_DEBUG_LOG=1` turns the server's own log back on, which
  // is the only way to see WHY a uniform refusal was returned — the wire says
  // the same thing for every cause, by design.
  const server = Fastify({
    logger:
      options.logStream !== undefined
        ? {
            level: options.logLevel ?? 'warn',
            stream: options.logStream,
            // As in `main.ts`: the request line censors what a URL may not show.
            serializers: { req: serializeRequestForLog },
          }
        : process.env['E2E_DEBUG_LOG'] === '1',
    routerOptions: { ignoreTrailingSlash: true },
    // As in `main.ts`: the largest body a route takes unless it names its own bound.
    bodyLimit: DEFAULT_BODY_LIMIT_BYTES,
    // As in `main.ts`: `request.host` reads `X-Forwarded-Host` only from a
    // TRUST_PROXY hop, and `request.ip` reads `X-Forwarded-For` likewise.
    trustProxy: env.TRUST_PROXY,
    // As in `main.ts`: the router's own refusals answer problem documents (#513).
    frameworkErrors: answerFrameworkError,
    // As in `main.ts`: the caller's id, from REQUEST_ID_HEADER, when it fits.
    requestIdHeader: false,
    genReqId: callerRequestId(env.REQUEST_ID_HEADER),
  });
  // As in `main.ts`: the root's own answers echo the request id too.
  server.decorate('requestIdEchoHeader', env.REQUEST_ID_HEADER);
  server.setValidatorCompiler(validatorCompiler);
  server.setSerializerCompiler(serializerCompiler);
  // As in `main.ts`: the root's own answers carry the security headers, so
  // their hook runs before any that may answer (#1854).
  await server.register(securityHeadersPlugin);
  // As in `main.ts`: a path no route serves is answered before its body is
  // read, with the `not_found` problem document (#513).
  server.addHook('onRequest', answerUnknownRouteBeforeBody);
  // As in `main.ts`: `reply.callNotFound()` answers that document too.
  server.setNotFoundHandler(answerRouteNotFound);
  // `fp()` only lifts ENCAPSULATION: the same plugins register in the same order
  // and every route is identical, but `db`/`dbPool`/`redis` land on the root
  // instance instead of inside the app's own scope, which is what lets
  // `resetE2eState` truncate the database the server is actually looking at.
  // Nothing under test observes the difference.
  const defaultRealmBoot = options.defaultRealmBoot ?? true;
  if (options.onRoute !== undefined) server.addHook('onRoute', options.onRoute);
  const adminServer =
    options.adminListener === undefined
      ? undefined
      : createAdminServer({
          loggerInstance: server.log.child({ listener: 'admin' }),
        });
  const adminOptions =
    adminServer === undefined || options.adminListener === undefined
      ? undefined
      : { server: adminServer, ...(await options.adminListener()) };
  // As in `main.ts`: the internal listener from the environment's settings,
  // refused before the app when its roles split and its TLS files are missing.
  let internalServer: FastifyInstance | undefined;
  let internalFixture: InternalListenerFixture | undefined;
  const internalPlan =
    options.internalListener === undefined
      ? undefined
      : internalListenerPlan(env);
  if (options.internalListener !== undefined && internalPlan !== undefined) {
    if (!internalPlan.serves) {
      throw new Error(
        'bootAuthServer: these SERVICE_ROLES run no internal listener'
      );
    }
    if (internalPlan.problems.length > 0)
      throw new ServiceRoleBootError(internalPlan.problems);
    internalFixture = await options.internalListener();
    internalServer = createInternalServer({
      loggerInstance: server.log.child({ listener: 'internal' }),
      peerRoles: internalPlan.peerRoles,
      ...(internalPlan.plainHttpPeerRole === undefined
        ? {}
        : { plainHttpPeerRole: internalPlan.plainHttpPeerRole }),
      ...(internalPlan.tls === undefined
        ? {}
        : {
            tls: {
              files: internalPlan.tls,
              material: readInternalTlsFiles(internalPlan.tls),
              deniedCertificates: env.INTERNAL_TLS_DENIED_CERTIFICATES,
              ...(internalFixture.reloadIntervalMs === undefined
                ? {}
                : { reloadIntervalMs: internalFixture.reloadIntervalMs }),
            },
          }),
    });
  }
  // As in `main.ts`: the signer client's TLS files, read at boot (#497).
  const signerTls =
    options.signerClient === undefined ? undefined : signerClientTlsFiles(env);
  if (options.signerClient !== undefined && signerTls === undefined) {
    throw new Error(
      'bootAuthServer: signerClient needs SIGNER_URL and the internal TLS files'
    );
  }
  await server.register(fp(app), {
    ...(adminOptions === undefined ? {} : { adminListener: adminOptions }),
    ...(signerTls === undefined
      ? {}
      : {
          remoteSigner: {
            tls: {
              files: signerTls,
              material: readInternalTlsFiles(signerTls),
              deniedCertificates: env.INTERNAL_TLS_DENIED_CERTIFICATES,
              ...(options.signerClient?.reloadIntervalMs === undefined
                ? {}
                : { reloadIntervalMs: options.signerClient.reloadIntervalMs }),
            },
          },
        }),
    ...(internalServer === undefined
      ? {}
      : {
          internalListener: {
            server: internalServer,
            ...(internalFixture?.modules === undefined
              ? {}
              : { modules: internalFixture.modules }),
          },
        }),
    defaultRealmBoot,
    ...(options.eventTelemetryLimits === undefined
      ? {}
      : { eventTelemetryLimits: options.eventTelemetryLimits }),
    ...(options.eventDeliveryRoutes === undefined
      ? {}
      : { eventDeliveryRoutes: options.eventDeliveryRoutes }),
    ...(options.egressClientFactory === undefined
      ? {}
      : { egressClientFactory: options.egressClientFactory }),
    ...(options.authMethodPlugins === undefined
      ? {}
      : { authMethodPlugins: options.authMethodPlugins }),
    ...(options.mfaPolicy === undefined
      ? {}
      : { mfaPolicy: options.mfaPolicy }),
    ...(options.keyDenylistTiming === undefined
      ? {}
      : { keyDenylistTiming: options.keyDenylistTiming }),
    ...(options.approvalFactor === undefined
      ? {}
      : { approvalFactor: options.approvalFactor }),
    ...(options.accountFixtureRoutes === undefined
      ? {}
      : { accountFixtureRoutes: await options.accountFixtureRoutes() }),
  });
  const { routes } = options;
  if (routes !== undefined) {
    await server.register(async (scope) => routes(scope));
  }
  await server.ready();
  await adminServer?.ready();
  let internalUrl: string | undefined;
  if (internalServer !== undefined && internalPlan?.serves === true) {
    await internalServer.listen({
      host: internalPlan.host,
      port: internalFixture?.port ?? 0,
    });
    const address = internalServer.server.address();
    if (address === null || typeof address === 'string') {
      throw new Error(
        'bootAuthServer: the internal listener has no TCP address'
      );
    }
    internalUrl = `${internalPlan.tls === undefined ? 'http' : 'https'}://${internalPlan.host}:${address.port}`;
  }
  injectToRealmHost(server, new URL(env.JWT_ISSUER).host);
  if (defaultRealmBoot) {
    // The environment as this server booted with it: a later boot of another
    // server rewrites `process.env`.
    const bootEnvironment = { ...process.env };
    const quiet = {
      info: () => undefined,
      warn: () => undefined,
      error: () => undefined,
    };
    const bootRealmKeys = (
      realmName: string,
      withVariables: boolean,
      tokenSigningKeyPem?: string
    ) =>
      bootRealmKeysWithKekEnv(
        {
          db: server.db,
          kekEnv: bootEnvironment,
          warn: () => undefined,
          enabledSignatureAlgorithms: env.enabledSignatureAlgorithms,
          hybridSigning: env.HYBRID_SIGNING_ENABLED,
          log: quiet,
        },
        {
          realmName,
          environmentKeys: withVariables
            ? {
                ...keyVariableSettings(env, bootEnvironment),
                // The key an earlier boot imported, put back after a reset
                // the way that boot put it there (#546).
                ...(storedRequestKey === undefined
                  ? {}
                  : {
                      oid4vpRequestSigning: {
                        privateKey: {
                          value: storedRequestKey,
                          variables: ['OID4VP_VERIFIER_SIGNING_KEY'],
                        },
                      },
                    }),
              }
            : provisionedKeySettings(tokenSigningKeyPem),
        }
      );
    // Read now: a later boot of another server rewrites `process.env`.
    const secretSeedSettings = realmSecretSeedSettings();
    defaultRealmReboots.set(server, async () => {
      const { realm } = await bootDefaultRealm(
        {
          db: server.db,
          realms: server.repositories.realms,
          policies: server.policyStore,
          log: server.log,
        },
        defaultRealmBootSettings()
      );
      server.defaultRealm.id = realm.id;
      await bootRealmKeys(defaultRealmBootSettings().realmName, true);
      // The realms' secrets (#529), as the boot seeds them once the default
      // realm's keys exist.
      const secrets = server.realmSecretStore;
      if (secrets !== null) {
        await seedRealmSecrets(
          {
            realms: server.repositories.realms,
            policies: server.policyStore,
            secrets,
            log: quiet,
          },
          secretSeedSettings
        );
      }
    });
    realmKeyBoots.set(server, (realmName, tokenSigningKeyPem) =>
      bootRealmKeys(realmName, false, tokenSigningKeyPem)
    );
    realmKeyProvisions.set(server, (realmName, tx) =>
      bootRealmKeysWithKekEnv(
        {
          db: tx,
          kekEnv: bootEnvironment,
          warn: () => undefined,
          enabledSignatureAlgorithms: env.enabledSignatureAlgorithms,
          hybridSigning: env.HYBRID_SIGNING_ENABLED,
          log: quiet,
        },
        { realmName, environmentKeys: {} }
      )
    );
    const keyDependencies = {
      db: server.db,
      kekEnv: bootEnvironment,
      warn: () => undefined,
      enabledSignatureAlgorithms: env.enabledSignatureAlgorithms,
      hybridSigning: env.HYBRID_SIGNING_ENABLED,
    };
    tokenKeyRotations.set(server, async (realmName, rotation) => {
      const realm = await server.repositories.realms.findByName(realmName);
      if (realm === undefined)
        throw new Error(`rotateRealmKeys: no realm ${realmName}`);
      return rotateRealmTokenKeys(keyDependencies, realm.id, rotation);
    });
    tokenKeyPrepublications.set(server, async (realmName, prepublication) => {
      const realm = await server.repositories.realms.findByName(realmName);
      if (realm === undefined)
        throw new Error(`prepublishRealmKeys: no realm ${realmName}`);
      return prepublishRealmTokenKeys(
        keyDependencies,
        realm.id,
        prepublication
      );
    });
  }

  return {
    app: server,
    ...(adminServer === undefined ? {} : { admin: adminServer }),
    ...(internalServer === undefined || internalUrl === undefined
      ? {}
      : { internal: internalServer, internalUrl }),
    async close(): Promise<void> {
      await server.close();
    },
  };
}

/**
 * A browser's cookie jar.
 *
 * The wallet flow spans four requests carrying three different `__Host-`
 * cookies (login CSRF, wallet-flow binder, session). Driving them by hand is how
 * a test ends up asserting a flow that no browser could actually complete, so
 * the suite keeps a jar and replays whatever the server set.
 */
export class CookieJar {
  private readonly cookies = new Map<string, string>();

  /** Absorb every `set-cookie` on a reply. */
  absorb(setCookie: string | string[] | undefined): void {
    if (setCookie === undefined) return;
    const headers = Array.isArray(setCookie) ? setCookie : [setCookie];
    for (const header of headers) {
      const [pair] = header.split(';');
      if (pair === undefined) continue;
      const separator = pair.indexOf('=');
      if (separator <= 0) continue;
      const name = pair.slice(0, separator);
      const value = pair.slice(separator + 1);
      if (value === '') this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }

  /** The `cookie` request header, or `undefined` when the jar is empty. */
  header(): string | undefined {
    if (this.cookies.size === 0) return undefined;
    return [...this.cookies]
      .map(([name, value]) => `${name}=${value}`)
      .join('; ');
  }

  /** Read one cookie's raw value. */
  get(name: string): string | undefined {
    return this.cookies.get(name);
  }

  /** Drop one cookie — used to prove a flow cannot advance without its binder. */
  drop(name: string): void {
    this.cookies.delete(name);
  }
}

/** Pull the hidden CSRF token out of a server-rendered form. */
export function extractCsrfToken(html: string): string {
  const match = /name="csrf_token"\s+value="([^"]+)"/.exec(html);
  if (match?.[1] === undefined) {
    throw new Error('no csrf_token field in the rendered form');
  }
  return match[1];
}

/**
 * The Redis key (inside the app's session namespace) of a wallet flow record.
 *
 * The literal is `WALLET_FLOW_KEY_PREFIX` in `helpers/wallet-login-flow.ts`,
 * which keeps it private. It is repeated here rather than imported so the
 * harness reads the store the way an operator with `redis-cli` would — and so
 * that a renamed namespace fails these suites loudly ("no wallet flow record")
 * instead of being papered over by a shared constant.
 */
const WALLET_FLOW_SESSION_KEY = (handle: string): string =>
  `wallet-login:${handle}`;

/** Likewise for the wallet-side signal record, keyed by the request `state` digest. */
const WALLET_SIGNAL_SESSION_KEY = (stateHash: string): string =>
  `wallet-login-signal:${stateHash}`;

/** The fields of a flow record these helpers read. The record holds more. */
interface WalletFlowRecordView {
  readonly stateHash: string;
  readonly invocationUri: string;
  readonly sameDevice?: boolean;
  readonly mode?: string;
}

/**
 * Read a wallet flow record straight out of the booted server's session store.
 *
 * The same path `resetE2eState` uses to flush it: the app's own Redis client,
 * not a second connection, so the record read is the one the server is
 * looking at.
 *
 * @throws Error when no record exists under `handle`, or it has no
 * `invocationUri` / `stateHash`.
 */
export async function readWalletFlowRecord(
  app: FastifyInstance,
  handle: string
): Promise<WalletFlowRecordView> {
  const record = await app.sessionUtils.getSession<Record<string, unknown>>(
    WALLET_FLOW_SESSION_KEY(handle)
  );
  if (record === null) {
    throw new Error(
      `no wallet flow record in the session store for handle ${handle}`
    );
  }
  const { stateHash, invocationUri, sameDevice, mode } = record;
  if (typeof stateHash !== 'string' || typeof invocationUri !== 'string') {
    throw new Error(
      'the wallet flow record carries no stateHash / invocationUri'
    );
  }
  return {
    stateHash,
    invocationUri,
    ...(typeof sameDevice === 'boolean' ? { sameDevice } : {}),
    ...(typeof mode === 'string' ? { mode } : {}),
  };
}

/** Which device the person said the wallet is on (#405, the `wallet` step's `device`). */
export type WalletDeviceChoice = 'this' | 'other';

/** The client whose authorization request a wallet sign-in is part of (#620). */
export interface WalletSignInClient {
  readonly clientId: string;
  readonly redirectUri: string;
  readonly scopes: readonly string[];
}

/** What {@link startWalletLogin} may vary. */
export interface StartWalletLoginOptions {
  /** The registered client that asks for the sign-in. */
  readonly client: WalletSignInClient;
  /**
   * Where the wallet is. `'other'`, the default here, shows a QR code and
   * completes by the page's own answers; `'this'` starts a flow that completes
   * on the return leg.
   */
  readonly device?: WalletDeviceChoice;
  /** What every request of the start carries besides, for a suite about a peer or its headers. */
  readonly from?: Pick<InjectOptions, 'remoteAddress'> & {
    readonly headers?: Record<string, string>;
  };
}

/** The current step of an interaction, as the ceremony app's server reads it: no cookie sent. */
export interface InteractionStepView {
  readonly step: string;
  readonly alternatives: readonly string[];
  readonly params: Record<string, Record<string, unknown>>;
  readonly csrf: string;
  /** Why the last answer was refused, on the read after it. */
  readonly error?: string;
}

/** An interaction in a browser: its cookies and the id in the page's address. */
export interface InteractionInBrowser {
  readonly jar: CookieJar;
  readonly interactionId: string;
}

const IDENTIFIER_STEP = stepUrn('identifier');
const DEVICE_CODE_STEP = stepUrn('device_code');
const PASSWORD_STEP = stepUrn('password');
const WEBAUTHN_CREATE_STEP = stepUrn('webauthn_create');
const CONSENT_STEP = stepUrn('consent');
const WALLET_STEP = stepUrn('wallet');
const WALLET_LINK_STEP = stepUrn('wallet_link');
const WALLET_PRESENTATION_STEP = stepUrn('wallet_presentation');
const WALLET_RESULT_STEP = stepUrn('wallet_result');

/** The headers a script of a page on the realm origin sends, with the browser's cookies. */
function pageHeaders(jar: CookieJar): Record<string, string> {
  const cookie = jar.header();
  return {
    origin: new URL(REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER'] as string).origin,
    'sec-fetch-site': 'same-origin',
    ...(cookie === undefined ? {} : { cookie }),
  };
}

/** Send as the browser holding `jar`, and keep the cookies the answer set. */
type SendAsBrowser = (
  jar: CookieJar,
  options: InjectOptions & { readonly headers?: Record<string, string> }
) => Promise<LightMyRequestResponse>;

/** The browser at `from`; `seen` collects every answer it got. */
export function browserOf(
  app: FastifyInstance,
  from: StartWalletLoginOptions['from'] = {},
  seen: LightMyRequestResponse[] = []
): SendAsBrowser {
  return async (jar, options) => {
    const response = await app.inject({
      ...options,
      ...(from.remoteAddress === undefined
        ? {}
        : { remoteAddress: from.remoteAddress }),
      headers: { ...from.headers, ...options.headers },
    });
    jar.absorb(response.headers['set-cookie']);
    seen.push(response);
    return response;
  };
}

function assertStatus(
  response: LightMyRequestResponse,
  expected: number,
  what: string
): void {
  if (response.statusCode !== expected) {
    throw new Error(
      `${what} answered ${response.statusCode}: ${response.body}`
    );
  }
}

/** The interaction id of a redirect to a ceremony page, which carries nothing else. */
export function interactionIdOf(
  response: LightMyRequestResponse,
  what: string
): string {
  const location = String(response.headers['location']);
  const { pathname, search } = new URL(
    location,
    REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER']
  );
  const id = pathname.startsWith(CEREMONY_PAGE_PREFIX)
    ? pathname.slice(CEREMONY_PAGE_PREFIX.length)
    : '';
  if (
    ![302, 303].includes(response.statusCode) ||
    !/^[\w-]{43}$/.test(id) ||
    search !== ''
  ) {
    throw new Error(
      `${what} led to no ceremony page: ${response.statusCode} ${location}`
    );
  }
  return id;
}

/** Read the interaction's current step, as the ceremony app's server does. */
export async function readInteractionStep(
  app: FastifyInstance,
  interactionId: string,
  send: SendAsBrowser = browserOf(app)
): Promise<InteractionStepView> {
  const read = await send(new CookieJar(), {
    method: 'GET',
    url: `${INTERACTION_API_PREFIX}/${interactionId}`,
  });
  assertStatus(read, 200, 'the step read');
  return read.json();
}

/** Answer the interaction's current step, or one offered beside it, as the page's script does. */
export async function answerInteractionStep(
  app: FastifyInstance,
  { jar, interactionId }: InteractionInBrowser,
  answer: Readonly<
    Record<string, string | boolean | Readonly<Record<string, string>>>
  >,
  send: SendAsBrowser = browserOf(app)
): Promise<LightMyRequestResponse> {
  const { csrf } = await readInteractionStep(app, interactionId, send);
  return send(jar, {
    method: 'POST',
    url: `${INTERACTION_API_PREFIX}/${interactionId}/answer`,
    headers: { ...pageHeaders(jar), 'content-type': 'application/json' },
    payload: JSON.stringify({ csrf, ...answer }),
  });
}

/** Cancel the interaction at its current step, as the page's "Cancel" does. */
export async function cancelInteractionStep(
  app: FastifyInstance,
  { jar, interactionId }: InteractionInBrowser,
  send: SendAsBrowser = browserOf(app)
): Promise<LightMyRequestResponse> {
  const { csrf } = await readInteractionStep(app, interactionId, send);
  return send(jar, {
    method: 'POST',
    url: `${INTERACTION_API_PREFIX}/${interactionId}/cancel`,
    headers: { ...pageHeaders(jar), 'content-type': 'application/json' },
    payload: JSON.stringify({ csrf }),
  });
}

/** What a started wallet flow gives the browser. */
export interface StartedWalletFlow extends InteractionInBrowser {
  /** The flow's handle, read from the interaction's record: no page ever holds it. */
  readonly handle: string;
  /** The wallet invocation URI, read the way the page's affordance allows (see below). */
  readonly invocationUri: string;
  /** Whether the flow was started with `device=this`. */
  readonly sameDevice: boolean;
  /** Every response of the start, in order, for a suite that looks for something in all of them. */
  readonly responses: readonly LightMyRequestResponse[];
}

/** A started wallet sign-in: the flow, and what the client keeps to redeem the code it ends in. */
export interface StartedWalletLogin extends StartedWalletFlow {
  readonly codeVerifier: string;
}

/**
 * Start a wallet sign-in as a browser does on the hosted pages (#620):
 * `/oauth/authorize` starts an interaction, "Sign in with your wallet" leads to
 * the `wallet` step, and its answer names the account and the device. The
 * invocation URI is read the way the page of that device gets it (#405):
 *
 * - same-device (`device: 'this'`): from the page's personal read, and the
 *   Interaction API must draw NO QR code;
 * - cross-device: through the QR code, and the personal read must give NO link.
 *
 * Exactly one affordance is the step's contract, so the helper refuses a step
 * that has both or neither rather than reading whichever it finds.
 */
export async function startWalletLogin(
  app: FastifyInstance,
  identifier: string,
  options: StartWalletLoginOptions
): Promise<StartedWalletLogin> {
  const { client, device = 'other', from } = options;
  const responses: LightMyRequestResponse[] = [];
  const send = browserOf(app, from, responses);
  const jar = new CookieJar();
  const pkce = pkcePair();

  const authorize = await send(jar, {
    method: 'GET',
    url: `/oauth/authorize?${new URLSearchParams({
      response_type: 'code',
      client_id: client.clientId,
      redirect_uri: client.redirectUri,
      scope: client.scopes.join(' '),
      code_challenge: pkce.challenge,
      code_challenge_method: 'S256',
      state: 'e2e-wallet-state',
    }).toString()}`,
  });
  const interactionId = interactionIdOf(authorize, '/oauth/authorize');
  const browser = { jar, interactionId };

  assertStatus(
    await answerInteractionStep(app, browser, { type: WALLET_STEP }, send),
    200,
    '"Sign in with your wallet"'
  );
  assertStatus(
    await answerInteractionStep(
      app,
      browser,
      { type: WALLET_STEP, login_hint: identifier, device },
      send
    ),
    200,
    'the wallet step'
  );
  return {
    ...(await startedFlow(app, browser, device === 'this', send)),
    responses,
    codeVerifier: pkce.verifier,
  };
}

/** What the page of a started presentation holds, through its one affordance. */
async function startedFlow(
  app: FastifyInstance,
  browser: InteractionInBrowser,
  sameDevice: boolean,
  send: SendAsBrowser
): Promise<Omit<StartedWalletFlow, 'responses'>> {
  const { step, params } = await readInteractionStep(
    app,
    browser.interactionId,
    send
  );
  const shown = params[WALLET_PRESENTATION_STEP];
  if (step !== WALLET_PRESENTATION_STEP || shown?.['presentable'] !== true) {
    throw new Error(
      `the interaction shows no wallet request: ${step} ${JSON.stringify(params)}`
    );
  }
  const handle = await readWalletFlowHandle(app, browser.interactionId);
  return {
    ...browser,
    handle,
    sameDevice,
    invocationUri: await readInvocationUri(
      app,
      browser,
      handle,
      sameDevice,
      send
    ),
  };
}

/**
 * The handle of the presentation an interaction shows, read where the server
 * keeps it: the interaction's record in Redis. No page and no answer holds it.
 */
async function readWalletFlowHandle(
  app: FastifyInstance,
  interactionId: string
): Promise<string> {
  const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
  if (realm === undefined) throw new Error('the default realm is missing');
  const idHash = createHash('sha256').update(interactionId).digest('hex');
  const record = await app.redis.get(REDIS_KEYS.INTERACTION(realm.id, idHash));
  const flow = record === null ? undefined : JSON.parse(record)['walletFlow'];
  if (typeof flow?.handle !== 'string')
    throw new Error('the interaction holds no wallet flow');
  return flow.handle;
}

/**
 * Read the invocation URI through the ONE affordance the step gives its device,
 * refusing the other.
 *
 * ## The QR code, and a harness shortcut
 *
 * Since #405 a cross-device presentation exposes the invocation URI ONLY as a
 * QR code: the "Open my wallet" link is the same-device affordance. A real
 * wallet decodes the code with a camera. This harness has no QR decoder
 * (`helpers/qr-code.ts` is a hand-rolled ENCODER, and pulling a decoder in for
 * one helper would be a dependency the product never needs), so it reads the
 * URI from the flow record the code was drawn FROM.
 *
 * Reading the store alone would prove nothing about what is shown. So the
 * helper encodes the stored URI again with the app's own encoder and requires
 * the image to be BYTE-EQUAL to the one the Interaction API drew. The encoder
 * is deterministic (byte mode, level M, lowest-penalty mask), so equality of
 * the markup is equality of the modules, which is what a camera would
 * establish. A code of a different request, or a stale one, fails here, loudly,
 * before any wallet response is built.
 */
async function readInvocationUri(
  app: FastifyInstance,
  { jar, interactionId }: InteractionInBrowser,
  handle: string,
  sameDevice: boolean,
  send: SendAsBrowser
): Promise<string> {
  const read = (operation: string) =>
    send(jar, {
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${interactionId}/${operation}`,
      headers: pageHeaders(jar),
    });
  const personal = await read('personal');
  assertStatus(personal, 200, 'the personal read');
  const link = (
    personal.json() as {
      data: Record<string, Record<string, unknown> | undefined>;
    }
  ).data[WALLET_PRESENTATION_STEP]?.['invocation_uri'];
  const image = await read('qr-code');

  if (sameDevice) {
    assertStatus(image, 410, 'the QR code of a same-device presentation');
    if (typeof link !== 'string')
      throw new Error('a same-device presentation gave no wallet link');
    return link;
  }
  if (link !== undefined)
    throw new Error('a cross-device presentation gave a wallet link');
  assertStatus(image, 200, 'the QR code of a cross-device presentation');
  const { invocationUri } = await readWalletFlowRecord(app, handle);
  const qr = encodeQrCode(invocationUri);
  if (qr === undefined)
    throw new Error("the flow record's invocation URI does not fit a QR code");
  if (renderQrCodeSvg(qr, WALLET_QR_CODE_LABEL) !== image.body) {
    throw new Error(
      "the QR code drawn does not encode the flow record's invocation URI"
    );
  }
  return invocationUri;
}

/** Where a wallet's presentation stands, as the tab that started it finds out. */
export interface WalletProgress {
  /**
   * `pending`: the wallet has not answered, or has not brought the browser
   * back. `complete`: the browser is signed in, and the sign-in went on.
   * `gone`: the interaction is over. `further_step`: the sign-in owes a step
   * of the sign-in engine's, named in `step`. Any other word is the
   * `wallet_result` step's own outcome, which stays until it is answered.
   */
  readonly status:
    | 'pending'
    | 'complete'
    | 'gone'
    | 'further_step'
    | 'linked'
    | 'rebound'
    | 'conflict'
    | 'rejected'
    | 'expired'
    | 'unavailable';
  /** Where a completed sign-in led: the client, or the page of its next interaction (the consent). */
  readonly location?: string;
  /** The step a `further_step` sign-in stands at. */
  readonly step?: string;
}

/**
 * Do once what the page's script does while a wallet works
 * (`apps/ceremony-app/src/enhance/wallet.js`): ask the Interaction API how the
 * presentation stands, answer the step when it is ready, and go on by itself
 * from a sign-in the return leg completed.
 */
export async function advanceWallet(
  app: FastifyInstance,
  browser: InteractionInBrowser
): Promise<WalletProgress> {
  const send = browserOf(app);
  const asked = await send(browser.jar, {
    method: 'GET',
    url: walletStatusPath(browser.interactionId),
    headers: pageHeaders(browser.jar),
  });
  if (asked.statusCode === 410) return { status: 'gone' };
  assertStatus(asked, 200, 'the wallet status');
  const { status } = asked.json() as { status: string };
  if (status === 'pending') return { status };

  if (status === 'ready') {
    const answered = await answerInteractionStep(app, browser, {
      type: WALLET_PRESENTATION_STEP,
    });
    return progressOf(app, browser, answered);
  }
  const { step, params } = await readInteractionStep(
    app,
    browser.interactionId
  );
  return resultOf(app, browser, step, params);
}

/** What the answer to a wallet step led to. */
async function progressOf(
  app: FastifyInstance,
  browser: InteractionInBrowser,
  answered: LightMyRequestResponse
): Promise<WalletProgress> {
  assertStatus(answered, 200, 'the answer to a wallet step');
  const next = answered.json() as
    | { result: 'redirect'; location: string }
    | { result: 'step'; interaction: InteractionStepView };
  if (next.result === 'redirect')
    return { status: 'complete', location: next.location };
  return resultOf(app, browser, next.interaction.step, next.interaction.params);
}

async function resultOf(
  app: FastifyInstance,
  browser: InteractionInBrowser,
  step: string,
  params: InteractionStepView['params']
): Promise<WalletProgress> {
  if (step === WALLET_PRESENTATION_STEP) return { status: 'pending' };
  if (step !== WALLET_RESULT_STEP) return { status: 'further_step', step };
  const outcome = String(params[WALLET_RESULT_STEP]?.['outcome']);
  if (outcome !== 'signed_in')
    return { status: outcome as WalletProgress['status'] };
  const answered = await answerInteractionStep(app, browser, {
    type: WALLET_RESULT_STEP,
  });
  return progressOf(app, browser, answered);
}

/** The password every E2E password account is created with. */
export const E2E_PASSWORD = 'Correct-Horse-Battery-Staple-42!';

/** The realm a harness account belongs to: that of `host`, or the default realm. */
async function harnessRealmId(
  app: FastifyInstance,
  host: string | undefined
): Promise<string> {
  const realm =
    host === undefined
      ? await app.repositories.realms.findByName(E2E_REALM_NAME)
      : (await app.repositories.realms.findByHost(host))?.realm;
  if (!realm) throw new Error(`no realm at ${host ?? E2E_REALM_NAME}`);
  return realm.id;
}

/**
 * A live browser session of `userId`, as a sign-in at `authTime` (epoch ms)
 * leaves it: what the account API's operations that need a fresh sign-in
 * look up by the token's `sid`. No browser holds it.
 */
export async function signedInSession(
  app: FastifyInstance,
  realmId: string,
  userId: string,
  {
    authTime = Date.now(),
    amr = ['pwd'],
  }: { authTime?: number; amr?: readonly string[] } = {}
): Promise<string> {
  const session = await app.repositories.sessions.create({
    realmId,
    userId,
    authTime,
    amr: [...amr],
    expiresAt: Date.now() + 3_600_000,
  });
  return session.id;
}

/**
 * Create a password account as a hosted registration leaves it
 * (`createRepositoryAccountRegistrations`): the user with its password
 * credential, the address proved, and the verified self-reported `email`
 * attribute, in one transaction. Written through the server's own
 * repositories, with no request: it is where a suite starts, not what it
 * tests. A suite about registration runs the hosted flow (`prompt=create`).
 *
 * It mails nothing and records no event. `options.host` puts the account in
 * the realm of that host (#487), by default the default realm;
 * `options.emailVerified: false` leaves the address unproved, as an account
 * the realm's verified-account gate refuses.
 *
 * @returns the new account's `users.id`.
 */
export async function registerPasswordAccount(
  app: FastifyInstance,
  email: string,
  password = E2E_PASSWORD,
  options: { readonly host?: string; readonly emailVerified?: boolean } = {}
): Promise<string> {
  const realmId = await harnessRealmId(app, options.host);
  const address = normalizeEmail(email);
  const emailVerified = options.emailVerified ?? true;
  const passwordHash = await app.passwordHasher.hashPassword(
    normalizePassword(password)
  );
  return app.db.transaction(async (tx) => {
    const user = await app.repositories.users.create(
      { realmId },
      {
        providerType: PASSWORD_PROVIDER_TYPE,
        externalSub: address,
        credentialData: buildPasswordCredentialData(
          passwordHash,
          emailVerified,
          PASSWORD_NORMALIZATION_NFC
        ),
      },
      tx
    );
    await app.repositories.userAttributes.upsertMany(
      user.id,
      [
        {
          source: SELF_REPORTED_SOURCE,
          attrKey: EMAIL_ATTR_KEY,
          attrValue: address,
          verified: emailVerified,
          expiresAt: null,
        },
      ],
      tx
    );
    return user.id;
  });
}

/**
 * The access token the developer portal holds for `userId`: issued to the
 * realm's system client, for the developer API, with both developer scopes
 * (#710). Signed directly, for a suite about what the token reaches; the
 * portal's sign-in itself has its own (`developer-portal-*`).
 */
export async function developerPortalToken(
  app: FastifyInstance,
  userId: string,
  options: { readonly host?: string } = {}
): Promise<string> {
  return signTestAccessToken(
    app,
    { id: await harnessRealmId(app, options.host) },
    {
      sub: userId,
      clientId: 'system',
      aud: 'urn:qauth:aud:developer:v1-rc.1',
      scope: 'qauth:developer:read qauth:developer:write',
    }
  );
}

/** What a step answer leads to: the interaction's next step, or where the browser goes. */
export type InteractionAnswerResult =
  | { readonly result: 'step'; readonly interaction: { readonly step: string } }
  | { readonly result: 'redirect'; readonly location: string };

/**
 * Sign a password account in at the interaction `browser` holds, which must be
 * at its `identifier` step: the identifier, then the password. The answer of
 * the password step is returned as it is, for a suite about a refused one.
 */
export async function answerPasswordSignIn(
  app: FastifyInstance,
  browser: InteractionInBrowser,
  email: string,
  password = E2E_PASSWORD,
  send: SendAsBrowser = browserOf(app)
): Promise<LightMyRequestResponse> {
  assertStatus(
    await answerInteractionStep(
      app,
      browser,
      { type: IDENTIFIER_STEP, login_hint: email },
      send
    ),
    200,
    'the identifier step'
  );
  return answerInteractionStep(
    app,
    browser,
    { type: PASSWORD_STEP, password },
    send
  );
}

/**
 * Sign a password account in on the hosted pages, with no app that asked for
 * it: `GET /device` sends a signed-out browser to a sign-in of its own (#660),
 * whose identifier and password steps are answered as the ceremony app does.
 * It suits an account whose sign-in needs nothing past its password; the
 * passkey a suite with passkeys on is offered after it is declined.
 *
 * @returns the browser's cookie jar, holding the session cookie.
 * @throws Error when the sign-in does not end in a redirect.
 */
export async function signInWithPassword(
  app: FastifyInstance,
  email: string,
  password = E2E_PASSWORD
): Promise<CookieJar> {
  const jar = new CookieJar();
  const send = browserOf(app);
  const opened = await send(jar, { method: 'GET', url: '/device' });
  const browser = {
    jar,
    interactionId: interactionIdOf(opened, 'the device page'),
  };
  const signedIn = await answerPasswordSignIn(
    app,
    browser,
    email,
    password,
    send
  );
  assertStatus(signedIn, 200, 'the password step');
  let answer = signedIn.json<InteractionAnswerResult>();
  if (
    answer.result === 'step' &&
    answer.interaction.step === WEBAUTHN_CREATE_STEP
  ) {
    // An answer with no passkey declines the offer; a passkey that is asked
    // for, not offered, refuses it, and the sign-in fails below.
    const declined = await answerInteractionStep(
      app,
      browser,
      { type: WEBAUTHN_CREATE_STEP },
      send
    );
    assertStatus(declined, 200, 'the passkey offer');
    answer = declined.json<InteractionAnswerResult>();
  }
  if (answer.result !== 'redirect') {
    throw new Error(
      `the sign-in of ${email} goes on at ${answer.interaction.step}`
    );
  }
  // The sign-in went on to a device code entry, which nobody answers: the
  // browser forgets it, so a suite finds only the flows it starts itself.
  jar.drop(FLOW_COOKIE_NAME);
  return jar;
}

/**
 * Start a linking flow on the hosted pages (#238, #620), as the signed-in
 * browser holding `jar`: `GET /interaction/v1-rc.0/wallet/link` starts the
 * account's interaction, and the person confirms on its page. A link is
 * same-device only (ADR-013 as amended 2026-11-07), so the page must get the
 * wallet's link and no QR code.
 *
 * @throws Error when the start or the confirmation is refused.
 */
export async function startWalletLink(
  app: FastifyInstance,
  jar: CookieJar
): Promise<StartedWalletFlow> {
  const responses: LightMyRequestResponse[] = [];
  const send = browserOf(app, {}, responses);
  const opened = await send(jar, {
    method: 'GET',
    url: WALLET_LINK_START_PATH,
    headers:
      jar.header() === undefined ? {} : { cookie: jar.header() as string },
  });
  const browser = {
    jar,
    interactionId: interactionIdOf(opened, 'the wallet link'),
  };
  return { ...(await confirmWalletLink(app, browser, send)), responses };
}

/**
 * Confirm a link on its page (`wallet_link`), however the interaction came to
 * it: the start above, or an app's request with `qauth_action=link_wallet`
 * (#1507), which shows it after its sign-in.
 *
 * @throws Error when the interaction is not at the page, or refuses the answer.
 */
export async function confirmWalletLink(
  app: FastifyInstance,
  browser: InteractionInBrowser,
  send: SendAsBrowser = browserOf(app)
): Promise<Omit<StartedWalletFlow, 'responses'>> {
  const { step } = await readInteractionStep(app, browser.interactionId, send);
  if (step !== WALLET_LINK_STEP)
    throw new Error(`the wallet link started at ${step}`);
  assertStatus(
    await answerInteractionStep(
      app,
      browser,
      { type: WALLET_LINK_STEP, device: 'this' },
      send
    ),
    200,
    'the wallet link step'
  );
  return startedFlow(app, browser, true, send);
}

/** What {@link probeBrowserSession} found. */
export interface BrowserSessionProbe {
  /** Whether the browser's cookie names a live session of the realm. */
  readonly signedIn: boolean;
  readonly response: LightMyRequestResponse;
}

/**
 * Whether the browser holding `jar` is signed in, as a browser route sees it:
 * `GET /device` asks for a session and for nothing else, and starts the code
 * entry for a signed-in browser and a sign-in for any other. `jar` is left as
 * it was, so a probe changes nothing a later step reads.
 *
 * @param host - the realm host to ask at; the default realm's when absent.
 * @throws Error when the answer leads to no ceremony page, such as the `503`
 * of a process that cannot check the cookie.
 */
export async function probeBrowserSession(
  app: FastifyInstance,
  jar: CookieJar,
  host?: string
): Promise<BrowserSessionProbe> {
  const at = host === undefined ? {} : { host };
  const cookie = jar.header();
  const response = await app.inject({
    method: 'GET',
    url: '/device',
    headers: { ...at, ...(cookie === undefined ? {} : { cookie }) },
  });
  const { step } = await readInteractionStep(
    app,
    interactionIdOf(response, 'the device page'),
    async (_jar, options) =>
      app.inject({ ...options, headers: { ...options.headers, ...at } })
  );
  if (step !== DEVICE_CODE_STEP && step !== IDENTIFIER_STEP) {
    throw new Error(`the device page went on at ${step}`);
  }
  return { signedIn: step === DEVICE_CODE_STEP, response };
}

/** The heading `walletLinkedPage` renders (`WALLET_LINKED_TITLE` in `helpers/wallet-ui.ts`). */
const WALLET_LINKED_TITLE = 'Wallet credential linked';

/**
 * Give a wallet credential an account the one way QAuth allows since ADR-009
 * §1's 2026-10-19 amendment: wallet SIGN-IN never creates an account, so the
 * account is registered with a password, signed in, and the wallet is linked
 * from that session (#238) — on the same device, the only way a link is made
 * since ADR-013's 2026-11-07 amendment: the wallet follows the `redirect_uri`
 * back into the signed-in browser, and the person confirms the link on the page
 * that return leg shows ({@link followAndLink}).
 *
 * `answer` IS the wallet: it receives the invocation URI and returns the form
 * body to post to `/oid4vp/response`. Each suite passes its own, so the link
 * runs under the suite's profile (an inline request, or a signed JAR and an
 * encrypted response).
 *
 * @returns the account's `users.id` and the password-signed-in browser's jar.
 * @throws Error when any step of the registration, sign-in or link fails.
 */
export async function linkWalletToNewAccount(
  app: FastifyInstance,
  email: string,
  answer: (invocationUri: string) => Promise<Record<string, string>>
): Promise<{ readonly userId: string; readonly jar: CookieJar }> {
  const userId = await registerPasswordAccount(app, email);
  const jar = await signInWithPassword(app, email);
  const link = await startWalletLink(app, jar);

  const posted = await app.inject({
    method: 'POST',
    url: '/oid4vp/response',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams(await answer(link.invocationUri)).toString(),
  });
  if (posted.statusCode !== 200) {
    throw new Error(
      `the wallet's link response was refused (${posted.statusCode}): ${posted.body}`
    );
  }
  const { redirectUri } = parseOid4vpResponseAck(posted.json());
  if (redirectUri === undefined) {
    throw new Error(
      'the Response Endpoint handed a same-device link no redirect_uri'
    );
  }

  // The wallet brings the SAME browser back, where the person confirms the link.
  const completed = await followAndLink(app, jar, redirectUri);
  // The heading is what says "linked": this leg's refusal page answers 200 too.
  if (
    completed.statusCode !== 200 ||
    !completed.body.includes(WALLET_LINKED_TITLE)
  ) {
    throw new Error(
      `the wallet link did not complete (${completed.statusCode})`
    );
  }

  return { userId, jar };
}

/** What a followed `redirect_uri` answered. */
export interface FollowedRedirect {
  readonly statusCode: number;
  readonly body: string;
  readonly headers: Record<string, string | string[] | number | undefined>;
}

/**
 * Follow a `redirect_uri` the Response Endpoint handed the wallet, as the
 * BROWSER holding `jar` (#405, OID4VP 1.0 §8.2 / HAIP 1.0 §5.1).
 *
 * The URI is absolute and under `JWT_ISSUER`; the server is in-process, so
 * only its path and query are injected — asserting the origin is the suite's
 * job, and it is worth asserting separately (a `redirect_uri` under any other
 * host would be a wallet sent elsewhere). The jar's cookies go with the
 * request and whatever the landing sets (the session cookie, on success) is
 * absorbed, so the SAME jar can then poll and mint tokens as the original tab
 * would. A fresh jar models the wallet opening a different browser.
 */
export async function followRedirect(
  app: FastifyInstance,
  jar: CookieJar,
  redirectUri: string
): Promise<FollowedRedirect> {
  const target = new URL(redirectUri);
  const response = await app.inject({
    method: 'GET',
    url: `${target.pathname}${target.search}`,
    headers: {
      ...(jar.header() === undefined ? {} : { cookie: jar.header() as string }),
    },
  });
  jar.absorb(response.headers['set-cookie']);
  return {
    statusCode: response.statusCode,
    body: response.body,
    headers: response.headers,
  };
}

/** The heading of the page a link's return leg shows (`WALLET_LINK_CONFIRM_TITLE`). */
export const WALLET_LINK_CONFIRM_TITLE = 'Link this wallet credential?';

/**
 * Answer the page a link's return leg showed, as the browser holding `jar`
 * posts its form (ADR-013 as amended 2026-12-26).
 *
 * @throws Error when `page` is not that page.
 */
export async function answerLinkConfirmation(
  app: FastifyInstance,
  jar: CookieJar,
  page: FollowedRedirect,
  decision: 'link' | 'cancel',
  headers: Record<string, string> = { 'sec-fetch-site': 'same-origin' }
): Promise<FollowedRedirect> {
  const action = /<form method="post" action="([^"]+)"/.exec(page.body)?.[1];
  const token = /name="token" value="([^"]+)"/.exec(page.body)?.[1];
  if (action === undefined || token === undefined) {
    throw new Error(
      `the return leg asked nothing about the link (${page.statusCode})`
    );
  }
  const response = await app.inject({
    method: 'POST',
    url: action,
    headers: {
      ...headers,
      'content-type': 'application/x-www-form-urlencoded',
      ...(jar.header() === undefined ? {} : { cookie: jar.header() as string }),
    },
    payload: new URLSearchParams({ token, decision }).toString(),
  });
  jar.absorb(response.headers['set-cookie']);
  return {
    statusCode: response.statusCode,
    body: response.body,
    headers: response.headers,
  };
}

/** {@link followRedirect} for a link, and the person's yes on the page it shows. */
export async function followAndLink(
  app: FastifyInstance,
  jar: CookieJar,
  redirectUri: string
): Promise<FollowedRedirect> {
  return answerLinkConfirmation(
    app,
    jar,
    await followRedirect(app, jar, redirectUri),
    'link'
  );
}

/**
 * Move a flow's wallet-side signal `at` timestamp INTO THE PAST by `byMs`,
 * in the app's own Redis (#405).
 *
 * The login state machine rejects a same-device presentation whose redirect
 * was never followed once `Date.now() > signal.at + WALLET_RETURN_CODE_TTL_MS`
 * (HAIP 1.0 §5.1). That deadline is three minutes, which no E2E should wait
 * for; rewriting the stored timestamp is the deterministic way to reach it,
 * and it is the SAME record the poll reads, so the outcome asserted is the
 * server's own decision and not a clock the harness faked into the process.
 * Written back through the app's own session utilities with the TTL the
 * server publishes the signal under, so nothing about the record but `at`
 * changes.
 *
 * @throws Error when the flow or its signal record does not exist.
 */
export async function backdateWalletPresentationSignal(
  app: FastifyInstance,
  handle: string,
  byMs: number
): Promise<void> {
  const flow = await readWalletFlowRecord(app, handle);
  const key = WALLET_SIGNAL_SESSION_KEY(flow.stateHash);

  const record =
    await app.sessionUtils.getSession<Record<string, unknown>>(key);
  if (record === null) {
    throw new Error(
      'no wallet presentation signal has been published for the flow'
    );
  }
  if (typeof record['at'] !== 'number')
    throw new Error('the signal record carries no timestamp');

  await app.sessionUtils.setSession(
    key,
    { ...record, at: record['at'] - byMs },
    Math.floor(WALLET_LOGIN_FLOW_TTL_MS / 1000)
  );
}

/**
 * Turn a started wallet LINK flow into the state a CROSS-device link left
 * before linking became same-device only (ADR-013 as amended 2026-11-07): no
 * `sameDevice` on the Redis flow record, and `same_device = false` on its
 * `oid4vp_request_states` row, so the Response Endpoint answers the wallet
 * `{}` as it did for a QR flow. No route starts such a flow any more; this is
 * how a suite models one still pending across the upgrade.
 *
 * Written back through the app's own session utilities with the flow TTL, and
 * through the app's own pool, so the server reads exactly what was written.
 *
 * @throws Error when the flow does not exist or is not a link flow.
 */
export async function makeLegacyCrossDeviceLinkFlow(
  app: FastifyInstance,
  handle: string
): Promise<void> {
  const key = WALLET_FLOW_SESSION_KEY(handle);
  const record =
    await app.sessionUtils.getSession<Record<string, unknown>>(key);
  if (record === null)
    throw new Error(`no wallet flow record for handle ${handle}`);
  if (record['mode'] !== 'link')
    throw new Error('the flow is not a wallet LINK flow');

  const { sameDevice: _sameDevice, ...legacy } = record;
  await app.sessionUtils.setSession(
    key,
    legacy,
    Math.floor(WALLET_LOGIN_FLOW_TTL_MS / 1000)
  );
  await app.dbPool.query(
    'UPDATE oid4vp_request_states SET same_device = false WHERE state_hash = $1',
    [record['stateHash']]
  );
}

/**
 * The five entities `helpers/html.ts` escapes, reversed — for asserting page
 * COPY (an apostrophe renders as `&#39;`) rather than wire bytes.
 *
 * `&amp;` is decoded LAST, and that order is load-bearing: decoding it first
 * would turn an escaped `&amp;lt;` into `&lt;` and then into `<`, unescaping a
 * literal the page had deliberately escaped (CodeQL `js/double-escaping`).
 */
export function decodeHtmlEntities(value: string): string {
  return value
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&');
}

/**
 * A page with its per-request CSP nonces blanked, for byte-comparing two
 * renders of what must be ONE refusal page (#405).
 *
 * A server-rendered page carries `nonce="…"` on each inline `<style>` and
 * `<script>` it has, minted per request; two renders of the same page
 * therefore differ in exactly those values and nothing else. Comparing with the nonces
 * blanked is the strongest statement the wire allows: identical markup,
 * identical copy, identical links.
 */
export function withoutNonces(html: string): string {
  return html.replace(/nonce="[^"]*"/g, 'nonce=""');
}

/** Whether a redirect of `/oauth/authorize` leads to a ceremony page rather than to the client. */
export function leadsToCeremonyPage(response: LightMyRequestResponse): boolean {
  const { pathname } = new URL(
    String(response.headers['location']),
    REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER']
  );
  return pathname.startsWith(CEREMONY_PAGE_PREFIX);
}

/**
 * Allow the consent step `authorize`, a redirect of `/oauth/authorize`, leads
 * to, with "Remember this decision" on, as the person would, and return where
 * the browser goes next: the client's redirect URI with the code. An agent
 * client always gets the step, even under a stored consent (ADR-015 Decision
 * 11, #845).
 *
 * @param cookie - the `cookie` header the authorization request was sent with;
 *   the flow cookie its answer set goes with it.
 */
export async function allowConsentStep(
  app: FastifyInstance,
  cookie: string,
  authorize: LightMyRequestResponse
): Promise<string> {
  const jar = new CookieJar();
  jar.absorb(cookie.split('; '));
  jar.absorb(authorize.headers['set-cookie']);
  const browser = {
    jar,
    interactionId: interactionIdOf(authorize, 'the authorization request'),
  };
  const allowed = await answerInteractionStep(app, browser, {
    type: CONSENT_STEP,
    decision: 'allow',
    remember: true,
  });
  assertStatus(allowed, 200, 'the consent step');
  const answer = allowed.json<InteractionAnswerResult>();
  if (answer.result !== 'redirect') {
    throw new Error(
      `the consent decision goes on at ${answer.interaction.step}`
    );
  }
  return answer.location;
}

/** A PKCE pair, S256 — the only method QAuth accepts. */
export function pkcePair(): {
  readonly verifier: string;
  readonly challenge: string;
} {
  const verifier = randomBytes(32).toString('base64url');
  return {
    verifier,
    challenge: createHash('sha256').update(verifier).digest('base64url'),
  };
}

/** Decode a JWT payload without verifying — for asserting CLAIMS, never trust. */
export function decodeJwtClaims(token: string): Record<string, unknown> {
  const payload = token.split('.')[1];
  if (payload === undefined) throw new Error('not a compact JWS');
  return JSON.parse(
    Buffer.from(payload, 'base64url').toString('utf8')
  ) as Record<string, unknown>;
}
