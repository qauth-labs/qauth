import { randomUUID } from 'node:crypto';

import rateLimit from '@fastify/rate-limit';
import swagger from '@fastify/swagger';
import Fastify, {
  type FastifyBaseLogger,
  type FastifyInstance,
  type FastifyPluginAsync,
  LogController,
} from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
  type ZodTypeProvider,
} from 'fastify-type-provider-zod';

import { env } from '../../config/env';
import {
  familyDocument,
  familyDocumentPath,
  type OpenApiDocument,
} from '../api-conventions/family-documents';
import type { OperationRegistry } from '../helpers/admin-operations';
import { closeWithApp } from '../helpers/listener-close';
import {
  adminAddressRateLimitKey,
  adminAddressTokenRefusalRateLimitKey,
  adminSubjectRateLimitKey,
} from '../helpers/realm-rate-limit';
import {
  answerClientError,
  answerFrameworkError,
  answerRouteNotFound,
  answerUnknownRouteBeforeBody,
  requestDeadlineOptions,
} from '../helpers/request-bounds';
import {
  ADMIN_TOKEN_REFUSAL_RATE_LIMIT,
  DEFAULT_ADMIN_RATE_LIMIT,
} from '../plugins/admin-operations';
import errorHandler from '../plugins/error-handler';
import { requestIdPlugin } from '../plugins/request-id';
import { securityHeadersPlugin } from '../plugins/security-headers';
import { administrationRoutes } from './administration/routes';
import { agentRoutes } from './agents/routes';
import { approvalRoutes } from './approvals/routes';
import { cimdRoutes } from './cimd/routes';
import { clientLogoRoutes } from './clients/logo-routes';
import { clientRoutes } from './clients/routes';
import { clientRoleRoutes } from './clients/service-account-role-routes';
import { eventRoutes } from './events/routes';
import { exportRoutes } from './exports/routes';
import { adminHandlerEgress, adminHandlerRepositories } from './handler-scope';
import { importRoutes } from './imports/routes';
import { realmKeyRoutes } from './keys/routes';
import { mapperRoutes } from './mappers/routes';
import { adminOpenapiOptions } from './openapi-options';
import {
  AdminCallsInFlight,
  adminDpopService,
  adminPipeline,
} from './pipeline';
import { pluginKeyRoutes } from './plugins/key-routes';
import { pluginRoutes } from './plugins/routes';
import { brandLogoRoutes } from './realms/brand-logo-routes';
import { realmLifecycleRoutes } from './realms/lifecycle-routes';
import { realmRoutes } from './realms/routes';
import { resourceServerRoutes } from './resource-servers/routes';
import { groupRoutes } from './roles-groups/groups-routes';
import { roleRoutes } from './roles-groups/roles-routes';
import { scopeRoutes } from './scopes/routes';
import { searchRoutes } from './search/routes';
import { secretRoutes } from './secrets/routes';
import { serverInfoRoutes } from './server-info/routes';
import { realmSessionRoutes } from './sessions/routes';
import { upstreamProviderRoutes } from './upstream-providers/provider-routes';
import { upstreamProviderMapperRoutes } from './upstream-providers/routes';
import { userRoutes } from './users/routes';
import { webhookRoutes } from './webhooks/routes';

/**
 * THE ADMIN LISTENER (ADR-019 Decisions 7 and 8, issue #511).
 *
 * The admin API runs on its own Fastify instance, a second HTTP server of the
 * process, bound to ADMIN_API_HOST and ADMIN_API_PORT (loopback by default),
 * on a process that holds the `admin` service role with ADMIN_API_ENABLED on.
 * Its routes register only there: the public listener refuses to boot an
 * admin route and answers 404 for every admin path, but for a CORS preflight,
 * which it answers as on any other path.
 *
 * `main.ts` builds the instance with {@link createAdminServer}, hands it to
 * the app, and listens on it once the app is ready. The app installs the
 * admin API on it with {@link installAdminApi}, sharing its own database,
 * cache, signer and JWT decorators, and closes it with the public listener.
 *
 * The listener grants nothing for a caller's network position: every route
 * sits behind the admin pipeline (`./pipeline.ts`), whose first stage refuses
 * a call without a DPoP-bound admin token and a proof made with its key for
 * ADMIN_API_BASE_URL and the request's path (#520). The one exception is its
 * OpenAPI document, which describes the routes and holds no realm data.
 */

/** The admin API's OpenAPI document, served on the admin listener only. */
export const ADMIN_OPENAPI_PATH = familyDocumentPath('admin');

/**
 * The route modules of the admin API, each registered behind the pipeline:
 * the approval routes (#512), which every registry built with
 * `createAdminOperationRegistry` holds the operations of, the seal route of a
 * security operation's secrets (#984), the realm routes that read a realm and
 * update its policies (#517), the AuthMethod plugin routes (#600) and their
 * client-assertion key routes (#1073), the account routes (#1052), the
 * client routes (#632) and the client logo routes (#1511), the resource server routes (#1087), the
 * upstream provider routes (#714) and their mapper routes (#713), the role and
 * group routes (#1324) and those of the roles a client's service account
 * holds (#1511), the realm-file
 * import's dry run (#518), the realm-file export (#530), the webhook
 * subscription routes (#537), the event read (#539), the realm lifecycle
 * routes (#694), the administration of admins (#1320), the server info
 * (#677), the CIMD validator (#604), the search box and token inspector
 * (#607), the routes of a realm's keys and of its sessions (#1510), and those of
 * a user's agents (#1704), whose operations `ADMIN_OPERATIONS` holds.
 */
export const ADMIN_ROUTE_MODULES: readonly FastifyPluginAsync[] = Object.freeze(
  [
    approvalRoutes,
    secretRoutes,
    realmRoutes,
    realmLifecycleRoutes,
    brandLogoRoutes,
    pluginRoutes,
    pluginKeyRoutes,
    userRoutes,
    clientRoutes,
    clientLogoRoutes,
    cimdRoutes,
    searchRoutes,
    resourceServerRoutes,
    scopeRoutes,
    mapperRoutes,
    upstreamProviderRoutes,
    upstreamProviderMapperRoutes,
    roleRoutes,
    groupRoutes,
    clientRoleRoutes,
    importRoutes,
    exportRoutes,
    webhookRoutes,
    eventRoutes,
    administrationRoutes,
    serverInfoRoutes,
    realmKeyRoutes,
    realmSessionRoutes,
    agentRoutes,
  ]
);

/**
 * The id of an admin request: always one the server makes, never the
 * caller's. The audit row records it as its `trace_id`, in an append-only
 * log, so a caller cannot choose it, reuse another request's, or make it
 * longer than the column. It is echoed in REQUEST_ID_HEADER and every problem
 * document, so a caller still learns it.
 */
export function adminRequestId(): string {
  return randomUUID();
}

/** Options for {@link createAdminServer}. */
export interface AdminServerOptions {
  /** The logger the listener writes to: in `main.ts`, the public server's, as a child. */
  readonly loggerInstance?: FastifyBaseLogger;
}

/**
 * Build the admin listener's Fastify instance, with the server-wide rules of
 * `main.ts`'s public instance:
 *
 * - the Zod validator and serializer compilers, set before any route, so ajv
 *   (and with it `fast-uri`) never validates an admin request;
 * - HTTP/1.1 only;
 * - REQUEST_TIMEOUT_MS bounds an unfinished request;
 * - an unknown path is answered before its body is read, with the
 *   `not_found` problem document, and the router's refusals and unreadable
 *   requests answer problem documents too;
 * - every answer carries the security headers, those of the root itself
 *   included (`plugins/security-headers.ts`, #1854);
 * - every request has an id the server made ({@link adminRequestId});
 * - `request.ip`, which keys the per-address ceilings and which an admin event
 *   records, is the TCP peer, unless ADMIN_API_TRUST_PROXY names it (#1931):
 *   then it is the client that proxy reports in `X-Forwarded-For`. A caller at
 *   a named address can pick a new one per request and escape the ceilings, so
 *   the setting names the proxy alone, and it never falls back to
 *   `TRUST_PROXY`, which names the public listener's proxies. Fastify then
 *   takes `request.host` and `request.protocol` from that proxy too, but no
 *   answer, check or link of the listener reads them (the request's log line
 *   shows the host): a DPoP proof is checked against ADMIN_API_BASE_URL.
 *
 * No HEAD route is added for a GET route: the admin API serves none.
 */
export function createAdminServer(
  options: AdminServerOptions = {}
): FastifyInstance {
  const server = Fastify({
    ...(options.loggerInstance === undefined
      ? { logger: false }
      : { loggerInstance: options.loggerInstance }),
    requestIdHeader: false,
    genReqId: adminRequestId,
    logController: new LogController({ requestIdLogLabel: 'reqId' }),
    trustProxy: env.ADMIN_API_TRUST_PROXY,
    routerOptions: { ignoreTrailingSlash: true },
    exposeHeadRoutes: false,
    ...requestDeadlineOptions(env.REQUEST_TIMEOUT_MS),
    frameworkErrors: answerFrameworkError,
    clientErrorHandler: answerClientError,
  }).withTypeProvider<ZodTypeProvider>();
  // The listener makes every request id itself (`adminRequestId`), so
  // Fastify's `requestIdHeader` stays unset: the root's own answers echo the
  // id in this header instead.
  server.decorate('requestIdEchoHeader', env.REQUEST_ID_HEADER);
  server.setValidatorCompiler(validatorCompiler);
  server.setSerializerCompiler(serializerCompiler);
  // The security headers first (#1854): they are set in an `onRequest` hook, so
  // the hook that answers an unknown path must run after it, and is added once
  // the plugin has loaded.
  void server.register(securityHeadersPlugin).after(() => {
    server.addHook('onRequest', answerUnknownRouteBeforeBody);
  });
  server.setNotFoundHandler(answerRouteNotFound);
  // A PATCH body of the admin API is a JSON Merge Patch (API conventions).
  server.addContentTypeParser(
    'application/merge-patch+json',
    { parseAs: 'string' },
    server.getDefaultJsonParser('error', 'error')
  );
  return server;
}

/**
 * How long the admin listener waits for its calls in flight when the server
 * closes, before it closes their connections: under the 10 s Fastify gives a
 * `preClose` hook, so the server's own close never times out.
 */
export const ADMIN_CLOSE_GRACE_MS = 8_000;

/**
 * How long a closing admin listener may take in all: after the grace, it
 * waits for the audit rows of the calls whose connections it closed, until
 * then and no longer, still under the 10 s of the `preClose` hook.
 */
export const ADMIN_CLOSE_BUDGET_MS = 9_500;

/** How often a closing admin listener closes the connections that went idle. */
const IDLE_SWEEP_MS = 50;

/**
 * Close the admin listener: it takes no new call, lets each call in flight
 * finish, and resolves once every connection is closed. A keep-alive
 * connection would hold the close open once its last answer is sent, until
 * the client let it go, so each connection is closed as soon as it is idle,
 * and any still open after {@link ADMIN_CLOSE_GRACE_MS} is closed then.
 *
 * Closing a connection does not stop its call: the handler runs on, and its
 * audit row still needs the database. So the close then waits, up to
 * {@link ADMIN_CLOSE_BUDGET_MS} from its start, until no call owes a row
 * (`calls`), and logs the calls that still do.
 */
export async function closeAdminServer(
  admin: FastifyInstance,
  calls?: AdminCallsInFlight
): Promise<void> {
  const started = Date.now();
  const closing = admin.close();
  const sweep = setInterval(
    () => admin.server.closeIdleConnections(),
    IDLE_SWEEP_MS
  );
  const deadline = setTimeout(
    () => admin.server.closeAllConnections(),
    ADMIN_CLOSE_GRACE_MS
  );
  try {
    await closing;
  } finally {
    clearInterval(sweep);
    clearTimeout(deadline);
  }
  if (calls === undefined) return;
  if (
    !(await calls.drained(
      Math.max(0, started + ADMIN_CLOSE_BUDGET_MS - Date.now())
    ))
  ) {
    admin.log.warn(
      { calls: calls.size },
      'The admin listener closed while calls still owed their audit rows: rows not written yet are lost'
    );
  }
}

/** Options for {@link installAdminApi}. */
export interface AdminApiOptions {
  /**
   * TEST SUPPORT — the operation registry the pipeline classifies against,
   * built with `createAdminOperationRegistry` so it holds the approval
   * operations. The server's own when unset, which `main.ts` never sets.
   */
  readonly registry?: OperationRegistry;
  /**
   * TEST SUPPORT — routes registered behind the pipeline beside the admin
   * API's own, such as a fixture operation. `main.ts` never sets it.
   */
  readonly routes?: (scope: FastifyInstance) => void | Promise<void>;
}

/** The Redis key prefix of the listener's ceilings, apart from the public listener's. */
const ADMIN_RATE_LIMIT_NAMESPACE = 'qauth-admin-rate-limit-';

/**
 * The listener's request ceilings (#511), its own, whatever the public
 * listener's RATE_LIMIT_MAX and RATE_LIMIT_WINDOW say: each allows
 * `DEFAULT_ADMIN_RATE_LIMIT` (100 a minute), but the second one below, which
 * allows `ADMIN_TOKEN_REFUSAL_RATE_LIMIT` (1,000 a minute). RATE_LIMIT_ENABLED
 * only chooses where the counts live: in the server's Redis, under a prefix of
 * their own, or in memory.
 *
 * - Per client address, every call the token guard refuses: past that count,
 *   the pipeline refuses a call that presents no DPoP token before the guard
 *   (`refusalsByAddress`).
 * - Per client address, the calls the token guard refuses that present a DPoP
 *   token: past that count, the pipeline refuses a call that presents one
 *   before the guard as well, a valid one included (`tokenRefusalsByAddress`).
 *   The admin console calls from one address for all its users, so the count
 *   is far above what their expired sessions reach.
 * - Per token subject, every call, right after the guard (`callsBySubject`).
 * - Per client address, every call to the OpenAPI document, which needs no
 *   token (`openapiDocument`, a route's own `config.rateLimit`).
 *
 * Each refuses before the realm is read, so a refused call writes no audit
 * row.
 */
async function registerCeilings(
  admin: FastifyInstance,
  source: FastifyInstance
) {
  const limits = {
    max: DEFAULT_ADMIN_RATE_LIMIT.max,
    timeWindow: DEFAULT_ADMIN_RATE_LIMIT.timeWindow,
  };
  await admin.register(rateLimit, {
    global: false,
    ...(env.RATE_LIMIT_ENABLED ? { redis: source.redis } : {}),
    nameSpace: ADMIN_RATE_LIMIT_NAMESPACE,
    ...limits,
  });
  return {
    refusalsByAddress: admin.createRateLimit({
      ...limits,
      keyGenerator: adminAddressRateLimitKey,
    }),
    tokenRefusalsByAddress: admin.createRateLimit({
      max: ADMIN_TOKEN_REFUSAL_RATE_LIMIT.max,
      timeWindow: ADMIN_TOKEN_REFUSAL_RATE_LIMIT.timeWindow,
      keyGenerator: adminAddressTokenRefusalRateLimitKey,
    }),
    callsBySubject: admin.createRateLimit({
      ...limits,
      keyGenerator: adminSubjectRateLimitKey,
    }),
    openapiDocument: { ...limits, keyGenerator: adminAddressRateLimitKey },
  };
}

/**
 * Install the admin API on `admin`, the instance {@link createAdminServer}
 * built, from `source`, the app scope that registered the database, cache,
 * signer, DPoP and JWT plugins: the listener shares their decorators, so one
 * pool, one Redis client and one signer serve both listeners. Its DPoP
 * service is its own ({@link adminDpopService}).
 *
 * In order: the shared decorators; the error handler of the app, so every
 * error is a problem document; the request id; the OpenAPI collector; the
 * request ceilings; the pipeline with the routes behind it; and the OpenAPI
 * document, last, outside the pipeline, with a ceiling of its own. The
 * security headers are on `admin` already ({@link createAdminServer}).
 *
 * `admin` stops accepting requests when `source` begins to close, before the
 * database closes: the app's `preClose` hook closes it
 * ({@link closeAdminServer}), at the same time as the internal listener
 * (`helpers/listener-close.ts`), so the two graces do not add up.
 */
export async function installAdminApi(
  admin: FastifyInstance,
  source: FastifyInstance,
  options: AdminApiOptions = {}
): Promise<void> {
  admin.decorate('db', source.db);
  admin.decorate('dbPool', source.dbPool);
  // Inside a handler, each refuses a call that does not pass the handler's
  // transaction (`./handler-scope.ts`): one connection per call, audited.
  admin.decorate('repositories', adminHandlerRepositories(source.repositories));
  admin.decorate('redis', source.redis);
  admin.decorate('signer', source.signer);
  // Its own DPoP service, whose proofs name ADMIN_API_BASE_URL (#520): the
  // token guard checks every call's proof with it, and its error handler
  // names its algorithms in each challenge.
  admin.decorate('dpop', adminDpopService(source, env.ADMIN_API_BASE_URL));
  admin.decorate('jwtUtils', source.jwtUtils);
  admin.decorate('verifyRequestAccessToken', source.verifyRequestAccessToken);
  // The AuthMethod plugins as their manifests describe them (#950), which the
  // plugin operations list, enable and configure. Never `authMethodPlugins`,
  // the plugins' code, even where the process serves sign-in too.
  admin.decorate(
    'authMethodPluginDescriptions',
    source.authMethodPluginDescriptions
  );
  // The signer's custody of a provider plugin's client-assertion keys
  // (#1073), `null` on a process that holds no KEK, which the plugin key
  // operations import and switch through.
  admin.decorate('upstreamClientKeys', source.upstreamClientKeys ?? null);
  // The signer's custody of the webhook subscriptions' secrets (#537),
  // `null` on a process that holds no KEK, which the webhook operations
  // generate, rotate and delete them through; and the egress client, which
  // checks a subscription's URL when an admin sets it.
  admin.decorate('webhookSecrets', source.webhookSecrets ?? null);
  // The signer's provisioning of a new realm's keys (#694), `null` on a
  // process that holds no KEK, which the realm creation and the sandbox
  // creation give the new realm its keys through.
  admin.decorate('realmKeyProvisioning', source.realmKeyProvisioning ?? null);
  // The signer's key rotation (#1510), `null` on a process that holds no KEK,
  // which an admin's rotation and retirement of a realm's key run through; and
  // this node's `kid` denylist, which learns a retired key once its retirement
  // commits.
  admin.decorate('keyRotation', source.keyRotation ?? null);
  admin.decorate('keyDenylist', source.keyDenylist ?? null);
  admin.decorate('egress', adminHandlerEgress(source.egress));
  // The realm policy store and whether a realm secret is set (#516, #529),
  // which the realm operations read and write a realm's policies through
  // (#517). The secret store's values stay with the app's mail sender.
  admin.decorate('policyStore', source.policyStore);
  // The realm the process creates at start, by its id, which `realms.delete`
  // refuses to delete (#1836). The boot step fills it in once `source` is
  // ready; a process that runs no such step has none.
  admin.decorate(
    'defaultRealm',
    source.hasDecorator('defaultRealm') ? source.defaultRealm : { id: null }
  );
  admin.decorate('realmSecretStore', source.realmSecretStore);
  // The password hasher, which hashes the secret of a client an admin
  // registers (#632).
  admin.decorate('passwordHasher', source.passwordHasher);
  // Whether this server signs in with passkeys (WEBAUTHN_ENABLED, #651): an
  // admin asks an account for a passkey only where a sign-in can register
  // one (#700).
  admin.decorate('passkeySignIn', source.passkeySignIn === true);
  // The realm's sign-in policy (#1504): an admin asks an account for a
  // passkey only where the realm allows them too.
  admin.decorate('signInPolicy', source.signInPolicy);
  // The realms' mail sender, which mails the invitation of an account an
  // admin creates (#1322). A process with the admin role registers it.
  if (source.hasDecorator('emailService')) {
    admin.decorate('emailService', source.emailService);
  }
  // The process's one metrics registry, which counts the notices an admin's
  // change could not send (#693).
  admin.decorate('metrics', source.metrics);
  // The approval page's factor (#617): the passkey factor (#623), `null`
  // while passkeys are off. The approval list judges rule 4 of the two-admin
  // rule with the credentials it holds for the caller (#1321), read in the
  // handler's transaction.
  admin.decorate(
    'approvalFactor',
    source.hasDecorator('approvalFactor') ? source.approvalFactor : null
  );
  // The realm resolver's host cache, which a realm lifecycle operation
  // (#694) clears once its change commits, so this process answers a
  // disabled, deleted or re-hosted realm's hosts at once. A process without
  // the public routes has none.
  if (source.hasDecorator('realmHostCache')) {
    admin.decorate('realmHostCache', source.realmHostCache);
  }
  // The realm of a request: the one its token's issuer names while the token
  // guard runs, then the one its path names. Never a host's.
  admin.decorateRequest('realm', null);
  admin.decorateRequest('realmHost', null);

  // Every challenge in the `DPoP` scheme: the listener takes no Bearer token.
  await admin.register(errorHandler, { dpopOnly: true });
  await admin.register(requestIdPlugin);
  await admin.register(swagger, adminOpenapiOptions);

  const ceilings = await registerCeilings(admin, source);

  const calls = new AdminCallsInFlight();
  await admin.register(adminPipeline, {
    ...(options.registry === undefined ? {} : { registry: options.registry }),
    refusalsByAddress: ceilings.refusalsByAddress,
    tokenRefusalsByAddress: ceilings.tokenRefusalsByAddress,
    callsBySubject: ceilings.callsBySubject,
    calls,
    routes: async (scope) => {
      for (const module of ADMIN_ROUTE_MODULES) await scope.register(module);
      await options.routes?.(scope);
    },
  });

  // The one route no token guards: every call counts against its address.
  // It serves the admin family's document (#525), cut from the listener's
  // own once, as the exporter writes it.
  let document: OpenApiDocument | undefined;
  admin.get(
    ADMIN_OPENAPI_PATH,
    { schema: { hide: true }, config: { rateLimit: ceilings.openapiDocument } },
    async () =>
      (document ??= familyDocument(admin.swagger() as OpenApiDocument, 'admin'))
  );

  closeWithApp(source, () => closeAdminServer(admin, calls));
}
