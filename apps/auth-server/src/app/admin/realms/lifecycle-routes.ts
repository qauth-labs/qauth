import {
  BadRequestError,
  NotFoundError,
  PreconditionFailedError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import {
  InvalidRealmHostError,
  normaliseRealmHost,
} from '@qauth-labs/shared-validation';
import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyRequest,
} from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { ifMatchHeadersSchema } from '../../api-conventions/conditional-requests';
import { readPage } from '../../api-conventions/cursor';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import { rfc3339 } from '../../api-conventions/time';
import { adminEnrolmentUrl } from '../../helpers/admin-administration';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { BUILT_IN_ROLES } from '../../helpers/admin-roles';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { RealmLifecycleConflictError } from '../../helpers/realm-lifecycle-errors';
import type { RealmRow } from '../../helpers/request-realm';
import {
  createSandboxRealm,
  type SandboxRealmTransaction,
} from '../../helpers/sandbox-realm';
import { requestClassification } from '../../plugins/admin-operations';
import {
  EVERY_REALM,
  refuseGrantBeyondGranter,
} from '../administration/operations';
import { TWO_ADMIN_WINDOW_MS } from '../approvals/two-admin';
import { emitAdminChangeEvent } from '../change-event';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminCaller,
  type AdminChange,
  adminTransaction,
  afterAdminCommit,
  recordAdminChange,
  recordUnchanged,
  requestAdminCaller,
} from '../pipeline';
import {
  DEFAULT_SPLIT_ENROLMENT_MINUTES,
  issuerHostOf,
  MAX_SPLIT_ENROLMENT_MINUTES,
  orRealmBusy,
  readDeletionState,
  REALM_LIFECYCLE_OPERATION_IDS,
  type RealmDeletionState,
  SPLIT_ENROLMENT_ROLE,
} from './lifecycle-operations';
import { readableRealms } from './readable-realms';
import { realmIdentity, realmResource, realmSchema } from './routes';

/**
 * THE REALM LIFECYCLE ROUTES OF THE ADMIN API (ADR-019 Decisions 1, 7 and 11,
 * ADR-020 §4, issue #694):
 *
 *   GET    /admin/v1-rc.0/realms/{operatorRealmId}/realms  — realms.list
 *   POST   /admin/v1-rc.0/realms/{operatorRealmId}/realms  — realms.create
 *   POST   /admin/v1-rc.0/realms/{realmId}/disable         — realms.disable
 *   POST   /admin/v1-rc.0/realms/{realmId}/enable          — realms.enable
 *   DELETE /admin/v1-rc.0/realms/{realmId}                 — realms.delete, If-Match required
 *   POST   /admin/v1-rc.0/realms/{realmId}/hosts           — realms.hosts.add
 *   DELETE /admin/v1-rc.0/realms/{realmId}/hosts/{host}    — realms.hosts.remove
 *   POST   /admin/v1-rc.0/realms/{realmId}/sandbox         — realms.sandbox.create
 *   GET    /admin/v1-rc.0/realms/{realmId}/sandbox         — realms.sandbox.get
 *   POST   /admin/v1-rc.0/realms/{operatorRealmId}/split   — realms.operator.split
 *
 * Every admin route acts on the realm its path names (`../route-placement.ts`).
 * The list, a new realm and the operator-realm split act on the deployment,
 * so they sit under the operator realm's path, and their audit rows join its
 * chain; under any other realm's path they are 404.
 *
 * In simple mode the default realm is the operator realm (ADR-019 Decision
 * 1), and adding a second realm splits the two: while the operator realm is
 * the deployment's only realm, `realms.create` is refused (409) and the
 * operator-realm split comes first. The split creates the operator realm as
 * a realm of its own, on its own permanent issuer host, moves the operator
 * flag to it in the same transaction, revokes the grants on every realm the
 * old operator realm's accounts held, which no longer grant anything, and
 * enrols the new operator realm's first admin, whose one-time enrolment URL
 * the answer carries once. It runs once: with a realm next to the operator
 * realm it is refused (409). Each other route acts on the realm it
 * names, and its audit row joins that realm's chain, a deletion's included:
 * the audit log keeps a deleted realm's rows.
 *
 * Each change is recorded as the call's audit row diff and as an
 * `admin.change_applied` event in the same transaction: in the chain of the
 * realm the path names, but for a deletion, whose event joins the operator
 * realm's chain, which the admin API still reads once the realm is gone.
 *
 * A realm's issuer and its issuer host are set when it is created and never
 * change: no route takes an issuer for an existing realm, and the issuer host
 * is never removed (409). A host already taken, by any realm and of either
 * kind, is 409 (`already_exists`); a host that cannot be one, a wildcard
 * among them, is 422 naming the member.
 *
 * Once a change commits, this process's host cache is cleared, so the realm's
 * hosts answer as they now are; another node's cache holds a host it already
 * read for up to its time to live (30 seconds).
 *
 * A new realm, and a new sandbox, get their keys in the transaction that
 * creates them, from the signer's custody (`fastify.realmKeyProvisioning`):
 * a process that holds no signer answers 503, and creates nothing.
 */

const OPERATOR_REALM_PATH = '/admin/v1-rc.0/realms/:realmId/realms';
const REALM_PATH = '/admin/v1-rc.0/realms/:realmId';
const HOSTS_PATH = `${REALM_PATH}/hosts`;
const HOST_PATH = `${HOSTS_PATH}/:host`;
const SANDBOX_PATH = `${REALM_PATH}/sandbox`;
const OPERATOR_SPLIT_PATH = `${REALM_PATH}/split`;

/** The cursors of the realm list carry this name. */
const REALM_LIST = 'admin.realms';

/** The longest host name (RFC 1035 §2.3.4). */
const MAX_HOST_LENGTH = 253;

const realmParams = z.object({ realmId: pathIdSchema });
const hostParams = z.object({
  realmId: pathIdSchema,
  host: z.string().min(1).max(MAX_HOST_LENGTH).meta({
    description:
      'The endpoint host, in any case; it is matched in its stored form.',
  }),
});

const isoTime = z.iso.datetime();

/** A realm row, as the realms repository reads it. */
type Realm = RealmRow;

/** One realm of the list: what tells it apart, without its policies. */
const realmSummarySchema = z
  .object({
    id: z.uuid(),
    name: z.string(),
    enabled: z.boolean(),
    operator: z
      .boolean()
      .meta({ description: 'Whether this is the operator realm.' }),
    createdAt: isoTime,
    updatedAt: isoTime,
    ...realmIdentity,
    sandboxOf: z.uuid().nullable().meta({
      description: 'The live realm this realm is the sandbox of, or null.',
    }),
  })
  .meta({ id: 'AdminRealmSummary' });

type RealmSummary = z.infer<typeof realmSummarySchema>;

const realmPageSchema = pageSchema(realmSummarySchema).meta({
  id: 'AdminRealmPage',
});

/** The name and the issuer of a new realm, or of a new sandbox. */
const creationBodyFields = {
  name: z.string().min(1).max(255).meta({
    description: "The realm's name, unique across the deployment's realms.",
  }),
  issuer: z.string().min(1).max(2048).meta({
    description:
      'The realm’s issuer: an https URL (plain http on localhost only) with no user name, password, trailing slash, query or fragment. Its host becomes the realm’s issuer host, which is permanent and unique across every realm, never an IP literal or a wildcard.',
  }),
};

const realmCreateBodySchema = z
  .strictObject(creationBodyFields)
  .meta({ id: 'AdminRealmCreateRequest' });

const sandboxCreateBodySchema = z
  .strictObject(creationBodyFields)
  .meta({ id: 'AdminSandboxRealmCreateRequest' });

const operatorSplitBodySchema = z
  .strictObject({
    ...creationBodyFields,
    enrolmentExpiresInMinutes: z
      .number()
      .int()
      .min(1)
      .max(MAX_SPLIT_ENROLMENT_MINUTES)
      .optional()
      .meta({
        description: `Minutes until the first admin's enrolment URL expires, 1 to ${MAX_SPLIT_ENROLMENT_MINUTES}. Default: ${DEFAULT_SPLIT_ENROLMENT_MINUTES}.`,
      }),
  })
  .meta({ id: 'AdminOperatorRealmSplitRequest' });

/** What a new realm's answer adds to the representation: what the operator does next. */
const realmCreatedSchema = realmSchema
  .extend({
    notices: z.array(z.string()).meta({
      description:
        'What the operator does next, in English: the issuer host is permanent, and the operator points its DNS at this deployment and serves TLS for it, which QAuth does not do.',
    }),
  })
  .meta({ id: 'AdminRealmCreated' });

/** What the operator-realm split answers: the new operator realm, and what moved. */
const operatorSplitSchema = realmSchema
  .extend({
    formerOperatorRealm: z.object({ id: z.uuid(), name: z.string() }).meta({
      description:
        'The realm split from: no longer the operator realm, it keeps its host, issuer, accounts, clients and keys, and its admins administer it alone.',
    }),
    enrolment: z
      .object({
        accountId: z.uuid(),
        grantId: z.uuid(),
        role: z.literal(SPLIT_ENROLMENT_ROLE),
        url: z.string().meta({
          description:
            'The one-time enrolment URL, on the new operator realm’s issuer, whose fragment holds the enrolment token: shown this once, and never stored. Opening it registers the account’s first passkey.',
        }),
        expiresAt: isoTime,
        approvesFrom: isoTime.meta({
          description:
            'The earliest time the account may approve a request: seven days after its grant (the two-admin rule, ADR-019 Decision 7). Registering its passkey is a security change, so it approves seven days after that registration, which is later.',
        }),
      })
      .meta({
        description:
          "The new operator realm's first admin: an account with no credential yet, with the security-admin role on every realm.",
      }),
    revokedGrants: z.array(z.uuid()).meta({
      description:
        "The grants on every realm the former operator realm's accounts held, revoked by the split: they no longer grant anything.",
    }),
    stoppedServiceAccounts: z
      .array(z.object({ id: z.uuid(), name: z.string() }))
      .meta({
        description:
          "The former operator realm's enabled service accounts, left as they are: a service account lives in the operator realm, so each is refused from now on until it is created again in the new operator realm.",
      }),
    notices: z.array(z.string()).meta({
      description:
        'What the operator does next, in English: the issuer host is permanent and needs DNS and TLS, the enrolment URL is shown once, and the service accounts are created again.',
    }),
  })
  .meta({ id: 'AdminOperatorRealmSplit' });

const hostBodySchema = z
  .strictObject({
    host: z.string().min(1).max(MAX_HOST_LENGTH).meta({
      description:
        'A host name or an IP literal, with no user name, path or wildcard. It is stored in lower case, an IDN as its A-label, and without a port: a port, when given, is dropped.',
    }),
  })
  .meta({ id: 'AdminRealmHostAddRequest' });

const realmHostCreatedSchema = z
  .object({
    host: z.string(),
    kind: z.literal('endpoint'),
    createdAt: isoTime,
  })
  .meta({ id: 'AdminRealmEndpointHost' });

/** One side of a sandbox pairing. */
const pairedRealmSchema = z
  .object({
    id: z.uuid(),
    name: z.string(),
    issuer: z.string().nullable(),
    enabled: z.boolean(),
  })
  .meta({ id: 'AdminPairedRealm' });

const pairingSchema = z
  .object({
    live: pairedRealmSchema.meta({
      description:
        'The live realm: the realm the path names, or the realm it is the sandbox of.',
    }),
    sandbox: pairedRealmSchema.nullable().meta({
      description: "The live realm's sandbox realm, or null when it has none.",
    }),
  })
  .meta({ id: 'AdminRealmSandboxPairing' });

/**
 * No body, or an empty object. A call that sends no body reaches the handler
 * with `null` (Fastify), as the approval it carries files it (`null` too).
 */
const emptyBody = (id: string) =>
  z
    .strictObject({})
    .nullable()
    .optional()
    .meta({ id, description: 'No body, or an empty object.' });

/** What the answer to a new realm, or a new sandbox, tells the operator. */
function creationNotices(host: string): string[] {
  return [
    `The issuer host ${host} is permanent: the realm's issuer and its host never change, and no other realm can have the host while this realm exists.`,
    `Point the DNS of ${host} at this deployment and serve TLS for it: QAuth sets up neither. Until both are in place, the realm answers nothing a browser or a client can reach.`,
  ];
}

/**
 * What the answer to an operator-realm split tells the operator: the new
 * operator realm's host, as a new realm's, then the enrolment URL and the
 * service accounts.
 */
function splitNotices(input: {
  readonly host: string;
  readonly realmName: string;
  readonly formerName: string;
  readonly revokedGrants: number;
  readonly expiresAt: string;
  readonly approvesFrom: string;
  readonly stoppedServiceAccounts: number;
}): string[] {
  return [
    ...creationNotices(input.host),
    `The realm ${input.realmName} is now the operator realm. The realm ${input.formerName} keeps its host, its issuer, its accounts, clients, keys and tokens; its admins administer it alone from now on, and the ${input.revokedGrants} grant(s) on every realm its accounts held were revoked.`,
    `The enrolment URL is shown this once and works until ${input.expiresAt}: open it on ${input.host}, once its DNS name and TLS certificate are in place, to register the first admin's passkey. That admin approves requests seven days after it registers its passkey, and no sooner than ${input.approvesFrom}. If the URL is lost or expires, and to enrol more operator-realm admins, run the break-glass CLI's enrol-admin --every-realm on the host.`,
    `The realm ${input.realmName} starts on the policies the deployment seeds, with the two-admin set of ${input.formerName}; the other policies of ${input.formerName}, such as its sign-in and session settings, did not move: review them.`,
    ...(input.stoppedServiceAccounts === 0
      ? []
      : [
          `${input.stoppedServiceAccounts} service account(s) of ${input.formerName} are refused from now on: a service account lives in the operator realm. Create each again in ${input.realmName} with the host's service-accounts create command, and point its CI at the new operator realm's issuer.`,
        ]),
  ];
}

/** The realm row as the list shows it. */
async function summaryOf(
  request: FastifyRequest,
  realm: Realm,
  tx: ReturnType<typeof adminTransaction>
): Promise<RealmSummary> {
  const hosts = await request.server.repositories.realms.listHosts(
    realm.id,
    tx
  );
  return {
    id: realm.id,
    name: realm.name,
    enabled: realm.enabled,
    operator: realm.isOperator,
    createdAt: rfc3339(realm.createdAt),
    updatedAt: rfc3339(realm.updatedAt),
    issuer: realm.issuer,
    hosts: hosts.map(({ host, kind }) => ({ host, kind })),
    sandboxOf: realm.sandboxOfRealmId,
  };
}

/** The realm as a change records it: the members a lifecycle operation changes. */
type RecordedRealm = Omit<RealmSummary, 'createdAt' | 'updatedAt'>;

function recordedOf(summary: RealmSummary | RealmDeletionState): RecordedRealm {
  return {
    id: summary.id,
    name: summary.name,
    enabled: summary.enabled,
    operator: 'operator' in summary ? summary.operator : false,
    issuer: summary.issuer,
    hosts: summary.hosts.map(({ host, kind }) => ({ host, kind })),
    sandboxOf: summary.sandboxOf,
  };
}

/**
 * Record a lifecycle change: the call's audit row diff, and its
 * `admin.change_applied` event in `chainRealmId`'s chain, in the call's
 * transaction, after the rows it changed.
 */
async function recordRealmChange(
  request: FastifyRequest,
  operationId: string,
  chainRealmId: string,
  targetRealmId: string,
  before: RecordedRealm | Record<string, unknown> | null,
  after: RecordedRealm | Record<string, unknown> | null
): Promise<void> {
  await emitRealmChangeEvent(
    request,
    operationId,
    chainRealmId,
    targetRealmId,
    before,
    after
  );
  recordAdminChange(request, targetRealmId, {
    change: { before, after },
    annotations: {},
  } as AdminChange);
}

/** The `admin.change_applied` event of a lifecycle change alone, in the call's transaction. */
async function emitRealmChangeEvent(
  request: FastifyRequest,
  operationId: string,
  chainRealmId: string,
  targetRealmId: string,
  before: RecordedRealm | Record<string, unknown> | null,
  after: RecordedRealm | Record<string, unknown> | null
): Promise<void> {
  await emitAdminChangeEvent(request, {
    realm: chainRealmId,
    operation: operationId,
    target: { type: 'realm', id: targetRealmId },
    before,
    after,
  });
}

/**
 * Once the call commits, forget the hosts this process's realm resolver
 * cached, so a disabled, deleted or re-hosted realm answers as it now is.
 */
function clearHostCacheAfterCommit(request: FastifyRequest): void {
  const server = request.server;
  afterAdminCommit(request, () => {
    if (server.hasDecorator('realmHostCache')) server.realmHostCache.clear();
  });
}

/**
 * The signer's custody of a new realm's keys.
 *
 * @throws TemporarilyUnavailableError on a process that holds no signer
 */
function keyCustody(request: FastifyRequest, operationId: string) {
  const provisioning = request.server.realmKeyProvisioning;
  if (provisioning === null || provisioning === undefined) {
    throw new TemporarilyUnavailableError(60, {
      reason: 'signer_service_not_reachable',
      operation: operationId,
    });
  }
  return provisioning;
}

/** The message a refused issuer or host carries. */
const REALM_HOST_REFUSED_MESSAGE = 'The realm host was not accepted.';

/**
 * A refusal of a new realm's issuer, or of a host, as the admin API answers
 * it: 422 naming the member. The messages are fixed texts that name no part
 * of the value.
 */
function hostRefusal(error: unknown, pointer: '/issuer' | '/host'): unknown {
  if (error instanceof InvalidRealmHostError) {
    return new UnprocessableContentError(
      [{ pointer, message: error.message }],
      REALM_HOST_REFUSED_MESSAGE
    );
  }
  if (pointer === '/issuer' && error instanceof BadRequestError) {
    return new UnprocessableContentError(
      [{ pointer, message: error.message }],
      REALM_HOST_REFUSED_MESSAGE
    );
  }
  return error;
}

/**
 * The issuer's host, the new realm's issuer host. A new realm's issuer is an
 * origin with no path: realms are told apart by host, the server's routes sit
 * at the host's root, and the issuer is permanent. Only a default realm
 * upgraded from 0.1 keeps an issuer with a path.
 *
 * @throws UnprocessableContentError when the issuer is not a URL, or has a path
 */
function requireIssuerHost(issuer: string): string {
  const host = issuerHostOf(issuer);
  if (host === undefined || host === '') {
    throw new UnprocessableContentError(
      [{ pointer: '/issuer', message: 'is not a URL' }],
      REALM_HOST_REFUSED_MESSAGE
    );
  }
  if (new URL(issuer).pathname !== '/') {
    throw new UnprocessableContentError(
      [
        {
          pointer: '/issuer',
          message: 'has a path: a realm issuer is an origin',
        },
      ],
      REALM_HOST_REFUSED_MESSAGE
    );
  }
  return host;
}

/** A host in its stored form, or `undefined` for a value that is no host, which matches none. */
function storedHostOf(host: string): string | undefined {
  try {
    return normaliseRealmHost(host, 'endpoint');
  } catch (error) {
    if (error instanceof InvalidRealmHostError) return undefined;
    throw error;
  }
}

/**
 * The realm list and a new realm live under the operator realm's path only:
 * the operator realm's audit chain records what happens to the deployment's
 * realms.
 *
 * @throws NotFoundError under any other realm's path
 */
function requireOperatorRealmPath(caller: AdminCaller): void {
  if (!caller.targetRealm.isOperator) {
    throw new NotFoundError('Realm collection', caller.targetRealm.id);
  }
}

/** The realm lifecycle operations, by their key in {@link REALM_LIFECYCLE_OPERATION_IDS}. */
type LifecycleOperations = Record<
  keyof typeof REALM_LIFECYCLE_OPERATION_IDS,
  AdminOperation
>;

/**
 * The lifecycle operations in the pipeline's registry, or `undefined` when it
 * holds none: a test registry built from fixture operations alone serves no
 * lifecycle route, and the server's own registry holds them all.
 *
 * @throws {Error} when it holds some and not the others
 */
function lifecycleOperations(
  fastify: FastifyInstance
): LifecycleOperations | undefined {
  const entries = Object.entries(REALM_LIFECYCLE_OPERATION_IDS).map(
    ([key, id]) => [key, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some realm lifecycle operations; it lacks ${missing
        .map(
          ([key]) =>
            REALM_LIFECYCLE_OPERATION_IDS[
              key as keyof typeof REALM_LIFECYCLE_OPERATION_IDS
            ]
        )
        .join(', ')}`
    );
  }
  return Object.fromEntries(entries) as LifecycleOperations;
}

/** Register the realm lifecycle routes behind the admin pipeline. */
export const realmLifecycleRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const operations = lifecycleOperations(fastify);
  if (operations === undefined) return;
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    OPERATOR_REALM_PATH,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: "List the deployment's realms",
        description:
          "The deployment's realms the caller may read, newest first, one page at a time: its name, whether it is enabled, the operator realm or a sandbox, its issuer and its hosts. A realm is listed when one of the caller's grants covers it and gives realms.read, so a grant on every realm lists them all; the list confirms no realm the caller could not read. The path names the operator realm; under another realm's path it is 404.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        querystring: pageQuerySchema,
        response: { 200: realmPageSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      requireOperatorRealmPath(caller);
      const tx = adminTransaction(request);
      const { limit, cursor } = request.query;
      // Only the realms the caller's grants let it read.
      const readable = readableRealms(
        await request.server.repositories.adminGrants.listLive(
          caller.issuerRealm.id,
          caller.userId,
          tx
        ),
        caller.issuerRealm,
        request.jwtPayload?.scope,
        request.server.adminApi.registry.permissions
      );
      const page = await readPage(
        {
          list: REALM_LIST,
          limit,
          cursor,
          position: (row: Realm) => ({ at: row.createdAt, id: row.id }),
          item: (row: Realm) => summaryOf(request, row, tx),
        },
        (keyset) =>
          request.server.repositories.realms.pageAll(
            keyset,
            readable === 'every' ? {} : { only: readable },
            tx
          )
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );

  typed.post(
    OPERATOR_REALM_PATH,
    {
      config: { operation: operations.create.id },
      schema: {
        ...operationSchemaExtensions(operations.create),
        ...common,
        summary: 'Create a realm',
        description:
          "Creates a realm with its name and its issuer, under the operator realm's path (404 under another's). The issuer's host becomes the realm's issuer host: permanent, never an IP literal or a wildcard (422), and unique across every realm and every host of either kind (409, as a name or an issuer already taken is). The realm is enabled, gets its own keys and the deployment's policy seeds, and has no account, client or admin yet. The answer's notices say that the issuer host is permanent and that the operator points its DNS at this deployment and serves TLS for it. In simple mode, while the operator realm is the deployment's only realm, it is 409: the operator-realm split (realms.operator.split) comes first. A security operation: it needs realms.security, held only by operator-realm admins, and an approval, filed with approvals.create for this body. 503 when this process holds no signer.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 422, 503],
        params: realmParams,
        body: realmCreateBodySchema,
        response: { 201: realmCreatedSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      requireOperatorRealmPath(caller);
      const provisioning = keyCustody(request, operations.create.id);
      const { name, issuer } = request.body;
      const host = requireIssuerHost(issuer);
      const tx = adminTransaction(request);
      // As the default realm's boot step and a sandbox's creation do: one
      // realm is created at a time.
      await request.server.repositories.realms.lockProvisioning(
        tx as SandboxRealmTransaction
      );
      // Read again under the lock: a split that committed while this call
      // waited moved the operator flag away from the path's realm.
      const pathRealm = await request.server.repositories.realms.findById(
        caller.targetRealm.id,
        tx
      );
      if (pathRealm?.isOperator !== true) {
        throw new NotFoundError('Realm collection', caller.targetRealm.id);
      }
      // Simple mode, where the default realm is the operator realm, takes no
      // second realm: the operator-realm split comes first (ADR-019
      // Decision 1). Newest first, two rows hold a realm that is not the
      // operator realm whenever one exists, since only one realm is.
      const realms = await request.server.repositories.realms.pageAll(
        { limit: 2 },
        {},
        tx
      );
      if (!realms.some((realm) => !realm.isOperator)) {
        throw new RealmLifecycleConflictError('operator_realm_not_split');
      }
      let created;
      try {
        created =
          await request.server.repositories.realms.createWithPrimaryHost(
            { name, issuer, enabled: true },
            host,
            tx
          );
      } catch (error) {
        throw hostRefusal(error, '/issuer');
      }
      await provisioning.provision(created.realm.name, tx);
      const { etag, body } = await realmResource(request, created.realm.id);
      await recordRealmChange(
        request,
        operations.create.id,
        caller.targetRealm.id,
        body.id,
        null,
        recordedOf(body)
      );
      clearHostCacheAfterCommit(request);
      reply
        .code(201)
        .header('etag', etag)
        .header('location', `/admin/v1-rc.0/realms/${body.id}`)
        .header('cache-control', 'no-store');
      return { ...body, notices: creationNotices(created.host.host) };
    }
  );

  /** Disable or enable the realm the path names, and answer it. */
  const setEnabled = async (
    request: FastifyRequest,
    operation: AdminOperation,
    enabled: boolean
  ) => {
    const caller = requestAdminCaller(request);
    const tx = adminTransaction(request);
    // The realm's row first, so a concurrent disable or enable waits and then
    // reads what this one wrote: a change is recorded once.
    await request.server.repositories.realms.lockPolicyRecord(
      caller.targetRealm.id,
      tx
    );
    const realm = await request.server.repositories.realms.findById(
      caller.targetRealm.id,
      tx
    );
    if (realm === undefined)
      throw new NotFoundError('Realm', caller.targetRealm.id);
    // The operator realm's admins administer every realm, so it is never
    // disabled; enabling it, which it already is, changes nothing.
    if (!enabled && realm.isOperator)
      throw new RealmLifecycleConflictError('operator_realm');
    if (realm.enabled !== enabled) {
      await request.server.repositories.realms.update(
        realm.id,
        { enabled },
        tx
      );
      // An approval filed against the realm as it was, a deletion's
      // included, no longer matches it.
      await request.server.repositories.realms.advanceVersion(realm.id, tx);
      await recordRealmChange(
        request,
        operation.id,
        realm.id,
        realm.id,
        { enabled: realm.enabled },
        { enabled }
      );
      clearHostCacheAfterCommit(request);
    } else {
      recordUnchanged(request);
    }
    return realmResource(request, realm.id);
  };

  typed.post(
    `${REALM_PATH}/disable`,
    {
      config: { operation: operations.disable.id },
      schema: {
        ...operationSchemaExtensions(operations.disable),
        ...common,
        summary: 'Disable a realm',
        description:
          'Disables the realm: its hosts answer 421 to every request, and none of its admins signs in to the admin API; its accounts, clients, keys and settings are kept, and enabling it again restores them. Its own admins cannot do it: it needs realms.write, held only by operator-realm admins. The operator realm is never disabled (409). A realm already disabled stays as it is. Another node answers its hosts as before for up to 30 seconds.',
        'x-qauth-errors': [400, 401, 403, 404, 409],
        params: realmParams,
        body: emptyBody('AdminRealmDisableRequest'),
        response: { 200: realmSchema },
      },
    },
    async (request, reply) => {
      const { etag, body } = await setEnabled(
        request,
        operations.disable,
        false
      );
      reply.header('etag', etag);
      return body;
    }
  );

  typed.post(
    `${REALM_PATH}/enable`,
    {
      config: { operation: operations.enable.id },
      schema: {
        ...operationSchemaExtensions(operations.enable),
        ...common,
        summary: 'Enable a realm',
        description:
          'Enables a disabled realm again, as it was when it was disabled. It needs realms.write, held only by operator-realm admins. A realm already enabled stays as it is.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        body: emptyBody('AdminRealmEnableRequest'),
        response: { 200: realmSchema },
      },
    },
    async (request, reply) => {
      const { etag, body } = await setEnabled(request, operations.enable, true);
      reply.header('etag', etag);
      return body;
    }
  );

  typed.delete(
    REALM_PATH,
    {
      config: { operation: operations.delete.id },
      schema: {
        ...operationSchemaExtensions(operations.delete),
        ...common,
        summary: 'Delete a realm',
        description:
          "Deletes the realm with everything in it, in one transaction: its accounts and their credentials, its clients, keys, sessions, tokens, grants, roles, policies and secrets; its hosts are freed. Its audit log and events stay, and the deletion's event joins the operator realm's. The operator realm is never deleted, nor the default realm, which the server creates at start when it is missing (first set DEFAULT_REALM_NAME and JWT_ISSUER to another realm and restart it), nor a live realm whose sandbox exists, which goes first, nor the only realm beside the operator realm, which would undo the operator-realm split (409, before any approval is filed). A security operation: it needs realms.security, held only by operator-realm admins, and an approval, filed against the realm as it stands; If-Match names the realm's ETag (428 without it, 412 when it moved). It waits for the approved operations of the realm that are running, and for another realm's creation or deletion: 503 with Retry-After when one runs longer than the server waits, and the approval stays usable.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428, 503],
        params: realmParams,
        headers: ifMatchHeadersSchema,
        body: emptyBody('AdminRealmDeleteRequest'),
        response: {
          204: z.null().meta({ description: 'The realm is deleted.' }),
        },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realmId = caller.targetRealm.id;
      const tx = adminTransaction(request);
      const locked = await orRealmBusy(operations.delete.id, async () => {
        // No sandbox is created for it meanwhile: a sandbox's creation takes
        // the same lock. The transaction holds it since before its approval
        // was consumed (`lockFirst`), so one deletion runs at a time.
        await request.server.repositories.realms.lockProvisioning(
          tx as SandboxRealmTransaction
        );
        // The realm's other approvals before the realm's row: an operation
        // that consumed one may still wait for that row, and the deletion
        // deletes the approval, so each such operation ends first (#1836).
        await request.server.repositories.adminApprovals.lockOpen(realmId, tx);
        return request.server.repositories.realms.lockPolicyRecord(realmId, tx);
      });
      // The realm again, in the call's transaction and under its row lock:
      // it is deleted only as it was classified and approved.
      if (locked === undefined) throw new NotFoundError('Realm', realmId);
      const state = await readDeletionState(
        request.server.repositories.realms,
        realmId,
        request.server.defaultRealm.id,
        tx
      );
      if (
        String(state.version) !== requestClassification(request).stateVersion
      ) {
        throw new PreconditionFailedError({ operation: operations.delete.id });
      }
      if (!(await request.server.repositories.realms.delete(realmId, tx))) {
        throw new PreconditionFailedError({ operation: operations.delete.id });
      }
      // The deleted realm's events are no longer read through the admin API:
      // the deletion's event joins the operator realm's chain, whose admin
      // made it.
      await recordRealmChange(
        request,
        operations.delete.id,
        caller.issuerRealm.id,
        realmId,
        recordedOf(state),
        null
      );
      clearHostCacheAfterCommit(request);
      reply.code(204);
      return undefined;
    }
  );

  typed.post(
    HOSTS_PATH,
    {
      config: { operation: operations.addHost.id },
      schema: {
        ...operationSchemaExtensions(operations.addHost),
        ...common,
        summary: 'Add an endpoint host to a realm',
        description:
          "Adds an endpoint host: a name a server-to-server caller addresses the realm by, such as an internal service name. It answers the realm's API routes and no browser route (421 there). A host is unique across every realm and both kinds (409 when any realm has it); a wildcard or a value that is no host is 422, and a port is dropped. It needs realms.write, held only by operator-realm admins. The realm's issuer host is set when the realm is created, never here.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 422],
        params: realmParams,
        body: hostBodySchema,
        response: { 201: realmHostCreatedSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      // The realm's row first, so host changes of one realm run one at a time
      // and each records the list it changed.
      if (
        (await request.server.repositories.realms.lockPolicyRecord(
          realmId,
          tx
        )) === undefined
      ) {
        throw new NotFoundError('Realm', realmId);
      }
      const before = await request.server.repositories.realms.listHosts(
        realmId,
        tx
      );
      let added;
      try {
        added = await request.server.repositories.realms.addEndpointHost(
          realmId,
          request.body.host,
          tx
        );
      } catch (error) {
        throw hostRefusal(error, '/host');
      }
      await request.server.repositories.realms.advanceVersion(realmId, tx);
      await recordRealmChange(
        request,
        operations.addHost.id,
        realmId,
        realmId,
        { hosts: before.map(({ host, kind }) => ({ host, kind })) },
        { hosts: [...before, added].map(({ host, kind }) => ({ host, kind })) }
      );
      clearHostCacheAfterCommit(request);
      reply.code(201).header('cache-control', 'no-store');
      return {
        host: added.host,
        kind: 'endpoint' as const,
        createdAt: rfc3339(added.createdAt),
      };
    }
  );

  typed.delete(
    HOST_PATH,
    {
      config: { operation: operations.removeHost.id },
      schema: {
        ...operationSchemaExtensions(operations.removeHost),
        ...common,
        summary: 'Remove an endpoint host from a realm',
        description:
          "Removes an endpoint host of the realm: requests to it are refused (421) from then on. The realm's issuer host is permanent and is never removed (409). A host the realm does not have is 404. It needs realms.write, held only by operator-realm admins. Another node answers the host as before for up to 30 seconds.",
        'x-qauth-errors': [400, 401, 403, 404, 409],
        params: hostParams,
        body: emptyBody('AdminRealmHostRemoveRequest'),
        response: {
          204: z.null().meta({ description: 'The host is removed.' }),
        },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      if (
        (await request.server.repositories.realms.lockPolicyRecord(
          realmId,
          tx
        )) === undefined
      ) {
        throw new NotFoundError('Realm', realmId);
      }
      const before = await request.server.repositories.realms.listHosts(
        realmId,
        tx
      );
      const asked = storedHostOf(request.params.host);
      if (
        before.some(({ host, kind }) => kind === 'primary' && host === asked)
      ) {
        throw new RealmLifecycleConflictError('issuer_host_permanent');
      }
      if (
        !(await request.server.repositories.realms.removeEndpointHost(
          realmId,
          request.params.host,
          tx
        ))
      ) {
        throw new NotFoundError('Realm host', request.params.host);
      }
      await request.server.repositories.realms.advanceVersion(realmId, tx);
      const after = await request.server.repositories.realms.listHosts(
        realmId,
        tx
      );
      await recordRealmChange(
        request,
        operations.removeHost.id,
        realmId,
        realmId,
        { hosts: before.map(({ host, kind }) => ({ host, kind })) },
        { hosts: after.map(({ host, kind }) => ({ host, kind })) }
      );
      clearHostCacheAfterCommit(request);
      reply.code(204);
      return undefined;
    }
  );

  typed.post(
    SANDBOX_PATH,
    {
      config: { operation: operations.createSandbox.id },
      schema: {
        ...operationSchemaExtensions(operations.createSandbox),
        ...common,
        summary: "Create a live realm's sandbox realm",
        description:
          "Creates the paired sandbox realm of the live realm the path names (ADR-019 Decision 11): a realm in its own right, with its own name, issuer, issuer host and keys, the staging environment ceiling and the test mail transport, sharing no account, client, policy, secret or key with the live realm. The pairing never changes. Its issuer host is permanent and unique across every realm, the live realm's included (409 when taken; a wildcard or a value that is no host is 422). A live realm has one sandbox; the operator realm and a sandbox have none (409). The answer's notices say that the issuer host is permanent and that the operator sets up its DNS and TLS. A security operation: it needs realms.security, held only by operator-realm admins, and an approval, filed with approvals.create for this body. 503 when this process holds no signer, and, with the approval still usable, when another change of a realm runs longer than the server waits.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 422, 503],
        params: realmParams,
        body: sandboxCreateBodySchema,
        response: { 201: realmCreatedSchema },
      },
    },
    async (request, reply) => {
      const liveRealmId = requestAdminCaller(request).targetRealm.id;
      const provisioning = keyCustody(request, operations.createSandbox.id);
      const { name, issuer } = request.body;
      requireIssuerHost(issuer);
      const tx = adminTransaction(request) as SandboxRealmTransaction;
      let created: Awaited<ReturnType<typeof createSandboxRealm>>;
      try {
        created = await createSandboxRealm(
          {
            // The call's own transaction: the sandbox, its policies, its
            // keys and the audit row commit together.
            db: {
              transaction: ((
                work: (inner: SandboxRealmTransaction) => Promise<unknown>
              ) => work(tx)) as FastifyInstance['db']['transaction'],
            },
            realms: request.server.repositories.realms,
            policies: request.server.policyStore,
            provisionKeys: (realm, inner) =>
              provisioning.provision(realm.name, inner),
          },
          liveRealmId,
          { name, issuer }
        );
      } catch (error) {
        throw hostRefusal(error, '/issuer');
      }
      const { etag, body } = await realmResource(request, created.realm.id);
      await recordRealmChange(
        request,
        operations.createSandbox.id,
        liveRealmId,
        body.id,
        null,
        recordedOf(body)
      );
      clearHostCacheAfterCommit(request);
      reply
        .code(201)
        .header('etag', etag)
        .header('location', `/admin/v1-rc.0/realms/${body.id}`)
        .header('cache-control', 'no-store');
      return { ...body, notices: creationNotices(created.host) };
    }
  );

  typed.get(
    SANDBOX_PATH,
    {
      config: { operation: operations.getSandbox.id },
      schema: {
        ...operationSchemaExtensions(operations.getSandbox),
        ...common,
        summary: "Read a realm's sandbox pairing",
        description:
          'The pairing the realm belongs to: the live realm, and its sandbox realm or null, each by id, name, issuer and whether it is enabled. On a sandbox realm the live realm is the one it is the sandbox of. It is what a switch between sandbox and live reads.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        response: { 200: pairingSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const realm = await request.server.repositories.realms.findById(
        realmId,
        tx
      );
      if (realm === undefined) throw new NotFoundError('Realm', realmId);
      const paired = (row: Realm) => ({
        id: row.id,
        name: row.name,
        issuer: row.issuer,
        enabled: row.enabled,
      });
      let live: Realm = realm;
      let sandbox: Realm | undefined;
      if (realm.sandboxOfRealmId !== null) {
        const found = await request.server.repositories.realms.findById(
          realm.sandboxOfRealmId,
          tx
        );
        if (found === undefined)
          throw new NotFoundError('Realm', realm.sandboxOfRealmId);
        live = found;
        sandbox = realm;
      } else {
        sandbox = await request.server.repositories.realms.findSandboxOf(
          realm.id,
          tx
        );
      }
      reply.header('cache-control', 'no-store');
      return {
        live: paired(live),
        sandbox: sandbox === undefined ? null : paired(sandbox),
      };
    }
  );

  typed.post(
    OPERATOR_SPLIT_PATH,
    {
      config: { operation: operations.splitOperator.id },
      schema: {
        ...operationSchemaExtensions(operations.splitOperator),
        ...common,
        summary: 'Split the operator realm from the default realm',
        description:
          "The operator-realm split (ADR-019 Decision 1), under the operator realm's path (404 under another's), once: while the operator realm is the deployment's only realm, as it is in simple mode, where it is also the default realm. A new realm with this name and issuer becomes the operator realm, in one transaction: its issuer host is permanent and unique across every realm (409 when taken, 422 for a wildcard or a value that is no host), it gets its own keys, the deployment's policy seeds and the two-admin set of the realm it splits from, and the operator flag moves to it. The realm split from keeps its host, issuer, accounts, clients, keys and tokens; the grants on every realm its accounts held, which no longer grant anything, are revoked, and its admins administer it alone. Its service accounts are left as they are and are refused from then on, since a service account lives in the operator realm: the answer lists them. The new operator realm's first admin is enrolled, with the security-admin role on every realm: the answer carries its one-time enrolment URL, shown once and never stored. With a realm next to the operator realm it is 409. A security operation: it needs realms.security and, as that admin gets them, every permission of security-admin on every realm (403), and an approval, filed with approvals.create for this body. 503 when this process holds no signer.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 422, 503],
        params: realmParams,
        body: operatorSplitBodySchema,
        response: { 201: operatorSplitSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      requireOperatorRealmPath(caller);
      const provisioning = keyCustody(request, operations.splitOperator.id);
      const { name, issuer, enrolmentExpiresInMinutes } = request.body;
      const host = requireIssuerHost(issuer);
      const tx = adminTransaction(request);
      await request.server.repositories.realms.lockProvisioning(
        tx as SandboxRealmTransaction
      );

      // Under the lock: the realm the path names is still the operator realm,
      // and the deployment's only realm.
      const former = await request.server.repositories.realms.findById(
        caller.targetRealm.id,
        tx
      );
      if (former === undefined)
        throw new NotFoundError('Realm', caller.targetRealm.id);
      const realms = await request.server.repositories.realms.pageAll(
        { limit: 2 },
        {},
        tx
      );
      if (
        !former.isOperator ||
        realms.some((realm) => realm.id !== former.id)
      ) {
        throw new RealmLifecycleConflictError('operator_realm_split');
      }
      // The split makes an admin of the caller's: no one gives what they do
      // not hold (ADR-019 Decision 7), as `admins.create` checks. Before
      // anything is written.
      await refuseGrantBeyondGranter(
        request.server,
        caller,
        former,
        {
          realmId: former.id,
          role: {
            kind: 'built-in',
            name: SPLIT_ENROLMENT_ROLE,
            permissions: BUILT_IN_ROLES[SPLIT_ENROLMENT_ROLE].permissionIds,
          },
          targetRealmId: EVERY_REALM,
        },
        tx
      );
      const formerBefore = recordedOf(await summaryOf(request, former, tx));

      let created;
      try {
        created =
          await request.server.repositories.realms.createWithPrimaryHost(
            { name, issuer, enabled: true },
            host,
            tx
          );
      } catch (error) {
        throw hostRefusal(error, '/issuer');
      }
      await provisioning.provision(created.realm.name, tx);

      // The two-admin set goes with the operator realm, which reads it for
      // every operation only an operator-realm admin requests: the split
      // loosens nothing.
      const formerPolicies = await request.server.policyStore.get(
        former.id,
        tx
      );
      const createdPolicies = await request.server.policyStore.get(
        created.realm.id,
        tx
      );
      if (formerPolicies === undefined || createdPolicies === undefined) {
        throw new Error(
          'The operator-realm split reads the policies of both realms'
        );
      }
      await request.server.policyStore.update(
        created.realm.id,
        {
          admin: {
            twoAdminMandatoryOperations:
              formerPolicies.policies.admin.twoAdminMandatoryOperations,
          },
        },
        { expectedVersion: createdPolicies.version, tx }
      );

      // One call of the database: the operator flag moves to the new realm;
      // the grants on every realm the former operator realm's accounts hold,
      // which grant nothing from then on (helpers/admin-grant-rules.ts), are
      // revoked, so no record shows them live, while a grant on the realm
      // itself stays; and the new operator realm's first admin is enrolled,
      // as the break-glass CLI enrols one, with the security-admin role on
      // every realm.
      const createdAt = Date.now();
      const expiresAt =
        createdAt +
        (enrolmentExpiresInMinutes ?? DEFAULT_SPLIT_ENROLMENT_MINUTES) * 60_000;
      const issued =
        await request.server.repositories.adminEnrolments.splitOperatorRealm(
          {
            formerRealmId: former.id,
            newRealmId: created.realm.id,
            createdAt,
            expiresAt,
            createdBy: caller.userId,
          },
          tx
        );
      const revokedGrants = [...issued.revokedGrants];
      const operator = await request.server.repositories.realms.findById(
        created.realm.id,
        tx
      );
      if (operator === undefined)
        throw new NotFoundError('Realm', created.realm.id);
      const approvesFrom =
        Math.max(createdAt, issued.grantCreatedAt) + TWO_ADMIN_WINDOW_MS;

      // Left as they are (ADR-019 Decision 7): each is refused from now on.
      const stoppedServiceAccounts = (
        await request.server.repositories.serviceAccounts.list(former.id, tx)
      )
        .filter((account) => account.enabled)
        .map(({ id, name: accountName }) => ({ id, name: accountName }));

      const { etag, body } = await realmResource(request, operator.id);
      const formerNow = await request.server.repositories.realms.findById(
        former.id,
        tx
      );
      if (formerNow === undefined) throw new NotFoundError('Realm', former.id);
      const formerAfter = recordedOf(await summaryOf(request, formerNow, tx));
      const enrolment = {
        accountId: issued.accountId,
        grantId: issued.grantId,
        role: SPLIT_ENROLMENT_ROLE,
        expiresAt: rfc3339(expiresAt),
        approvesFrom: rfc3339(approvesFrom),
      };
      await emitRealmChangeEvent(
        request,
        operations.splitOperator.id,
        former.id,
        former.id,
        formerBefore,
        { ...formerAfter, revokedGrants }
      );
      await emitRealmChangeEvent(
        request,
        operations.splitOperator.id,
        former.id,
        operator.id,
        null,
        { ...recordedOf(body), enrolment }
      );
      recordAdminChange(request, operator.id, {
        change: {
          before: { operatorRealm: formerBefore, realm: null },
          after: {
            operatorRealm: recordedOf(body),
            formerOperatorRealm: formerAfter,
            revokedGrants,
            enrolment,
            stoppedServiceAccounts,
          },
        },
        annotations: {},
      } as AdminChange);
      clearHostCacheAfterCommit(request);
      reply
        .code(201)
        .header('etag', etag)
        .header('location', `/admin/v1-rc.0/realms/${body.id}`)
        .header('cache-control', 'no-store');
      return {
        ...body,
        formerOperatorRealm: { id: former.id, name: former.name },
        enrolment: {
          ...enrolment,
          url: adminEnrolmentUrl(operator, issued.token),
        },
        revokedGrants,
        stoppedServiceAccounts,
        notices: splitNotices({
          host: created.host.host,
          realmName: operator.name,
          formerName: former.name,
          revokedGrants: revokedGrants.length,
          expiresAt: enrolment.expiresAt,
          approvesFrom: enrolment.approvesFrom,
          stoppedServiceAccounts: stoppedServiceAccounts.length,
        }),
      };
    }
  );
};
