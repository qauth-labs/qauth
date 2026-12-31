import {
  NotFoundError,
  pgErrorCodeOf,
  SandboxPairingError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import {
  InvalidRealmHostError,
  normaliseRealmHost,
} from '@qauth-labs/shared-validation';
import type { FastifyRequest } from 'fastify';

import type {
  AdminOperationDefinition,
  OperationTransaction,
  RenderedField,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import { RealmLifecycleConflictError } from '../../helpers/realm-lifecycle-errors';

/**
 * THE REALM LIFECYCLE OPERATIONS OF THE ADMIN API (ADR-019 Decisions 1, 7 and
 * 11, ADR-020 §4, issue #694): list, create, disable, enable and delete a
 * realm, add and remove its endpoint hosts, and create a live realm's paired
 * sandbox realm and read the pairing.
 *
 * Only operator-realm admins run them. The realm list and a new realm sit
 * under the operator realm's own path (`/realms/{operatorRealmId}/realms`),
 * which a realm-local token never targets (rule 4 of `resolveAdminAuthority`),
 * and every other one needs `realms.write` or `realms.security`, which a
 * realm-local admin never uses, whatever its grants list (`operatorRealmOnly`,
 * `helpers/admin-permissions.ts`). Reading a realm and its pairing needs
 * `realms.read`, as `realms.get` does.
 *
 * Creating a realm, creating a sandbox and deleting a realm are security
 * operations with the `realm-lifecycle` effect: a new realm's issuer host is
 * permanent (ADR-019 Decision 1), and a deletion takes everything in the
 * realm with it. Disabling and enabling a realm and changing its endpoint
 * hosts are writes.
 *
 * What the database already holds, these operations rely on: a host is
 * unique across every realm and both kinds (`realm_hosts` keyed by host), a
 * wildcard is never a host, the issuer and the primary host never change
 * (`realms_issuer_permanent`, `realm_hosts_primary_permanent`), and the
 * pairing rules of migration 0056. No operation takes an issuer once the
 * realm exists.
 */

/** The ids of the realm lifecycle operations. */
export const REALM_LIFECYCLE_OPERATION_IDS = Object.freeze({
  list: 'realms.list',
  create: 'realms.create',
  disable: 'realms.disable',
  enable: 'realms.enable',
  delete: 'realms.delete',
  addHost: 'realms.hosts.add',
  removeHost: 'realms.hosts.remove',
  createSandbox: 'realms.sandbox.create',
  getSandbox: 'realms.sandbox.get',
  splitOperator: 'realms.operator.split',
} as const);

/** The longest an operator-realm split's enrolment URL may be valid, in minutes: a day. */
export const MAX_SPLIT_ENROLMENT_MINUTES = 24 * 60;

/** How long an operator-realm split's enrolment URL is valid by default, in minutes. */
export const DEFAULT_SPLIT_ENROLMENT_MINUTES = 60;

/**
 * The built-in role of the first admin an operator-realm split enrols, on
 * every realm: the role that holds every permission of the admin API.
 */
export const SPLIT_ENROLMENT_ROLE = 'security-admin' as const;

/** A host of a realm, as the admin API shows it. */
export interface RealmHostView {
  /** The host, in its stored form: lower case, ASCII, no port. */
  readonly host: string;
  /** `primary`, the realm's permanent issuer host, or `endpoint`. */
  readonly kind: 'primary' | 'endpoint';
}

/**
 * What `realms.delete` is judged and approved against, as its `loadState`
 * reads it: the realm as it stands, and its version, which is the realm's
 * `ETag` and what `If-Match` names.
 */
export interface RealmDeletionState {
  /**
   * The realm's version (`policies_version`), its `ETag`. It moves with its
   * policies, and when it is disabled or enabled or its hosts change, so an
   * approval of its deletion binds what the approver was shown.
   */
  readonly version: number;
  readonly id: string;
  readonly name: string;
  readonly enabled: boolean;
  readonly issuer: string | null;
  readonly hosts: readonly RealmHostView[];
  /** The live realm this realm is the sandbox of, or `null`. */
  readonly sandboxOf: string | null;
}

/** The repositories the deletion state is read through. */
type RealmReads = Pick<
  FastifyRequest['server']['repositories']['realms'],
  'findById' | 'findSandboxOf' | 'listHosts' | 'pageAll'
>;

/** The transaction a read takes: the handler's, inside one. */
type ReadTransaction = Parameters<RealmReads['findById']>[1];

/**
 * The realm `realmId` as `realms.delete` meets it, once it is one a deletion
 * may take: never the operator realm (409), never the default realm (409),
 * which the server's next start would create again, never a live realm whose
 * sandbox exists (409, `live_realm_has_sandbox`), which goes first, and never
 * the only realm beside the operator realm (409), which would leave the
 * operator realm alone as if it had never been split.
 *
 * `defaultRealmId` is the realm this server's start found or created
 * (`fastify.defaultRealm`), or `null` when its start creates none.
 *
 * @throws NotFoundError when the realm is gone
 * @throws RealmLifecycleConflictError (`operator_realm`) for the operator
 *   realm, (`default_realm`) for the default realm,
 *   (`last_realm_beside_operator`) for the only realm beside the operator realm
 * @throws SandboxPairingError (`live_realm_has_sandbox`) for a live realm
 *   whose sandbox exists
 */
export async function readDeletionState(
  realms: RealmReads,
  realmId: string,
  defaultRealmId: string | null,
  tx?: ReadTransaction
): Promise<RealmDeletionState> {
  const realm = await realms.findById(realmId, tx);
  if (realm === undefined) throw new NotFoundError('Realm', realmId);
  if (realm.isOperator) throw new RealmLifecycleConflictError('operator_realm');
  if (realm.id === defaultRealmId) {
    throw new RealmLifecycleConflictError('default_realm');
  }
  if (
    realm.sandboxOfRealmId === null &&
    (await realms.findSandboxOf(realm.id, tx))
  ) {
    throw new SandboxPairingError('live_realm_has_sandbox');
  }
  // Any three realms hold one beside the operator realm and this one; with
  // fewer, all are read, and with an operator realm among them and no other
  // realm, the deployment would be left with the operator realm alone.
  const others = await realms.pageAll({ limit: 3 }, {}, tx);
  if (
    others.some((other) => other.isOperator) &&
    !others.some((other) => !other.isOperator && other.id !== realm.id)
  ) {
    throw new RealmLifecycleConflictError('last_realm_beside_operator');
  }
  const hosts = await realms.listHosts(realm.id, tx);
  return {
    version: realm.policiesVersion,
    id: realm.id,
    name: realm.name,
    enabled: realm.enabled,
    issuer: realm.issuer,
    hosts: hosts.map(({ host, kind }) => ({ host, kind })),
    sandboxOf: realm.sandboxOfRealmId,
  };
}

/**
 * `realms.delete`'s `loadState`: the realm the path names, refused before it
 * is classified, and before an approval is filed for it, when a deletion may
 * not take it. Inside an admin handler (approvals.create files the request
 * from its own) it reads in the handler's transaction (#887).
 */
async function loadDeletionState(
  request: FastifyRequest
): Promise<RealmDeletionState> {
  // The realm the authority stage resolved; read off the pipeline's state,
  // not through the pipeline module, which imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      'realms.delete reads its realm only behind the admin pipeline'
    );
  }
  return readDeletionState(
    request.server.repositories.realms,
    caller.targetRealm.id,
    request.server.defaultRealm.id,
    request.adminPipeline?.transaction
  );
}

/**
 * Postgres gave up a wait for a lock: `lock_timeout` (DB_LOCK_TIMEOUT), or
 * `statement_timeout` where that one is off or longer.
 */
const LOCK_WAIT_ENDED: ReadonlySet<string> = new Set(['55P03', '57014']);

/** How long a caller waits before it asks again for a lock another change of a realm holds, in seconds. */
const REALM_BUSY_RETRY_AFTER_SECONDS = 30;

/**
 * Take a lock that a running change of a realm may hold for longer than a
 * request waits, as the deletion of a large realm does for minutes. A wait
 * past the server's limit is 503 with `Retry-After`, and the call's approval
 * stays as it was. It never waits longer than that limit: the call holds a
 * connection of the pool that every realm's sign-ins share.
 *
 * @throws TemporarilyUnavailableError when the lock was not free in time
 */
export async function orRealmBusy<T>(
  operationId: string,
  take: () => Promise<T>
): Promise<T> {
  try {
    return await take();
  } catch (error) {
    if (!LOCK_WAIT_ENDED.has(pgErrorCodeOf(error) ?? '')) throw error;
    throw new TemporarilyUnavailableError(REALM_BUSY_RETRY_AFTER_SECONDS, {
      reason: 'realm_change_in_progress',
      operation: operationId,
    });
  }
}

/**
 * The `lockFirst` of the operations that hold an approval of the realm they
 * name and take the realm provisioning lock: `realms.delete`, and
 * `realms.sandbox.create`, which the live realm's deletion may meet. A deletion
 * holds that lock and waits for every approval of its realm, so each takes the
 * lock before its approval (#1836). The next deletion of the realm then finds
 * its approval gone with it. `realms.create` and `realms.operator.split` hold
 * an approval of the operator realm, which is never deleted.
 */
const lockProvisioningFirst =
  (operationId: string) =>
  (request: FastifyRequest, tx: OperationTransaction): Promise<void> =>
    orRealmBusy(operationId, () =>
      request.server.repositories.realms.lockProvisioning(tx)
    );

/**
 * The host of an issuer, as an approver is shown it: the host the realm
 * claims, in its stored form (lower case, ASCII, no port), or the URL's host
 * as written when it cannot be a realm's, or `undefined` for an issuer that
 * is no URL. The handler checks it again before anything is written, and
 * refuses an issuer whose host cannot be a realm's.
 */
export function issuerHostOf(issuer: unknown): string | undefined {
  if (typeof issuer !== 'string') return undefined;
  let host: string;
  try {
    host = new URL(issuer).host;
  } catch {
    return undefined;
  }
  try {
    return normaliseRealmHost(host, 'primary');
  } catch (error) {
    if (error instanceof InvalidRealmHostError) return host;
    throw error;
  }
}

/** The name and issuer a creation body asks for. */
function creationOf(body: unknown): {
  readonly name: string;
  readonly issuer: string;
} {
  const fields = (typeof body === 'object' && body !== null ? body : {}) as {
    name?: unknown;
    issuer?: unknown;
  };
  return { name: String(fields.name), issuer: String(fields.issuer) };
}

/** What an approver is shown of a new realm's identity: its name, issuer and host. */
function identityLines(body: unknown): RenderedField[] {
  const { name, issuer } = creationOf(body);
  return [
    { label: 'name', value: name },
    { label: 'issuer', value: issuer },
    {
      label: 'issuer host',
      value:
        issuerHostOf(issuer) ??
        'none: the issuer is not a URL, and the request is refused',
    },
  ];
}

/** The line every creation shows: what the operator owns from then on. */
const PERMANENT_HOST_LINE: RenderedField = Object.freeze({
  label: 'permanent',
  value:
    'The issuer and its host never change once the realm exists, and no other realm can have the host while it does. The operator points the host’s DNS at this deployment and serves TLS for it: QAuth does neither.',
});

/** What an approver is shown of a new realm. */
function renderRealmCreate(input: RenderInput): RenderedOperation {
  return {
    title: 'Create a realm',
    fields: [
      ...identityLines(input.body),
      {
        label: 'effect',
        value:
          'A new realm, enabled, with its own keys and the policies the deployment seeds, and no account, client or admin.',
      },
      PERMANENT_HOST_LINE,
    ],
  };
}

/** What an approver is shown of a new sandbox realm. */
function renderSandboxCreate(input: RenderInput): RenderedOperation {
  const { realmId } = (input.params ?? {}) as { realmId?: unknown };
  return {
    title: "Create a live realm's sandbox realm",
    fields: [
      { label: 'live realm', value: String(realmId) },
      ...identityLines(input.body),
      {
        label: 'effect',
        value:
          'A realm in its own right, paired with the live realm for good: the staging environment ceiling, the test mail transport, which sends no mail, and its own keys. It shares no account, client, policy, secret or key with the live realm.',
      },
      PERMANENT_HOST_LINE,
    ],
  };
}

/** The enrolment URL's lifetime an operator-realm split asks for, in minutes. */
function splitEnrolmentMinutes(body: unknown): number {
  const minutes =
    typeof body === 'object' && body !== null
      ? (body as { enrolmentExpiresInMinutes?: unknown })
          .enrolmentExpiresInMinutes
      : undefined;
  return typeof minutes === 'number'
    ? minutes
    : DEFAULT_SPLIT_ENROLMENT_MINUTES;
}

/**
 * What an approver is shown of an operator-realm split (ADR-019 Decision
 * 1): the new operator realm's identity, and what moves with the split.
 */
function renderOperatorSplit(input: RenderInput): RenderedOperation {
  const { realmId } = (input.params ?? {}) as { realmId?: unknown };
  return {
    title: 'Split the operator realm from the default realm',
    fields: [
      { label: 'operator realm now', value: String(realmId) },
      ...identityLines(input.body),
      {
        label: 'effect',
        value:
          'A new realm becomes the operator realm, on its own permanent issuer host, with its own keys, the policies the deployment seeds and the two-admin set of the realm it splits from. The realm split from stops being the operator realm and keeps its host, issuer, accounts, clients, keys and tokens. Its admins then administer it alone: their grants on every realm are revoked, and its service accounts are refused until they are created again in the new operator realm. Realms can be added after the split.',
      },
      {
        label: 'first admin',
        value: `An account of the new operator realm with the ${SPLIT_ENROLMENT_ROLE} role on every realm, and a one-time enrolment URL valid for ${splitEnrolmentMinutes(input.body)} minutes, shown once to the requester. If it is lost, only the break-glass CLI on the host enrols an operator-realm admin.`,
      },
      PERMANENT_HOST_LINE,
    ],
  };
}

/** What an approver is shown of a deletion: the realm, as it stood when it was filed. */
function renderRealmDelete(input: RenderInput): RenderedOperation {
  const state = input.state as RealmDeletionState | undefined;
  if (state === undefined) {
    throw new Error(
      'A realm deletion is shown against the realm it was filed against'
    );
  }
  return {
    title: 'Delete a realm',
    fields: [
      { label: 'realm', value: state.name },
      { label: 'id', value: state.id },
      { label: 'issuer', value: state.issuer ?? 'none' },
      {
        label: 'hosts',
        value:
          state.hosts.length === 0
            ? 'none'
            : state.hosts
                .map(({ host, kind }) => `${host} (${kind})`)
                .join(', '),
      },
      { label: 'enabled', value: state.enabled ? 'yes' : 'no' },
      ...(state.sandboxOf === null
        ? []
        : [
            {
              label: 'sandbox of',
              value: state.sandboxOf,
            } satisfies RenderedField,
          ]),
      {
        label: 'effect',
        value:
          'The realm is deleted with everything in it: its accounts and their credentials, its clients, keys, sessions, tokens, grants, roles, policies and secrets. Its published keys are withdrawn, so its tokens no longer verify once a resource server reads its keys again, and its hosts are freed. It cannot be undone; its audit log and events stay.',
      },
    ],
  };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const REALM_LIFECYCLE_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: REALM_LIFECYCLE_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['realms.read'],
      description:
        "List every realm of the deployment, newest first, one page at a time, under the operator realm's path: each realm's name, whether it is enabled, the operator realm or a sandbox, its issuer and its hosts.",
    },
    {
      id: REALM_LIFECYCLE_OPERATION_IDS.create,
      class: 'security',
      changes: 'realm',
      effects: ['realm-lifecycle'],
      permissions: ['realms.security'],
      description:
        "Create a realm under the operator realm's path, with its name and its issuer, whose host becomes the realm's permanent issuer host, unique across every realm; it gets its own keys and the deployment's policy seeds, and the answer says the host is permanent and the operator sets up its DNS and TLS.",
      render: renderRealmCreate,
    },
    {
      id: REALM_LIFECYCLE_OPERATION_IDS.disable,
      class: 'write',
      changes: 'realm',
      effects: [],
      permissions: ['realms.write'],
      description:
        'Disable a realm: it answers no request on its hosts, and none of its admins signs in to the admin API; its rows are kept. The operator realm is never disabled.',
    },
    {
      id: REALM_LIFECYCLE_OPERATION_IDS.enable,
      class: 'write',
      changes: 'realm',
      effects: [],
      permissions: ['realms.write'],
      description:
        'Enable a disabled realm again, as it was when it was disabled.',
    },
    {
      id: REALM_LIFECYCLE_OPERATION_IDS.delete,
      class: 'security',
      changes: 'realm',
      effects: ['realm-lifecycle'],
      permissions: ['realms.security'],
      description:
        'Delete a realm with everything in it, against the version If-Match names; never the operator realm, never the default realm, which the server creates at start when it is missing, never a live realm whose sandbox exists, which goes first, and never the only realm beside the operator realm.',
      loadState: loadDeletionState,
      stateVersion: (state: unknown) =>
        String((state as RealmDeletionState).version),
      render: renderRealmDelete,
      lockFirst: lockProvisioningFirst(REALM_LIFECYCLE_OPERATION_IDS.delete),
    } as AdminOperationDefinition,
    {
      id: REALM_LIFECYCLE_OPERATION_IDS.addHost,
      class: 'write',
      changes: 'realm',
      effects: [],
      permissions: ['realms.write'],
      description:
        "Add an endpoint host to a realm: a name a server-to-server caller addresses the realm by, which answers no browser route; unique across every realm's hosts, never a wildcard, and an IP literal allowed.",
    },
    {
      id: REALM_LIFECYCLE_OPERATION_IDS.removeHost,
      class: 'write',
      changes: 'realm',
      effects: [],
      permissions: ['realms.write'],
      description:
        "Remove an endpoint host from a realm; the realm's issuer host is permanent and is never removed.",
    },
    {
      id: REALM_LIFECYCLE_OPERATION_IDS.createSandbox,
      class: 'security',
      changes: 'realm',
      effects: ['realm-lifecycle'],
      permissions: ['realms.security'],
      description:
        "Create the paired sandbox realm of a live realm, with its own name and issuer, whose host becomes its permanent issuer host, unique across every realm, the live realm's included; it gets the staging ceiling, the test mail transport and its own keys.",
      render: renderSandboxCreate,
      lockFirst: lockProvisioningFirst(
        REALM_LIFECYCLE_OPERATION_IDS.createSandbox
      ),
    },
    {
      id: REALM_LIFECYCLE_OPERATION_IDS.getSandbox,
      class: 'read',
      effects: [],
      permissions: ['realms.read'],
      description:
        "Read a realm's sandbox pairing: the live realm and its sandbox realm, each by id, name, issuer and whether it is enabled, or no sandbox.",
    },
    {
      id: REALM_LIFECYCLE_OPERATION_IDS.splitOperator,
      class: 'security',
      changes: 'realm',
      effects: ['realm-lifecycle', 'administration'],
      permissions: ['realms.security'],
      description:
        "Split the operator realm from the default realm (ADR-019 Decision 1), once, under the operator realm's path while it is the deployment's only realm: a new realm with its own name, issuer, permanent issuer host and keys becomes the operator realm, takes the two-admin set with it and gets its first admin, on every realm, by a one-time enrolment URL answered once; the realm split from keeps its host and issuer, and its admins' grants on every realm are revoked.",
      render: renderOperatorSplit,
      // It creates an admin and changes who administers (ADR-019 Decision 7).
      selfProtecting: true,
    },
  ]);
