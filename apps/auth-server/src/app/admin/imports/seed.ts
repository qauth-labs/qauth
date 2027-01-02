import { randomBytes } from 'node:crypto';

import {
  type CimdGrantResult,
  type ResourceSeedResult,
  seedCimdClientGrant,
  seedProtectedResource,
  seedSystemClient,
  type SystemClientResult,
  unusableSecretHash,
} from '@qauth-labs/fastify-plugin-db';
import type { RealmFile, RealmFileClient } from '@qauth-labs/realm-file';
import {
  agentTypeProblems,
  SECURITY_EFFECTS,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import type { BreakGlassOperator } from '../../helpers/break-glass';
import { updateRealmPolicies } from '../../helpers/realm-policy-update';
import { withNodesEnding } from '../agent-nodes-ending';
import {
  applyPlan,
  type ApplyPlanDependencies,
  type CreatedClientSecret,
  type ImportActor,
  type ImportEvent,
  type ImportTransaction,
} from './apply';
import { importRecordOf, policiesVersionAfter } from './audit';
import { filePointerOf } from './client-checks';
import {
  adminViewOf,
  authenticatesWithSecret,
  storedClientOf,
  withBoundAgentTypes,
} from './client-fields';
import {
  agentTypesWith,
  eventAudiencesIssues,
  registeredRightsIssues,
  spawnAllowlistIssues,
} from './clients-section';
import { IMPORT_OPERATION_IDS } from './operations';
import { type ImportPlan, planImport } from './plan';
import {
  ImportPlanError,
  type ImportPlanIssue,
  type ImportState,
} from './section';
import {
  type ImportStateServer,
  normalizedClientOf,
  NOT_PROVISIONED_REASON,
  readImportState,
} from './state';

/**
 * THE SEED SCRIPT'S RUN (issue #533, ADR-018 §5, ADR-020 §2):
 * `db:seed-oauth-clients` reads a realm file (the seed manifest is one, a
 * subset of the format) and applies it to the realm it names, directly on the
 * database, as a host-level action no API reaches. Everything but the
 * process's wiring (`helpers/seed-oauth-clients-command.ts`) is here.
 *
 * - **`policies` and `clients` go through the import** (`planImport`,
 *   `applyPlan`), as the admin API's apply does, without its authorization:
 *   whoever holds the host and the database credentials stands outside it,
 *   and every run is recorded instead.
 * - **Which clients.** By default the run creates each client the realm
 *   lacks and skips each it holds, whoever manages it. `--rotate` and
 *   `--sync` converge each listed client the operator manages on its entry;
 *   `--rotate` also gives it a new secret, `--sync` keeps its secret. Neither
 *   takes over a client no realm file manages (a developer's, a
 *   self-registered or CIMD client, the system client, a service account's):
 *   such an entry is refused, and the rest is applied. The one exception is
 *   the one the seed always made: `--rotate` vouches for a client no operator
 *   path is known to have written ({@link NOT_PROVISIONED_REASON}), marks it
 *   provisioned by the operator, and converges it. An entry whose stored
 *   client limits `client_credentials_scopes` and that lists none is refused
 *   too (#891): converging it would lift the limit. So is one that leaves out
 *   the stored client's own `sign_in_policy` (#1511), which an admin may have
 *   set since the file was written. The roles a client holds as itself
 *   (#1511) are not read, and stay as they are. While the Authority Tree is on
 *   (`AUTHORITY_TREE_ENABLED` of the seed's own environment), so is an entry
 *   that would store an agent type the tree refuses (ADR-014 §1, #1673), by
 *   the rules the admin API and an import hold one to, and one that does not say
 *   whether its tokens are DPoP-bound says so (#1691).
 * - **The other sections** (`cimd_clients`, `resources`, `system_client`)
 *   are applied as the seed always applied them, each entry converged on the
 *   file. The import plans `resources` too (#605), but the seed keeps its
 *   own step, which neither removes a resource nor reads the others. It
 *   refuses an entry whose indicator a developer registered.
 * - **A secret no entry uses is retired.** A client converged onto a method
 *   without a secret gets a hash no secret matches in place of its old one
 *   (#1138): `--rotate` writes one for every such client, `--sync` for each
 *   that moves off a secret, so no secret it held lets it in if a later file
 *   moves it back.
 * - **Policies need a stored document.** A file with `policies` is refused
 *   on a realm whose policies are not stored yet (one no auth server has
 *   booted against): every field the file leaves out would take this
 *   process's environment, not the server's.
 * - **One transaction**, at READ COMMITTED as the operator paths it calls
 *   expect. The whole run commits, or nothing does. A secret is generated
 *   here, printed once by the command after the commit, and never stored,
 *   logged or audited: only its Argon2id hash is stored.
 * - **One audit row** in the realm's admin audit log (API-06): actor kind
 *   `host_operator`, the operating-system user, its uid and the host, the
 *   command and its arguments, the plan as an import records it, and what the
 *   run did beside it. A dry run (`--dry-run`) plans, writes that row as
 *   `realms.imports.plan`, and changes nothing else. A run that fails writes
 *   a `failed` row in a transaction of its own ({@link recordFailedSeed}).
 */

/** The command the audit row names. */
export const SEED_COMMAND = 'db:seed-oauth-clients';

/** How a run treats a client the realm holds already. */
export const SEED_MODES = Object.freeze(['create', 'rotate', 'sync'] as const);

/**
 * `create`: skip it. `rotate`: converge it on its entry and give it a new
 * secret. `sync`: converge it on its entry, its secret kept.
 */
export type SeedMode = (typeof SEED_MODES)[number];

/** Why a `clients` entry was refused, with nothing written for it. */
export interface SeedRefusal {
  readonly clientId: string;
  /**
   * `unmanaged`: the realm holds the client, and no realm file manages it.
   * `reserved`: the realm lacks it, and its `client_id` is kept for a client
   * no realm file manages. `client_credentials_scopes_dropped`: the stored
   * client limits the scopes `client_credentials` may issue, and the entry
   * does not. `sign_in_policy_dropped`: the stored client has a sign-in
   * policy of its own, and the entry has none. `authority_tree`: the entry is
   * an agent type that breaks the Authority Tree's rules, which are on; the
   * reason names each member at fault.
   */
  readonly kind:
    | 'unmanaged'
    | 'reserved'
    | 'client_credentials_scopes_dropped'
    | 'sign_in_policy_dropped'
    | 'authority_tree';
  readonly reason: string;
}

/** What a run does with each `clients` entry. */
export interface SeedSelection {
  /** The entries the import plans, in the file's order: those created, then converged. */
  readonly planned: readonly RealmFileClient[];
  /** The entries the realm lacks, which the run creates. */
  readonly created: readonly string[];
  /** The entries the realm holds, which `--rotate` or `--sync` converges. */
  readonly converged: readonly string[];
  /** The entries the realm holds, which a run without either skips. */
  readonly skipped: readonly string[];
  readonly refused: readonly SeedRefusal[];
}

/**
 * The entries `--rotate` vouches for: the realm holds the client, and its
 * only reason to stay out of a realm file is that no operator path is known
 * to have written it.
 */
export function vouchableClients(
  state: ImportState,
  clients: readonly RealmFileClient[],
  mode: SeedMode
): string[] {
  if (mode !== 'rotate') return [];
  return clients
    .map((entry) => entry.client_id)
    .filter(
      (clientId) =>
        state.unmanagedClients.get(clientId) === NOT_PROVISIONED_REASON
    );
}

/** `state` with the clients `vouched` among those the operator manages. */
export function withVouchedClients(
  state: ImportState,
  vouched: readonly RealmFileClient[]
): ImportState {
  if (vouched.length === 0) return state;
  const ids = new Set(vouched.map((entry) => entry.client_id));
  return {
    ...state,
    clients: [...state.clients, ...vouched],
    unmanagedClients: new Map(
      [...state.unmanagedClients].filter(([clientId]) => !ids.has(clientId))
    ),
  };
}

/**
 * `state` with every agent type of the realm a `spawn_allowlist` of `clients`
 * names (#1687), which a run reads apart: it reads only the clients the file
 * lists.
 */
export async function withSpawnTargets(
  server: Pick<SeedServer, 'repositories'>,
  state: ImportState,
  clients: readonly RealmFileClient[],
  tx: ImportTransaction
): Promise<ImportState> {
  const named = await server.repositories.oauthClients.agentTypesAmong(
    state.realmId,
    clients.flatMap((entry) => entry.spawn_allowlist ?? []),
    tx
  );
  return {
    ...state,
    agentTypes: new Set([
      ...state.agentTypes,
      ...named.map(({ clientId }) => clientId),
    ]),
  };
}

/**
 * What the Authority Tree refuses of `entry`, the file's client at `index`:
 * each member at fault, by its place in the file, with what is wrong. Empty
 * when nothing.
 */
function authorityTreeProblemsOf(
  entry: RealmFileClient,
  index: number
): string[] {
  return agentTypeProblems(adminViewOf(storedClientOf(entry))).map(
    ({ field, message }) =>
      `${filePointerOf(`/${field}`, index).replace(/^\/file/, '')}: ${message}`
  );
}

/**
 * Which `clients` entries a run in `mode` plans, skips and refuses, against
 * `state`; with `authorityTreeEnabled`, an entry it would write is held to
 * the Authority Tree's rules.
 */
export function selectSeedClients(
  state: ImportState,
  clients: readonly RealmFileClient[],
  mode: SeedMode,
  authorityTreeEnabled = false
): SeedSelection {
  const managed = new Map(
    state.clients.map((entry) => [entry.client_id, entry] as const)
  );
  const created: RealmFileClient[] = [];
  const converged: RealmFileClient[] = [];
  const skipped: string[] = [];
  const refused: SeedRefusal[] = [];
  /** Take an entry the run would write, unless the Authority Tree refuses it. */
  const take = (
    entry: RealmFileClient,
    index: number,
    into: RealmFileClient[]
  ): void => {
    const problems = authorityTreeEnabled
      ? authorityTreeProblemsOf(entry, index)
      : [];
    if (problems.length === 0) into.push(entry);
    else {
      refused.push({
        clientId: entry.client_id,
        kind: 'authority_tree',
        reason: problems.join('; '),
      });
    }
  };
  for (const [index, entry] of clients.entries()) {
    const clientId = entry.client_id;
    const stored = managed.get(clientId);
    const unmanaged = state.unmanagedClients.get(clientId);
    if (stored === undefined && unmanaged === undefined) {
      const reserved = state.reservedClientId(clientId);
      if (reserved === undefined) take(entry, index, created);
      else refused.push({ clientId, kind: 'reserved', reason: reserved });
    } else if (mode === 'create') {
      skipped.push(clientId);
    } else if (stored === undefined) {
      refused.push({
        clientId,
        kind: 'unmanaged',
        reason: unmanaged as string,
      });
    } else if (
      stored.client_credentials_scopes !== undefined &&
      entry.client_credentials_scopes === undefined
    ) {
      refused.push({
        clientId,
        kind: 'client_credentials_scopes_dropped',
        reason:
          'the client limits client_credentials_scopes, and the entry does not',
      });
    } else if (
      stored.sign_in_policy !== undefined &&
      entry.sign_in_policy === undefined
    ) {
      refused.push({
        clientId,
        kind: 'sign_in_policy_dropped',
        reason:
          'the client has a sign_in_policy of its own, and the entry does not',
      });
    } else {
      take(entry, index, converged);
    }
  }
  return {
    planned: [...created, ...converged],
    created: created.map((entry) => entry.client_id),
    converged: converged.map((entry) => entry.client_id),
    skipped,
    refused,
  };
}

/**
 * The file the import plans: the realm, its `policies`, and the `clients`
 * entries `selection` plans. The import does not plan the other sections;
 * the run applies them beside it.
 */
export function seedPlanFile(
  file: RealmFile,
  selection: SeedSelection
): RealmFile {
  return {
    format: file.format,
    realm: file.realm,
    ...(file.policies === undefined ? {} : { policies: file.policies }),
    ...(file.clients === undefined ? {} : { clients: [...selection.planned] }),
  };
}

/**
 * What is wrong with the `spawn_allowlist` (#1687), the `registered_rights`
 * (#1701) and the `event_audiences` (#1678) of every `clients` entry of the
 * file, whatever the run does with the entry, each at its place in the file.
 *
 * The list of an entry the run writes may name what is an agent type once it
 * has: not one whose own entry the run refuses, such as a developer's client.
 * One it does not write may name any of the file too, so a run that skips both
 * says so and no more.
 */
function seedClientIssues(
  state: ImportState,
  file: RealmFile,
  selection: SeedSelection
): ImportPlanIssue[] {
  const clients = file.clients ?? [];
  const written = new Set(selection.planned);
  const after = agentTypesWith(state.agentTypes, selection.planned);
  const named = new Set([...after, ...agentTypesWith([], clients)]);
  return clients.flatMap((entry, index) => [
    ...spawnAllowlistIssues(entry, index, written.has(entry) ? after : named),
    ...registeredRightsIssues(entry, index),
    ...eventAudiencesIssues(entry, index),
  ]);
}

/**
 * The plan of what `selection` takes from `file`. It never prunes, and names
 * nothing that only the realm has (`onlyInRealm`, #1839): `state` holds only
 * the clients the file names, and the planned file leaves out the ones the
 * run skips or refuses, so an item it lacks may well be in the file.
 *
 * @throws ImportPlanError also for a `spawn_allowlist`, `registered_rights` or
 *   `event_audiences` of an entry the run skips or refuses, which the planned
 *   file leaves out (#1687, #1701, #1678)
 */
export function seedPlan(
  state: ImportState,
  file: RealmFile,
  selection: SeedSelection
): ImportPlan {
  const issues = seedClientIssues(state, file, selection);
  if (issues.length > 0) throw new ImportPlanError(issues);
  return {
    ...planImport(state, seedPlanFile(file, selection), { prune: false }),
    onlyInRealm: [],
  };
}

/**
 * `--sync`: the converged clients whose stored client authenticates with a
 * secret and whose entry authenticates without one. The import keeps a
 * client's secret hash, so the run retires the secret, as the seed always
 * did for a client without one (#1138). `--rotate` retires it with every
 * converged client's, and the default creates only.
 */
export function retiredSecretClients(
  state: ImportState,
  clients: readonly RealmFileClient[],
  selection: SeedSelection,
  mode: SeedMode
): string[] {
  if (mode !== 'sync') return [];
  const stored = new Map(
    state.clients.map((entry) => [entry.client_id, entry] as const)
  );
  const listed = new Map(
    clients.map((entry) => [entry.client_id, entry] as const)
  );
  return selection.converged.filter((clientId) => {
    const was = stored.get(clientId);
    const now = listed.get(clientId);
    return (
      was !== undefined &&
      now !== undefined &&
      authenticatesWithSecret(storedClientOf(was)) &&
      !authenticatesWithSecret(storedClientOf(now))
    );
  });
}

/** A client `--rotate` gave a new secret, or, when it authenticates without one, a hash no secret matches. */
export interface RotatedClient {
  readonly id: string;
  readonly clientId: string;
  /** The new secret, printed once; absent for a client that authenticates without one. */
  readonly clientSecret?: string;
  /** How a client with no secret authenticates (`private_key_jwt`, `none`). */
  readonly authenticatesWith?: string;
}

/** A client whose first-party profile the run changed (`client.first_party_changed`). */
export interface FirstPartyChange {
  readonly clientId: string;
  /** The refresh tokens revoked because the profile was removed. */
  readonly revokedTokenCount: number;
}

/** Who runs the seed, where, and with which arguments, as its audit row records them. */
export interface SeedRun {
  /** A fresh id: the audit row's trace id. */
  readonly id: string;
  readonly arguments: readonly string[];
  readonly operator: BreakGlassOperator;
}

/** What {@link runSeed} takes. */
export interface SeedOptions {
  readonly file: RealmFile;
  readonly mode: SeedMode;
  /** Plan, record the run, and change nothing else. */
  readonly dryRun: boolean;
  /** The `client_id` of the realm's system client (`SYSTEM_CLIENT_ID`, `system` by default). */
  readonly systemClientId: string;
  /** Whether a `client_id` is a CIMD one. */
  readonly isCimdClientId: (clientId: string) => boolean;
  /** `AUTHORITY_TREE_ENABLED`: whether an agent type is held to the tree's rules (#1673). */
  readonly authorityTreeEnabled: boolean;
  readonly run: SeedRun;
}

/** What a run did, or in a dry run would do. */
export interface SeedResult {
  readonly status: 'planned' | 'applied';
  readonly realm: { readonly id: string; readonly name: string };
  readonly mode: SeedMode;
  readonly plan: ImportPlan;
  readonly selection: SeedSelection;
  /** The clients `--rotate` vouched for: marked provisioned by the operator, then converged. */
  readonly vouched: readonly string[];
  /** The secret of each client created that authenticates with one, in the plan's order. */
  readonly createdClientSecrets: readonly CreatedClientSecret[];
  /** The clients created that authenticate without a secret, with how they do. */
  readonly createdWithoutSecret: readonly {
    clientId: string;
    authenticatesWith: string;
  }[];
  /** `--rotate`: each converged client, with its new secret when it authenticates with one. */
  readonly rotated: readonly RotatedClient[];
  readonly firstPartyChanges: readonly FirstPartyChange[];
  /** `--sync`: the converged clients that now authenticate with a secret they do not hold. */
  readonly needSecret: readonly string[];
  /** `--sync`: the converged clients moved off a secret, whose secret is retired. */
  readonly secretRetired: readonly string[];
  /** Applied runs only: what each `cimd_clients` entry did. */
  readonly cimdGrants: readonly CimdGrantResult[];
  /** Applied runs only: what each `resources` entry did. */
  readonly resources: readonly ResourceSeedResult[];
  /** Applied runs with a `system_client` section only. */
  readonly systemClient?: SystemClientResult;
}

/**
 * The file has `policies`, and the realm's policies are not stored yet: the
 * fields the file leaves out would be filled from the seed process's
 * environment and stored, where the auth server fills them from its own when
 * it boots.
 */
export class SeedPoliciesNotStoredError extends Error {
  readonly realm: string;

  constructor(realm: string) {
    super(
      `Realm "${realm}" has no stored policies yet. Start the auth server once against this ` +
        "database (it stores each realm's policies at boot), then run the seed again."
    );
    this.realm = realm;
    this.name = 'SeedPoliciesNotStoredError';
  }
}

/** What a run reads and writes through: the seed process's plugins. */
export type SeedServer = ImportStateServer &
  Pick<FastifyInstance, 'db' | 'passwordHasher'>;

/** The realm the file names does not exist. */
export class SeedRealmNotFoundError extends Error {
  readonly realm: string;

  constructor(realm: string) {
    super(`Realm "${realm}" not found`);
    this.realm = realm;
    this.name = 'SeedRealmNotFoundError';
  }
}

/** The admin audit log's entry type. */
type AdminAuditEntry = Parameters<
  FastifyInstance['repositories']['adminAuditLog']['appendAdminAudit']
>[1];

/** A JSON object, as a diff holds it. */
type JsonObject = NonNullable<
  NonNullable<AdminAuditEntry['diff']>['change']['after']
>;

/** Whether an entry of another section changed the realm. */
function sectionsChanged(
  result: Pick<SeedResult, 'cimdGrants' | 'resources' | 'systemClient'>
) {
  const changed = (status: string) =>
    status === 'created' || status === 'updated';
  return (
    result.cimdGrants.some((grant) => changed(grant.status)) ||
    result.resources.some((resource) => changed(resource.status)) ||
    (result.systemClient !== undefined && changed(result.systemClient.status))
  );
}

/**
 * The class and effects of a run's audit row, as the admin API's apply
 * classifies an import (`classifyImportApply`): a run that changes nothing
 * is a read, one whose changes are all writes a write, and any other a
 * security operation with the effect `import` beside its changes'. A new
 * secret, a retired one, a vouched client and an entry of another section
 * changed are security changes that alter who receives tokens
 * (`token-content`).
 */
export function seedClassification(result: SeedResult): {
  operationClass: AdminAuditEntry['operationClass'];
  effects: string[];
} {
  if (result.status === 'planned')
    return { operationClass: 'read', effects: [] };
  const beside =
    result.rotated.length > 0 ||
    result.secretRetired.length > 0 ||
    result.vouched.length > 0 ||
    sectionsChanged(result);
  if (result.plan.changes.length === 0 && !beside)
    return { operationClass: 'read', effects: [] };
  if (result.plan.class !== 'security' && !beside)
    return { operationClass: 'write', effects: [] };
  return {
    operationClass: 'security',
    effects: SECURITY_EFFECTS.filter(
      (effect) =>
        effect === 'import' ||
        result.plan.effects.includes(effect) ||
        (beside && effect === 'token-content')
    ),
  };
}

/** Who ran the seed with which arguments on which host, as its audit row records it. */
function runRecordOf(run: SeedRun) {
  const { operator } = run;
  return {
    command: SEED_COMMAND,
    arguments: [...run.arguments],
    operatingSystemUser: {
      name: operator.name,
      uid: operator.uid,
      loginUid: operator.loginUid,
      sudoUser: operator.sudoUser,
    },
    host: operator.host,
  };
}

/**
 * The admin audit row of a run: who ran the seed with which arguments on
 * which host, the plan as an import records it, and what the run did beside
 * it. Never a secret: a client given one is named by its `client_id`.
 */
export function seedAuditEntry(
  result: SeedResult,
  run: SeedRun
): AdminAuditEntry {
  const { operator } = run;
  const { operationClass, effects } = seedClassification(result);
  const applied = result.status === 'applied';
  const givenASecret = [
    ...result.createdClientSecrets.map(({ clientId }) => clientId),
    ...result.rotated
      .filter((r) => r.clientSecret !== undefined)
      .map((r) => r.clientId),
  ];
  const after = {
    run: runRecordOf(run),
    policiesVersion: applied
      ? policiesVersionAfter(result.plan)
      : result.plan.baseVersion,
    import: importRecordOf(result.plan, applied ? givenASecret : []),
    seed: {
      mode: result.mode,
      dryRun: !applied,
      created: [...result.selection.created],
      converged: [...result.selection.converged],
      skipped: [...result.selection.skipped],
      refused: result.selection.refused.map(({ clientId, kind }) => ({
        clientId,
        kind,
      })),
      vouched: [...result.vouched],
      rotated: result.rotated.map(({ clientId }) => clientId),
      secretRetired: [...result.secretRetired],
      cimdClients: result.cimdGrants.map(({ clientId, status }) => ({
        clientId,
        status,
      })),
      resources: result.resources.map(({ resource, status }) => ({
        resource,
        status,
      })),
      ...(result.systemClient === undefined
        ? {}
        : { systemClient: { status: result.systemClient.status } }),
    },
  };
  return {
    realmId: result.realm.id,
    actorKind: 'host_operator',
    actorId: operator.name,
    actorRealmId: null,
    actChain: null,
    operationId: applied
      ? IMPORT_OPERATION_IDS.apply
      : IMPORT_OPERATION_IDS.plan,
    operationClass,
    effects,
    outcome: 'succeeded',
    diff: {
      change: {
        before: { policiesVersion: result.plan.baseVersion },
        after: after as JsonObject,
      },
      annotations: {},
    },
    approvals: [],
    requestDigest: null,
    traceId: run.id,
  };
}

/**
 * The admin audit row of a run that failed, as the admin API records a call
 * that failed (`failed`): the run's own row rolled back with everything it
 * wrote, so this one records who ran the seed with which arguments on which
 * host, the mode, and the name of the error, never its message. An apply is
 * recorded as the security operation it would have been, a dry run as a read.
 */
export function seedFailureAuditEntry(
  realmId: string,
  options: Pick<SeedOptions, 'mode' | 'dryRun' | 'run'>,
  failure: string
): AdminAuditEntry {
  const { run } = options;
  const after = {
    run: runRecordOf(run),
    seed: { mode: options.mode, dryRun: options.dryRun, failure },
  };
  return {
    realmId,
    actorKind: 'host_operator',
    actorId: run.operator.name,
    actorRealmId: null,
    actChain: null,
    operationId: options.dryRun
      ? IMPORT_OPERATION_IDS.plan
      : IMPORT_OPERATION_IDS.apply,
    operationClass: options.dryRun ? 'read' : 'security',
    effects: options.dryRun ? [] : ['import'],
    outcome: 'failed',
    diff: {
      change: { before: {}, after: after as JsonObject },
      annotations: {},
    },
    approvals: [],
    requestDigest: null,
    traceId: run.id,
  };
}

/**
 * Record a run that failed in a transaction of its own (every run is
 * recorded, #533). A run whose realm does not exist records nothing: the
 * audit log is the realm's.
 *
 * @returns whether a row was written
 */
export async function recordFailedSeed(
  server: SeedServer,
  options: Pick<SeedOptions, 'file' | 'mode' | 'dryRun' | 'run'>,
  error: unknown
): Promise<boolean> {
  const failure = error instanceof Error ? error.name : 'Error';
  return server.db.transaction(async (tx) => {
    const realm = await server.repositories.realms.findByName(
      options.file.realm,
      tx
    );
    if (realm === undefined) return false;
    await server.repositories.adminAuditLog.appendAdminAudit(
      tx,
      seedFailureAuditEntry(realm.id, options, failure)
    );
    return true;
  });
}

/** A new client secret: 32 random bytes, hex, as the import makes one. */
const newSecret = (): string => randomBytes(32).toString('hex');

/** The method of a client that authenticates without a secret. */
const methodOf = (entry: RealmFileClient): string =>
  storedClientOf(entry).token_endpoint_auth_method as string;

/** What `applyPlan` writes with in the seed's transaction, each event recorded as `actor`'s. */
function seedApplyDependencies(
  server: SeedServer,
  realmId: string,
  firstPartyChanges: FirstPartyChange[]
): ApplyPlanDependencies {
  return {
    repositories: server.repositories,
    // A refused document is answered as the admin API answers it: each
    // field at fault, by its pointer into the policies.
    policyStore: {
      update: (id, patch, options) =>
        updateRealmPolicies(server, id, patch, options),
    },
    // The seed applies no identity provider (#714), whose mappers read them.
    profileFields: () => Promise.resolve(new Set<string>()),
    hashSecret: (secret) => server.passwordHasher.hashPassword(secret),
    emit: async (tx, event: ImportEvent, actor: ImportActor) => {
      if ('userId' in event) {
        throw new Error(
          'The seed applies no identity provider, so it unlinks no account'
        );
      }
      if (event.type === 'urn:qauth:event:client.first_party_changed:v1-rc.0') {
        firstPartyChanges.push({
          clientId: event.clientId,
          revokedTokenCount: event.data.revokedTokenCount,
        });
      }
      await server.repositories.events.emit(tx, {
        type: event.type,
        realm: realmId,
        actor,
        subject: { type: 'client', id: event.clientId },
        client: { id: event.clientId },
        data: event.data,
      } as never);
    },
  };
}

/**
 * `--rotate`: give each converged client a new secret, or a hash no secret
 * matches when it authenticates without one, and record a rotated secret as
 * `client.secret_rotated`. After the plan is applied, so the method is the
 * entry's.
 */
async function rotateSecrets(
  server: SeedServer,
  tx: ImportTransaction,
  realmId: string,
  entries: readonly RealmFileClient[],
  actor: ImportActor
): Promise<RotatedClient[]> {
  const rotated: RotatedClient[] = [];
  for (const entry of entries) {
    const clientId = entry.client_id;
    const row = await server.repositories.oauthClients.findByClientId(
      realmId,
      clientId,
      tx
    );
    if (row === undefined) throw new Error(`The client ${clientId} is gone`);
    if (authenticatesWithSecret(storedClientOf(entry))) {
      const clientSecret = newSecret();
      const clientSecretHash =
        await server.passwordHasher.hashPassword(clientSecret);
      await server.repositories.oauthClients.update(
        realmId,
        row.id,
        { clientSecretHash },
        tx
      );
      await server.repositories.events.emit(tx, {
        type: 'urn:qauth:event:client.secret_rotated:v1-rc.0',
        realm: realmId,
        actor,
        subject: { type: 'client', id: clientId },
        client: { id: clientId },
        data: {},
      });
      rotated.push({ id: row.id, clientId, clientSecret });
    } else {
      await server.repositories.oauthClients.update(
        realmId,
        row.id,
        { clientSecretHash: unusableSecretHash() },
        tx
      );
      rotated.push({
        id: row.id,
        clientId,
        authenticatesWith: methodOf(entry),
      });
    }
  }
  return rotated;
}

/** The run's isolation level. */
const READ_COMMITTED = { isolationLevel: 'read committed' } as const;

/**
 * Run the seed: read the realm, select the entries, plan, and unless it is a
 * dry run apply, in one transaction with the run's audit row.
 *
 * @throws SeedRealmNotFoundError when the file's realm does not exist
 * @throws SeedPoliciesNotStoredError when the file has `policies` and the
 *   realm's are not stored yet
 * @throws ImportPlanError when the file cannot be planned
 * @throws PlanChangedError, ImportApplyError, the policy store's and the
 *   repositories' errors: nothing is changed
 */
export async function runSeed(
  server: SeedServer,
  options: SeedOptions
): Promise<SeedResult> {
  const { mode, run } = options;
  const file = options.authorityTreeEnabled
    ? withBoundAgentTypes(options.file)
    : options.file;
  const actor: ImportActor = { type: 'operator_cli', id: run.operator.name };
  const reserved = {
    systemClientId: options.systemClientId,
    isCimdClientId: options.isCimdClientId,
  };
  // READ COMMITTED, as each operator path the run calls opens its own when it
  // runs alone: a revocation reads the tokens committed while it waited for
  // the client's lock (`provisionSystemClient`, a first-party profile removed).
  return server.db.transaction(async (tx) => {
    const realm = await server.repositories.realms.findByName(file.realm, tx);
    if (realm === undefined) throw new SeedRealmNotFoundError(file.realm);
    const target = { id: realm.id, name: realm.name };
    const clients = file.clients ?? [];

    // --rotate vouches for a client no operator path is known to have
    // written: read it as the operator's, and mark it so once the run applies.
    // Only the clients the file names: the plan prunes nothing, so it reads
    // no other, and a realm with more clients than an import reads is seeded.
    const read = await readImportState(
      server,
      target,
      reserved,
      tx,
      clients.map((entry) => entry.client_id)
    );
    if (file.policies !== undefined && read.policiesVersion === 0) {
      throw new SeedPoliciesNotStoredError(realm.name);
    }
    const vouchable = vouchableClients(read, clients, mode);
    const vouchedRows = [];
    for (const clientId of vouchable) {
      const row = await server.repositories.oauthClients.findByClientId(
        realm.id,
        clientId,
        tx
      );
      if (row !== undefined) vouchedRows.push(row);
    }
    const state = withVouchedClients(
      await withSpawnTargets(server, read, clients, tx),
      vouchedRows.map((row) => normalizedClientOf(row))
    );
    const selection = selectSeedClients(
      state,
      clients,
      mode,
      options.authorityTreeEnabled
    );
    const converged = new Set(selection.converged);
    const vouched = vouchedRows.filter((row) => converged.has(row.clientId));
    const plan = await withNodesEnding(
      server.repositories.agentTokenLedger,
      seedPlan(state, file, selection),
      state.clients,
      tx
    );

    const byId = new Map(
      clients.map((entry) => [entry.client_id, entry] as const)
    );
    const createdWithoutSecret = selection.created
      .map((clientId) => byId.get(clientId) as RealmFileClient)
      .filter((entry) => !authenticatesWithSecret(storedClientOf(entry)))
      .map((entry) => ({
        clientId: entry.client_id,
        authenticatesWith: methodOf(entry),
      }));
    const needSecret =
      mode === 'sync'
        ? plan.changes
            .filter((change) => change.op === 'update' && change.needsSecret)
            .map((change) => change.key as string)
        : [];
    const secretRetired = retiredSecretClients(state, clients, selection, mode);

    const base = {
      realm: target,
      mode,
      plan,
      selection,
      vouched: vouched.map((row) => row.clientId),
      createdWithoutSecret,
      needSecret,
      secretRetired,
    };
    if (options.dryRun) {
      const result: SeedResult = {
        ...base,
        status: 'planned',
        createdClientSecrets: [],
        rotated: [],
        firstPartyChanges: [],
        cimdGrants: [],
        resources: [],
      };
      await server.repositories.adminAuditLog.appendAdminAudit(
        tx,
        seedAuditEntry(result, run)
      );
      return result;
    }

    for (const row of vouched) {
      await server.repositories.oauthClients.update(
        realm.id,
        row.id,
        { provisionedByOperator: true },
        tx
      );
    }
    const firstPartyChanges: FirstPartyChange[] = [];
    const applied = await applyPlan(
      tx,
      plan,
      actor,
      seedApplyDependencies(server, realm.id, firstPartyChanges)
    );
    const rotated =
      mode === 'rotate'
        ? await rotateSecrets(
            server,
            tx,
            realm.id,
            selection.converged.map(
              (clientId) => byId.get(clientId) as RealmFileClient
            ),
            actor
          )
        : [];
    for (const clientId of secretRetired) {
      const row = await server.repositories.oauthClients.findByClientId(
        realm.id,
        clientId,
        tx
      );
      if (row === undefined) throw new Error(`The client ${clientId} is gone`);
      await server.repositories.oauthClients.update(
        realm.id,
        row.id,
        { clientSecretHash: unusableSecretHash() },
        tx
      );
    }

    // The sections the import does not plan yet, after the clients they may
    // name, each entry converged on the file, the system client last.
    const cimdGrants: CimdGrantResult[] = [];
    for (const spec of file.cimd_clients ?? []) {
      cimdGrants.push(await seedCimdClientGrant(tx, realm.id, spec));
    }
    const resources: ResourceSeedResult[] = [];
    for (const spec of file.resources ?? []) {
      resources.push(await seedProtectedResource(tx, realm.id, spec));
    }
    const systemClient =
      file.system_client === undefined
        ? undefined
        : await seedSystemClient(tx, realm.name, file.system_client);

    const result: SeedResult = {
      ...base,
      status: 'applied',
      createdClientSecrets: applied.createdClientSecrets,
      rotated,
      firstPartyChanges,
      cimdGrants,
      resources,
      ...(systemClient === undefined ? {} : { systemClient }),
    };
    await server.repositories.adminAuditLog.appendAdminAudit(
      tx,
      seedAuditEntry(result, run)
    );
    return result;
  }, READ_COMMITTED);
}
