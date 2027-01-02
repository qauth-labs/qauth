import { isDeepStrictEqual } from 'node:util';

import type { RealmFile, RealmFileClient } from '@qauth-labs/realm-file';
import type { FastifyRequest } from 'fastify';

import type { UnprocessableField } from '../../helpers/api-request-errors';
import type { RealmRow } from '../../helpers/request-realm';
import type { ClientFieldProblem } from '../clients/fields';
import {
  type ClientCheckContext,
  clientCheckContext,
  clientSettingsProblems,
} from '../clients/operations';
import {
  type AdminClient,
  adminClientOf,
  type OAuthClientRecord,
} from '../clients/representation';
import {
  adminViewOf,
  IMPORT_CLIENT_FIELDS,
  type ImportClientField,
  type ImportClientFieldName,
  type StoredClient,
  storedClientOf,
} from './client-fields';
import type { ImportPlan } from './plan';

/**
 * THE CLIENT CHECKS OF AN IMPORT (ADR-019 Decision 11, issue #531): a client
 * an import creates or changes passes the checks the admin API's
 * `clients.create` and `clients.update` make (`clientSettingsProblems`), so an
 * import writes no client those operations would refuse: a redirect URI the
 * deployment does not allow, a key set and a key set URL together, a grant
 * without the response type it needs, first-party trust its rules refuse. A
 * created client is checked whole; a changed one on the members the plan
 * changes and the rules across them, as an update is, so a stored value an
 * earlier release allowed does not block an unrelated change. A changed
 * client is checked as it will be stored: the members no realm-file member
 * writes (its owner, how it registered, its own token lifetimes) are the
 * stored row's, so a rule that reads one reads its value, not a placeholder.
 */

/** A realm-file member by the admin representation's member it maps to. */
const MEMBER_OF_ADMIN = new Map(
  (
    Object.entries(IMPORT_CLIENT_FIELDS) as [
      ImportClientFieldName,
      ImportClientField,
    ][]
  ).flatMap(([name, field]) =>
    field.admin === undefined ? [] : [[field.admin as string, name] as const]
  )
);

/** The admin representation's members the changes of the realm-file members `paths` name. */
export function adminMembersOf(paths: Iterable<string>): Set<string> {
  const names = new Set<string>();
  for (const path of paths) {
    const admin = (
      IMPORT_CLIENT_FIELDS[path as ImportClientFieldName] as
        | ImportClientField
        | undefined
    )?.admin;
    if (admin !== undefined) names.add(admin);
  }
  return names;
}

/**
 * The admin representation of `client` as it will be stored over `row`, the
 * client the realm holds: the members the client field table maps from
 * `client`, every other one as the row keeps it, since no import writes it.
 * `clients.update` checks the stored client with its patch applied; an
 * import checks this.
 */
export function changedClientView(
  client: StoredClient,
  row: OAuthClientRecord
): AdminClient {
  const mapped = adminViewOf(client) as unknown as Record<string, unknown>;
  const view: Record<string, unknown> = { ...adminClientOf(row) };
  for (const field of Object.values(
    IMPORT_CLIENT_FIELDS
  ) as ImportClientField[]) {
    if (field.admin !== undefined) view[field.admin] = mapped[field.admin];
  }
  return view as unknown as AdminClient;
}

/**
 * What the checks `clients.update` makes refuse of `client`, a changed client
 * as it will be stored over `row`, whose changes name the admin members
 * `named`: each a JSON Pointer into the admin representation, empty when
 * nothing. The import's apply runs it at plan time and again under the row's
 * lock, before it writes the client.
 */
export function changedClientProblems(
  client: StoredClient,
  row: OAuthClientRecord,
  named: ReadonlySet<string>,
  context: ClientCheckContext
): ClientFieldProblem[] {
  return clientSettingsProblems(
    {
      client: changedClientView(client, row),
      named: new Set(named),
      problems: [],
    },
    context
  );
}

/** The members of a realm file's `sign_in_policy` that the admin representation names otherwise. */
const MEMBER_OF_SIGN_IN_POLICY: ReadonlyMap<string, string> = new Map([
  ['passkeyFirst', 'passkey_first'],
  ['stepUp', 'step_up'],
  ['freshSignInSeconds', 'fresh_sign_in_seconds'],
]);

/** A pointer into the admin representation as one into the file's client entry at `index`. */
export function filePointerOf(pointer: string, index: number): string {
  const entry = `/file/clients/${index}`;
  const [, member, ...rest] = pointer.split('/');
  const name = member === undefined ? undefined : MEMBER_OF_ADMIN.get(member);
  if (name === undefined) return entry;
  const members =
    name === 'sign_in_policy'
      ? rest.map((segment) => MEMBER_OF_SIGN_IN_POLICY.get(segment) ?? segment)
      : rest;
  return [entry, name, ...members].join('/');
}

/**
 * Where a problem of `entry`, the file's client at `index`, is in the file, by
 * its pointer into the admin representation. The checks read a list as it is
 * stored, each value once and in order: an item of one is counted here as the
 * file lists it.
 */
export function filePointersOf(
  entry: RealmFileClient,
  index: number
): (pointer: string) => string {
  /** By member, the place in the file's list of each item of the stored one. */
  const places = new Map<string, readonly (number | undefined)[]>();
  const placesOf = (member: string): readonly (number | undefined)[] => {
    const known = places.get(member);
    if (known !== undefined) return known;
    const listed = (entry as Record<string, unknown>)[member];
    const stored = (
      IMPORT_CLIENT_FIELDS[member as ImportClientFieldName] as
        | ImportClientField
        | undefined
    )?.stored(entry);
    const found: (number | undefined)[] = [];
    if (Array.isArray(listed) && Array.isArray(stored)) {
      const first = new Map<unknown, number>();
      listed.forEach((value, place) => {
        if (!first.has(value)) first.set(value, place);
      });
      found.push(...stored.map((value) => first.get(value)));
    }
    places.set(member, found);
    return found;
  };
  return (pointer) => {
    const at = filePointerOf(pointer, index);
    const base = `/file/clients/${index}/`;
    const [member, item, ...rest] = at.slice(base.length).split('/');
    if (member === undefined || item === undefined) return at;
    const place = placesOf(member)[Number(item)];
    return place === undefined ? at : base + [member, place, ...rest].join('/');
  };
}

/** The clients `plan` creates, and the members it changes of each client it changes, by `client_id`. */
export function writtenClients(plan: Pick<ImportPlan, 'changes'>): {
  readonly created: ReadonlySet<string>;
  readonly changed: ReadonlyMap<string, readonly string[]>;
} {
  const created = new Set<string>();
  const changed = new Map<string, string[]>();
  for (const change of plan.changes) {
    if (change.section !== 'clients' || change.key === null) continue;
    if (change.op === 'create') created.add(change.key);
    if (change.op !== 'update') continue;
    changed.set(change.key, [...(changed.get(change.key) ?? []), change.path]);
  }
  return { created, changed };
}

/**
 * The context of the client checks once `plan` is applied: the realm's own,
 * with the sign-in policy the plan leaves it with (#1511). The policies are
 * applied first, so a client's sign-in policy is held to the file's. It names
 * no agent types (`ClientCheckContext.agentTypes`): the plan holds each
 * `spawn_allowlist` to those the realm has once the file is applied, or is not
 * made (`spawnAllowlistIssues`).
 */
export async function importCheckContext(
  request: FastifyRequest,
  realm: RealmRow,
  plan: ImportPlan
): Promise<ClientCheckContext> {
  const context = await clientCheckContext(request, realm);
  return { ...context, realmSignIn: signInAfter(context.realmSignIn, plan) };
}

/** The realm's sign-in policy once the changes `plan` makes of it are applied. */
export function signInAfter(
  before: ClientCheckContext['realmSignIn'],
  plan: Pick<ImportPlan, 'changes'>
): ClientCheckContext['realmSignIn'] {
  const changed = new Map(
    plan.changes
      .filter((change) => change.section === 'policies')
      .map((change) => [change.path, change.after] as const)
  );
  const after = <T>(path: string, value: T): T =>
    changed.has(path) ? (changed.get(path) as T) : value;
  return {
    methods: after('signIn.methods', before.methods),
    mfa: after('signIn.mfa', before.mfa),
    passkeyFirst: after('signIn.passkeyFirst', before.passkeyFirst),
    stepUp: {
      freshSignInSeconds: after(
        'signIn.stepUp.freshSignInSeconds',
        before.stepUp.freshSignInSeconds
      ),
    },
  };
}

/** A UUID, as an account's id is one. */
const UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;

/** The transaction the checks of an import read in, or none before it opens. */
type CheckTransaction = Parameters<
  FastifyRequest['server']['repositories']['oauthClients']['findByClientId']
>[2];

/**
 * Why no client may be created under `clientId`, or `undefined`: a token the
 * client gets for itself (`client_credentials`) names it as its `sub`, and as
 * its `aud` when the client lists no audience, so the name must not be one
 * that means something else to who reads the token.
 */
async function takenClientId(
  request: FastifyRequest,
  realm: RealmRow,
  file: RealmFile,
  clientId: string,
  tx?: CheckTransaction
): Promise<string | undefined> {
  if (/^urn:qauth:/i.test(clientId)) {
    return 'is a name in urn:qauth:, which QAuth keeps for its own APIs: give the client another client_id';
  }
  if (
    (file.resources ?? []).some((entry) => entry.resource === clientId) ||
    (await request.server.repositories.protectedResources.findByResource(
      realm.id,
      clientId,
      tx
    )) !== undefined
  ) {
    return 'is the resource indicator of a protected resource of the realm: give the client another client_id';
  }
  if (
    UUID.test(clientId) &&
    (await request.server.repositories.users.findById(
      realm.id,
      clientId.toLowerCase(),
      tx
    )) !== undefined
  ) {
    return 'is the id of an account of the realm: give the client another client_id';
  }
  return undefined;
}

/**
 * What the admin API's client checks refuse of the clients `plan` creates or
 * changes, each a JSON Pointer into the request's body: empty when nothing.
 * A changed client's stored row is read in `tx`, the handler's transaction
 * when there is one; one gone meanwhile is not checked, since the apply then
 * answers that the plan changed.
 */
export async function importedClientProblems(
  request: FastifyRequest,
  realm: RealmRow,
  file: RealmFile,
  plan: ImportPlan,
  tx?: CheckTransaction
): Promise<UnprocessableField[]> {
  const entries = file.clients ?? [];
  const { created, changed } = writtenClients(plan);
  if (created.size === 0 && changed.size === 0) return [];

  const context = await importCheckContext(request, realm, plan);
  const clients = request.server.repositories.oauthClients;
  const problems: UnprocessableField[] = [];
  for (const [index, entry] of entries.entries()) {
    const paths = changed.get(entry.client_id);
    let found: ClientFieldProblem[];
    if (created.has(entry.client_id)) {
      const applied = {
        client: adminViewOf(storedClientOf(entry)),
        named: new Set<string>(),
        problems: [],
      };
      found = clientSettingsProblems(applied, context, true);
      const taken = await takenClientId(
        request,
        realm,
        file,
        entry.client_id,
        tx
      );
      if (taken !== undefined) {
        problems.push({
          pointer: `/file/clients/${index}/client_id`,
          message: taken,
        });
      }
    } else if (paths !== undefined) {
      const row = await clients.findByClientId(realm.id, entry.client_id, tx);
      if (row === undefined) continue;
      found = changedClientProblems(
        storedClientOf(entry),
        row,
        adminMembersOf(paths),
        context
      );
    } else {
      continue;
    }
    const pointerOf = filePointersOf(entry, index);
    for (const problem of found) {
      problems.push({
        pointer: pointerOf(problem.pointer),
        message: problem.message,
      });
    }
  }
  return problems;
}

/**
 * The members of a client no admin operation writes yet: the audience, the
 * ID-JAG targets, the passkey origins, the hosted flows, the registration
 * challenge and the management API's allowlist (#656), which ADR-017 question 8 makes seed-only. The seed manifest sets them on the host.
 */
export const UNWRITABLE_CLIENT_MEMBERS: readonly ImportClientFieldName[] =
  Object.freeze(
    (
      Object.entries(IMPORT_CLIENT_FIELDS) as [
        ImportClientFieldName,
        ImportClientField,
      ][]
    )
      .filter(
        ([, field]) =>
          field.admin === undefined && field.operation === undefined
      )
      .map(([name]) => name)
  );

/** What a change of a member no admin operation writes is refused with. */
export const unwritableMemberMessage = (member: string): string =>
  `no admin operation sets ${member} yet, so an import through the admin API does not either: the seed manifest sets it on the host`;

/** The stored value of `member` of `entry` when the file leaves the member out. */
function defaultOf(
  entry: RealmFileClient,
  member: ImportClientFieldName
): unknown {
  const without: Record<string, unknown> = { ...entry };
  delete without[member];
  return (IMPORT_CLIENT_FIELDS[member] as ImportClientField).stored(
    without as unknown as RealmFileClient
  );
}

/**
 * What an import through the admin API refuses of `plan` because no single
 * operation would allow it (ADR-019 Decision 11: the import grants no
 * authority the single operations would not): a change of a member no admin
 * operation writes, and a created client that holds one at any value but its
 * default. Each is a JSON Pointer into the request's body; empty when
 * nothing. A host tool that applies a plan (`applyPlan`) is not bound by it.
 */
export function unwritableMemberProblems(
  file: RealmFile,
  plan: ImportPlan
): UnprocessableField[] {
  const entries = file.clients ?? [];
  const indexOf = new Map(
    entries.map((entry, index) => [entry.client_id, index])
  );
  const unwritable = new Set<string>(UNWRITABLE_CLIENT_MEMBERS);
  const problems: UnprocessableField[] = [];
  for (const change of plan.changes) {
    if (change.section !== 'clients' || change.key === null) continue;
    const index = indexOf.get(change.key);
    const entry = index === undefined ? undefined : entries[index];
    if (index === undefined || entry === undefined) continue;
    const members =
      change.op === 'update'
        ? unwritable.has(change.path)
          ? [change.path as ImportClientFieldName]
          : []
        : change.op === 'create'
          ? UNWRITABLE_CLIENT_MEMBERS.filter(
              (member) =>
                !isDeepStrictEqual(
                  (IMPORT_CLIENT_FIELDS[member] as ImportClientField).stored(
                    entry
                  ),
                  defaultOf(entry, member)
                )
            )
          : [];
    for (const member of members) {
      problems.push({
        pointer: `/file/clients/${index}/${member}`,
        message: unwritableMemberMessage(member),
      });
    }
  }
  return problems;
}
