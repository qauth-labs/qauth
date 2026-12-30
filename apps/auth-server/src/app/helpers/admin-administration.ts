/**
 * THE ADMINISTRATION OF ADMINS, SHARED (ADR-019 Decision 7, issue #1320):
 * what the host's commands (`break-glass enrol-admin`, `service-accounts`)
 * and the admin API's own operations (`admins.create`,
 * `serviceAccounts.create`, `serviceAccounts.disable` and `.enable`) do alike,
 * written once. Each caller keeps its own record: the host's commands write
 * their audit rows as the host operator, the admin API's pipeline writes its
 * audit row for the admin that called.
 *
 * The writes go through the repositories, which go through the functions of
 * migration 0096: the admin role writes no account, enrolment, grant or
 * service account through a table grant, and the host's commands, which run
 * as the tables' owner, write through the same functions.
 */
import type { FastifyInstance } from 'fastify';

import { TWO_ADMIN_WINDOW_MS } from '../admin/approvals/two-admin';
import { buildRealmUrl } from './realm-url';

/**
 * The path of the hosted page that redeems an admin enrolment (#602, #621).
 * The token travels in the URL's fragment, so no server, proxy or `Referer`
 * sees it.
 */
export const ADMIN_ENROLMENT_PAGE_PATH = '/ui/admin-enrolment';

/** The longest an admin enrolment link lives: a day, as migration 0096's functions hold it. */
export const MAX_ADMIN_ENROLMENT_MINUTES = 24 * 60;

/** The repositories an admin account's creation writes through. */
export interface AdminAccountRepositories {
  readonly adminEnrolments: Pick<
    FastifyInstance['repositories']['adminEnrolments'],
    'issue'
  >;
  readonly adminGrants: Pick<
    FastifyInstance['repositories']['adminGrants'],
    'create'
  >;
}

/** A grant's role, as the repositories take it. */
export type AdminGrantRoleInput = Parameters<
  FastifyInstance['repositories']['adminGrants']['create']
>[0]['role'];

/** A transaction of the repositories. */
type Transaction = Parameters<
  FastifyInstance['repositories']['adminGrants']['create']
>[1];

/** The realm an enrolment URL starts at: its row, which holds its issuer. */
type EnrolmentRealm = Parameters<typeof buildRealmUrl>[0] & {
  readonly id: string;
};

/** An admin account to create, with its enrolment and its first grant. */
export interface NewAdminAccount {
  /** The realm the account lives in, whose issuer the enrolment URL starts at. */
  readonly realm: EnrolmentRealm;
  /**
   * The account's id, when the caller knows it before anything is written
   * (`adminEnrolments.newAccountId`): the host's command records it first.
   * Without it the enrolment makes one.
   */
  readonly accountId?: string;
  readonly role: AdminGrantRoleInput;
  /** The realm the grant covers, or `null` for every realm (an operator-realm account only). */
  readonly targetRealmId: string | null;
  /** The admin who creates it; `null` for the host's command. */
  readonly createdBy: string | null;
  /** Epoch ms: when the enrolment is made. */
  readonly createdAt: number;
  /** Epoch ms: from this moment the enrolment link is refused; within a day. */
  readonly expiresAt: number;
}

/** What {@link createAdminAccount} wrote, and the one copy of its enrolment URL. */
export interface CreatedAdminAccount {
  readonly accountId: string;
  /** Epoch ms: the account's creation, as the database wrote it. */
  readonly accountCreatedAt: number;
  readonly grant: Awaited<
    ReturnType<FastifyInstance['repositories']['adminGrants']['create']>
  >;
  /**
   * The enrolment URL: the only copy of its token. Give it once to whoever
   * creates the account, and keep it nowhere: no event, log or audit row
   * carries it (ADR-019 Decision 7).
   */
  readonly url: string;
  readonly expiresAt: number;
  /**
   * From this moment the account may approve another admin's request, should
   * its grant give `approvals.approve` (the two-admin rule's rule 3): the
   * later of its creation and its grant's, plus the 7-day window.
   */
  readonly approvesFrom: number;
}

/** The enrolment URL of `token`, at the realm's issuer. */
export function adminEnrolmentUrl(
  realm: Parameters<typeof buildRealmUrl>[0],
  token: string
): string {
  return buildRealmUrl(realm, `${ADMIN_ENROLMENT_PAGE_PATH}#token=${token}`);
}

/**
 * Create an admin account in `tx`: the account, with no password and no
 * credential, its one-time enrolment (only the token's hash is stored), and
 * its grant. The person enrols a passkey through the enrolment URL (#621).
 *
 * @throws the repositories' errors: a grant the realm rule refuses (#510), a
 *   role that does not exist or is disabled, an enrolment that does not
 *   expire within a day
 */
export async function createAdminAccount(
  repositories: AdminAccountRepositories,
  input: NewAdminAccount,
  tx: Transaction
): Promise<CreatedAdminAccount> {
  const issued = await repositories.adminEnrolments.issue(
    {
      realmId: input.realm.id,
      ...(input.accountId === undefined ? {} : { accountId: input.accountId }),
      createdAt: input.createdAt,
      expiresAt: input.expiresAt,
    },
    tx
  );
  const grant = await repositories.adminGrants.create(
    {
      userId: issued.account.id,
      role: input.role,
      targetRealmId: input.targetRealmId,
      createdBy: input.createdBy,
    },
    tx
  );
  return {
    accountId: issued.account.id,
    accountCreatedAt: issued.account.createdAt,
    grant,
    url: adminEnrolmentUrl(input.realm, issued.token),
    expiresAt: input.expiresAt,
    approvesFrom:
      Math.max(issued.account.createdAt, grant.createdAt) + TWO_ADMIN_WINDOW_MS,
  };
}

/** A service account as an audit row records it: never a key. A type, so it is a JSON record. */
export type ServiceAccountAuditState = {
  readonly id: string;
  readonly name: string;
  readonly userId: string;
  readonly enabled: boolean;
};

/** {@link ServiceAccountAuditState} of a service account, `enabled` as given. */
export function serviceAccountAuditState(
  account: {
    readonly id: string;
    readonly name: string;
    readonly userId: string;
  },
  enabled: boolean
): ServiceAccountAuditState {
  return {
    id: account.id,
    name: account.name,
    userId: account.userId,
    enabled,
  };
}

/** What {@link switchServiceAccount} changed: `null` when it was switched already. */
export interface ServiceAccountSwitch {
  readonly change: {
    readonly before: ServiceAccountAuditState;
    readonly after: ServiceAccountAuditState;
  } | null;
}

/**
 * Enable or disable a service account in `tx`, its account with it: a
 * disabled one gets no token, and its tokens make no admin call, from the
 * next request on. One switched already changes nothing.
 */
export async function switchServiceAccount(
  repositories: Pick<FastifyInstance['repositories'], 'serviceAccounts'>,
  realmId: string,
  account: {
    readonly id: string;
    readonly name: string;
    readonly userId: string;
    readonly enabled: boolean;
  },
  enabled: boolean,
  tx: Transaction
): Promise<ServiceAccountSwitch> {
  if (account.enabled === enabled) return { change: null };
  const switched = await repositories.serviceAccounts.setEnabled(
    realmId,
    account.id,
    enabled,
    tx
  );
  if (switched === undefined) return { change: null };
  return {
    change: {
      before: serviceAccountAuditState(account, account.enabled),
      after: serviceAccountAuditState(account, enabled),
    },
  };
}
