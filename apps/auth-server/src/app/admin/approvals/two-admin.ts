import { WEBAUTHN_PROVIDER_TYPE } from '@qauth-labs/fastify-plugin-federation';
import type { FastifyInstance } from 'fastify';

import type { ApprovalFactorReadOptions } from '../../approvals/factor';
import { WEBAUTHN_APPROVAL_FACTOR } from '../../approvals/webauthn-factor';
import { accountCredentialRefusal } from '../../helpers/account-validity';
import {
  grantCoversRealm,
  grantedPermissionIds,
} from '../../helpers/admin-authority';
import { mergePatchLeafPaths } from '../../helpers/admin-classification';
import { PERMISSION_REGISTRY } from '../../helpers/admin-permissions';
import { effectivePermissions } from '../../helpers/admin-roles';
import { ADMIN_SCOPE_LIST } from '../../helpers/admin-scopes';
import type { RealmRow } from '../../helpers/request-realm';
import { CLIENT_OPERATION_IDS } from '../clients/operations';
import { KEY_OPERATION_IDS } from '../keys/operations';
import { REALM_LIFECYCLE_OPERATION_DEFINITIONS } from '../realms/lifecycle-operations';
import { REALM_OPERATION_IDS } from '../realms/operations';
import { REALM_SESSION_OPERATION_IDS } from '../sessions/operations';
import { UPSTREAM_PROVIDER_OPERATION_IDS } from '../upstream-providers/provider-operations';
import { ACCOUNT_DATA_OPERATION_IDS } from '../users/account-data-operations';
import { ID_JAG_SUBJECT_OPERATION_IDS } from '../users/id-jag-subject-operations';
import type { ApprovalAccount } from './standing';

/**
 * THE TWO-ADMIN RULE (ADR-019 Decision 7, ADR-020 §4, issue #521).
 *
 * A second admin's approval is recommended for every security operation. A
 * realm makes it mandatory for the operations it lists in its policy
 * `admin.twoAdminMandatoryOperations`. This module says how many approvals
 * one request needs ({@link approvalsRequiredFor}) and who may give the
 * second one ({@link isEligibleApprover}).
 *
 * How the rule protects itself: once the set is not empty, the operations
 * marked `selfProtecting` (creating an admin, granting or removing an admin
 * role, changing an admin's credentials through the admin API) need two
 * admins too, and so do a change of a client that obtains admin tokens and
 * every change of the set but one that only adds operation ids.
 *
 * Who may approve. The rule binds accounts, not people. An approver other
 * than the requester is eligible only when all of these hold:
 *
 * 1. It is a human account, and not the requester's. A service account never
 *    approves.
 * 2. It held a live grant with `approvals.approve` on the target realm before
 *    the request was made, and still does.
 * 3. In the {@link TWO_ADMIN_WINDOW_MS 7 days} before the request it was not
 *    created and not granted a role, and its credentials, identifier and
 *    contact address did not change, whoever changed them. A change moves
 *    `admin_grants.last_security_change_at` of its live grants
 *    (`recordAdminSecurityChange`); a change of what a grant's custom role
 *    gives moves it too (the admin roles repository), and the operation that
 *    makes one, `adminRoles.update`, is self-protecting. The automatic
 *    password disable of ADR-017 Decision 7 moves nothing.
 * 4. The credential it approves with is not registered to the requester's
 *    account, did not give the same request an earlier approval and is not
 *    registered to an account that did.
 *
 * A human requester's own fresh step-up is the first approval and none of
 * this applies to it. Where a service account files the request, every
 * approval comes from an eligible human admin, the first standing in for the
 * requester's step-up.
 */

/** The window of rule 3: 7 days. A constant, not a setting (ADR-019 Decision 7). */
export const TWO_ADMIN_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;

/** The permission an approver holds on the realm. */
export const APPROVE_PERMISSION = 'approvals.approve';

/** Whether a second admin's approval is `recommended` or `mandatory`. */
export type TwoAdmin = 'recommended' | 'mandatory';

/** How many approvals one request needs, and so whether a second admin is mandatory. */
export interface ApprovalRequirement {
  readonly approvalsRequired: 1 | 2;
  readonly twoAdmin: TwoAdmin;
}

/** The JSON Pointer of the mandatory set in a policy patch, as `mergePatchLeafPaths` names it. */
const MANDATORY_SET_POINTER = '/admin/twoAdminMandatoryOperations';

/**
 * What a policy patch does to the mandatory set: the set it leaves, and
 * whether the set is all the patch names. `null` when the patch does not name
 * the set. The patch has passed the route's schema, so the set is a list of
 * operation ids, or `null`, which resets it to its default, the empty set. A
 * value of any other shape counts as emptying it, the change that needs most.
 */
function mandatorySetPatch(
  body: unknown
): { readonly after: readonly string[]; readonly onlyTheSet: boolean } | null {
  const leaves = mergePatchLeafPaths(body);
  // A body that replaces the whole document, or the `admin` group (`null`
  // or `{}`), may empty the set: judged as emptying it.
  if (leaves.includes('') || leaves.includes('/admin'))
    return { after: [], onlyTheSet: false };
  if (!leaves.includes(MANDATORY_SET_POINTER)) return null;
  const admin = (body as { admin?: unknown }).admin as Record<string, unknown>;
  const value = admin['twoAdminMandatoryOperations'];
  const after =
    Array.isArray(value) && value.every((id) => typeof id === 'string')
      ? (value as string[])
      : [];
  return {
    after,
    onlyTheSet: leaves.every((leaf) => leaf === MANDATORY_SET_POINTER),
  };
}

/**
 * Whether a request of `operation` is self-protecting: the operation is, or it
 * is a change of an upstream identity provider that unlinks the accounts
 * linked to it (#714). Those may be admins', so the change removes a
 * credential of each, as the provider's deletion does. Any other change of a
 * provider touches nobody's credentials. So is a change of a client that
 * obtains admin tokens, or would: the realm's admins sign in through it. The
 * request's classification says so, with the effect `administration`; one
 * whose effects the caller did not pass counts as such a change.
 */
function protectsItself({
  operation,
  body,
  effects,
}: Pick<ApprovalsRequiredInput, 'operation' | 'body' | 'effects'>): boolean {
  if (operation.selfProtecting === true) return true;
  if (operation.id === CLIENT_OPERATION_IDS.update) {
    return effects?.includes('administration') ?? true;
  }
  return (
    operation.id === UPSTREAM_PROVIDER_OPERATION_IDS.update &&
    (body as { readonly unlinkCredentials?: unknown } | null | undefined)
      ?.unlinkCredentials === true
  );
}

/** What {@link approvalsRequiredFor} decides from. */
export interface ApprovalsRequiredInput {
  /** The operation, as the registry holds it. */
  readonly operation: { readonly id: string; readonly selfProtecting?: true };
  /** The target realm's mandatory set as it stands now. */
  readonly mandatory: readonly string[];
  /** The operation's request body, which a policy patch is judged on. */
  readonly body?: unknown;
  /** The effects of the request's classification, which a client's change is judged on. */
  readonly effects?: readonly string[];
}

/**
 * The operations that make many changes of a single operation at once, each
 * with the operations whose changes it makes (#432): such an operation needs
 * a second admin wherever the realm's mandatory set lists one of them, as
 * ADR-019's import rule asks ("the second admin wherever the realm requires
 * one for any change in it"), so an import is no way around the set.
 *
 * Signing a whole realm out signs each of its accounts and clients out, so it
 * is one of them, and an emergency key retirement signs the realm out and puts
 * a new key in place as a rotation does (#1510): a realm that wants two admins
 * for any of these gets two for the one that does more.
 */
const BULK_OPERATIONS: Readonly<Record<string, readonly string[]>> =
  Object.freeze({
    [ID_JAG_SUBJECT_OPERATION_IDS.applyImport]: Object.freeze([
      ID_JAG_SUBJECT_OPERATION_IDS.create,
    ]),
    [REALM_SESSION_OPERATION_IDS.revokeAll]: Object.freeze([
      ACCOUNT_DATA_OPERATION_IDS.sessionsRevokeAll,
      CLIENT_OPERATION_IDS.sessionsRevokeAll,
    ]),
    [KEY_OPERATION_IDS.retire]: Object.freeze([
      KEY_OPERATION_IDS.rotate,
      REALM_SESSION_OPERATION_IDS.revokeAll,
      ACCOUNT_DATA_OPERATION_IDS.sessionsRevokeAll,
      CLIENT_OPERATION_IDS.sessionsRevokeAll,
    ]),
  });

/**
 * How many approvals one request of `operation` needs on a realm whose
 * mandatory set is `mandatory` (ADR-019 Decision 7):
 *
 * - a policy patch (`realms.policies.update`) that changes the set in any
 *   other way than adding operation ids needs 2 while the set is not empty;
 *   one whose only change is adding ids needs 1, even where the policy
 *   update itself is mandatory, so one admin can always tighten the set;
 * - an operation in the set needs 2, and so does one that makes many
 *   changes of an operation in the set (`BULK_OPERATIONS`);
 * - a `selfProtecting` operation needs 2 while the set is not empty, and so
 *   does a change of an upstream provider that unlinks accounts, or of a
 *   client that obtains admin tokens (`protectsItself`);
 * - every other one needs 1.
 */
export function approvalsRequiredFor(input: ApprovalsRequiredInput): 1 | 2 {
  const { operation, mandatory } = input;
  if (operation.id === REALM_OPERATION_IDS.updatePolicies) {
    const change = mandatorySetPatch(input.body);
    if (change !== null) {
      const after = new Set(change.after);
      if (mandatory.some((id) => !after.has(id))) return 2;
      if (change.onlyTheSet) return 1;
    }
  }
  if (mandatory.includes(operation.id)) return 2;
  if (
    (BULK_OPERATIONS[operation.id] ?? []).some((id) => mandatory.includes(id))
  )
    return 2;
  if (mandatory.length > 0 && protectsItself(input)) return 2;
  return 1;
}

/**
 * The operations only an operator-realm admin requests (#694): every
 * permission each needs is one the authority stage withholds from a
 * realm-local admin (`operatorRealmOnly`, `helpers/admin-permissions.ts`).
 * They are the operator realm's to govern on whichever realm they act: its
 * mandatory set binds them, and only its admins approve them.
 */
const OPERATOR_REALM_OPERATIONS: ReadonlySet<string> = new Set(
  REALM_LIFECYCLE_OPERATION_DEFINITIONS.filter(
    ({ permissions }) =>
      permissions.length > 0 &&
      permissions.every((id) => PERMISSION_REGISTRY.isOperatorRealmOnly(id))
  ).map(({ id }) => id)
);

/** Whether only an operator-realm admin requests `operationId` ({@link OPERATOR_REALM_OPERATIONS}). */
export function isOperatorRealmOperation(operationId: string): boolean {
  return OPERATOR_REALM_OPERATIONS.has(operationId);
}

/** The requirement of `approvalsRequired` approvals. */
export function approvalRequirementOf(
  approvalsRequired: 1 | 2
): ApprovalRequirement {
  return {
    approvalsRequired,
    twoAdmin: approvalsRequired > 1 ? 'mandatory' : 'recommended',
  };
}

/**
 * The realm's mandatory set, from its row as the request already loaded it
 * (`policyStore.ofRealm`). A stored document the schema refuses throws: the
 * operation then fails rather than run on a set it cannot read.
 */
export function mandatoryOperationsOf(
  fastify: Pick<FastifyInstance, 'policyStore'>,
  realm: RealmRow
): readonly string[] {
  return fastify.policyStore.ofRealm(realm).policies.admin
    .twoAdminMandatoryOperations;
}

/** What one request of `operation` on `realm` needs ({@link approvalsRequiredFor}). */
export function requestApprovalRequirement(
  fastify: Pick<FastifyInstance, 'policyStore'>,
  input: {
    readonly operation: ApprovalsRequiredInput['operation'];
    readonly realm: RealmRow;
    readonly body?: unknown;
    readonly effects?: readonly string[];
  }
): ApprovalRequirement {
  return approvalRequirementOf(
    approvalsRequiredFor({
      operation: input.operation,
      mandatory: mandatoryOperationsOf(fastify, input.realm),
      body: input.body,
      effects: input.effects,
    })
  );
}

/**
 * What one request of `operation` on `realm` needs, as the gate and the
 * filing judge it: {@link requestApprovalRequirement}, and for a
 * `selfProtecting` operation on the operator realm, every realm's set. The
 * operator realm's admins administer every realm, so an admin made or granted
 * there can approve anywhere: such an operation needs two admins while any
 * realm's set is not empty. A realm whose policies cannot be read counts as
 * one whose set is not empty.
 *
 * An operation only an operator-realm admin requests (#694), such as deleting
 * a realm, needs on another realm what its set asks or what the operator
 * realm's asks, whichever is more: the realm's own admins cannot loosen a
 * rule the operator realm sets for its admins.
 *
 * Inside an admin handler, `tx` is the handler's transaction, which every
 * repository call there must name; the gate, which runs before it opens,
 * passes none.
 */
export async function operationApprovalRequirement(
  fastify: Pick<FastifyInstance, 'policyStore' | 'repositories'>,
  input: {
    readonly operation: ApprovalsRequiredInput['operation'];
    readonly realm: RealmRow;
    readonly body?: unknown;
    readonly effects?: readonly string[];
  },
  tx?: Transaction
): Promise<ApprovalRequirement> {
  const own = requestApprovalRequirement(fastify, input);
  if (own.approvalsRequired > 1) return own;
  if (isOperatorRealmOperation(input.operation.id) && !input.realm.isOperator) {
    const operator = await fastify.repositories.realms.findOperator(tx);
    // An operator-realm admin requests it, so the operator realm exists;
    // without one, or with policies it cannot read, the rule fails closed.
    if (operator === undefined) return approvalRequirementOf(2);
    let mandatory: readonly string[];
    try {
      const snapshot = await fastify.policyStore.get(operator.id, tx);
      if (snapshot === undefined) return approvalRequirementOf(2);
      mandatory = snapshot.policies.admin.twoAdminMandatoryOperations;
    } catch {
      return approvalRequirementOf(2);
    }
    return approvalRequirementOf(approvalsRequiredFor({ ...input, mandatory }));
  }
  if (!input.realm.isOperator || !protectsItself(input)) {
    return own;
  }
  for (const record of await fastify.repositories.realms.listPolicyRecords(
    tx
  )) {
    if (record.realmId === input.realm.id) continue;
    let mandatory: readonly string[];
    try {
      const snapshot = await fastify.policyStore.get(record.realmId, tx);
      // A realm removed since the list was read administers nobody.
      if (snapshot === undefined) continue;
      mandatory = snapshot.policies.admin.twoAdminMandatoryOperations;
    } catch {
      return approvalRequirementOf(2);
    }
    if (mandatory.length > 0) return approvalRequirementOf(2);
  }
  return own;
}

/**
 * How many approvals must come from accounts other than the requester: all
 * of them for a service account, all but its own step-up for a human.
 */
export function approvalsFromOthers(
  approvalsRequired: number,
  requesterKind: ApprovalAccount['kind']
): number {
  return requesterKind === 'human' ? approvalsRequired - 1 : approvalsRequired;
}

/** One grant of an approver, as rule 2 and rule 3 read it. */
export interface ApproverGrantRecord {
  readonly createdAt: number;
  /** When it was revoked; `null` while it is live. */
  readonly revokedAt: number | null;
  readonly lastSecurityChangeAt: number;
  /** The grant gives `approvals.approve` on the target realm now: live, covering it, its role holding it. */
  readonly givesApprove: boolean;
}

/** What the rule knows of an account that would give an approval. */
export interface ApproverRecord extends ApprovalAccount {
  /** When the account was created. */
  readonly createdAt: number;
  /** Every grant of the account, revoked ones included. */
  readonly grants: readonly ApproverGrantRecord[];
  /**
   * The credential the approval is given with, once the factor named it:
   * whether it is registered to the requester's account (rule 4), and
   * whether an earlier approval of the same request was given with it, or by
   * an account it is registered to. `null` before then, when only rules 1 to
   * 3 can be judged.
   */
  readonly credential: {
    readonly registeredToRequester: boolean;
    /** Absent when no other admin approved yet. */
    readonly sharedWithAnEarlierApprover?: boolean;
  } | null;
}

/** What the rule knows of the request an approval is for. */
export interface ApprovalRequestRecord {
  /** The realm the request acts on. */
  readonly realmId: string;
  readonly requester: ApprovalAccount;
  /** When the request was made: the approval's `createdAt`. */
  readonly createdAt: number;
}

/** Why an account may not give a second admin's approval. Logged, never sent. */
export type ApproverRefusal =
  | 'other-realm'
  | 'service-account'
  | 'requester'
  | 'no-approval-right'
  | 'new-account'
  | 'new-grant'
  | 'security-change'
  | 'requester-credential'
  | 'approver-credential';

/**
 * Why `approver` may not give an approval of `request` on `realm` at `now`,
 * or `null` when it may (rules 1 to 4 above). Pure.
 */
export function approverRefusal(
  approver: ApproverRecord,
  request: ApprovalRequestRecord,
  realm: Pick<RealmRow, 'id'>,
  now: number
): ApproverRefusal | null {
  if (request.realmId !== realm.id) return 'other-realm';
  // Rule 1.
  if (approver.kind !== 'human') return 'service-account';
  if (
    approver.realmId === request.requester.realmId &&
    approver.accountId === request.requester.accountId
  ) {
    return 'requester';
  }
  // Rule 2: the right to approve came from a grant made before the request.
  const live = (grant: ApproverGrantRecord) =>
    grant.revokedAt === null || grant.revokedAt > now;
  if (
    !approver.grants.some(
      (grant) =>
        grant.givesApprove && live(grant) && grant.createdAt < request.createdAt
    )
  ) {
    return 'no-approval-right';
  }
  // Rule 3: nothing new or changed since the window before the request
  // opened, to now.
  const opened = request.createdAt - TWO_ADMIN_WINDOW_MS;
  if (approver.createdAt > opened) return 'new-account';
  if (approver.grants.some((grant) => grant.createdAt > opened))
    return 'new-grant';
  if (
    approver.grants.some(
      (grant) => live(grant) && grant.lastSecurityChangeAt > opened
    )
  ) {
    return 'security-change';
  }
  // Rule 4.
  if (approver.credential?.registeredToRequester === true)
    return 'requester-credential';
  // Rule 4, kept for every approval a request gathers: one passkey on two
  // approver accounts is one person, whichever of them files.
  if (approver.credential?.sharedWithAnEarlierApprover === true)
    return 'approver-credential';
  return null;
}

/**
 * Whether `credentialId` gave one of `approvals` already, or is registered to
 * an account that gave one: rule 4 for every approval after the first
 * ({@link ApproverRecord}'s `credential`). `factor` answers whether a
 * credential is registered to an account.
 */
export async function sharedWithAnEarlierApprover(
  factor: {
    isRegisteredTo(
      credentialId: string,
      account: { readonly realmId: string; readonly accountId: string },
      read?: ApprovalFactorReadOptions
    ): Promise<boolean>;
  },
  credentialId: string,
  approvals: readonly {
    readonly approverRealmId: string;
    readonly approverId: string;
    readonly credentialId: string;
  }[],
  read: ApprovalFactorReadOptions = {}
): Promise<boolean> {
  for (const given of approvals) {
    if (given.credentialId === credentialId) return true;
    const account = {
      realmId: given.approverRealmId,
      accountId: given.approverId,
    };
    if (await factor.isRegisteredTo(credentialId, account, read)) return true;
  }
  return false;
}

/** Whether `approver` may give a second admin's approval of `request` ({@link approverRefusal}). */
export function isEligibleApprover(
  approver: ApproverRecord,
  request: ApprovalRequestRecord,
  realm: Pick<RealmRow, 'id'>,
  now: number
): boolean {
  return approverRefusal(approver, request, realm, now) === null;
}

/**
 * Whether one live grant of an account of `accountRealm` gives
 * `approvals.approve` on `targetRealm`, for a request of `operationId` when
 * it is known.
 */
export function grantGivesApprove(
  live: Parameters<typeof grantCoversRealm>[0],
  accountRealm: Pick<RealmRow, 'id' | 'isOperator'>,
  targetRealm: Pick<RealmRow, 'id' | 'isOperator'>,
  operationId?: string
): boolean {
  // A realm-local admin never acts on the operator realm, and never approves
  // what only an operator-realm admin requests, on its own realm either
  // (#694): it never holds the permissions such a request needs.
  if (
    !accountRealm.isOperator &&
    (targetRealm.isOperator ||
      (operationId !== undefined && isOperatorRealmOperation(operationId)))
  ) {
    return false;
  }
  return (
    grantCoversRealm(live, accountRealm, targetRealm.id) &&
    effectivePermissions(
      grantedPermissionIds(live),
      ADMIN_SCOPE_LIST,
      PERMISSION_REGISTRY
    ).has(APPROVE_PERMISSION)
  );
}

/**
 * From when `approver` may approve another admin's request on its realm by
 * rules 1 to 3 (#1320), as an epoch-ms time: the latest of its creation, any
 * grant's creation, a revoked one's included, and any live grant's last
 * security change, plus the window. A request made at or after it meets rule
 * 3; rule 4 is judged with the passkey the approval is given with. `null`
 * when the account approves nothing however long it waits: a service account
 * (rule 1), or one no live grant gives `approvals.approve` (rule 2). Pure.
 */
export function approvesFromOf(
  approver: ApproverRecord,
  now: number
): number | null {
  if (approver.kind !== 'human') return null;
  const live = (grant: ApproverGrantRecord) =>
    grant.revokedAt === null || grant.revokedAt > now;
  if (!approver.grants.some((grant) => grant.givesApprove && live(grant)))
    return null;
  let latest = approver.createdAt;
  for (const grant of approver.grants) {
    latest = Math.max(latest, grant.createdAt);
    if (live(grant)) latest = Math.max(latest, grant.lastSecurityChangeAt);
  }
  return latest + TWO_ADMIN_WINDOW_MS;
}

/**
 * Whether an approval that `approval` holds no longer counts, read in `tx` as
 * the operation runs: the passkey it was given with is no longer registered
 * to its account, or is disabled; or, for an admin other than the requester,
 * its account or realm is gone or disabled, the account was disabled after it
 * approved (enabled again or not), or no live grant of it gives
 * `approvals.approve` on `targetRealm` for `operationId`. The requester's own
 * approval is its step-up: the authority stage judges the requester's account
 * and grants on the call itself.
 */
export async function anApproverWithdrew(
  fastify: Pick<FastifyInstance, 'repositories'>,
  approval: {
    readonly requesterRealmId: string;
    readonly requesterId: string;
    readonly approvals: readonly {
      readonly approverRealmId: string;
      readonly approverId: string;
      readonly credentialId: string;
      readonly factor: string;
      readonly approvedAt: number;
    }[];
  },
  targetRealm: Pick<RealmRow, 'id' | 'isOperator'>,
  operationId: string,
  tx: Transaction
): Promise<boolean> {
  for (const given of approval.approvals) {
    const { approverRealmId, approverId, approvedAt } = given;
    if (given.factor === WEBAUTHN_APPROVAL_FACTOR) {
      const passkeys =
        await fastify.repositories.userCredentials.listIdentifiersByUserIdAndType(
          approverRealmId,
          approverId,
          WEBAUTHN_PROVIDER_TYPE,
          tx
        );
      const stands = passkeys.some(
        (row) =>
          row.externalSub === given.credentialId && row.disabledAt === null
      );
      if (!stands) return true;
    }
    if (
      approverRealmId === approval.requesterRealmId &&
      approverId === approval.requesterId
    ) {
      continue;
    }
    const realm = await fastify.repositories.realms.findById(
      approverRealmId,
      tx
    );
    if (realm === undefined || !realm.enabled) return true;
    const user = await fastify.repositories.users.findById(
      approverRealmId,
      approverId,
      tx
    );
    if (
      user === undefined ||
      accountCredentialRefusal(user, approvedAt) !== null
    )
      return true;
    const live = await fastify.repositories.adminGrants.listLive(
      approverRealmId,
      approverId,
      tx
    );
    if (
      !live.some((grant) =>
        grantGivesApprove(grant, realm, targetRealm, operationId)
      )
    ) {
      return true;
    }
  }
  return false;
}

/** A stored admin grant, as the repositories read it. */
type StoredGrant = Awaited<
  ReturnType<FastifyInstance['repositories']['adminGrants']['listByUser']>
>[number];

/** {@link ApproverRecord} of an account, from its rows. */
export function approverRecord(
  account: ApprovalAccount & { readonly createdAt: number },
  grants: readonly Pick<
    StoredGrant,
    'id' | 'createdAt' | 'revokedAt' | 'lastSecurityChangeAt'
  >[],
  approveGrantIds: ReadonlySet<string>,
  credential: ApproverRecord['credential'] = null
): ApproverRecord {
  return {
    realmId: account.realmId,
    accountId: account.accountId,
    kind: account.kind,
    createdAt: account.createdAt,
    grants: grants.map((grant) => ({
      createdAt: grant.createdAt,
      revokedAt: grant.revokedAt,
      lastSecurityChangeAt: grant.lastSecurityChangeAt,
      givesApprove: approveGrantIds.has(grant.id),
    })),
    credential,
  };
}

/** A transaction of the repositories, or none. */
type Transaction = Parameters<
  FastifyInstance['repositories']['adminGrants']['listByUser']
>[2];

/** An approver's record, and who created it, as the engine reads them. */
export interface LoadedApprover {
  readonly record: ApproverRecord;
  /**
   * Who made the account an approver on the realm: the admin who created its
   * oldest live grant that gives `approvals.approve` there, or, for an
   * account that holds none (a requester's own step-up), its oldest live
   * grant covering the realm. `null` when the operator CLI or QAuth created
   * that grant, or its creator's account was deleted. The admin events show
   * it with each approval: the rule binds accounts, not people.
   */
  readonly createdBy: string | null;
}

/**
 * Read what the rule needs of `account` towards a request on `targetRealm`:
 * the account's creation, every grant it holds or held, and which of its
 * live grants give `approvals.approve` there. `undefined` when the account
 * or its realm is gone.
 */
export async function loadApprover(
  fastify: FastifyInstance,
  account: ApprovalAccount,
  targetRealm: Pick<RealmRow, 'id' | 'isOperator'>,
  options: {
    readonly tx?: Transaction;
    readonly credential?: ApproverRecord['credential'];
    /** The operation of the request, which {@link grantGivesApprove} reads. */
    readonly operationId?: string;
  } = {}
): Promise<LoadedApprover | undefined> {
  const { tx } = options;
  const { repositories } = fastify;
  const accountRealm = await repositories.realms.findById(account.realmId, tx);
  const user = await repositories.users.findById(
    account.realmId,
    account.accountId,
    tx
  );
  if (accountRealm === undefined || user === undefined) return undefined;
  const grants = await repositories.adminGrants.listByUser(
    account.realmId,
    account.accountId,
    tx
  );
  const live = await repositories.adminGrants.listLive(
    account.realmId,
    account.accountId,
    tx
  );
  const approving = live.filter((grant) =>
    grantGivesApprove(grant, accountRealm, targetRealm, options.operationId)
  );
  const covering = live.filter((grant) =>
    grantCoversRealm(grant, accountRealm, targetRealm.id)
  );
  // `listLive` reads oldest first.
  const source = approving[0] ?? covering[0];
  return {
    record: approverRecord(
      { ...account, createdAt: user.createdAt },
      grants,
      new Set(approving.map(({ grant }) => grant.id)),
      options.credential ?? null
    ),
    createdBy: source?.grant.createdBy ?? null,
  };
}
