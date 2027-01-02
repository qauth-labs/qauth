import type { AdminApprovalForApprover } from '@qauth-labs/fastify-plugin-db';
import type { FastifyInstance } from 'fastify';

import type {
  ApprovalFactor,
  ApprovalFactorReadOptions,
} from '../../approvals/factor';
import { accountCredentialRefusal } from '../../helpers/account-validity';
import type { RealmRow } from '../../helpers/request-realm';
import { isServiceAccountUser } from '../../helpers/service-accounts';
import type { ApprovalAccount } from './standing';
import {
  type ApprovalRequestRecord,
  type ApproverRecord,
  approverRecord,
  type ApproverRefusal,
  approverRefusal,
  grantGivesApprove,
  loadApprover,
  type LoadedApprover,
  sharedWithAnEarlierApprover,
} from './two-admin';

/**
 * WHO COULD GIVE A SECOND APPROVAL OF A REQUEST ON A REALM, COUNTED
 * (ADR-019 Decision 7, ADR-020 §4, #589, #521).
 *
 * The preview of a security change (`realms.policies.preview`,
 * `clients.preview`) and the filing of an approval (`approvals.create`) say
 * how many admins besides the requester could give a second admin's
 * approval, so the admin console can warn a realm with one admin before
 * anything is filed; and where the realm makes a second admin mandatory, a
 * filing with no one to give it fails closed (`approval_unavailable`).
 *
 * The count reads who holds the right to approve as the approval standing
 * does (`approvalStanding`, `./standing.ts`): a different human account,
 * enabled, of an enabled realm with an issuer (the approval page signs it in
 * there), holding `approvals.approve` on the realm through a live grant that
 * covers it, read as the admin API reads a caller's grants
 * (`grantCoversRealm`), and no service account (#522). Of those it counts
 * only the eligible ones, by the
 * two-admin rule's rules 1 to 3 (`./two-admin.ts`), with the request made
 * now: none created, granted a role or changed in the last 7 days. Rule 4,
 * the credential an approver uses, is judged only when it approves.
 *
 * The preview needs only `realms.read`, and must show nothing the request
 * may not see (#489). It acts on `targetRealm`, which sees every grant on it,
 * whoever holds it: a realm-local admin's and an operator-realm admin's.
 * Those it counts for any caller authorized there (`visible`). A grant on
 * every realm is the operator realm's alone, seen from no other realm, so it
 * counts in `visible` only for an operator-realm caller: a realm-local admin
 * never learns from the count who in the operator realm holds one. `total`
 * counts every eligible approver, whoever sees it: an operator-realm admin
 * with a grant on every realm can approve a request on any realm, so the
 * fail-closed check reads it, and never shows it.
 *
 * Every read takes `tx`: inside an admin handler a repository call outside
 * the handler's transaction is refused (`admin/handler-scope.ts`).
 */

/** What {@link eligibleApprovers} counts for. */
export interface EligibleApproversInput {
  /** The realm the request acts on. */
  readonly targetRealm: Pick<RealmRow, 'id' | 'isOperator'>;
  /** The account that files the request: never counted. */
  readonly requester: ApprovalAccount;
  /**
   * The realm of the caller who asks: a grant on every realm is counted in
   * `visible` only when it is the operator realm, the one realm that sees
   * such a grant (#489).
   */
  readonly callerRealm: Pick<RealmRow, 'isOperator'>;
  /**
   * The operation of the request, when it is known: no realm-local admin
   * approves one only an operator-realm admin requests (#694).
   */
  readonly operationId?: string;
  /** The admin handler's transaction. */
  readonly tx: Parameters<
    FastifyInstance['repositories']['adminGrants']['listLiveOnTarget']
  >[2];
  /** The clock, in epoch milliseconds, and the time of the request. Defaults to `Date.now`. */
  readonly now?: number;
}

/** The eligible approvers of a request, counted. */
export interface EligibleApprovers {
  /** Those the caller's realm sees: what an answer may show. */
  readonly visible: number;
  /** All of them, whoever sees them: what the fail-closed check reads, never shown. */
  readonly total: number;
}

/**
 * How many accounts other than the requester could give a request on
 * `targetRealm`, made now, a second admin's approval: the admins it could
 * come from. Zero means no one but the requester can.
 */
export async function eligibleApprovers(
  fastify: FastifyInstance,
  input: EligibleApproversInput
): Promise<EligibleApprovers> {
  const { targetRealm, requester, callerRealm, tx } = input;
  const now = input.now ?? Date.now();
  const { repositories } = fastify;

  // The grants on the realm, its own admins' and the operator realm's (#489),
  // which every caller authorized there sees, and the operator realm's grants
  // on every realm, which only an operator-realm caller sees.
  const onTarget = await repositories.adminGrants.listLiveOnTarget(
    targetRealm.id,
    targetRealm.id,
    tx
  );
  const operator = await repositories.realms.findOperator(tx);
  const onEvery =
    operator === undefined
      ? []
      : await repositories.adminGrants.listLiveOnTarget(operator.id, null, tx);

  const accountRealms = new Map<string, RealmRow | undefined>();
  const accountRealm = async (realmId: string) => {
    if (!accountRealms.has(realmId)) {
      accountRealms.set(
        realmId,
        await repositories.realms.findById(realmId, tx)
      );
    }
    return accountRealms.get(realmId);
  };

  interface Candidate {
    readonly account: ApprovalAccount & { readonly createdAt: number };
    readonly approveGrantIds: Set<string>;
    visible: boolean;
  }
  const candidates = new Map<string, Candidate>();
  const seen = [
    ...onTarget.map((live) => ({ live, visible: true })),
    ...onEvery.map((live) => ({ live, visible: callerRealm.isOperator })),
  ];
  for (const { live, visible } of seen) {
    const { account } = live;
    if (
      account.realmId === requester.realmId &&
      live.grant.userId === requester.accountId
    ) {
      continue;
    }
    // An account is only ever disabled from the past, so `now` stands in for
    // the time the approval page's session is issued (#748).
    if (accountCredentialRefusal(account, now) !== null) continue;
    const realm = await accountRealm(account.realmId);
    if (realm === undefined || !realm.enabled || realm.issuer === null)
      continue;
    if (!grantGivesApprove(live, realm, targetRealm, input.operationId))
      continue;
    const key = `${account.realmId}/${live.grant.userId}`;
    const candidate = candidates.get(key) ?? {
      account: {
        realmId: account.realmId,
        accountId: live.grant.userId,
        // A service account never approves (#522): rule 1 refuses it below,
        // so it is never counted, whatever its grants give.
        kind: (await isServiceAccountUser(
          fastify,
          account.realmId,
          { id: live.grant.userId, isServiceAccount: account.isServiceAccount },
          tx
        ))
          ? ('service_account' as const)
          : ('human' as const),
        createdAt: account.createdAt,
      },
      approveGrantIds: new Set<string>(),
      visible: false,
    };
    candidate.approveGrantIds.add(live.grant.id);
    candidate.visible ||= visible;
    candidates.set(key, candidate);
  }

  let visible = 0;
  let total = 0;
  for (const candidate of candidates.values()) {
    // Every grant the account holds or held, as its own realm sees them:
    // rule 3 reads them all.
    const grants = await repositories.adminGrants.listByUser(
      candidate.account.realmId,
      candidate.account.accountId,
      tx
    );
    const record = approverRecord(
      candidate.account,
      grants,
      candidate.approveGrantIds
    );
    const request = { realmId: targetRealm.id, requester, createdAt: now };
    if (approverRefusal(record, request, targetRealm, now) !== null) continue;
    total += 1;
    if (candidate.visible) visible += 1;
  }
  return { visible, total };
}

/**
 * How many eligible approvers the caller's realm sees ({@link eligibleApprovers}'s
 * `visible`): what a preview or a filing shows.
 */
export async function eligibleApproverCount(
  fastify: FastifyInstance,
  input: EligibleApproversInput
): Promise<number> {
  return (await eligibleApprovers(fastify, input)).visible;
}

/** A transaction of the repositories, or none. */
type Transaction = EligibleApproversInput['tx'] | undefined;

/** What the two-admin rule reads of one approval: the request it is for, and the approvals it holds. */
export type ApprovalUnderRule = Pick<
  AdminApprovalForApprover,
  | 'realmId'
  | 'requesterKind'
  | 'requesterRealmId'
  | 'requesterId'
  | 'createdAt'
  | 'operationId'
  | 'approvals'
>;

/** The request `approval` is for, as the two-admin rule reads it. */
export function approvalRequestOf(
  approval: ApprovalUnderRule
): ApprovalRequestRecord {
  return {
    realmId: approval.realmId,
    requester: {
      realmId: approval.requesterRealmId,
      accountId: approval.requesterId,
      kind: approval.requesterKind,
    },
    createdAt: approval.createdAt,
  };
}

/** Rules 1 to 4 on an approver as `loadApprover` read it, with `credential` for rule 4. */
function refusalOfLoaded(
  loaded: LoadedApprover | undefined,
  approval: ApprovalUnderRule,
  targetRealm: Pick<RealmRow, 'id'>,
  credential: ApproverRecord['credential'],
  now: number
): ApproverRefusal | null {
  if (loaded === undefined) return 'no-approval-right';
  return approverRefusal(
    { ...loaded.record, credential },
    approvalRequestOf(approval),
    targetRealm,
    now
  );
}

/**
 * Why the two-admin rule refuses `approver` an approval of `approval` at
 * `now`, an approval of an account other than its requester, or `null` when
 * it may give one: rules 1 to 3, and rule 4 once `credential` is known
 * (`./two-admin.ts`). The approval engine asks it before an approver's factor
 * is challenged; {@link approverJudge} asks the same of many approvals.
 */
export async function approverRefusalOf(
  fastify: FastifyInstance,
  input: {
    readonly approval: ApprovalUnderRule;
    readonly approver: ApprovalAccount;
    /** The realm the approval acts on. */
    readonly targetRealm: Pick<RealmRow, 'id' | 'isOperator'>;
    readonly credential: ApproverRecord['credential'];
    readonly now: number;
    readonly tx?: Transaction;
  }
): Promise<ApproverRefusal | null> {
  const loaded = await loadApprover(
    fastify,
    input.approver,
    input.targetRealm,
    {
      ...(input.tx === undefined ? {} : { tx: input.tx }),
      operationId: input.approval.operationId,
    }
  );
  return refusalOfLoaded(
    loaded,
    input.approval,
    input.targetRealm,
    input.credential,
    input.now
  );
}

/**
 * Rule 4 for the credential `credentialId` and `approval`, as
 * {@link ApproverRecord}'s `credential`: whether it is registered to the
 * requester's account, and whether an earlier approval of the request was
 * given with it or by an account it is registered to
 * (`sharedWithAnEarlierApprover`). The approval engine judges the credential
 * its factor verified with it; {@link approverJudge} each one an approver
 * holds.
 */
export async function credentialJudgement(
  factor: Pick<ApprovalFactor, 'isRegisteredTo'>,
  credentialId: string,
  approval: Pick<
    ApprovalUnderRule,
    'requesterRealmId' | 'requesterId' | 'approvals'
  >,
  read: ApprovalFactorReadOptions = {}
): Promise<NonNullable<ApproverRecord['credential']>> {
  return {
    registeredToRequester: await factor.isRegisteredTo(
      credentialId,
      { realmId: approval.requesterRealmId, accountId: approval.requesterId },
      read
    ),
    sharedWithAnEarlierApprover: await sharedWithAnEarlierApprover(
      factor,
      credentialId,
      approval.approvals,
      read
    ),
  };
}

/**
 * Rule 4 for an approver that holds `credentialIds`, before it picks one: the
 * credential it could approve `approval` with, judged by
 * {@link credentialJudgement}. The first that is neither registered to the
 * requester's account nor shared with an earlier approver; failing that, one
 * only shared, which rule 4 refuses as `approver-credential`; failing that,
 * one registered to the requester (`requester-credential`).
 */
async function bestCredential(
  factor: ApprovalFactor,
  credentialIds: readonly string[],
  approval: ApprovalUnderRule,
  read: ApprovalFactorReadOptions
): Promise<NonNullable<ApproverRecord['credential']> | null> {
  let best: NonNullable<ApproverRecord['credential']> | null = null;
  for (const credentialId of credentialIds) {
    const judged = await credentialJudgement(
      factor,
      credentialId,
      approval,
      read
    );
    if (!judged.registeredToRequester && !judged.sharedWithAnEarlierApprover)
      return judged;
    if (
      best === null ||
      (best.registeredToRequester && !judged.registeredToRequester)
    ) {
      best = judged;
    }
  }
  return best;
}

/**
 * Why {@link approverJudge} refuses an approver: the two-admin rule's
 * refusal; `no-factor` when the deployment has no approval factor, whose
 * approval page then takes no approval at all (passkeys are off,
 * `WEBAUTHN_ENABLED`); or `no-credential` when its factor holds no
 * credential of the approver's to approve with, such as an account with no
 * passkey of its realm (#623).
 */
export type JudgedRefusal = ApproverRefusal | 'no-factor' | 'no-credential';

/** One approver, judged against approval after approval ({@link approverJudge}). */
export interface ApproverJudge {
  /**
   * Why the two-admin rule refuses the approver an approval of `approval` at
   * `now`, or `null` when it may give one, as {@link approverRefusalOf}
   * answers; rule 4 with the credential it could give it with
   * ({@link bestCredential}) when the deployment has a factor,
   * `no-credential` when that factor holds none of the approver's, and
   * `no-factor` when it has none.
   */
  refusal(
    approval: ApprovalUnderRule,
    now: number
  ): Promise<JudgedRefusal | null>;
}

/**
 * The two-admin rule for one approver across many approvals of
 * `targetRealm`, as the approval list asks it (`approvals.list`, #1321):
 * rules 1 to 3 as {@link approverRefusalOf} judges them, reading the account
 * and its grants once per operation, and rule 4 against every credential the
 * deployment's factor holds for the account, read once; an approver the
 * factor holds none for is refused as `no-credential`. Without a factor
 * (passkeys off, `WEBAUTHN_ENABLED`) no approval page takes an approval, so
 * an approver rules 1 to 3 let through is refused as `no-factor`. The
 * factor reads in `tx` when it is given.
 */
export function approverJudge(
  fastify: FastifyInstance,
  input: {
    readonly approver: ApprovalAccount;
    readonly targetRealm: Pick<RealmRow, 'id' | 'isOperator'>;
    readonly factor: ApprovalFactor | null;
    readonly tx?: Transaction;
  }
): ApproverJudge {
  const { approver, targetRealm, factor } = input;
  // The factor reads in the caller's transaction too: inside an admin
  // handler, every repository call must pass it (#517).
  const read: ApprovalFactorReadOptions =
    input.tx === undefined ? {} : { tx: input.tx };
  const loads = new Map<string, Promise<LoadedApprover | undefined>>();
  const loaded = (operationId: string) => {
    let load = loads.get(operationId);
    if (load === undefined) {
      load = loadApprover(fastify, approver, targetRealm, {
        ...(input.tx === undefined ? {} : { tx: input.tx }),
        operationId,
      });
      loads.set(operationId, load);
    }
    return load;
  };
  let credentialIds: Promise<readonly string[]> | undefined;
  return {
    async refusal(approval, now) {
      const record = await loaded(approval.operationId);
      if (factor === null || record === undefined) {
        const refusal = refusalOfLoaded(
          record,
          approval,
          targetRealm,
          null,
          now
        );
        // Rules 1 to 3 first: an approver they refuse is refused for that.
        return refusal === null && factor === null ? 'no-factor' : refusal;
      }
      credentialIds ??= factor.credentialsOf(
        { realmId: approver.realmId, accountId: approver.accountId },
        read
      );
      const credential = await bestCredential(
        factor,
        await credentialIds,
        approval,
        read
      );
      const refusal = refusalOfLoaded(
        record,
        approval,
        targetRealm,
        credential,
        now
      );
      // Rules 1 to 3 first: an approver they refuse is refused for that.
      return refusal === null && credential === null
        ? 'no-credential'
        : refusal;
    },
  };
}
