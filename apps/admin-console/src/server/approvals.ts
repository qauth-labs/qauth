import type {
  AdminClient,
  AdminSchemas,
  OperationData,
} from '@qauth-labs/admin';
import { ADMIN_PERMISSION_CATALOG } from '@qauth-labs/shared-admin-settings';

import {
  failureOf,
  LIST_LIMIT,
  type ListFailure,
  readable,
  type SecurityMap,
  securityOf,
} from './administration';
import {
  loadConsoleView,
  type RealmSummary,
  requireSignedIn,
} from './console-data';
import { currentRequest } from './request-context';

/**
 * WHAT THE APPROVALS AND TWO-ADMIN RULE SCREENS LOAD (#680, ADR-019 Decision
 * 7, ADR-020 §4), on the server only, as the other signed-in pages do
 * (`console-data.ts`): the approval requests of the realm the pages act on
 * that the admin may read (`approvals.list`), each with where the admin stands
 * towards it; the realm's mandatory two-admin set (its policy
 * `admin.twoAdminMandatoryOperations`) and the security operations it may name
 * (`securityOperations.list`); and how many of the realm's admins may approve
 * another admin's request now.
 *
 * The admin approves nothing here: Approve opens the request's approval page,
 * the ceremony app's, where the admin approves with a passkey. Withdrawing a
 * request and changing the mandatory set are security operations the step-up
 * function runs (`step-up.ts`); a withdrawal needs a fresh sign-in, not an
 * approval.
 */

/** The tabs of the approvals screen: the admin's own requests, and those waiting for their approval. */
export type ApprovalsTab = 'mine' | 'waiting';

/** The statuses an approval request shows. */
export const APPROVAL_STATUSES = [
  'pending',
  'approved',
  'denied',
  'cancelled',
  'consumed',
  'expired',
] as const;

export type ApprovalStatus = (typeof APPROVAL_STATUSES)[number];

/** One approval request as `approvals.list` answers it, with where the admin stands towards it. */
export type ApprovalItem = OperationData<'approvals.list'>['items'][number];

/** Why the admin may not approve a request, as the admin API names it. */
export type CallerRefusal = NonNullable<ApprovalItem['caller']['refusal']>;

/** An approval request as the approvals screen shows it. */
export interface ApprovalRow extends Omit<ApprovalItem, 'approvalUrl'> {
  /**
   * Its approval page, where an approver approves it: an absolute `https` URL, or `http` on a
   * loopback host; `null` for any other the admin API answered, which the page does not link.
   */
  readonly approvalUrl: string | null;
}

/**
 * How many admins may approve another admin's request on the realm now, as the
 * admin API's lists of admins say it (`approvesFrom` passed): the realm's own
 * admins, and for a realm other than the operator realm, the operator-realm
 * admins whose grants cover it. `null` when the admin may not read them.
 */
export type ApproverCount = number | null;

/** The admin's view of the realm's approval requests. */
export type ApprovalsView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly tab: ApprovalsTab;
      /** The status the list keeps, on the admin's own requests; `null` for every status. */
      readonly status: ApprovalStatus | null;
      readonly approvals: readonly ApprovalRow[];
      readonly nextCursor: string | null;
      /**
       * On the waiting tab: the other admins' requests that still wait for an approval the
       * admin may not give, each with why; `null` on the admin's own requests, or when the admin
       * API refused the list.
       */
      readonly blocked: readonly ApprovalRow[] | null;
      readonly approvers: ApproverCount;
    }
  | ListFailure;

/** A security operation, as a realm's mandatory set may name it. */
export type SecurityOperationEntry =
  OperationData<'securityOperations.list'>['items'][number];

/** The admin's view of the realm's two-admin rule. */
export type TwoAdminRuleView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      /** The operations the realm makes two-admin, as its policy holds them. */
      readonly mandatory: readonly string[];
      /** The security operations of the server, in the admin API's order. */
      readonly operations: readonly SecurityOperationEntry[];
      readonly approvers: ApproverCount;
      readonly security: SecurityMap;
    }
  | ListFailure;

/** The operations of the two-admin rule screen. */
export const TWO_ADMIN_OPERATIONS = ['realms.policies.update'] as const;

/** The most pages of a list a screen reads at once: 2000 entries at 200 a page. */
const MAX_PAGES = 10;

/** A cursor as the admin API takes one, or `undefined`. */
function cursorOf(url: URL | undefined): string | undefined {
  const cursor = url?.searchParams.get('cursor');
  return cursor !== null &&
    cursor !== undefined &&
    /^[\x21-\x7e]{1,512}$/.test(cursor)
    ? cursor
    : undefined;
}

/** The tab `?tab=` names: the admin's own requests unless it names the waiting ones. */
export function tabOf(url: URL | undefined): ApprovalsTab {
  return url?.searchParams.get('tab') === 'waiting' ? 'waiting' : 'mine';
}

/** The status `?status=` names among {@link APPROVAL_STATUSES}, or `null`. */
export function statusOf(url: URL | undefined): ApprovalStatus | null {
  const status = url?.searchParams.get('status');
  return APPROVAL_STATUSES.find((candidate) => candidate === status) ?? null;
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);

/**
 * `url` when the page may link it as an approval page: an absolute `https` URL,
 * or `http` on a loopback host (a deployment on one machine); `null` for any
 * other, a `javascript:` URL among them.
 */
export function approvalLinkOf(url: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.protocol === 'https:') return parsed.href;
  if (parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname))
    return parsed.href;
  return null;
}

/** A request as the screen shows it: its approval page only as a link the page may draw. */
function rowOf(item: ApprovalItem): ApprovalRow {
  return { ...item, approvalUrl: approvalLinkOf(item.approvalUrl) };
}

/**
 * Whether an admin may approve another admin's request now, as its `approvesFrom` says. An
 * account with no credential, one created whose enrolment link was never used, has no passkey
 * to approve with, whatever its `approvesFrom`.
 */
function approvesNow(account: AdminSchemas.AdminAccount, now: number): boolean {
  return (
    account.kind === 'person' &&
    account.enabled &&
    account.credentials.length > 0 &&
    account.approvesFrom !== null &&
    Date.parse(account.approvesFrom) <= now
  );
}

/** Every admin account of `realmId`, page by page, up to {@link MAX_PAGES} pages. */
async function everyAdmin(
  admin: AdminClient,
  realmId: string
): Promise<AdminSchemas.AdminAccount[]> {
  const accounts: AdminSchemas.AdminAccount[] = [];
  let next: string | null | undefined;
  for (let read = 0; read < MAX_PAGES && next !== null; read += 1) {
    const page = await admin.admins.list({
      path: { realmId },
      query: {
        limit: LIST_LIMIT,
        ...(next === undefined ? {} : { cursor: next }),
      },
    });
    accounts.push(...page.data.items);
    next = page.data.nextCursor;
  }
  return accounts;
}

/** The built-in roles that hold `approvals.approve`, as the generated catalog lists them. */
const APPROVING_ROLES = new Set(
  ADMIN_PERMISSION_CATALOG.builtInRoles
    .filter((role) => role.permissionIds.includes('approvals.approve'))
    .map((role) => role.name)
);

/**
 * {@link ApproverCount} of `realm`: its admins who may approve now, by the
 * `approvesFrom` the admin API answers for each (7 days after the account was
 * created, given a role or had its credentials changed; `null` for one that
 * approves nothing there). On a realm other than the operator realm, an
 * operator-realm admin approves too where a grant of theirs covers that realm
 * (on every realm, or on that one) with a built-in role that approves (a
 * custom role applies to its own realm alone); their `approvesFrom` is the
 * operator realm list's, which is the account's own. An operator-realm admin
 * who approves on no realm but that one has no `approvesFrom` there and is
 * left out: the count may be too low, which only shows the warning where it
 * could be spared, never too high.
 */
export async function loadApproverCount(
  admin: AdminClient,
  realm: RealmSummary,
  operatorRealm: RealmSummary | undefined
): Promise<ApproverCount> {
  const now = Date.now();
  const own = await readable(() => everyAdmin(admin, realm.id));
  if (own === null) return null;
  let count = own.filter((account) => approvesNow(account, now)).length;
  if (!realm.operator && operatorRealm !== undefined) {
    const operators = await readable(() => everyAdmin(admin, operatorRealm.id));
    count += (operators ?? []).filter(
      (account) =>
        approvesNow(account, now) &&
        account.grants.some(
          (grant) =>
            (grant.targetRealmId === null ||
              grant.targetRealmId === realm.id) &&
            'builtIn' in grant.role &&
            APPROVING_ROLES.has(grant.role.builtIn)
        )
    ).length;
  }
  return count;
}

/** The operator realm among the realms the admin may pick, when they are an operator-realm admin. */
function operatorRealmOf(
  realms: readonly RealmSummary[]
): RealmSummary | undefined {
  return realms.find((realm) => realm.operator);
}

/**
 * The realm's approval requests the admin may read (`approvals.list`): on the
 * `mine` tab their own, of the status `?status=` names; on the `waiting` tab
 * those they may approve now (`view=waiting`), and beside them the other
 * admins' pending requests they may read but not approve, each with why.
 */
export async function loadApprovals(): Promise<ApprovalsView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const realmId = view.selected.id;
  const tab = tabOf(url);
  const status = tab === 'mine' ? statusOf(url) : null;
  try {
    const cursor = cursorOf(url);
    const page = await admin.approvals.list({
      path: { realmId },
      query: {
        limit: LIST_LIMIT,
        view: tab,
        ...(status === null ? {} : { status }),
        ...(cursor === undefined ? {} : { cursor }),
      },
    });
    const blocked =
      tab === 'waiting'
        ? await readable(async () => {
            const pending = await admin.approvals.list({
              path: { realmId },
              query: { limit: LIST_LIMIT, status: 'pending' },
            });
            return pending.data.items
              .filter(
                (item) =>
                  !item.caller.mayApprove &&
                  item.caller.refusal !== 'own_request'
              )
              .map(rowOf);
          })
        : null;
    const approvers = await loadApproverCount(
      admin,
      view.selected,
      operatorRealmOf(view.realms)
    );
    return {
      kind: 'shown',
      realm: view.selected,
      tab,
      status,
      approvals: page.data.items.map(rowOf),
      nextCursor: page.data.nextCursor,
      blocked,
      approvers,
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the approval requests');
  }
}

/**
 * The realm's two-admin rule: its mandatory set (`realms.get`, its policy
 * `admin.twoAdminMandatoryOperations`), every security operation of the
 * server (`securityOperations.list`, page by page), and how many admins may
 * approve now.
 */
export async function loadTwoAdminRule(): Promise<TwoAdminRuleView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const realmId = view.selected.id;
  try {
    const realm = await admin.realms.get({ path: { realmId } });
    const operations: SecurityOperationEntry[] = [];
    let next: string | null | undefined;
    for (let read = 0; read < MAX_PAGES && next !== null; read += 1) {
      const page = await admin.securityOperations.list({
        path: { realmId },
        query: {
          limit: LIST_LIMIT,
          ...(next === undefined ? {} : { cursor: next }),
        },
      });
      operations.push(...page.data.items);
      next = page.data.nextCursor;
    }
    const approvers = await loadApproverCount(
      admin,
      view.selected,
      operatorRealmOf(view.realms)
    );
    return {
      kind: 'shown',
      realm: view.selected,
      mandatory: [
        ...(realm.data.policies?.admin?.twoAdminMandatoryOperations ?? []),
      ],
      operations,
      approvers,
      security: securityOf(TWO_ADMIN_OPERATIONS),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the two-admin rule');
  }
}
