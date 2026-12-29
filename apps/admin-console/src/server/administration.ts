import {
  AdminApiError,
  type AdminSchemas,
  isSecurityOperation,
} from '@qauth-labs/admin';
import { redirect } from '@tanstack/react-router';

import { SIGNED_OUT_PATH } from './console-auth';
import {
  isRealmRefused,
  isSignedOut,
  loadConsoleView,
  logged,
  type RealmSummary,
  requireSignedIn,
} from './console-data';
import { currentRequest } from './request-context';

/**
 * WHAT THE ADMINISTRATION SCREENS LOAD (#679), on the server only, as the
 * other signed-in pages do (`console-data.ts`): the admins of the realm the
 * pages act on, its custom admin roles, and, in the operator realm, its
 * service accounts and the workload issuers CI exchange reads. A loader
 * answers plain data the admin API answered, never a key: a service account
 * is listed by its name and client_id, never by its keys.
 *
 * Each change these screens make is a security operation the step-up
 * function runs (`step-up.ts`): the loaders say which operations the admin
 * API document calls security operations ({@link securityOf}), so a page
 * never decides it.
 */

/** The most items one page of a list holds: the admin API's largest page. */
export const LIST_LIMIT = 200;

/** A UUID, as the admin API names a role. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The custom role the page opens the editor of (`?edit=<role id>`), or `null`. */
function editedRoleOf(url: URL | undefined): string | null {
  const id = url?.searchParams.get('edit');
  return id !== null && id !== undefined && UUID_PATTERN.test(id)
    ? id.toLowerCase()
    : null;
}

/** A cursor as the admin API takes one, or `undefined`. */
function cursorOf(url: URL | undefined): string | undefined {
  const cursor = url?.searchParams.get('cursor');
  return cursor !== null &&
    cursor !== undefined &&
    /^[\x21-\x7e]{1,512}$/.test(cursor)
    ? cursor
    : undefined;
}

/** A list the admin API refused or failed to answer. */
export type ListFailure =
  /** The admin's role or token does not allow reading it (403), or no grant covers the realm (404). */
  | { readonly kind: 'refused' }
  /** The admin API failed: the trace id to quote. */
  | { readonly kind: 'failed'; readonly traceId: string | null };

/** Whether each operation a screen runs is a security operation, as the admin API document says. */
export type SecurityMap = Readonly<Record<string, boolean>>;

/** {@link SecurityMap} of `operations`: `isSecurityOperation`, which reads the admin API document. */
export function securityOf(operations: readonly string[]): SecurityMap {
  return Object.fromEntries(
    operations.map((id) => [id, isSecurityOperation(id)])
  );
}

/** An admin account as the admins screen shows it. */
export interface AdminRow extends AdminSchemas.AdminAccount {
  /** Whether it may approve another admin's request now: its `approvesFrom` has passed, as the server read the clock. */
  readonly approvesNow: boolean;
}

/** The admin's view of the realm's admins. */
export type AdminsView =
  | {
      readonly kind: 'shown';
      /** The realm the list is of: the one the pages act on. */
      readonly realm: RealmSummary;
      readonly admins: readonly AdminRow[];
      /** The cursor of the next page, or `null` on the last. */
      readonly nextCursor: string | null;
      /** The realm's custom admin roles, which a grant may name; `null` when the admin cannot read them. */
      readonly customRoles: readonly AdminSchemas.AdminRole[] | null;
      readonly security: SecurityMap;
    }
  | ListFailure;

/** The admin's view of the realm's custom admin roles. */
export type AdminRolesView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      /**
       * The custom role whose editor the page opens (`?edit=<role id>`): Edit loads the page
       * again, so the editor starts from the role as the admin API holds it now.
       */
      readonly edit: string | null;
      readonly roles: readonly AdminSchemas.AdminRole[];
      readonly nextCursor: string | null;
      readonly security: SecurityMap;
    }
  | ListFailure;

/** A service account as its screen shows it. */
export interface ServiceAccountRow extends AdminSchemas.AdminServiceAccount {
  /** Its admin grants, from the realm's admins; `null` when the admin cannot read them. */
  readonly grants: readonly AdminSchemas.AdminGrant[] | null;
}

/** A trusted workload issuer, as the operator realm's policy holds it. */
export type WorkloadIssuer =
  AdminSchemas.AdminRealm['policies']['admin']['workloadIssuers'][number];

/** The admin's view of the operator realm's service accounts and workload issuers. */
export type ServiceAccountsView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly serviceAccounts: readonly ServiceAccountRow[];
      readonly nextCursor: string | null;
      /** The workload issuers, or `null` when the admin cannot read the realm's policies. */
      readonly workloadIssuers: readonly WorkloadIssuer[] | null;
      /** The custom admin roles of the operator realm, which a service account's grant may name. */
      readonly customRoles: readonly AdminSchemas.AdminRole[] | null;
      readonly security: SecurityMap;
    }
  /** The realm the pages act on is not the operator realm: service accounts live there alone. */
  | { readonly kind: 'operator-only' }
  | ListFailure;

/** The operations of the admins screen. */
export const ADMINS_OPERATIONS = [
  'admins.create',
  'admins.delete',
  'adminGrants.create',
  'adminGrants.delete',
] as const;

/** The operations of the admin roles screen. */
export const ADMIN_ROLES_OPERATIONS = [
  'adminRoles.create',
  'adminRoles.update',
  'adminRoles.delete',
] as const;

/** The operations of the service accounts screen. */
export const SERVICE_ACCOUNTS_OPERATIONS = [
  'serviceAccounts.create',
  'serviceAccounts.delete',
  'serviceAccounts.disable',
  'serviceAccounts.enable',
  'adminGrants.create',
  'realms.policies.update',
] as const;

/** A failed read, as a screen says it: the refusal, or the failure with its trace id. */
export function failureOf(error: unknown, what: string): ListFailure {
  if (isSignedOut(error)) throw redirect({ to: SIGNED_OUT_PATH });
  logged(error, what);
  if (isRealmRefused(error)) return { kind: 'refused' };
  return {
    kind: 'failed',
    traceId: error instanceof AdminApiError ? (error.traceId ?? null) : null,
  };
}

/** `read()`, or `null` when the admin API refuses it to this admin (403 or 404); anything else throws. */
export async function readable<T>(read: () => Promise<T>): Promise<T | null> {
  try {
    return await read();
  } catch (error) {
    if (isRealmRefused(error)) return null;
    throw error;
  }
}

/** The realm's admins (`admins.list`), and its custom roles, which a grant may name. */
export async function loadAdmins(): Promise<AdminsView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const realmId = view.selected.id;
  try {
    const cursor = cursorOf(url);
    const page = await admin.admins.list({
      path: { realmId },
      query: { limit: LIST_LIMIT, ...(cursor === undefined ? {} : { cursor }) },
    });
    const now = Date.now();
    const customRoles = await readable(async () => {
      const roles = await admin.adminRoles.list({
        path: { realmId },
        query: { limit: LIST_LIMIT },
      });
      return roles.data.items;
    });
    return {
      kind: 'shown',
      realm: view.selected,
      admins: page.data.items.map((account) => ({
        ...account,
        approvesNow:
          account.approvesFrom !== null &&
          Date.parse(account.approvesFrom) <= now,
      })),
      nextCursor: page.data.nextCursor,
      customRoles,
      security: securityOf(ADMINS_OPERATIONS),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the admins');
  }
}

/** The realm's custom admin roles (`adminRoles.list`). */
export async function loadAdminRoles(): Promise<AdminRolesView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  try {
    const cursor = cursorOf(url);
    const page = await admin.adminRoles.list({
      path: { realmId: view.selected.id },
      query: { limit: LIST_LIMIT, ...(cursor === undefined ? {} : { cursor }) },
    });
    return {
      kind: 'shown',
      realm: view.selected,
      roles: page.data.items,
      nextCursor: page.data.nextCursor,
      edit: editedRoleOf(url),
      security: securityOf(ADMIN_ROLES_OPERATIONS),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the admin roles');
  }
}

/**
 * The operator realm's service accounts (`serviceAccounts.list`), each with
 * its admin grants, the realm's workload issuers (`realms.get`, its
 * `admin.workloadIssuers` policy) and its custom roles. Service accounts live
 * in the operator realm alone: on any other realm the screen says so, and
 * the admin API is not asked.
 */
export async function loadServiceAccounts(): Promise<ServiceAccountsView> {
  const view = await loadConsoleView();
  if (!view.selected.operator) return { kind: 'operator-only' };
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const realmId = view.selected.id;
  try {
    const cursor = cursorOf(url);
    const page = await admin.serviceAccounts.list({
      path: { realmId },
      query: { limit: LIST_LIMIT, ...(cursor === undefined ? {} : { cursor }) },
    });
    const [grants, realm, customRoles] = await Promise.all([
      readable(async () => {
        // A service account holds its grants on its account, which the admins list names.
        const byAccount = new Map<string, readonly AdminSchemas.AdminGrant[]>();
        let next: string | null | undefined;
        for (let read = 0; read < 10 && next !== null; read += 1) {
          const admins = await admin.admins.list({
            path: { realmId },
            query: {
              limit: LIST_LIMIT,
              ...(next === undefined ? {} : { cursor: next }),
            },
          });
          for (const account of admins.data.items)
            byAccount.set(account.id, account.grants);
          next = admins.data.nextCursor;
        }
        return byAccount;
      }),
      readable(
        async () => (await admin.realms.get({ path: { realmId } })).data
      ),
      readable(async () => {
        const roles = await admin.adminRoles.list({
          path: { realmId },
          query: { limit: LIST_LIMIT },
        });
        return roles.data.items;
      }),
    ]);
    return {
      kind: 'shown',
      realm: view.selected,
      serviceAccounts: page.data.items.map((account) => ({
        ...account,
        grants: grants === null ? null : (grants.get(account.userId) ?? []),
      })),
      nextCursor: page.data.nextCursor,
      workloadIssuers: realm?.policies?.admin?.workloadIssuers ?? null,
      customRoles,
      security: securityOf(SERVICE_ACCOUNTS_OPERATIONS),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the service accounts');
  }
}
