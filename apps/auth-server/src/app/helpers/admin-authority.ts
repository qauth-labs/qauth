/**
 * Admin authority: what an admin token may do to which realm (ADR-019
 * Decision 7, issue #510).
 *
 * Who administers what:
 *
 * - An admin of the operator realm manages any realm, by grant.
 * - Any other admin is realm-local: it manages only its own realm, and its
 *   token's `iss` must be that realm's issuer. It never manages the operator
 *   realm.
 *
 * Roles are read from the database on every request (`admin_grants`,
 * `admin_roles`), never from token claims, so a disabled account, a revoked
 * grant or a disabled role counts from the next request on, with the same
 * token. The token's scopes only narrow what the grants give
 * (`effectivePermissions`).
 *
 * Two seams bind a token to its realm, now that every realm signs its tokens
 * with its own keys under its own issuer (#491):
 *
 * - {@link RealmIssuerDirectory} maps a token's `iss` to its realm. The
 *   default, {@link deploymentRealmIssuerDirectory}, finds the realm whose
 *   stored issuer the `iss` is.
 * - {@link IssuerKeyResolver} verifies a token with the keys of the realm its
 *   `iss` names. The default, {@link deploymentIssuerKeyResolver}, verifies
 *   with that realm's published keys and pins its issuer, so a token signed
 *   by another realm's key never passes as this realm's.
 */
import type { JWTPayload } from '@qauth-labs/fastify-plugin-jwt';
import { JWTInvalidError, NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import {
  accessTokenIssuedAt,
  accountCredentialRefusal,
} from './account-validity';
import {
  grantCoversRealm,
  grantedPermissionIds,
  type LiveAdminGrant,
} from './admin-grant-rules';
import {
  PERMISSION_REGISTRY,
  type PermissionRegistry,
  withinCallerRealm,
} from './admin-permissions';
import {
  BUILT_IN_ROLE_NAMES,
  BUILT_IN_ROLES,
  type BuiltInRoleName,
  effectivePermissions,
  UNATTENDED_OPERATION_IDS,
} from './admin-roles';
import { ADMIN_SCOPE_LIST } from './admin-scopes';
import { tokenClientRefusal } from './client-validity';
import type { IssuerResolver } from './family-token';
import { tokenRealm } from './realm-url';
import type { RealmRow } from './request-realm';
import {
  adminCallerAccount,
  type ServiceAccountCaller,
} from './service-accounts';
import { inactiveSubjectError } from './token-subject';

/** A realm as the issuer directory returns it: the realm row. */
export type IssuerRealm = RealmRow;

// The grant rules the account API's act-chain check reads too (#523), apart
// so that it reaches no more than they need.
export {
  grantCoversRealm,
  grantedPermissionIds,
  grantFitsRealmRule,
  type LiveAdminGrant,
} from './admin-grant-rules';

/**
 * Maps an issuer to its realm (ADR-019 Decision 1): the realm whose issuer a
 * token's `iss` names.
 */
export interface RealmIssuerDirectory {
  /** The realm `issuer` names, or `undefined` for an issuer of no realm here. */
  realmForIssuer(issuer: string): Promise<IssuerRealm | undefined>;
}

/**
 * Verifies a token with the keys of the realm its issuer names (ADR-019
 * Decisions 1 and 9, #491).
 */
export interface IssuerKeyResolver {
  /**
   * Verify `token` as the server checks its own tokens: its signature with
   * the keys of `realm`, its expiry, that its `iss` is that realm's, and,
   * with hybrid signing on, its ML-DSA-65 half (#1187).
   *
   * @throws JWTInvalidError when no key of the realm verifies the token, its
   *   `iss` is not the realm's, or its ML-DSA-65 half does not verify
   */
  verifyOwnAccessToken(realm: IssuerRealm, token: string): Promise<JWTPayload>;
}

/**
 * The default {@link RealmIssuerDirectory}: an issuer names the realm whose
 * stored issuer it is, exactly as the realm's tokens carry it (#491; issuers
 * are stored without a trailing slash). Any other issuer names no realm.
 */
export function deploymentRealmIssuerDirectory(
  fastify: FastifyInstance
): RealmIssuerDirectory {
  return {
    async realmForIssuer(issuer) {
      const realm = await fastify.repositories.realms.findByIssuer(issuer);
      return realm !== undefined && realm.issuer === issuer ? realm : undefined;
    },
  };
}

/**
 * The default {@link IssuerKeyResolver}: the realm's own keys, as the signer
 * lists them, verify its tokens, with its issuer pinned (#491), and with
 * hybrid signing on, the token's ML-DSA-65 half as well (#1187): an admin
 * token forged under Ed25519 is refused. A realm without an issuer has no
 * tokens, and none verifies.
 */
export function deploymentIssuerKeyResolver(
  fastify: FastifyInstance
): IssuerKeyResolver {
  return {
    async verifyOwnAccessToken(realm, token) {
      if (realm.issuer === null) {
        throw new JWTInvalidError(
          'The realm the access token names has no issuer'
        );
      }
      return fastify.jwtUtils.verifyOwnAccessToken(tokenRealm(realm), token);
    },
  };
}

/** The seams {@link resolveAdminAuthority} and {@link adminIssuerResolver} read. */
export interface AdminAuthorityOptions {
  /** Default: {@link deploymentRealmIssuerDirectory}. */
  readonly directory?: RealmIssuerDirectory;
  /** Default: {@link deploymentIssuerKeyResolver}. */
  readonly keys?: IssuerKeyResolver;
  /** Default: the auth server's permission catalog. */
  readonly registry?: PermissionRegistry;
}

/**
 * The issuer rule of the admin family's token guard (`requireFamilyToken`,
 * #509): the token's `iss` must name an enabled realm in the directory, and
 * the token must verify with that realm's keys. The guard has verified the
 * signature with the request realm's keys before; this is the check that binds
 * a token's issuer to its own realm's keys (#491), so an issuer rule that
 * accepts another realm's issuer never accepts a token that realm's keys did
 * not sign.
 */
export function adminIssuerResolver(
  options: AdminAuthorityOptions = {}
): IssuerResolver {
  return async (issuer, request) => {
    const fastify = request.server;
    const directory =
      options.directory ?? deploymentRealmIssuerDirectory(fastify);
    const realm = await directory.realmForIssuer(issuer);
    if (realm === undefined || !realm.enabled) return false;
    const credential = fastify.jwtUtils.extractCredentialFromHeader(
      request.headers.authorization
    );
    if (credential === null) return false;
    const keys = options.keys ?? deploymentIssuerKeyResolver(fastify);
    try {
      const claims = await keys.verifyOwnAccessToken(realm, credential.token);
      return claims.iss === issuer;
    } catch {
      return false;
    }
  };
}

/** The input of {@link resolveAdminAuthority}: a verified admin token and the realm it acts on. */
export interface AdminAuthorityRequest {
  /** The token's `iss`. */
  readonly iss: string;
  /** The token's `sub`: the account. */
  readonly sub: string;
  /**
   * The token's `iat`, in seconds. A token issued before the account was last
   * disabled names no active account (#748); a token with none is refused only
   * once the account has a `not_valid_before`.
   */
  readonly iat?: number;
  /** The token's `scope` claim, space-delimited, or its scopes as a list. */
  readonly scopes: string | Iterable<string> | undefined;
  /** The realm the request acts on, as the request names it. */
  readonly targetRealmId: string;
  /**
   * The token's `client_id`: the client it was issued to. A service account
   * acts only through its own client (#522), so a token for its account with
   * another `client_id`, or a request with none (the approval page, where a
   * person signs in), names no active account.
   */
  readonly clientId?: string;
}

/**
 * Why {@link resolveAdminAuthority} refused:
 *
 * - `issuer_unknown`: the token's `iss` names no enabled realm here;
 * - `account_inactive`: the subject is not an enabled account of that realm,
 *   or the token was issued before the account was last disabled (#748); or
 *   it is a service account (#522) that is disabled, whose client is unusable
 *   or no longer authenticates with `private_key_jwt`, whose realm is no
 *   longer the operator realm, whose token another client holds, or whose
 *   binding is gone (an account marked a service account's is never taken
 *   for a person's);
 * - `realm_not_found`: the requested realm is outside the caller's grants, or
 *   does not exist. The two are one answer, so it never confirms a realm
 *   exists to someone who may not manage it.
 */
export type AdminAuthorityRefusal =
  | 'issuer_unknown'
  | 'account_inactive'
  | 'realm_not_found';

/** What {@link resolveAdminAuthority} found. */
export type AdminAuthority =
  | {
      readonly allowed: true;
      /** The realm whose issuer issued the token: the operator realm or the admin's own. */
      readonly issuerRealm: IssuerRealm;
      /** Whether the caller is an operator-realm admin. */
      readonly operator: boolean;
      /** The realm the request acts on. It may be disabled: an admin manages a disabled realm. */
      readonly targetRealm: RealmRow;
      /** The account. */
      readonly userId: string;
      /**
       * Who the account is (#522): `human`, a person's admin account, or
       * `service_account`, automation that may file a security operation but
       * never approves one and never counts as one of two admins.
       */
      readonly kind: 'human' | 'service_account';
      /** The service account, for a `service_account` caller; `null` for a person. */
      readonly serviceAccount: ServiceAccountCaller | null;
      /**
       * The permission ids the request may use: those the matching grants'
       * roles hold, intersected with the token's scopes. May be empty; the
       * operation's own permission check answers 403 then.
       */
      readonly permissions: ReadonlySet<string>;
      /**
       * The permission ids the matching grants' roles hold, before the
       * token's scopes narrow them: what a token with every admin scope would
       * use. A permission here and not in {@link permissions} is one the
       * token's scopes withhold, so a wider token would reach it (#511).
       */
      readonly rolePermissions: ReadonlySet<string>;
      /** The grants that matched, in the order they were created. */
      readonly grantIds: readonly string[];
      /**
       * The operations the caller runs on the target realm with no approval
       * (ADR-019 Decision 7, amended 2026-11-16; #1090): those the built-in
       * roles of its grants on exactly that realm let a service account run
       * ({@link unattendedOperationsOf}). Empty for a person, for a service
       * account whose client registered itself, and for a grant on every
       * realm. Absent reads as empty. The approval gate decides with it
       * (`admin/approvals/unattended.ts`), and the two-admin rule still
       * applies.
       */
      readonly unattendedOperations?: ReadonlySet<string>;
    }
  | { readonly allowed: false; readonly refusal: AdminAuthorityRefusal };

const uuidSchema = z.uuid();

/**
 * The operations a service account's live grants let it run on the realm
 * `targetRealmId` with no approval (#1090): the `unattendedOperations` of
 * each built-in role granted on exactly that realm, out of the grants that
 * cover it. A grant on every realm lets it run none: the grant that does is
 * one service account's on one realm, as the operator gave it. Only
 * operations of {@link UNATTENDED_OPERATION_IDS} count, whatever a role lists.
 */
export function unattendedOperationsOf(
  matching: readonly LiveAdminGrant[],
  targetRealmId: string
): ReadonlySet<string> {
  const unattended = new Set<string>();
  for (const live of matching) {
    const name = live.grant.builtInRole;
    if (name === null || live.grant.targetRealmId !== targetRealmId) continue;
    if (!(BUILT_IN_ROLE_NAMES as readonly string[]).includes(name)) continue;
    for (const operationId of BUILT_IN_ROLES[name as BuiltInRoleName]
      .unattendedOperations) {
      if (
        (UNATTENDED_OPERATION_IDS as readonly string[]).includes(operationId)
      ) {
        unattended.add(operationId);
      }
    }
  }
  return unattended;
}

/**
 * Decide what an admin token may do to a realm (ADR-019 Decision 7, #510).
 * The token was verified by the admin family's guard; this reads the
 * database, every time:
 *
 * 1. Find the realm whose issuer is the token's `iss`. No enabled realm:
 *    `issuer_unknown`.
 * 2. The subject must be an enabled account of that realm:
 *    `account_inactive` otherwise. A service account's must also be enabled,
 *    reached through its own client, which still authenticates with
 *    `private_key_jwt`, and live in the operator realm (#522). The token's
 *    client must not have been suspended since it issued the token, whether
 *    the suspension lasts or was lifted (#1111): `account_inactive` too.
 * 3. An operator-realm token needs a live grant whose target is the requested
 *    realm or every realm.
 * 4. Any other token is realm-local: the requested realm must be the issuer's
 *    own, with a live grant on it. The operator realm is never its target.
 * 5. The permissions of the matching grants, intersected with the token's
 *    scopes, are the effective permissions. A realm-local caller's leave out
 *    those only an operator-realm admin uses (`operatorRealmOnly`, #694):
 *    the realm lifecycle and its hosts.
 * 6. A service account's grant of a built-in role that lets it run an
 *    operation unattended, on exactly the requested realm, names that
 *    operation in `unattendedOperations` (#1090).
 *
 * A realm outside the grants, and a realm that does not exist, are both
 * `realm_not_found` (404, never 403): the answer does not confirm the realm
 * exists. Grants are matched before the realm is read, so a caller with no
 * grant learns nothing from the realm table.
 */
export async function resolveAdminAuthority(
  fastify: FastifyInstance,
  request: AdminAuthorityRequest,
  options: AdminAuthorityOptions = {}
): Promise<AdminAuthority> {
  const directory =
    options.directory ?? deploymentRealmIssuerDirectory(fastify);
  const issuerRealm = await directory.realmForIssuer(request.iss);
  if (issuerRealm === undefined || !issuerRealm.enabled) {
    return { allowed: false, refusal: 'issuer_unknown' };
  }

  if (!uuidSchema.safeParse(request.sub).success) {
    return { allowed: false, refusal: 'account_inactive' };
  }
  // Read in the issuer's realm (#489): an account of another realm is not
  // found, as an unknown one is not.
  const user = await fastify.repositories.users.findById(
    issuerRealm.id,
    request.sub
  );
  if (
    !user ||
    accountCredentialRefusal(user, accessTokenIssuedAt(request)) !== null ||
    user.realmId !== issuerRealm.id
  ) {
    return { allowed: false, refusal: 'account_inactive' };
  }

  // The token's client, in the issuer's realm, must not have been suspended
  // since it issued the token, also if the suspension was lifted (#1111).
  if (
    (await tokenClientRefusal(
      fastify.repositories.oauthClients,
      issuerRealm.id,
      {
        clientId: request.clientId,
        iat: request.iat,
      }
    )) !== null
  ) {
    return { allowed: false, refusal: 'account_inactive' };
  }

  // A person, or a service account that may act now through this token's
  // client (#522).
  const account = await adminCallerAccount(
    fastify,
    issuerRealm,
    user,
    request.clientId
  );
  if (account.kind === 'refused') {
    return { allowed: false, refusal: 'account_inactive' };
  }

  if (!uuidSchema.safeParse(request.targetRealmId).success) {
    return { allowed: false, refusal: 'realm_not_found' };
  }
  // Ids are compared as strings below; Postgres prints a uuid in lower case.
  const target = request.targetRealmId.toLowerCase();
  const operator = issuerRealm.isOperator;
  // Rule 4: a realm-local admin acts on its own realm, never on another.
  if (!operator && target !== issuerRealm.id) {
    return { allowed: false, refusal: 'realm_not_found' };
  }

  const live = await fastify.repositories.adminGrants.listLive(
    issuerRealm.id,
    user.id
  );
  const matching = live.filter((grant) =>
    grantCoversRealm(grant, issuerRealm, target)
  );
  if (matching.length === 0) {
    return { allowed: false, refusal: 'realm_not_found' };
  }

  const targetRealm = await fastify.repositories.realms.findById(target);
  // Rule 4 again for a realm-local caller: the operator realm is never its
  // target. Its own realm is not the operator realm, so only a moved flag
  // reaches this.
  if (targetRealm === undefined || (!operator && targetRealm.isOperator)) {
    return { allowed: false, refusal: 'realm_not_found' };
  }

  const granted = matching.flatMap((grant) => grantedPermissionIds(grant));
  const registry = options.registry ?? PERMISSION_REGISTRY;
  return {
    allowed: true,
    issuerRealm,
    operator,
    targetRealm,
    userId: user.id,
    kind: account.kind,
    serviceAccount: account.serviceAccount,
    permissions: withinCallerRealm(
      effectivePermissions(granted, request.scopes ?? [], registry),
      operator,
      registry
    ),
    rolePermissions: withinCallerRealm(
      effectivePermissions(granted, ADMIN_SCOPE_LIST, registry),
      operator,
      registry
    ),
    grantIds: matching.map((grant) => grant.grant.id),
    // A service account alone, and only through a client the operator made
    // (#1090).
    unattendedOperations:
      account.kind === 'service_account' && !account.clientSelfRegistered
        ? unattendedOperationsOf(matching, target)
        : new Set<string>(),
  };
}

/**
 * What a caller the authority stage already admitted may do on another realm
 * than the one its request acts on (#555): a promotion into a live realm
 * reads that realm's sandbox, which the caller must be allowed to export.
 * Rules 3 to 5 of {@link resolveAdminAuthority}, read for `realm`: the
 * caller's live grants that cover it, their roles' permissions intersected
 * with the token's `scopes`. The account itself was checked by the request's
 * own authority stage, so only the grants are read, in `tx`. A realm-local
 * caller holds nothing on another realm (rule 4), and nothing on the operator
 * realm, and never a permission only an operator-realm admin uses (#694).
 */
export async function callerPermissionsOnRealm(
  fastify: Pick<FastifyInstance, 'repositories'>,
  caller: {
    readonly issuerRealm: Pick<IssuerRealm, 'id' | 'isOperator'>;
    readonly userId: string;
    readonly operator: boolean;
  },
  realm: Pick<RealmRow, 'id' | 'isOperator'>,
  scopes: string | Iterable<string> | undefined,
  options: {
    readonly tx?: Parameters<
      FastifyInstance['repositories']['adminGrants']['listLive']
    >[2];
    readonly registry?: PermissionRegistry;
  } = {}
): Promise<ReadonlySet<string>> {
  const target = realm.id.toLowerCase();
  if (
    !caller.operator &&
    (target !== caller.issuerRealm.id || realm.isOperator)
  ) {
    return new Set<string>();
  }
  const live = await fastify.repositories.adminGrants.listLive(
    caller.issuerRealm.id,
    caller.userId,
    options.tx
  );
  const matching = live.filter((grant) =>
    grantCoversRealm(grant, caller.issuerRealm, target)
  );
  const registry = options.registry ?? PERMISSION_REGISTRY;
  return withinCallerRealm(
    effectivePermissions(
      matching.flatMap((grant) => grantedPermissionIds(grant)),
      scopes ?? [],
      registry
    ),
    caller.operator,
    registry
  );
}

/**
 * The error a refusal answers with:
 *
 * - `issuer_unknown` and `account_inactive`: 401, the RFC 6750
 *   `invalid_token` challenge, as the family guard answers a token it refuses;
 * - `realm_not_found`: 404 `not_found`, naming the realm id the request gave,
 *   which is the same whether the realm exists or not.
 */
export function adminAuthorityError(
  refusal: AdminAuthorityRefusal,
  targetRealmId: string
): Error {
  switch (refusal) {
    case 'issuer_unknown':
      return new JWTInvalidError('Access token issuer is not accepted here');
    case 'account_inactive':
      return inactiveSubjectError();
    case 'realm_not_found':
      return new NotFoundError('Realm', targetRealmId);
  }
}
