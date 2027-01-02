import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';

import type { DbClient } from '../db';
import { createAdminGrantsRepository } from './admin-grants.repository';
import { createAdminRolesRepository } from './admin-roles.repository';
import { createAgentActionsRepository } from './agent-actions.repository';
import { createAgentAvatarsRepository } from './agent-avatars.repository';
import { createAgentBindingsRepository } from './agent-bindings.repository';
import { createAgentsRepository } from './agents.repository';
import { createApiKeysRepository } from './api-keys.repository';
import { createAuthorizationCodesRepository } from './authorization-codes.repository';
import { createEmailVerificationTokensRepository } from './email-verification-tokens.repository';
import { createGroupsRepository } from './groups.repository';
import { createOAuthClientLogosRepository } from './oauth-client-logos.repository';
import { createOAuthClientsRepository } from './oauth-clients.repository';
import { createOAuthConsentsRepository } from './oauth-consents.repository';
import { createOid4vpRequestStatesRepository } from './oid4vp-request-states.repository';
import { createRealmAuthMethodPluginsRepository } from './realm-auth-method-plugins.repository';
import { createRealmSessionRevocationsRepository } from './realm-session-revocations.repository';
import { createRealmUpstreamProvidersRepository } from './realm-upstream-providers.repository';
import { createRefreshTokensRepository } from './refresh-tokens.repository';
import { createRolesRepository } from './roles.repository';
import { createSessionsRepository } from './sessions.repository';
import { createUpstreamProviderIconsRepository } from './upstream-provider-icons.repository';
import { createUpstreamProviderMappersRepository } from './upstream-provider-mappers.repository';
import { createUserCredentialsRepository } from './user-credentials.repository';
import { createUserRecoveryCodesRepository } from './user-recovery-codes.repository';
import { createUserRequiredActionsRepository } from './user-required-actions.repository';
import { createUsersRepository } from './users.repository';

/**
 * Every repository method that takes an id from outside the database — a
 * request, a token, a code or a cookie — takes the realm the request was
 * resolved to, as a REQUIRED argument, and puts it into the query (ADR-019
 * Decision 1, #489). A row of another realm is then no row: the same answer,
 * from the same single statement, as an unknown id.
 *
 * Two halves: `requiredRealmArgument` does not run, it fails `typecheck` if a
 * method stops requiring the realm; the table below runs every method against
 * a recording client and finds the realm in the statement's `WHERE`.
 */

interface CapturedQuery {
  readonly text: string;
  readonly values: readonly unknown[];
}

/** A `pg` client that records queries instead of running them; every query returns no row. */
function createRecordingDb(): { db: DbClient; queries: CapturedQuery[] } {
  const queries: CapturedQuery[] = [];
  const client = {
    query: (
      config: { text?: string; values?: unknown[] } | string,
      values?: unknown[]
    ) => {
      const text = typeof config === 'string' ? config : (config.text ?? '');
      const params =
        typeof config === 'string'
          ? (values ?? [])
          : (config.values ?? values ?? []);
      queries.push({ text, values: params });
      return Promise.resolve({
        rows: [],
        rowCount: 0,
        fields: [],
        command: '',
        oid: 0,
      });
    },
  };
  return {
    db: drizzle(client as unknown as Pool) as unknown as DbClient,
    queries,
  };
}

const REALM_ID = '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b';
const ID = '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f0001';
const OTHER_ID = '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f0002';
const RESPONSE_CODE = {
  codeHash: 'c'.repeat(64),
  codeExpiresAt: 1_800_000_180_000,
} as const;

/**
 * Compile-time half: each call below omits the realm and must not compile.
 * An unused `@ts-expect-error` is itself an error, so making a realm argument
 * optional (or dropping it) fails `nx run infra-db:typecheck`. Never called.
 */
export function requiredRealmArgument(db: DbClient): void {
  const users = createUsersRepository(db);
  const clients = createOAuthClientsRepository(db);
  const consents = createOAuthConsentsRepository(db);
  const apiKeys = createApiKeysRepository(db);
  const credentials = createUserCredentialsRepository(db);
  const refreshTokens = createRefreshTokensRepository(db);
  const codes = createAuthorizationCodesRepository(db);
  const verificationTokens = createEmailVerificationTokensRepository(db);
  const sessions = createSessionsRepository(db);
  const walletRequests = createOid4vpRequestStatesRepository(db);
  const adminGrants = createAdminGrantsRepository(db);
  const adminRoles = createAdminRolesRepository(db);
  const realmPlugins = createRealmAuthMethodPluginsRepository(db);
  const requiredActions = createUserRequiredActionsRepository(db);
  const upstreamProviders = createRealmUpstreamProvidersRepository(db);
  const providerMappers = createUpstreamProviderMappersRepository(db);
  const recoveryCodes = createUserRecoveryCodesRepository(db);
  const agents = createAgentsRepository(db);
  const avatars = createAgentAvatarsRepository(db);
  const bindings = createAgentBindingsRepository(db);
  const actions = createAgentActionsRepository(db);

  // @ts-expect-error what was done in a tree is read in a realm (#1678)
  void actions.pageByTree(ID, { limit: 1 });
  // @ts-expect-error the list of what was done is of one realm (#1678)
  void actions.pageByRealm({ limit: 1 });
  // @ts-expect-error the token of a report is looked up in a realm (#1678)
  void actions.insert({
    transmitterClientId: 'notes-api',
    setJti: '1',
    source: 'resource',
    subjectJti: ID,
    action: 'tool.call',
    resource: 'https://api.example.com/notes',
    decision: 'allow',
    occurredAt: 1,
  });

  // @ts-expect-error an agent is looked up in a realm (#1654)
  void agents.findById(ID);
  // @ts-expect-error a handle is looked up in a realm (#1654)
  void agents.findByHandle('release-bot');
  // @ts-expect-error another realm is another than one (#1696)
  void agents.isOfAnotherRealm(ID);
  // @ts-expect-error an owner's agents are those of a realm (#1654)
  void agents.listByOwner(ID);
  // @ts-expect-error an agent is changed in a realm (#1654)
  void agents.update(ID, { active: false }, 1);
  // @ts-expect-error an agent's avatar is looked up in a realm (#1654)
  void avatars.findImage(ID);
  // @ts-expect-error the avatars of several agents are looked up in a realm (#1730)
  void avatars.findForAgents([ID]);
  // @ts-expect-error an agent's avatar is deleted in a realm (#1654)
  void avatars.delete(ID);
  // @ts-expect-error an agent's bindings are those of a realm (#1654)
  void bindings.listByAgent(ID);
  // @ts-expect-error an agent's public names are looked up in a realm (#1730)
  void bindings.listPublicNames(ID);
  // @ts-expect-error a binding is removed in a realm (#1654)
  void bindings.delete(ID, OTHER_ID);

  // @ts-expect-error a provider's mappers are those of a realm (#713)
  void providerMappers.listByProvider({ providerType: 'oidc_google' });
  // @ts-expect-error a provider's mapper is looked up in a realm (#713)
  void providerMappers.findById({ providerType: 'oidc_google' }, ID);
  // @ts-expect-error a provider's mapper is removed in a realm (#713)
  void providerMappers.delete({ providerType: 'oidc_google' }, ID, 1);

  // @ts-expect-error an account's recovery codes are those of a realm (#649)
  void recoveryCodes.status(ID);
  // @ts-expect-error an account's recovery codes are those of a realm (#649)
  void recoveryCodes.findUnused(ID);
  // @ts-expect-error a recovery code is taken in a realm (#649)
  void recoveryCodes.markUsed({ userId: ID, id: OTHER_ID, usedAt: 1 });
  // @ts-expect-error a recovery-code set is written for a user of a realm (#649)
  void recoveryCodes.replaceSet({
    userId: ID,
    codeHashes: ['h'],
    createdAt: 1,
  });
  // @ts-expect-error a recovery-code set is confirmed in a realm (#649)
  void recoveryCodes.confirmSet({
    userId: ID,
    setId: OTHER_ID,
    confirmedAt: 1,
  });
  // @ts-expect-error a recovery-code set is deleted in a realm (#1064)
  void recoveryCodes.deleteSet(ID);

  // @ts-expect-error a provider is looked up in a realm (#639)
  void upstreamProviders.find('oidc_google');
  // @ts-expect-error a provider is changed in a realm (#639)
  void upstreamProviders.update('oidc_google', { enabled: false });
  // @ts-expect-error a provider is deleted in a realm (#639)
  void upstreamProviders.delete('oidc_google');

  // @ts-expect-error a user's required actions are those of a realm (#635)
  void requiredActions.listForUser(ID);
  // @ts-expect-error a required action is removed in a realm (#635)
  void requiredActions.remove(ID, 'update_password');
  // @ts-expect-error a required action is added for a user of a realm (#635)
  void requiredActions.add({
    userId: ID,
    action: 'update_password',
    source: 'admin',
  });

  // @ts-expect-error a plugin's state is a realm's (#600)
  void realmPlugins.find('corp');
  // @ts-expect-error a plugin's state is written for a realm (#600)
  void realmPlugins.save('corp', { enabled: true, config: {}, secrets: {} }, 1);

  // @ts-expect-error an admin grant is looked up in a realm (#489, #510)
  void adminGrants.findById(ID);
  // @ts-expect-error an account's admin grants are those a realm sees (#489, #510)
  void adminGrants.listByUser(ID);
  // @ts-expect-error an account's admin grants are those a realm sees (#489, #510)
  void adminGrants.listLive(ID);
  // @ts-expect-error the grants on a target are those a realm sees (#489, #589)
  void adminGrants.listLiveOnTarget(ID);
  // @ts-expect-error an admin grant is revoked in a realm (#489, #510)
  void adminGrants.revoke(ID);
  // @ts-expect-error an admin role is looked up in a realm (#510)
  void adminRoles.findById(ID);

  const roles = createRolesRepository(db);
  const groups = createGroupsRepository(db);
  // @ts-expect-error a role is looked up in a realm (#1324)
  void roles.findById(ID);
  // @ts-expect-error a role is assigned in a realm (#1324)
  void roles.assignToUser(ID, OTHER_ID);
  // @ts-expect-error what an account holds is read in its realm (#1324)
  void roles.effectiveAccessOf(ID);
  // @ts-expect-error a group is looked up in a realm (#1324)
  void groups.findById(ID);
  // @ts-expect-error an account joins a group in a realm (#1324)
  void groups.addMember(ID, OTHER_ID);
  // @ts-expect-error an account's groups are those of its realm (#698)
  void groups.listOfAccount(ID, 200);

  // @ts-expect-error a user id is looked up in a realm (#489)
  void users.findById(ID);
  // @ts-expect-error a user id is looked up in a realm (#489)
  void users.findByIdOrThrow(ID);
  // @ts-expect-error a user id is looked up in a realm (#489)
  void users.update(ID, {});
  // @ts-expect-error a user id is looked up in a realm (#489)
  void users.updateLastLogin(ID);
  // @ts-expect-error a user id is looked up in a realm (#489)
  void users.delete(ID);

  // @ts-expect-error a client id is looked up in a realm (#489)
  void clients.findById(ID);
  // @ts-expect-error a client id is looked up in a realm (#489)
  void clients.findByIdOrThrow(ID);
  // @ts-expect-error a client id is looked up in a realm (#489)
  void clients.update(ID, {});
  // @ts-expect-error a client id is looked up in a realm (#489)
  void clients.delete(ID);
  // @ts-expect-error a client_id is looked up in a realm
  void clients.findByClientId('client-a');
  // @ts-expect-error a developer's clients are those of a realm (#489)
  void clients.listByDeveloper(ID);
  // @ts-expect-error a developer's clients are those of a realm (#489)
  void clients.countByDeveloper(ID);
  // @ts-expect-error a developer's clients are those of a realm (#524)
  void clients.pageByDeveloper(ID, { limit: 1 });
  // @ts-expect-error a client id is looked up in a realm (#524)
  void clients.findByIdForUpdate(ID, db);
  // @ts-expect-error a client id is looked up in a realm (#632)
  void clients.findByIdForAdminUpdate(ID, db);
  // @ts-expect-error the admin list is of one realm's clients (#632)
  void clients.pageByRealm({ limit: 1 });
  // @ts-expect-error a client id is looked up in a realm (#632)
  void clients.updateByAdmin(ID, { name: 'x' });
  // @ts-expect-error a client id is looked up in a realm (#531)
  void clients.updateByImport(ID, { name: 'x' });

  // @ts-expect-error a consent is looked up in a realm (#489)
  void consents.findActive(ID, OTHER_ID);
  // @ts-expect-error a consent is looked up in a realm (#489)
  void consents.findActiveForShare(ID, OTHER_ID, db);
  // @ts-expect-error a user's consents are those of a realm (#489)
  void consents.listActiveForUser(ID);
  // @ts-expect-error a user's consents are those of a realm (#489)
  void consents.listActiveForUserWithClient(ID);
  // @ts-expect-error a user's consents are those of a realm (#524)
  void consents.pageActiveForUserWithClient(ID, { limit: 1 });
  // @ts-expect-error a user's consents are those of a realm
  void consents.pageActiveSummariesForUser(ID, { limit: 1 });
  // @ts-expect-error a consent id is looked up in a realm
  void consents.findActiveSummaryForUser(ID, OTHER_ID);
  // @ts-expect-error a user's consents are those of a realm (#692)
  void consents.countActiveForUser(ID);
  // @ts-expect-error a consent id is looked up in a realm (#489)
  void consents.revoke(ID);

  // @ts-expect-error an API key is looked up in a realm (#489)
  void apiKeys.findByPrefix('qauth_0123456789abcdef');
  // @ts-expect-error an API key is looked up in a realm (#489)
  void apiKeys.findById(ID);
  // @ts-expect-error a client's API keys are those of a realm (#489)
  void apiKeys.listByClient(ID);
  // @ts-expect-error a client's API keys are those of a realm (#524)
  void apiKeys.pageByClient(ID, { limit: 1 });
  // @ts-expect-error a developer's API keys are those of a realm (#692)
  void apiKeys.countActiveByDeveloper(ID);
  // @ts-expect-error an API key is looked up in a realm (#489)
  void apiKeys.revoke(ID);

  // @ts-expect-error a credential id is looked up in a realm (#489)
  void credentials.findById(ID);
  // @ts-expect-error a credential is looked up in a realm
  void credentials.findByRealmProviderSub('password', 'alice@example.com');

  // @ts-expect-error a refresh token is looked up in a realm, through its client (#489)
  void refreshTokens.findByTokenHash('a'.repeat(64));
  // @ts-expect-error a refresh token is looked up in a realm, through its client (#489)
  void refreshTokens.findByTokenHashIncludingRevoked('a'.repeat(64));
  // @ts-expect-error a family's session is looked up in a realm (#958)
  void refreshTokens.findFamilySession(ID);

  // @ts-expect-error an authorization code is looked up in a realm, through its client (#489)
  void codes.findByCode('code');

  // @ts-expect-error a verification token is looked up in a realm, through its credential (#489)
  void verificationTokens.findByTokenHash('a'.repeat(64));

  // @ts-expect-error a browser session is looked up in a realm
  void sessions.findById(ID);
  // @ts-expect-error the sessions that name a credential are those of a realm (#1064)
  void sessions.listNamingCredential(ID, OTHER_ID);

  // @ts-expect-error a wallet's state is redeemed in a realm (#489)
  void walletRequests.redeem('a'.repeat(64), RESPONSE_CODE);
  // @ts-expect-error a wallet's encryption kid is redeemed in a realm (#489)
  void walletRequests.redeemByEncryptionKid('kid', RESPONSE_CODE);
  // @ts-expect-error a Response Code is spent in a realm (#489)
  void walletRequests.redeemResponseCode('c'.repeat(64));
}

/** One method call, made with {@link REALM_ID}; it may reject (no row). */
type RealmScopedCall = readonly [
  name: string,
  call: (db: DbClient) => Promise<unknown>,
];

const GROUP = {
  name: 'staff',
  description: null,
  attributes: {},
  isDefault: false,
} as const;

const CALLS: readonly RealmScopedCall[] = [
  // The agents of a realm, their avatars and their bindings (#1654).
  [
    'agents.findById',
    (db) => createAgentsRepository(db).findById(REALM_ID, ID),
  ],
  [
    'agents.findByHandle',
    (db) => createAgentsRepository(db).findByHandle(REALM_ID, 'release-bot'),
  ],
  [
    'agents.listByOwner',
    (db) => createAgentsRepository(db).listByOwner(REALM_ID, ID),
  ],
  [
    'agents.update',
    (db) =>
      createAgentsRepository(db).update(REALM_ID, ID, { active: false }, 1),
  ],
  [
    'agentAvatars.find',
    (db) => createAgentAvatarsRepository(db).find(REALM_ID, ID),
  ],
  [
    'agentAvatars.findForAgents',
    (db) => createAgentAvatarsRepository(db).findForAgents(REALM_ID, [ID]),
  ],
  [
    'agentAvatars.findImage',
    (db) => createAgentAvatarsRepository(db).findImage(REALM_ID, ID),
  ],
  [
    'agentAvatars.put',
    (db) =>
      createAgentAvatarsRepository(db).put(
        REALM_ID,
        ID,
        {
          width: 1,
          height: 1,
          image: Buffer.from('png'),
          sha256: 'a'.repeat(64),
        },
        'b'.repeat(64)
      ),
  ],
  [
    'agentAvatars.delete',
    (db) => createAgentAvatarsRepository(db).delete(REALM_ID, ID),
  ],
  [
    'agentBindings.listByAgent',
    (db) => createAgentBindingsRepository(db).listByAgent(REALM_ID, ID),
  ],
  [
    'agentBindings.listPublicNames',
    (db) => createAgentBindingsRepository(db).listPublicNames(REALM_ID, ID),
  ],
  [
    'agentBindings.find',
    (db) => createAgentBindingsRepository(db).find(REALM_ID, ID, 'github'),
  ],
  [
    'agentBindings.delete',
    (db) => createAgentBindingsRepository(db).delete(REALM_ID, ID, OTHER_ID),
  ],
  // What agents did, as others report it (#1678).
  [
    'agentActions.insert',
    (db) =>
      createAgentActionsRepository(db).insert(
        {
          realmId: REALM_ID,
          transmitterClientId: 'notes-api',
          setJti: '1',
          source: 'resource',
          subjectJti: ID,
          action: 'tool.call',
          resource: 'https://api.example.com/notes',
          decision: 'allow',
          occurredAt: 1,
        },
        db
      ),
  ],
  [
    'agentActions.pageByTree',
    (db) =>
      createAgentActionsRepository(db).pageByTree(REALM_ID, ID, { limit: 1 }),
  ],
  [
    'agentActions.pageByRealm',
    (db) =>
      createAgentActionsRepository(db).pageByRealm(REALM_ID, { limit: 1 }),
  ],
  // A realm's roles and groups, and what an account holds (#1324).
  [
    'roles.listByRealm',
    (db) => createRolesRepository(db).listByRealm(REALM_ID),
  ],
  [
    'roles.pageByRealm',
    (db) => createRolesRepository(db).pageByRealm(REALM_ID, { limit: 1 }),
  ],
  ['roles.findById', (db) => createRolesRepository(db).findById(REALM_ID, ID)],
  [
    'roles.findByIdForUpdate',
    (db) => createRolesRepository(db).findByIdForUpdate(REALM_ID, ID, db),
  ],
  [
    'roles.update',
    (db) =>
      createRolesRepository(db).update(
        REALM_ID,
        ID,
        { name: 'x', description: null },
        1
      ),
  ],
  ['roles.delete', (db) => createRolesRepository(db).delete(REALM_ID, ID, 1)],
  [
    'roles.countAssignments',
    (db) => createRolesRepository(db).countAssignments(REALM_ID, ID),
  ],
  [
    'roles.userHolds',
    (db) => createRolesRepository(db).userHolds(REALM_ID, ID, OTHER_ID),
  ],
  [
    'roles.assignToUser',
    (db) => createRolesRepository(db).assignToUser(REALM_ID, ID, OTHER_ID),
  ],
  [
    'roles.removeFromUser',
    (db) => createRolesRepository(db).removeFromUser(REALM_ID, ID, OTHER_ID),
  ],
  [
    'roles.effectiveAccessOf',
    (db) => createRolesRepository(db).effectiveAccessOf(REALM_ID, ID),
  ],
  // The roles of a client's service account, and a client's logo (#1511).
  [
    'roles.listOfClient',
    (db) => createRolesRepository(db).listOfClient(REALM_ID, ID),
  ],
  [
    'roles.listClientAssignments',
    (db) => createRolesRepository(db).listClientAssignments(REALM_ID),
  ],
  [
    'roles.clientHolds',
    (db) => createRolesRepository(db).clientHolds(REALM_ID, ID, OTHER_ID),
  ],
  [
    'roles.removeFromClient',
    (db) => createRolesRepository(db).removeFromClient(REALM_ID, ID, OTHER_ID),
  ],
  [
    'oauthClientLogos.find',
    (db) => createOAuthClientLogosRepository(db).find(REALM_ID, ID),
  ],
  [
    'oauthClientLogos.findImage',
    (db) =>
      createOAuthClientLogosRepository(db).findImage(
        REALM_ID,
        ID,
        'a'.repeat(64)
      ),
  ],
  [
    'oauthClientLogos.put',
    (db) =>
      createOAuthClientLogosRepository(db).put(
        REALM_ID,
        ID,
        {
          width: 1,
          height: 1,
          image: Buffer.from('png'),
          sha256: 'a'.repeat(64),
        },
        { expectedSha256: 'b'.repeat(64) }
      ),
  ],
  [
    'oauthClientLogos.delete',
    (db) => createOAuthClientLogosRepository(db).delete(REALM_ID, ID),
  ],
  [
    'groups.listByRealm',
    (db) => createGroupsRepository(db).listByRealm(REALM_ID),
  ],
  [
    'groups.pageByRealm',
    (db) => createGroupsRepository(db).pageByRealm(REALM_ID, { limit: 1 }),
  ],
  [
    'groups.findById',
    (db) => createGroupsRepository(db).findById(REALM_ID, ID),
  ],
  [
    'groups.findByIdForUpdate',
    (db) => createGroupsRepository(db).findByIdForUpdate(REALM_ID, ID, db),
  ],
  [
    'groups.update',
    (db) => createGroupsRepository(db).update(REALM_ID, ID, GROUP, 1),
  ],
  ['groups.delete', (db) => createGroupsRepository(db).delete(REALM_ID, ID, 1)],
  [
    'groups.countMembers',
    (db) => createGroupsRepository(db).countMembers(REALM_ID, ID),
  ],
  ['groups.rolesOf', (db) => createGroupsRepository(db).rolesOf(REALM_ID, ID)],
  [
    'groups.listRoleLinks',
    (db) => createGroupsRepository(db).listRoleLinks(REALM_ID),
  ],
  [
    'groups.carries',
    (db) => createGroupsRepository(db).carries(REALM_ID, ID, OTHER_ID),
  ],
  [
    'groups.removeRole',
    (db) => createGroupsRepository(db).removeRole(REALM_ID, ID, OTHER_ID),
  ],
  [
    'groups.pageMembers',
    (db) => createGroupsRepository(db).pageMembers(REALM_ID, ID, { limit: 1 }),
  ],
  [
    'groups.listOfAccount',
    (db) => createGroupsRepository(db).listOfAccount(REALM_ID, ID, 200),
  ],
  [
    'groups.isMember',
    (db) => createGroupsRepository(db).isMember(REALM_ID, ID, OTHER_ID),
  ],
  [
    'groups.removeMember',
    (db) => createGroupsRepository(db).removeMember(REALM_ID, ID, OTHER_ID),
  ],
  [
    'adminGrants.findById',
    (db) => createAdminGrantsRepository(db).findById(REALM_ID, ID),
  ],
  [
    'adminGrants.listByUser',
    (db) => createAdminGrantsRepository(db).listByUser(REALM_ID, ID),
  ],
  [
    'adminGrants.listLive',
    (db) => createAdminGrantsRepository(db).listLive(REALM_ID, ID),
  ],
  [
    'adminGrants.listLiveOnTarget',
    (db) => createAdminGrantsRepository(db).listLiveOnTarget(REALM_ID, ID),
  ],
  [
    'adminGrants.listLiveOnTarget (every realm)',
    (db) => createAdminGrantsRepository(db).listLiveOnTarget(REALM_ID, null),
  ],
  [
    'adminRoles.findById',
    (db) => createAdminRolesRepository(db).findById(REALM_ID, ID),
  ],
  [
    'adminRoles.listByRealm',
    (db) => createAdminRolesRepository(db).listByRealm(REALM_ID),
  ],
  [
    'realmAuthMethodPlugins.listByRealm',
    (db) => createRealmAuthMethodPluginsRepository(db).listByRealm(REALM_ID),
  ],
  [
    'realmAuthMethodPlugins.find',
    (db) => createRealmAuthMethodPluginsRepository(db).find(REALM_ID, 'corp'),
  ],
  [
    'realmAuthMethodPlugins.save',
    (db) =>
      createRealmAuthMethodPluginsRepository(db).save(
        REALM_ID,
        'corp',
        { enabled: true, config: {}, secrets: {}, binding: null },
        3
      ),
  ],
  [
    'realmUpstreamProviders.listByRealm',
    (db) => createRealmUpstreamProvidersRepository(db).listByRealm(REALM_ID),
  ],
  [
    'realmAuthMethodPlugins.listAssertionClients',
    (db) =>
      createRealmAuthMethodPluginsRepository(db).listAssertionClients(
        REALM_ID,
        'corp'
      ),
  ],
  [
    'realmAuthMethodPlugins.vouchesForAccounts',
    (db) =>
      createRealmAuthMethodPluginsRepository(db).vouchesForAccounts(
        REALM_ID,
        'corp'
      ),
  ],
  [
    'realmUpstreamProviders.find',
    (db) =>
      createRealmUpstreamProvidersRepository(db).find(REALM_ID, 'oidc_google'),
  ],
  [
    'realmUpstreamProviders.listSummaries',
    (db) => createRealmUpstreamProvidersRepository(db).listSummaries(REALM_ID),
  ],
  [
    'realmUpstreamProviders.findSummary',
    (db) =>
      createRealmUpstreamProvidersRepository(db).findSummary(
        REALM_ID,
        'oidc_google'
      ),
  ],
  [
    'realmUpstreamProviders.findAssertionClient',
    (db) =>
      createRealmUpstreamProvidersRepository(db).findAssertionClient(
        REALM_ID,
        'oidc_google'
      ),
  ],
  [
    'realmUpstreamProviders.update',
    (db) =>
      createRealmUpstreamProvidersRepository(db).update(
        REALM_ID,
        'oidc_google',
        {
          enabled: false,
        }
      ),
  ],
  [
    'realmUpstreamProviders.delete',
    (db) =>
      createRealmUpstreamProvidersRepository(db).delete(
        REALM_ID,
        'oidc_google'
      ),
  ],
  [
    'realmUpstreamProviders.countLinks',
    (db) =>
      createRealmUpstreamProvidersRepository(db).countLinks(
        REALM_ID,
        'oidc_google'
      ),
  ],
  [
    'realmAuthMethodPlugins.updateDisplay',
    (db) =>
      createRealmAuthMethodPluginsRepository(db).updateDisplay(
        REALM_ID,
        'corp',
        { hidden: true },
        1
      ),
  ],
  [
    'realmAuthMethodPlugins.delete',
    (db) =>
      createRealmAuthMethodPluginsRepository(db).delete(REALM_ID, 'corp', 1),
  ],
  [
    'upstreamProviderIcons.find',
    (db) =>
      createUpstreamProviderIconsRepository(db).find(REALM_ID, {
        providerType: 'oidc_google',
      }),
  ],
  [
    'upstreamProviderIcons.findImage',
    (db) =>
      createUpstreamProviderIconsRepository(db).findImage(
        REALM_ID,
        { providerType: 'oidc_google' },
        'a'.repeat(64)
      ),
  ],
  [
    'upstreamProviderIcons.delete',
    (db) =>
      createUpstreamProviderIconsRepository(db).delete(
        REALM_ID,
        { providerType: 'oidc_google' },
        db
      ),
  ],
  [
    'upstreamProviderMappers.listByProvider',
    (db) =>
      createUpstreamProviderMappersRepository(db).listByProvider(REALM_ID, {
        providerType: 'oidc_google',
      }),
  ],
  [
    'upstreamProviderMappers.pageByProvider',
    (db) =>
      createUpstreamProviderMappersRepository(db).pageByProvider(
        REALM_ID,
        { pluginId: 'corp' },
        { limit: 2, after: { at: 1, id: OTHER_ID } }
      ),
  ],
  [
    'upstreamProviderMappers.findById',
    (db) =>
      createUpstreamProviderMappersRepository(db).findById(
        REALM_ID,
        { providerType: 'oidc_google' },
        ID
      ),
  ],
  [
    'upstreamProviderMappers.delete',
    (db) =>
      createUpstreamProviderMappersRepository(db).delete(
        REALM_ID,
        { pluginId: 'corp' },
        ID,
        1
      ),
  ],
  ['users.findById', (db) => createUsersRepository(db).findById(REALM_ID, ID)],
  [
    'users.findByIdOrThrow',
    (db) => createUsersRepository(db).findByIdOrThrow(REALM_ID, ID),
  ],
  [
    'users.update',
    (db) => createUsersRepository(db).update(REALM_ID, ID, { firstName: 'x' }),
  ],
  [
    'users.updateLastLogin',
    (db) => createUsersRepository(db).updateLastLogin(REALM_ID, ID),
  ],
  ['users.delete', (db) => createUsersRepository(db).delete(REALM_ID, ID)],
  [
    'oauthClients.findById',
    (db) => createOAuthClientsRepository(db).findById(REALM_ID, ID),
  ],
  [
    'oauthClients.findByIdOrThrow',
    (db) => createOAuthClientsRepository(db).findByIdOrThrow(REALM_ID, ID),
  ],
  [
    'oauthClients.update',
    (db) =>
      createOAuthClientsRepository(db).update(REALM_ID, ID, { name: 'x' }),
  ],
  [
    'oauthClients.delete',
    (db) => createOAuthClientsRepository(db).delete(REALM_ID, ID),
  ],
  [
    'oauthClients.findByClientId',
    (db) =>
      createOAuthClientsRepository(db).findByClientId(REALM_ID, 'client-a'),
  ],
  [
    'oauthClients.listByDeveloper',
    (db) => createOAuthClientsRepository(db).listByDeveloper(REALM_ID, ID),
  ],
  [
    'oauthClients.pageByDeveloper',
    (db) =>
      createOAuthClientsRepository(db).pageByDeveloper(REALM_ID, ID, {
        limit: 2,
        after: { at: 1, id: OTHER_ID },
      }),
  ],
  [
    'oauthClients.findByIdForUpdate',
    (db) =>
      createOAuthClientsRepository(db).findByIdForUpdate(REALM_ID, ID, db),
  ],
  [
    'oauthClients.findByIdForAdminUpdate',
    (db) =>
      createOAuthClientsRepository(db).findByIdForAdminUpdate(REALM_ID, ID, db),
  ],
  [
    'oauthClients.pageByRealm',
    (db) =>
      createOAuthClientsRepository(db).pageByRealm(
        REALM_ID,
        { limit: 2, after: { at: 1, id: OTHER_ID } },
        { search: 'a_b%' }
      ),
  ],
  [
    'oauthClients.updateByAdmin',
    (db) =>
      createOAuthClientsRepository(db).updateByAdmin(REALM_ID, ID, {
        name: 'x',
      }),
  ],
  [
    'oauthClients.updateByImport',
    (db) =>
      createOAuthClientsRepository(db).updateByImport(REALM_ID, ID, {
        name: 'x',
      }),
  ],
  [
    'oauthClients.countByDeveloper',
    (db) => createOAuthClientsRepository(db).countByDeveloper(REALM_ID, ID),
  ],
  [
    'oauthConsents.findActive',
    (db) =>
      createOAuthConsentsRepository(db).findActive(REALM_ID, ID, OTHER_ID),
  ],
  [
    'oauthConsents.findActiveForShare',
    (db) =>
      createOAuthConsentsRepository(db).findActiveForShare(
        REALM_ID,
        ID,
        OTHER_ID,
        db
      ),
  ],
  [
    'oauthConsents.listActiveForUser',
    (db) => createOAuthConsentsRepository(db).listActiveForUser(REALM_ID, ID),
  ],
  [
    'oauthConsents.listActiveForUserWithClient',
    (db) =>
      createOAuthConsentsRepository(db).listActiveForUserWithClient(
        REALM_ID,
        ID
      ),
  ],
  [
    'oauthConsents.countActiveForUser',
    (db) => createOAuthConsentsRepository(db).countActiveForUser(REALM_ID, ID),
  ],
  [
    'oauthConsents.pageActiveForUserWithClient',
    (db) =>
      createOAuthConsentsRepository(db).pageActiveForUserWithClient(
        REALM_ID,
        ID,
        {
          limit: 2,
          after: { at: 1, id: OTHER_ID },
        }
      ),
  ],
  [
    'oauthConsents.pageActiveSummariesForUser',
    (db) =>
      createOAuthConsentsRepository(db).pageActiveSummariesForUser(
        REALM_ID,
        ID,
        {
          limit: 2,
          after: { at: 1, id: OTHER_ID },
        }
      ),
  ],
  [
    'oauthConsents.findActiveSummaryForUser',
    (db) =>
      createOAuthConsentsRepository(db).findActiveSummaryForUser(
        REALM_ID,
        ID,
        OTHER_ID
      ),
  ],
  [
    'oauthConsents.revoke',
    (db) => createOAuthConsentsRepository(db).revoke(REALM_ID, ID),
  ],
  [
    'oauthConsents.upsertGrant',
    (db) =>
      createOAuthConsentsRepository(db).upsertGrant(
        REALM_ID,
        ID,
        OTHER_ID,
        ['a'],
        [],
        db
      ),
  ],
  [
    'apiKeys.findByPrefix',
    (db) =>
      createApiKeysRepository(db).findByPrefix(
        REALM_ID,
        'qauth_0123456789abcdef'
      ),
  ],
  [
    'apiKeys.findById',
    (db) => createApiKeysRepository(db).findById(REALM_ID, ID),
  ],
  [
    'apiKeys.listByClient',
    (db) => createApiKeysRepository(db).listByClient(REALM_ID, ID, 10),
  ],
  [
    'apiKeys.countActiveByClient',
    (db) => createApiKeysRepository(db).countActiveByClient(REALM_ID, ID),
  ],
  [
    'apiKeys.countActiveByDeveloper',
    (db) => createApiKeysRepository(db).countActiveByDeveloper(REALM_ID, ID),
  ],
  [
    'apiKeys.pageByClient',
    (db) =>
      createApiKeysRepository(db).pageByClient(REALM_ID, ID, {
        limit: 2,
        after: { at: 1, id: OTHER_ID },
      }),
  ],
  ['apiKeys.revoke', (db) => createApiKeysRepository(db).revoke(REALM_ID, ID)],
  [
    'userCredentials.findById',
    (db) => createUserCredentialsRepository(db).findById(REALM_ID, ID),
  ],
  [
    'userCredentials.setDisabledAt',
    (db) =>
      createUserCredentialsRepository(db).setDisabledAt(
        REALM_ID,
        'password',
        'a@example.com',
        1
      ),
  ],
  [
    'userCredentials.clearDisabledAt',
    (db) =>
      createUserCredentialsRepository(db).clearDisabledAt(
        REALM_ID,
        'password',
        'a@example.com'
      ),
  ],
  [
    'userCredentials.acceptTotpStep',
    (db) =>
      createUserCredentialsRepository(db).acceptTotpStep(
        REALM_ID,
        ID,
        60_000_000
      ),
  ],
  [
    'userRequiredActions.add',
    (db) =>
      createUserRequiredActionsRepository(db).add({
        realmId: REALM_ID,
        userId: ID,
        action: 'update_password',
        source: 'admin',
      }),
  ],
  [
    'userRequiredActions.listForUser',
    (db) => createUserRequiredActionsRepository(db).listForUser(REALM_ID, ID),
  ],
  [
    'userRequiredActions.remove',
    (db) =>
      createUserRequiredActionsRepository(db).remove(
        REALM_ID,
        ID,
        'update_password'
      ),
  ],
  [
    'userRequiredActions.findJob',
    (db) =>
      createUserRequiredActionsRepository(db).findJob(REALM_ID, OTHER_ID, ID),
  ],
  [
    'userRequiredActions.findRunningJob',
    (db) =>
      createUserRequiredActionsRepository(db).findRunningJob(
        REALM_ID,
        OTHER_ID,
        'setup_mfa'
      ),
  ],
  [
    'userRequiredActions.takeOverJob',
    (db) =>
      createUserRequiredActionsRepository(db).takeOverJob(REALM_ID, ID, 60_000),
  ],
  [
    'userRequiredActions.failJob',
    (db) => createUserRequiredActionsRepository(db).failJob(REALM_ID, ID),
  ],
  [
    'realmSessionRevocations.find',
    (db) => createRealmSessionRevocationsRepository(db).find(REALM_ID, ID),
  ],
  [
    'userRecoveryCodes.status',
    (db) => createUserRecoveryCodesRepository(db).status(REALM_ID, ID),
  ],
  [
    'userRecoveryCodes.findUnused',
    (db) => createUserRecoveryCodesRepository(db).findUnused(REALM_ID, ID),
  ],
  [
    'userRecoveryCodes.markUsed',
    (db) =>
      createUserRecoveryCodesRepository(db).markUsed({
        realmId: REALM_ID,
        userId: ID,
        id: OTHER_ID,
        usedAt: 1,
      }),
  ],
  [
    'refreshTokens.findByTokenHash',
    (db) =>
      createRefreshTokensRepository(db).findByTokenHash(
        REALM_ID,
        'a'.repeat(64)
      ),
  ],
  [
    'refreshTokens.findByTokenHashIncludingRevoked',
    (db) =>
      createRefreshTokensRepository(db).findByTokenHashIncludingRevoked(
        REALM_ID,
        'a'.repeat(64)
      ),
  ],
  [
    'refreshTokens.findFamilySession',
    (db) => createRefreshTokensRepository(db).findFamilySession(REALM_ID, ID),
  ],
  [
    'refreshTokens.findLogoutOnlySessionLeftBy',
    (db) =>
      createRefreshTokensRepository(db).findLogoutOnlySessionLeftBy(
        REALM_ID,
        ID
      ),
  ],
  [
    'authorizationCodes.findByCode',
    (db) => createAuthorizationCodesRepository(db).findByCode(REALM_ID, 'code'),
  ],
  [
    'authorizationCodes.invalidateForRealm',
    (db) =>
      createAuthorizationCodesRepository(db).invalidateForRealm(REALM_ID, null),
  ],
  [
    'oid4vpRequestStates.redeem',
    (db) =>
      createOid4vpRequestStatesRepository(db).redeem(
        REALM_ID,
        'a'.repeat(64),
        RESPONSE_CODE
      ),
  ],
  [
    'oid4vpRequestStates.redeemByEncryptionKid',
    (db) =>
      createOid4vpRequestStatesRepository(db).redeemByEncryptionKid(
        REALM_ID,
        'kid',
        RESPONSE_CODE
      ),
  ],
  [
    'oid4vpRequestStates.redeemResponseCode',
    (db) =>
      createOid4vpRequestStatesRepository(db).redeemResponseCode(
        REALM_ID,
        'c'.repeat(64)
      ),
  ],
  [
    'emailVerificationTokens.findByTokenHash',
    (db) =>
      createEmailVerificationTokensRepository(db).findByTokenHash(
        REALM_ID,
        'a'.repeat(64)
      ),
  ],
];

describe('realm-scoped repository methods (#489)', () => {
  it.each(CALLS)(
    '%s filters every statement on the realm',
    async (_name, call) => {
      const { db, queries } = createRecordingDb();

      await call(db).catch(() => undefined);

      // An INSERT carries the realm in its row (`upsertGrant` inserts when it
      // finds no active consent); every statement that reads, updates or
      // deletes by id must filter on it. A bulk statement's transaction and its
      // raised time limits (#1548) touch no row.
      const reads = queries.filter(
        (query) =>
          !/^(insert |begin$|commit$|select set_config\(name, )/i.test(
            query.text
          )
      );
      expect(reads.length).toBeGreaterThan(0);
      for (const query of reads) {
        // `"realm_id" = $n`, with the realm as the n-th parameter: a table
        // with no realm column is filtered through the joined client's or
        // credential's.
        const filters = [...query.text.matchAll(/"realm_id" = \$(\d+)/g)].map(
          (match) => query.values[Number(match[1]) - 1]
        );
        expect(filters, query.text).toContain(REALM_ID);
      }
    }
  );
});

describe('adminGrants.revoke (#489, #510)', () => {
  it("revokes only from the realm of the grant's account, never from the realm it covers", async () => {
    const { db, queries } = createRecordingDb();

    await createAdminGrantsRepository(db).revoke(REALM_ID, ID);

    // One call of migration 0096's function, which revokes only a grant of
    // an account that lives in the realm it is given (#1320): never one the
    // realm is merely the target of.
    expect(queries).toHaveLength(1);
    expect(queries[0]?.text).toBe(
      'select "id" from "admin_grants_revoke"($1::uuid, $2::uuid)'
    );
    expect(queries[0]?.values).toEqual([REALM_ID, ID]);
  });

  it('reads from the realm a grant covers too', async () => {
    const { db, queries } = createRecordingDb();

    await createAdminGrantsRepository(db).findById(REALM_ID, ID);

    expect(queries[0]?.text).toContain('"target_realm_id" =');
  });
});
