import {
  buildPasswordCredentialData,
  EMAIL_ATTR_KEY,
  PASSWORD_PROVIDER_TYPE,
  SELF_REPORTED_SOURCE,
  UPSTREAM_CREDENTIAL_KIND,
} from '@qauth-labs/fastify-plugin-federation';
import type { TotpCipher } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { UniqueConstraintError } from '@qauth-labs/shared-errors';
import { IMPORTED_PROFILE_SOURCE } from '@qauth-labs/shared-user-profile';
import { base32Decode } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import type {
  CreatedAccount,
  ImportAccount,
  ImportStore,
} from './import-users';
import {
  identityKey,
  isNamedProvider,
  issuerOf,
  type PlannedLink,
} from './import-users-realm';
import { profileFieldsOf } from './user-profile';

/** The parts of the server the import writes through. */
export interface ImportServer {
  readonly db: FastifyInstance['db'];
  readonly repositories: Pick<
    FastifyInstance['repositories'],
    | 'users'
    | 'userCredentials'
    | 'userAttributes'
    | 'userRequiredActions'
    | 'realmUpstreamProviders'
    | 'roles'
    | 'groups'
    | 'events'
  >;
  /** The realm's policies: the fields its accounts have (#697). */
  readonly policyStore: FastifyInstance['policyStore'];
}

/** What of the deployment decides how an account is written. */
export interface ImportEnvironment {
  /** Whether the server signs people in with passkeys (`WEBAUTHN_ENABLED`). */
  readonly passkeys: boolean;
  /**
   * The cipher the server seals TOTP secrets with, or `null` where this host
   * cannot build it. Asked only for a record that has such a secret.
   */
  readonly totpCipher: () => Promise<Pick<TotpCipher, 'seal'> | null>;
}

type Transaction = Parameters<
  Parameters<ImportServer['db']['transaction']>[0]
>[0];

/** The constraint `users.create` names when an account has the id already. */
const USER_ID_CONSTRAINT = 'users_pkey';

/**
 * The user import's database (#648), in the realm `realmId`, as the
 * operating-system user `operator`.
 *
 * An account is written as a registration writes one (ADR-002): the `users`
 * row, its `password` credential, the account's primary identity, whose
 * `external_sub` is the address, and the self-reported `email` attribute.
 * These things differ:
 *
 * - the hash is the source's, with no normalisation marker: nobody knows how
 *   the source normalised the password, so a sign-in verifies it as typed;
 * - the address is verified only when the source proved the account's primary
 *   identity (ADR-017 Decision 12). Without it the account is unclaimed;
 * - the credential records no set time, since nobody knows it;
 * - the account may keep the id it had at the source, and be disabled from the
 *   start (#1341);
 * - it may have no password, and be known by an identity at an upstream
 *   provider, its primary identity then, as an account that signed up through
 *   the provider is (#639);
 * - it comes with what the person had at the source (#1343): their TOTP, sealed
 *   as the server seals one a sign-in binds, their other upstream identities,
 *   the actions they owe, their roles and groups, and profile values under the
 *   source `imported`.
 *
 * The address of an account without a password is its self-reported `email`
 * attribute alone, a contact address: nobody signs in or is found by it.
 */
export function createImportStore(
  server: ImportServer,
  realmId: string,
  operator: string,
  environment: ImportEnvironment
): ImportStore {
  const { repositories } = server;

  /** A link's credential, as an upstream sign-in writes it. */
  const linkCredential = ({
    type,
    subject,
    issuer,
    verified,
  }: PlannedLink) => ({
    providerType: type,
    externalSub: subject,
    credentialData: { kind: UPSTREAM_CREDENTIAL_KIND, iss: issuer, verified },
  });

  /** Give a new account the realm's things its record names. */
  const writeExtras = async (
    tx: Transaction,
    userId: string,
    {
      requiredActions,
      roles,
      groups,
      notGroups,
    }: NonNullable<ImportAccount['extras']>
  ): Promise<void> => {
    for (const action of requiredActions) {
      await repositories.userRequiredActions.add(
        { realmId, userId, action, source: 'admin' },
        tx
      );
    }
    for (const roleId of roles) {
      if (
        !(await repositories.roles.assignToUser(realmId, userId, roleId, tx))
      ) {
        throw new Error('a role of the realm was deleted while the import ran');
      }
    }
    // Every new account joins the default groups (migration 0099): a record
    // that names its groups leaves those it does not name.
    for (const groupId of notGroups) {
      await repositories.groups.removeMember(realmId, groupId, userId, tx);
    }
    // One it joined that way already stays as it is. A group deleted since is
    // refused by its foreign key.
    for (const groupId of groups) {
      await repositories.groups.addMember(realmId, groupId, userId, tx);
    }
  };

  /** One account in a savepoint of its own, which undoes it when something of it is taken. */
  const createAccount = async (
    tx: Transaction,
    {
      email,
      passwordHash,
      identityProved,
      id,
      firstName,
      lastName,
      enabled,
      totpSecret,
      extras,
    }: ImportAccount
  ): Promise<CreatedAccount> => {
    const links = extras?.links ?? [];
    // What a credential that is taken already stands for.
    let writing: 'address' | 'identity' = 'address';
    try {
      return await tx.transaction(async (savepoint) => {
        const credentials = [
          ...(passwordHash === undefined
            ? []
            : [
                {
                  providerType: PASSWORD_PROVIDER_TYPE,
                  externalSub: email,
                  credentialData: {
                    ...buildPasswordCredentialData(
                      passwordHash,
                      identityProved,
                      null,
                      null
                    ),
                  },
                },
              ]),
          ...links.map(linkCredential),
        ];
        const [primary, ...others] = credentials;
        if (primary === undefined)
          throw new Error('an account to import has no way in');
        if (passwordHash === undefined) writing = 'identity';
        const user = await repositories.users.create(
          { realmId, id, firstName, lastName, enabled },
          primary,
          savepoint
        );
        writing = 'identity';
        for (const credential of others) {
          await repositories.userCredentials.create(
            { realmId, userId: user.id, ...credential },
            savepoint
          );
        }
        if (totpSecret !== undefined)
          await bindTotp(savepoint, user.id, totpSecret);
        await repositories.userAttributes.upsertMany(
          user.id,
          [
            {
              source: SELF_REPORTED_SOURCE,
              attrKey: EMAIL_ATTR_KEY,
              attrValue: email,
              verified: identityProved,
              expiresAt: null,
            },
            // A sign-in through a provider reads the address of the provider's
            // source: a code goes to it while the identity is not verified, and
            // an authenticator app is named by it. Without one, an account with
            // no password could not meet `setup_mfa`, and never sign in. The
            // provider said nothing here, so it is unverified and no claim.
            ...links.map(({ type }) => ({
              source: type,
              attrKey: EMAIL_ATTR_KEY,
              attrValue: email,
              verified: false,
              expiresAt: null,
            })),
            ...(extras?.attributes ?? []).map(({ name, value }) => ({
              source: IMPORTED_PROFILE_SOURCE,
              attrKey: name,
              attrValue: value,
              verified: false,
              expiresAt: null,
            })),
          ],
          savepoint
        );
        if (extras !== undefined) await writeExtras(savepoint, user.id, extras);
        return { sub: user.id };
      });
    } catch (error) {
      // Its cause quotes the refused row, the hash included: never passed on.
      if (error instanceof UniqueConstraintError) {
        return {
          taken: error.constraint === USER_ID_CONSTRAINT ? 'id' : writing,
        };
      }
      throw error;
    }
  };

  /**
   * Bind the account's TOTP as a sign-in's set-up does (#653): the secret
   * sealed for this account, and no code accepted yet. It is a factor the
   * person proved at the source, so it is not marked as new (#1064).
   */
  const bindTotp = async (
    tx: Transaction,
    userId: string,
    secret: string
  ): Promise<void> => {
    const cipher = await environment.totpCipher();
    if (cipher === null) throw new Error('no key to seal a TOTP secret with');
    const bytes = base32Decode(secret);
    // A record's is 32 characters of base32, which always are bytes.
    if (bytes === undefined) throw new Error('a TOTP secret is not base32');
    try {
      const sealed = await cipher.seal({ realmId, userId, secret: bytes });
      await repositories.userCredentials.upsertTotp(
        {
          realmId,
          userId,
          credentialData: { secret: sealed, last_step: 0 },
          at: Date.now(),
        },
        tx
      );
    } finally {
      bytes.fill(0);
    }
  };

  /** The one admin event of what a batch's new accounts were given (#1343), when they were given any. */
  const recordAccess = async (
    tx: Transaction,
    given: readonly NonNullable<ImportAccount['extras']>[]
  ): Promise<void> => {
    const some = given.filter(
      ({ roles, groups }) => roles.length + groups.length > 0
    );
    if (some.length === 0) return;
    const total = (count: (extras: (typeof some)[number]) => number) =>
      some.reduce((sum, extras) => sum + count(extras), 0);
    await repositories.events.emit(tx, {
      type: 'urn:qauth:event:admin.access_imported:v1-rc.0',
      realm: realmId,
      actor: { type: 'operator_cli', id: operator },
      data: {
        accounts: some.length,
        roles: total(({ roles }) => roles.length),
        groups: total(({ groups }) => groups.length),
      },
    });
  };

  return {
    importedAccounts: () => repositories.events.importedAccounts(realmId),

    holdersOf: (addresses) =>
      repositories.userCredentials.findHoldersByProviderSubs(
        realmId,
        PASSWORD_PROVIDER_TYPE,
        addresses
      ),

    idsInUse: (ids) => repositories.users.idsInUse(realmId, ids),

    async realm() {
      const [providers, roles, groups, fields] = await Promise.all([
        repositories.realmUpstreamProviders.listByRealm(realmId),
        repositories.roles.listByRealm(realmId),
        repositories.groups.listByRealm(realmId),
        profileFieldsOf(server, realmId),
      ]);
      return {
        providers: providers.flatMap(({ type, config, marksVerified }) => {
          const issuer = issuerOf(config);
          return issuer === undefined || !isNamedProvider(type)
            ? []
            : [{ type, issuer, marksVerified }];
        }),
        roles,
        groups,
        fields,
        passkeys: environment.passkeys,
      };
    },

    async identityHoldersOf(identities) {
      const holders = new Map<string, string>();
      for (const type of new Set(identities.map((identity) => identity.type))) {
        const found =
          await repositories.userCredentials.findHoldersByProviderSubs(
            realmId,
            type,
            identities.flatMap((identity) =>
              identity.type === type ? [identity.subject] : []
            )
          );
        for (const [subject, sub] of found)
          holders.set(identityKey({ type, subject }), sub);
      }
      return holders;
    },

    sealsTotp: async () => (await environment.totpCipher()) !== null,

    // READ COMMITTED whatever the server's default: an address another
    // transaction took is seen as taken, and the event chain's head is read
    // after its lock is held.
    create: (accounts) =>
      server.db.transaction(
        async (tx) => {
          const created: CreatedAccount[] = [];
          for (const account of accounts)
            created.push(await createAccount(tx, account));
          // The events last: the first takes the realm's chain lock, which
          // every admin change of the realm waits for, until the commit.
          for (const [
            index,
            { identityProved, sourceSubject },
          ] of accounts.entries()) {
            const account = created[index];
            if (account === undefined || !('sub' in account)) continue;
            await repositories.events.emit(tx, {
              type: 'urn:qauth:event:user.imported:v1-rc.0',
              realm: realmId,
              actor: { type: 'operator_cli', id: operator },
              subject: { type: 'user', id: account.sub },
              data: {
                ...(sourceSubject === undefined ? {} : { sourceSubject }),
                identityProved,
              },
            });
          }
          await recordAccess(
            tx,
            accounts.flatMap(({ extras }, index) =>
              extras !== undefined && 'sub' in (created[index] ?? {})
                ? [extras]
                : []
            )
          );
          return created;
        },
        { isolationLevel: 'read committed' }
      ),
  };
}
