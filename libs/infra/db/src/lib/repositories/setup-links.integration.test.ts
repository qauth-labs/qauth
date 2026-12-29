/**
 * Real-DB integration tests for the redemption of a set-up link (#1388,
 * migration 0101): the read when a link is opened, which spends nothing, and
 * the one redemption, which the function refuses for a used, an expired or
 * another realm's link, and for an account that may no longer be set up
 * through it.
 *
 * Requires Docker; self-skips without it and fails on CI
 * (`requireDockerOrSkip`).
 */
import { createHash, randomBytes } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { eq, sql } from 'drizzle-orm';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import { realms, userCredentials, userInvitations, users } from '../schema';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import {
  createUsersRepository,
  setupLinkTokenHash,
  type UsersRepository,
} from './users.repository';

const DAY_MS = 86_400_000;

/** Each test's moment of issue: the trigger reads the database's own clock. */
let T0 = 0;

describe('set-up links (real Postgres, #1388)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let repository: UsersRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    repository = createUsersRepository(ctx.database.db);
  }, 180_000);

  afterAll(async () => {
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
    T0 = Date.now();
  });

  function db() {
    if (!ctx) throw new Error('integration db not initialised');
    return ctx.database.db;
  }

  async function realm(name: string): Promise<string> {
    const [row] = await db()
      .insert(realms)
      .values({ name })
      .returning({ id: realms.id });
    assert.isDefined(row);
    return row.id;
  }

  /** A fresh token and its hash, as the admin API draws them. */
  function drawToken(): { token: string; hash: Buffer } {
    const bytes = randomBytes(32);
    return {
      token: bytes.toString('base64url'),
      hash: createHash('sha256').update(bytes).digest(),
    };
  }

  /** An account invited with an address, and its mailed link's token. */
  async function invited(realmId: string, ttl = 3 * DAY_MS) {
    const { token, hash } = drawToken();
    const { id } = await repository.invite(
      realmId,
      {
        firstName: 'Ada',
        lastName: null,
        createdAt: T0,
        invitation: {
          address: 'ada@example.com',
          tokenHash: hash,
          expiresAt: T0 + ttl,
        },
      },
      db()
    );
    return { userId: id, token };
  }

  type Client = Parameters<UsersRepository['redeemSetupLink']>[5];

  /** A credential of the account, as a set-up stores one before it redeems. */
  async function credential(
    client: Client,
    realmId: string,
    userId: string,
    providerType: 'password' | 'webauthn'
  ): Promise<string> {
    const [row] = await client
      .insert(userCredentials)
      .values({
        realmId,
        userId,
        providerType,
        externalSub: `${providerType}-${randomBytes(8).toString('hex')}`,
        credentialData: {},
      })
      .returning({ id: userCredentials.id });
    assert.isDefined(row);
    return row.id;
  }

  /** Thrown to roll a refused redemption back, with what it stored. */
  class Refused extends Error {}

  /**
   * Store the credentials `store` makes and redeem the link in one
   * transaction, the one `store` answers being the new one; a refusal rolls
   * the transaction back, as the set-up step's does.
   */
  async function redeemWith(
    realmId: string,
    linkId: string,
    userId: string,
    store: (tx: Client) => Promise<string>
  ) {
    try {
      return await db().transaction(async (tx) => {
        const credentialId = await store(tx);
        const result = await repository.redeemSetupLink(
          realmId,
          linkId,
          userId,
          Date.now(),
          credentialId,
          tx
        );
        if (result === undefined) throw new Refused();
        return result;
      });
    } catch (error) {
      if (error instanceof Refused) return undefined;
      throw error;
    }
  }

  it('finds a link while it may be redeemed, and reading it spends nothing', async () => {
    const realmId = await realm('acme');
    const { userId, token } = await invited(realmId);
    const first = await repository.findRedeemableSetupLink(
      realmId,
      token,
      Date.now()
    );
    expect(first).toEqual({
      id: expect.any(String),
      userId,
      address: 'ada@example.com',
      delivery: 'mail',
      createdAt: T0,
      expiresAt: T0 + 3 * DAY_MS,
    });
    // A second open, as after a mail scanner's: still there, still unused.
    expect(
      await repository.findRedeemableSetupLink(realmId, token, Date.now())
    ).toEqual(first);
    const [row] = await db()
      .select()
      .from(userInvitations)
      .where(eq(userInvitations.userId, userId));
    expect(row?.usedAt).toBeNull();
  });

  it('finds nothing for a malformed, unknown, other realm’s or expired token, alike', async () => {
    const realmId = await realm('acme');
    const other = await realm('other');
    const { token } = await invited(realmId);
    expect(
      await repository.findRedeemableSetupLink(
        realmId,
        'not-a-token',
        Date.now()
      )
    ).toBe(undefined);
    expect(
      await repository.findRedeemableSetupLink(realmId, `${token}=`, Date.now())
    ).toBe(undefined);
    expect(
      await repository.findRedeemableSetupLink(
        realmId,
        drawToken().token,
        Date.now()
      )
    ).toBe(undefined);
    expect(
      await repository.findRedeemableSetupLink(other, token, Date.now())
    ).toBe(undefined);
    expect(
      await repository.findRedeemableSetupLink(realmId, token, T0 + 4 * DAY_MS)
    ).toBe(undefined);
    expect(setupLinkTokenHash(token)).toHaveLength(32);
  });

  it('redeems a link once, in the transaction that stores the first credential', async () => {
    const realmId = await realm('acme');
    const { userId, token } = await invited(realmId);
    const link = await repository.findRedeemableSetupLink(
      realmId,
      token,
      Date.now()
    );
    if (link === undefined) throw new Error('no link');
    const redeemed = await redeemWith(realmId, link.id, userId, (tx) =>
      credential(tx, realmId, userId, 'password')
    );
    expect(redeemed).toEqual({
      id: link.id,
      address: 'ada@example.com',
      delivery: 'mail',
    });
    expect(
      await repository.findRedeemableSetupLink(realmId, token, Date.now())
    ).toBe(undefined);
    const [row] = await db()
      .select()
      .from(userInvitations)
      .where(eq(userInvitations.id, link.id));
    expect(row?.usedAt).not.toBeNull();
    // A second redemption, with a credential of its own, finds it used, and
    // stores nothing.
    expect(
      await redeemWith(realmId, link.id, userId, (tx) =>
        credential(tx, realmId, userId, 'webauthn')
      )
    ).toBe(undefined);
    const stored = await db()
      .select({ type: userCredentials.providerType })
      .from(userCredentials)
      .where(eq(userCredentials.userId, userId));
    expect(stored).toEqual([{ type: 'password' }]);
  });

  it('refuses a mailed link once the account holds another credential, and any link once it holds a password', async () => {
    const realmId = await realm('acme');
    const { userId, token } = await invited(realmId);
    const link = await repository.findRedeemableSetupLink(
      realmId,
      token,
      Date.now()
    );
    if (link === undefined) throw new Error('no link');
    await credential(db(), realmId, userId, 'webauthn');
    expect(
      await redeemWith(realmId, link.id, userId, (tx) =>
        credential(tx, realmId, userId, 'password')
      )
    ).toBe(undefined);

    // A copied link may add to an account that holds a passkey, never to
    // one that holds a password.
    const copied = drawToken();
    await repository.issueSetupLink(
      realmId,
      userId,
      {
        address: null,
        delivery: 'copy',
        tokenHash: copied.hash,
        createdAt: Date.now(),
        expiresAt: Date.now() + DAY_MS / 2,
      },
      db()
    );
    const copiedLink = await repository.findRedeemableSetupLink(
      realmId,
      copied.token,
      Date.now()
    );
    expect(copiedLink).toMatchObject({
      delivery: 'copy',
      address: 'ada@example.com',
    });
    if (copiedLink === undefined) throw new Error('no copied link');
    expect(
      await redeemWith(realmId, copiedLink.id, userId, async (tx) => {
        await credential(tx, realmId, userId, 'password');
        return credential(tx, realmId, userId, 'webauthn');
      })
    ).toBe(undefined);
    expect(
      await redeemWith(realmId, copiedLink.id, userId, (tx) =>
        credential(tx, realmId, userId, 'password')
      )
    ).toEqual({
      id: copiedLink.id,
      address: 'ada@example.com',
      delivery: 'copy',
    });
  });

  it('finds nothing while the account is disabled or holds an admin grant not revoked', async () => {
    const realmId = await realm('acme');
    const { userId, token } = await invited(realmId);
    const find = () =>
      repository.findRedeemableSetupLink(realmId, token, Date.now());
    await db()
      .update(users)
      .set({ enabled: false })
      .where(eq(users.id, userId));
    expect(await find()).toBe(undefined);
    // The disablement ended the link: enabled again, the account needs a new one.
    await db().update(users).set({ enabled: true }).where(eq(users.id, userId));
    expect(await find()).toBe(undefined);

    const admin = await invited(realmId);
    const findAdmins = () =>
      repository.findRedeemableSetupLink(realmId, admin.token, Date.now());
    await db().execute(
      sql`INSERT INTO admin_grants (user_id, built_in_role, target_realm_id) VALUES (${admin.userId}, 'security-admin', ${realmId})`
    );
    expect(await findAdmins()).toBe(undefined);
    await db().execute(
      sql`UPDATE admin_grants SET revoked_at = created_at WHERE user_id = ${admin.userId}`
    );
    expect(await findAdmins()).toMatchObject({ userId: admin.userId });
  });

  it('refuses a disabled account, another account’s or another realm’s link', async () => {
    const realmId = await realm('acme');
    const other = await realm('other');
    const { userId, token } = await invited(realmId);
    const link = await repository.findRedeemableSetupLink(
      realmId,
      token,
      Date.now()
    );
    if (link === undefined) throw new Error('no link');
    const someoneElse = await invited(realmId);
    const attempt = (realm: string, user: string) =>
      redeemWith(realm, link.id, user, (tx) =>
        credential(tx, realmId, userId, 'password')
      );
    expect(await attempt(other, userId)).toBe(undefined);
    expect(await attempt(realmId, someoneElse.userId)).toBe(undefined);
    await db()
      .update(users)
      .set({ enabled: false })
      .where(eq(users.id, userId));
    expect(await attempt(realmId, userId)).toBe(undefined);
    // Nor once it is enabled again: the disablement ended the link.
    await db().update(users).set({ enabled: true }).where(eq(users.id, userId));
    expect(await attempt(realmId, userId)).toBe(undefined);
  });
});
