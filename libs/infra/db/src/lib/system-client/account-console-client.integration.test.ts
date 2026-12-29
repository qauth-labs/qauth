/**
 * The account console client's provisioner against real Postgres (#684).
 *
 * A deployment gets a `private_key_jwt` `web_redirect` client with the
 * console's callback and signed-out page and the account API's audience and
 * scopes; a second run changes nothing; a row changed by hand is brought back,
 * keeping the operator's suspension; and a row that can never be first party
 * is refused by name and left alone.
 *
 * Requires Docker; skips locally without it, fails on CI (requireDockerOrSkip).
 */
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { resolveFirstPartyProfile } from '@qauth-labs/shared-validation';
import { and, eq } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { createRealmsRepository } from '../repositories';
import {
  type IntegrationDb,
  setupIntegrationDb,
} from '../repositories/integration-setup';
import { oauthClients } from '../schema/core';
import { events } from '../schema/events';
import {
  accountConsoleClientSpecSchema,
  DEFAULT_ACCOUNT_CONSOLE_REASON,
  provisionAccountConsoleClient,
} from './account-console-client';
import { provisionSystemClient, systemClientSpecSchema } from './provision';

const FIRST_PARTY_CHANGED =
  'urn:qauth:event:client.first_party_changed:v1-rc.0';
const JWKS = {
  keys: [
    {
      kty: 'OKP',
      crv: 'Ed25519',
      x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
    },
  ],
};
const CONSOLE = 'https://account.example.com';
const SPEC = accountConsoleClientSpecSchema.parse({ url: CONSOLE, jwks: JWKS });

describe('provisionAccountConsoleClient (real Postgres)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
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
  });

  function db() {
    if (!ctx) throw new Error('integration db not initialised');
    return ctx.database.db;
  }

  async function realm(name: string): Promise<string> {
    return (await createRealmsRepository(db()).create({ name })).id;
  }

  async function row(realmId: string, clientId = 'account-console') {
    const [found] = await db()
      .select()
      .from(oauthClients)
      .where(
        and(
          eq(oauthClients.realmId, realmId),
          eq(oauthClients.clientId, clientId)
        )
      );
    return found;
  }

  async function recorded(realmId: string) {
    return db()
      .select({ data: events.data })
      .from(events)
      .where(
        and(eq(events.realmId, realmId), eq(events.type, FIRST_PARTY_CHANGED))
      )
      .orderBy(events.seq);
  }

  it('creates the console’s client with its callback, its signed-out page and the account API’s audience and scopes', async () => {
    const realmId = await realm('master');

    const result = await provisionAccountConsoleClient(db(), 'master', SPEC);

    expect(result).toMatchObject({
      status: 'created',
      clientId: 'account-console',
      firstPartyChanged: true,
    });
    const created = defined(await row(realmId));
    expect(created).toMatchObject({
      name: 'Account console',
      audience: ['urn:qauth:aud:account:v1-rc.1'],
      scopes: ['openid', 'qauth:account:read', 'qauth:account:write'],
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: JWKS,
      jwksUri: null,
      redirectUris: [`${CONSOLE}/auth/callback`],
      postLogoutRedirectUris: [`${CONSOLE}/signed-out`],
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      requirePkce: true,
      firstPartyProfile: 'web_redirect',
      firstPartyPolicy: null,
      firstPartyReason: DEFAULT_ACCOUNT_CONSOLE_REASON,
      provisionedByOperator: true,
      developerId: null,
      isAgent: false,
      enabled: true,
      suspended: false,
    });
    expect(created.clientSecretHash).toMatch(/^\$argon2id\$/);
    expect(resolveFirstPartyProfile(created)).toEqual({
      profile: 'web_redirect',
    });
    expect((await recorded(realmId)).map((event) => event.data)).toEqual([
      expect.objectContaining({ from: null, to: 'web_redirect' }),
    ]);
  });

  it('changes nothing on a second run, and brings a row changed by hand back, keeping its suspension', async () => {
    const realmId = await realm('master');
    await provisionAccountConsoleClient(db(), 'master', SPEC);
    const first = defined(await row(realmId));

    expect(
      await provisionAccountConsoleClient(db(), 'master', SPEC)
    ).toMatchObject({
      status: 'unchanged',
      firstPartyChanged: false,
    });
    expect(await row(realmId)).toEqual(first);

    await db()
      .update(oauthClients)
      .set({
        scopes: ['openid'],
        audience: [],
        postLogoutRedirectUris: [],
        suspended: true,
      })
      .where(eq(oauthClients.id, first.id));
    expect(
      await provisionAccountConsoleClient(db(), 'master', SPEC)
    ).toMatchObject({
      status: 'updated',
      firstPartyChanged: false,
    });
    expect(await row(realmId)).toMatchObject({
      scopes: first.scopes,
      audience: first.audience,
      postLogoutRedirectUris: first.postLogoutRedirectUris,
      suspended: true,
    });
    expect(await recorded(realmId)).toHaveLength(1);
  });

  it('sits beside the system client, each in its own row', async () => {
    const realmId = await realm('master');
    await provisionSystemClient(
      db(),
      'master',
      systemClientSpecSchema.parse({
        redirect_uris: ['https://portal.example.com/auth/callback'],
        jwks: JWKS,
      })
    );
    await provisionAccountConsoleClient(db(), 'master', SPEC);
    expect((await row(realmId, 'system'))?.audience).toEqual([
      'urn:qauth:aud:developer:v1-rc.1',
    ]);
    expect((await row(realmId))?.audience).toEqual([
      'urn:qauth:aud:account:v1-rc.1',
    ]);
  });

  it('reports a realm that does not exist, and writes nothing', async () => {
    expect(await provisionAccountConsoleClient(db(), 'acme', SPEC)).toEqual({
      status: 'realm_not_found',
      realm: 'acme',
    });
    expect(await db().select().from(oauthClients)).toEqual([]);
  });

  it('refuses an agent by name, and leaves it', async () => {
    const realmId = await realm('master');
    await db()
      .insert(oauthClients)
      .values({
        realmId,
        clientId: 'account-console',
        clientSecretHash: 'h',
        name: 'an agent',
        redirectUris: ['https://app.example.com/cb'],
        isAgent: true,
      });
    const before = await row(realmId);

    expect(await provisionAccountConsoleClient(db(), 'master', SPEC)).toEqual({
      status: 'refused',
      realm: 'master',
      clientId: 'account-console',
      reason: 'agent',
    });
    expect(await row(realmId)).toEqual(before);
    expect(await recorded(realmId)).toEqual([]);
  });
});
