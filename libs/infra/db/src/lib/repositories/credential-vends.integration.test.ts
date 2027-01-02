/**
 * Real-Postgres integration tests for the record of the credential service (#1716):
 * what a row has to say, and which rows the purge takes. What is recorded of a request
 * is in the auth server's `credentials.integration.test.ts`, and the grants of the
 * roles in `../database-users/grants-map.test.ts`.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { asc } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { credentialVends } from '../schema/credential-vends';
import {
  createCredentialVendsRepository,
  type CredentialVendsRepository,
  type NewCredentialVend,
} from './credential-vends.repository';
import { createRealmsRepository } from './index';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';

const NOW = 1_800_000_000_000;
const HOUR = 3_600_000;

describe('the record of the credential service (real Postgres, #1716)', () => {
  let ctx: IntegrationDb | undefined;
  let vends: CredentialVendsRepository;
  let realmId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    ctx = await setupIntegrationDb();
    vends = createCredentialVendsRepository(ctx.database.db);
  }, 180_000);

  afterAll(async () => {
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
    realmId = (
      await createRealmsRepository(ctx.database.db).create({ name: 'r' })
    ).id;
  });

  const db = () => {
    if (!ctx) throw new Error('no database');
    return ctx.database.db;
  };

  const granted = (
    otherwise: Partial<NewCredentialVend> = {}
  ): NewCredentialVend => ({
    jti: randomUUID(),
    treeId: randomUUID(),
    realmId,
    clientId: 'lead',
    jkt: 'k'.repeat(43),
    agentId: null,
    adapter: 'example-host',
    resources: ['https://code.example/acme/one'],
    permissions: ['sources:read'],
    decision: 'granted',
    reason: null,
    credentialId: randomUUID(),
    upstreamGrantId: '77',
    issuedAt: NOW,
    expiresAt: NOW + HOUR,
    deletedAt: null,
    ...otherwise,
  });

  const refused = (otherwise: Partial<NewCredentialVend> = {}) =>
    granted({
      decision: 'refused',
      reason: 'resource_outside_ceiling',
      credentialId: null,
      upstreamGrantId: null,
      expiresAt: null,
      ...otherwise,
    });

  const rows = () =>
    db().select().from(credentialVends).orderBy(asc(credentialVends.id));

  it('keeps a grant, a refusal, and a credential that was made and withheld', async () => {
    const written = [
      granted(),
      refused({ treeId: null, resources: [], reason: 'token_unknown' }),
      granted({
        decision: 'refused',
        reason: 'upstream_unavailable',
        deletedAt: NOW,
      }),
      // It came in an answer that cannot be read.
      granted({
        decision: 'refused',
        reason: 'upstream_unavailable',
        expiresAt: null,
      }),
    ];
    for (const row of written) await vends.insert(row);
    expect(await rows()).toMatchObject(written);
  });

  it.each<[string, Partial<NewCredentialVend>, string]>([
    ['a grant with a reason', { reason: 'no_identity' }, 'decision'],
    [
      'a grant without a credential',
      { credentialId: null, upstreamGrantId: null, expiresAt: null },
      'decision',
    ],
    ['a grant of no tree', { treeId: null }, 'decision'],
    ['a grant that was deleted', { deletedAt: NOW }, 'decision'],
    ['a refusal without a reason', { decision: 'refused' }, 'decision'],
    ['another decision', { decision: 'asked' as never }, 'decision'],
    [
      'a grant without the end of its credential',
      { expiresAt: null },
      'decision',
    ],
    [
      'an end without a credential',
      {
        decision: 'refused',
        reason: 'no_identity',
        credentialId: null,
        upstreamGrantId: null,
      },
      'credential',
    ],
    ['a credential without its grant', { upstreamGrantId: null }, 'credential'],
    ['a malformed key', { jkt: 'short' }, 'jkt_format'],
    ['a list that is none', { resources: {} as never }, 'asked_are_lists'],
  ])('refuses %s', async (_, otherwise, rule) => {
    await expect(vends.insert(granted(otherwise))).rejects.toMatchObject({
      cause: { constraint: `credential_vends_${rule}` },
    });
    expect(await rows()).toEqual([]);
  });

  it('purges a row by the end of its credential, or by its refusal, the oldest first', async () => {
    const old = granted({
      issuedAt: NOW - 3 * HOUR,
      expiresAt: NOW - 2 * HOUR,
    });
    const oldRefusal = refused({ issuedAt: NOW - HOUR });
    const longLived = granted({ issuedAt: NOW - 9 * HOUR, expiresAt: NOW });
    const fresh = refused({ issuedAt: NOW });
    for (const row of [fresh, longLived, oldRefusal, old])
      await vends.insert(row);

    const purge = { expiredBefore: NOW, limit: 1 };
    expect(await vends.deleteOld(purge)).toBe(1);
    expect((await rows()).map(({ jti }) => jti)).not.toContain(old.jti);
    expect(await vends.deleteOld(purge)).toBe(1);
    expect(await vends.deleteOld(purge)).toBe(0);
    expect((await rows()).map(({ jti }) => jti)).toEqual([
      fresh.jti,
      longLived.jti,
    ]);
  });

  it('goes with its realm', async () => {
    await vends.insert(granted());
    await db().execute(`DELETE FROM realms WHERE id = '${realmId}'`);
    expect(await rows()).toEqual([]);
  });
});
