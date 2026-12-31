import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const DAY = 86_400_000;

vi.mock('../../../config/env', () => ({
  env: {
    KEY_ROTATION_PERIOD_DAYS: 90,
    KEY_PREPUBLISH_DAYS: 7,
    KEY_RETIRED_RETENTION_DAYS: 30,
    HYBRID_SIGNING_ENABLED: true,
    SIGNING_ALGORITHM_MODE: 'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f',
    SESSION_COOKIE_TTL: 86_400,
    SESSION_LAST_SEEN_INTERVAL: 60,
    NODE_ENV: 'test',
  },
}));

import {
  OPERATION_REGISTRY,
  type RenderInput,
} from '../../helpers/admin-operations';
import { RESERVED_OPERATIONS } from '../../helpers/admin-operations-reserved';
import { RealmKeyConflictError } from '../../helpers/realm-key-errors';
import {
  type KeyServer,
  type RealmKeyMetadata,
  realmKeyVersion,
} from './key-state';
import {
  adminRealmKeyDetailSchema,
  adminRealmKeysSchema,
  keySettings,
  readRealmKeyDetail,
  readRealmKeys,
} from './keys';
import {
  KEY_OPERATION_DEFINITIONS,
  KEY_OPERATION_IDS,
  loadRetirementState,
  loadRotationState,
} from './operations';

/**
 * A realm's keys in the admin API (#1510): what each operation is, what a
 * read shows, what an approver is shown, and which keys a change takes. The
 * routes behind the pipeline run against real containers in
 * `admin-realm-keys.integration.test.ts`.
 */

const REALM = '0190f0a0-0000-7000-8000-0000000000aa';
const SET = '0190f0a0-0000-7000-8000-0000000000f1';
const NOW = Date.UTC(2026, 11, 1);
const CREATED = NOW - 10 * DAY;

const key = (overrides: Partial<RealmKeyMetadata> = {}): RealmKeyMetadata => ({
  kid: 'sig-active',
  purpose: 'token_signing',
  scopeId: null,
  algorithm: 'ES384',
  status: 'active',
  pairId: SET,
  createdAt: CREATED,
  publishAt: CREATED,
  activateAt: CREATED,
  retireAt: null,
  unpublishAt: null,
  compromisedAt: null,
  ...overrides,
});

const partner = key({ kid: 'sig-pq', algorithm: 'ML-DSA-87' });
const cookie = key({
  kid: 'cookie-1',
  purpose: 'cookie_hmac',
  algorithm: 'HS256',
  pairId: null,
  publishAt: null,
});
const webhook = key({
  kid: 'webhook-1',
  purpose: 'webhook_signing',
  algorithm: 'Ed25519',
  pairId: null,
  scopeId: 'subscription-1',
  publishAt: null,
});

/** The realm's keys as the admin role reads them, with counters for a retirement. */
function server(keys: readonly RealmKeyMetadata[]) {
  const countLiveForRealm = vi.fn(async () => 12);
  const countFamiliesOfRealmActiveSince = vi.fn(async () => 7);
  return {
    countLiveForRealm,
    countFamiliesOfRealmActiveSince,
    server: {
      repositories: {
        realmPublicKeys: {
          listMetadata: async () => keys,
          listByRealm: async () => [],
        },
        sessions: { countLiveForRealm },
        refreshTokens: { countFamiliesOfRealmActiveSince },
      },
    } as unknown as KeyServer,
  };
}

const stateOf = (kid: string, keys: readonly RealmKeyMetadata[]) => {
  const named = keys.find((candidate) => candidate.kid === kid);
  if (named === undefined) throw new Error(`no ${kid}`);
  return {
    key: named,
    keys: keys.filter((other) => other.purpose === named.purpose),
  };
};

/** A call behind the pipeline, which resolved the realm. */
const call = (keys: readonly RealmKeyMetadata[]): FastifyRequest =>
  ({
    server: server(keys).server,
    adminPipeline: {
      authority: { targetRealm: { id: REALM } },
      transaction: undefined,
    },
  }) as unknown as FastifyRequest;

const input = (kid: string) =>
  ({ params: { realmId: REALM, kid }, query: {}, body: null }) as never;

beforeEach(() => {
  vi.useFakeTimers({ now: NOW });
  return () => vi.useRealTimers();
});

describe('the key operations (#1510)', () => {
  it('makes the lists reads, and the rotation and the retirement key-custody security operations', () => {
    expect(
      KEY_OPERATION_DEFINITIONS.map((operation) => [
        operation.id,
        operation.class,
        operation.effects,
        operation.permissions,
      ])
    ).toEqual([
      ['keys.list', 'read', [], ['keys.read']],
      ['keys.get', 'read', [], ['keys.read']],
      ['keys.rotate', 'security', ['key-custody'], ['keys.security']],
      ['keys.retire', 'security', ['key-custody'], ['keys.security']],
    ]);
  });

  it('takes the reserved entries, which no request classifies lower', () => {
    for (const id of [KEY_OPERATION_IDS.rotate, KEY_OPERATION_IDS.retire]) {
      const reserved = RESERVED_OPERATIONS.find((entry) => entry.id === id);
      expect(reserved, id).toMatchObject({ effects: ['key-custody'] });
      expect(reserved?.requestDependent, id).toBeUndefined();
      expect(OPERATION_REGISTRY.get(id)?.classify, id).toBeUndefined();
    }
  });

  it.each(['kek.rotate', 'keys.create'])(
    'gives %s no operation: it stays a host command, whose id is reserved',
    (id) => {
      expect(OPERATION_REGISTRY.get(id)).toBeUndefined();
      expect(RESERVED_OPERATIONS.map((entry) => entry.id)).toContain(id);
    }
  );
});

describe('keys.list (#1510)', () => {
  it('shows each purpose with its keys, dates and next rotation, and the deployment’s switches', async () => {
    const answer = await readRealmKeys(
      server([cookie, partner, key(), webhook]).server,
      REALM,
      await keySettings(),
      NOW
    );

    expect(adminRealmKeysSchema.parse(answer)).toEqual(answer);
    expect(
      answer.purposes.map(({ purpose, automaticRotation }) => [
        purpose,
        automaticRotation,
      ])
    ).toEqual(
      expect.arrayContaining([
        ['token_signing', true],
        ['webhook_signing', false],
      ])
    );
    const tokens = answer.purposes.find(
      ({ purpose }) => purpose === 'token_signing'
    );
    expect(tokens?.keys.map(({ kid }) => kid)).toEqual([
      'sig-active',
      'sig-pq',
    ]);
    // One rotation for the set, not one per key: 90 days after it began to
    // sign, its next keys published 7 days before.
    expect(tokens?.rotations).toEqual([
      {
        activeKids: ['sig-active', 'sig-pq'],
        nextKids: [],
        publishAt: new Date(CREATED + 83 * DAY).toISOString(),
        signsAt: new Date(CREATED + 90 * DAY).toISOString(),
      },
    ]);
    const subscriptions = answer.purposes.find(
      ({ purpose }) => purpose === 'webhook_signing'
    );
    expect(subscriptions).toMatchObject({
      rotations: [],
      keys: [{ owner: 'subscription-1' }],
    });
    expect(answer.hybridSigning).toEqual({
      enabled: true,
      algorithmMode: 'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f',
      tokenAlgorithms: ['ES384', 'ML-DSA-87'],
    });
    expect(answer.rotationSettings).toEqual({
      periodDays: 90,
      prepublishDays: 7,
      retiredRetentionDays: 30,
    });
  });

  it('shows no member of a key but those the schema names, whatever a row carries', async () => {
    const leaky = {
      ...key(),
      wrappedDek: 'WRAPPED',
      kekRef: 'KEK',
      privateKey: 'PRIVATE',
    };
    const answer = await readRealmKeys(
      server([leaky]).server,
      REALM,
      await keySettings(),
      NOW
    );
    expect(JSON.stringify(answer)).not.toMatch(/WRAPPED|"KEK"|PRIVATE/);
  });

  it('answers a realm with no key', async () => {
    const answer = await readRealmKeys(
      server([]).server,
      REALM,
      await keySettings(),
      NOW
    );
    expect(answer).toMatchObject({
      purposes: [],
      jwks: { keys: [] },
      hybridSigning: { tokenAlgorithms: [] },
    });
  });
});

describe('keys.get (#1510)', () => {
  it('says what retiring a signing key ends: its set, since when it signed, and the counts', async () => {
    const keys = [key(), partner];
    const world = server(keys);
    const answer = await readRealmKeyDetail(
      world.server,
      REALM,
      stateOf('sig-active', keys),
      await keySettings(),
      NOW
    );

    expect(adminRealmKeyDetailSchema.parse(answer)).toEqual(answer);
    expect(answer.rotatable).toBe(true);
    expect(answer.retirement).toMatchObject({
      kids: ['sig-active', 'sig-pq'],
      replaced: true,
      sessions: 12,
      refreshFamilies: 7,
    });
    const since = Date.parse(answer.retirement?.signedSince ?? '');
    expect(since).toBeLessThanOrEqual(CREATED);
    // The sessions as the sign-out counts them: a use is written up to one interval late.
    expect(world.countLiveForRealm).toHaveBeenCalledExactlyOnceWith(
      REALM,
      { now: NOW, defaultMaxLifespanMs: DAY, activeSince: since - 60_000 },
      undefined
    );
    expect(
      world.countFamiliesOfRealmActiveSince
    ).toHaveBeenCalledExactlyOnceWith(REALM, since, NOW, undefined);
  });

  it('counts nothing for a next key, which never signed', async () => {
    const next = key({
      kid: 'sig-next',
      status: 'next',
      pairId: null,
      activateAt: null,
    });
    const keys = [key({ pairId: null }), next];
    const world = server(keys);
    const answer = await readRealmKeyDetail(
      world.server,
      REALM,
      stateOf('sig-next', keys),
      await keySettings(),
      NOW
    );

    expect(answer).toMatchObject({
      rotatable: false,
      retirement: {
        replaced: false,
        signedSince: null,
        sessions: 0,
        refreshFamilies: 0,
      },
    });
    expect(world.countLiveForRealm).not.toHaveBeenCalled();
  });

  it('offers no change of a key neither operation takes', async () => {
    const answer = await readRealmKeyDetail(
      server([webhook]).server,
      REALM,
      stateOf('webhook-1', [webhook]),
      await keySettings(),
      NOW
    );
    expect(answer).toMatchObject({
      rotatable: false,
      rotation: null,
      retirement: null,
    });
  });
});

describe('the state a key change is filed against (#1510)', () => {
  it('moves with any key of the purpose, and with nothing else', () => {
    const keys = [key(), partner];
    const version = realmKeyVersion(stateOf('sig-active', keys));
    expect(realmKeyVersion(stateOf('sig-active', [...keys, cookie]))).toBe(
      version
    );
    for (const moved of [
      [key({ status: 'retired' }), partner],
      [key(), key({ ...partner, status: 'compromised' })],
      [...keys, key({ kid: 'sig-next', status: 'next' })],
    ]) {
      expect(realmKeyVersion(stateOf('sig-active', moved))).not.toBe(version);
    }
    expect(realmKeyVersion(stateOf('sig-pq', keys))).not.toBe(version);
  });

  it('is found in the realm alone', async () => {
    await expect(
      loadRotationState(call([key()]), input('kid-of-another-realm'))
    ).rejects.toThrow(NotFoundError);
    await expect(
      loadRetirementState(call([key()]), input('gone'))
    ).rejects.toThrow(NotFoundError);
  });

  it.each([
    ['a key that waits', key({ status: 'next' })],
    ['a retired key', key({ status: 'retired' })],
    ['a compromised key', key({ status: 'compromised' })],
    ['a key its owner rotates', webhook],
  ])(
    'refuses to rotate %s before anything is filed',
    async (_what, refused) => {
      await expect(
        loadRotationState(call([refused]), input(refused.kid))
      ).rejects.toThrow(RealmKeyConflictError);
    }
  );

  it('takes a key of plain ML-DSA tokens for a retirement', async () => {
    const plain = key({
      purpose: 'ml_dsa_token_signing',
      algorithm: 'ML-DSA-65',
    });
    await expect(
      loadRetirementState(call([plain]), input(plain.kid))
    ).resolves.toMatchObject({
      key: { kid: plain.kid },
    });
  });

  it.each([
    ['a compromised key', key({ status: 'compromised' })],
    ['a key of another purpose', cookie],
  ])(
    'refuses to retire %s before anything is filed',
    async (_what, refused) => {
      await expect(
        loadRetirementState(call([refused]), input(refused.kid))
      ).rejects.toThrow(RealmKeyConflictError);
    }
  );
});

describe('what an approver is shown of a key change (#1510)', () => {
  const rendered = async (
    id: 'keys.rotate' | 'keys.retire',
    kid: string,
    keys: RealmKeyMetadata[]
  ) => {
    const operation = OPERATION_REGISTRY.get(id);
    const state = await operation?.loadState?.(call(keys), input(kid));
    return operation?.render?.({
      operationId: id,
      state,
      params: { kid },
    } as unknown as RenderInput);
  };

  it('names the exact key of a rotation, the rest of its purpose, and when the next one signs', async () => {
    const waiting = key({ kid: 'sig-next', status: 'next', activateAt: null });
    const shown = await rendered('keys.rotate', 'sig-active', [
      key(),
      partner,
      waiting,
    ]);
    expect(shown?.fields?.slice(0, 5)).toEqual([
      { label: 'key id (kid)', value: 'sig-active' },
      { label: 'algorithm', value: 'ES384' },
      { label: 'purpose', value: 'token_signing' },
      { label: 'rotates with it', value: 'sig-pq (ML-DSA-87)' },
      { label: 'next key that waits already', value: 'sig-next (ES384)' },
    ]);
    expect(shown?.fields?.at(-1)?.value).toContain('published for 7 days');
  });

  it('names the exact key of a retirement, and the tokens and sessions that end', async () => {
    const shown = await rendered('keys.retire', 'sig-active', [key(), partner]);
    expect(shown?.fields?.slice(0, 4)).toEqual([
      { label: 'key id (kid)', value: 'sig-active' },
      { label: 'algorithm', value: 'ES384' },
      { label: 'state', value: 'active' },
      { label: 'retired with it', value: 'sig-pq (ML-DSA-87)' },
    ]);
    const values = Object.fromEntries(
      (shown?.fields ?? []).map(({ label, value }) => [label, value])
    );
    expect(values['effect on tokens']).toContain(
      'every token they signed is refused'
    );
    expect(values['effect on sessions']).toMatch(
      /used since 2026-11-\d\dT[\d:.]+Z ends/
    );
    expect(values['replacement']).toContain('signs in their place at once');
    expect(values['before the next restart']).toContain('JWT_PRIVATE_KEY');
  });

  it('says that no session ends with a key that never signed', async () => {
    const waiting = key({
      kid: 'sig-next',
      status: 'next',
      pairId: null,
      activateAt: null,
    });
    const shown = await rendered('keys.retire', 'sig-next', [
      key({ pairId: null }),
      waiting,
    ]);
    const values = Object.fromEntries(
      (shown?.fields ?? []).map(({ label, value }) => [label, value])
    );
    expect(values['effect on sessions']).toContain(
      'no session and no refresh token ends'
    );
    expect(values['replacement']).toContain('None is needed');
  });

  it('stays inside what an approval can show, for the longest key id', async () => {
    const long = 'k'.repeat(255);
    const shown = await rendered('keys.retire', long, [
      key({ kid: long }),
      partner,
    ]);
    for (const { label, value } of shown?.fields ?? []) {
      expect(label.length).toBeLessThanOrEqual(100);
      expect(value.length).toBeLessThanOrEqual(1000);
    }
  });
});
