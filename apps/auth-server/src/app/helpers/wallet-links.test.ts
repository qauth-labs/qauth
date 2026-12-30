import type { FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { removeAccountCredential } = vi.hoisted(() => ({
  removeAccountCredential: vi.fn(),
}));
vi.mock('./credential-removal', () => ({
  ownerCredentialStore: () => 'store',
  removeAccountCredential,
}));

import { testRealm } from '../../testing/request-realm';
import type { EngineMailer } from './engine-mail';
import {
  linkedWalletOf,
  pageLinkedWallets,
  unlinkWallet,
} from './wallet-links';

/** The account's wallets (#1507): what the list says of one, its order and its removal. */

const REALM = 'realm-1';
const USER = 'user-1';

const data = (fields: Record<string, unknown> = {}) => ({
  credential_format: 'dc+sd-jwt',
  credential_type: 'urn:eudi:pid:1',
  issuer: 'https://issuer.example.com',
  wallet_binding: null,
  subject_resolution: 'asserted-lookup',
  enrolled_at: 1_800_000_000_000,
  credential_expires_at: 1_900_000_000,
  ...fields,
});

const row = (
  id: string,
  createdAt: number,
  extra: Record<string, unknown> = {}
) => ({
  id,
  userId: USER,
  realmId: REALM,
  providerType: 'wallet',
  externalSub: 'ada@example.com',
  credentialData: data(),
  createdAt,
  ...extra,
});

describe('linkedWalletOf', () => {
  it('says the type, the issuer and when it was linked, and nothing it is recognised by', () => {
    const shown = linkedWalletOf(
      row('wallet-1', 5, {
        credentialData: data({ wallet_binding: 'a-digest' }),
      })
    );
    expect(shown).toEqual({
      id: 'wallet-1',
      credentialType: 'urn:eudi:pid:1',
      issuer: 'https://issuer.example.com',
      linkedAt: 1_800_000_000_000,
    });
  });

  it('leaves out what a page cannot show, and lists a row it cannot read by its creation', () => {
    expect(
      linkedWalletOf(
        row('wallet-1', 5, {
          credentialData: data({
            credential_type: 'x'.repeat(513),
            issuer: 'https://a\u202e.example',
          }),
        })
      )
    ).toEqual({ id: 'wallet-1', linkedAt: 1_800_000_000_000 });
    expect(
      linkedWalletOf(row('wallet-2', 5, { credentialData: { unknown: true } }))
    ).toEqual({
      id: 'wallet-2',
      linkedAt: 5,
    });
  });
});

describe('pageLinkedWallets', () => {
  const page = async (rows: unknown[], limit: number, cursor?: string) =>
    pageLinkedWallets(
      {
        repositories: {
          userCredentials: { findAllByUserId: vi.fn(async () => rows) },
        },
      } as never,
      REALM,
      USER,
      { list: 'account.wallets', limit, cursor }
    );

  it('lists only the wallets of this realm, newest first, page by page', async () => {
    const id = (last: number) => `0190f0e0-0000-7000-8000-00000000000${last}`;
    const rows = [
      row(id(1), 1),
      row(id(2), 3),
      row(id(3), 3),
      row('password', 9, { providerType: 'password' }),
      row('elsewhere', 9, { realmId: 'realm-2' }),
    ];
    const first = await page(rows, 2);
    expect(first.items.map((item) => item.id)).toEqual([id(3), id(2)]);
    expect(first.nextCursor).toEqual(expect.any(String));
    const second = await page(rows, 2, first.nextCursor as string);
    expect(second.items.map((item) => item.id)).toEqual([id(1)]);
    expect(second.nextCursor).toBeNull();
  });
});

describe('unlinkWallet', () => {
  const ended: string[] = [];
  const revokeAllForUser = vi.fn(async (_input: unknown) => {
    ended.push('sessions');
    return { sessions: [] };
  });
  const fastify = {
    db: {
      transaction: async (work: (tx: unknown) => Promise<unknown>) => {
        const outcome = await work('tx');
        ended.push('commit');
        return outcome;
      },
    },
    redis: {
      time: async () => ['1798000000', '0'],
      set: async () => void ended.push('cutoff'),
    },
    sessionService: { revokeAllForUser },
    repositories: {
      users: { ownContactAddress: async () => 'ada@example.com' },
      authorizationCodes: {
        invalidateForUser: async () => void ended.push('codes'),
      },
      refreshTokens: {
        revokeAllForUser: async () => void ended.push('families'),
      },
    },
  } as never;
  const request = {} as FastifyRequest;
  const sendUncounted = vi.fn();
  const realm = testRealm({ id: REALM });
  const input = {
    realm,
    userId: USER,
    credentialId: 'wallet-1',
    exceptSid: 'the-callers-session',
    mailer: { sendUncounted } as unknown as EngineMailer,
  };

  beforeEach(() => {
    removeAccountCredential.mockReset();
    sendUncounted.mockReset();
    ended.length = 0;
  });

  it('removes the wallet by id as its owner, never the last way in, in one transaction', async () => {
    removeAccountCredential.mockResolvedValue({ kind: 'removed' });
    expect(await unlinkWallet(fastify, request, input)).toEqual({
      kind: 'unlinked',
    });
    expect(removeAccountCredential).toHaveBeenCalledWith(
      fastify,
      request,
      'tx',
      { realmId: REALM, userId: USER },
      'store',
      { type: 'wallet', id: 'wallet-1' },
      { lastWayIn: true, secondFactorRequired: false, event: { actor: 'user' } }
    );
    expect(sendUncounted).toHaveBeenCalledExactlyOnceWith(
      realm,
      'ada@example.com',
      {
        template: 'wallet_unlinked',
      }
    );
    expect(ended).toEqual([
      'codes',
      'families',
      'cutoff',
      'commit',
      'cutoff',
      'sessions',
      'codes',
      'families',
    ]);
    expect(revokeAllForUser).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        userId: USER,
        reason: 'reset',
        exceptSid: 'the-callers-session',
      })
    );
  });

  it('passes on what the removal refuses', async () => {
    for (const kind of ['not_found', 'last_credential'] as const) {
      removeAccountCredential.mockResolvedValue({ kind });
      expect(await unlinkWallet(fastify, request, input)).toEqual({ kind });
    }
    expect(sendUncounted).not.toHaveBeenCalled();
    expect(ended).toEqual(['commit', 'commit']);
  });
});
