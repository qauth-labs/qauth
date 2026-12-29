import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import type { MailRealm } from './engine-mail';
import {
  countUnsentNotice,
  noticeAddressOf,
  tellAccount,
} from './security-notice';

const REALM = {
  id: '9a1f6a1e-5a5b-4c1a-9a7e-3d1c1c2b0a01',
  issuer: 'https://auth.example.com',
} as unknown as MailRealm;
const USER = '0199fa20-5e1a-7000-8000-000000000001';
const ADDRESS = 'owner@example.com';

function harness(address: string | null) {
  const ownContactAddress = vi.fn(async () => address);
  const inc = vi.fn();
  const error = vi.fn();
  const mailer = { sendUncounted: vi.fn() };
  const fastify = {
    repositories: { users: { ownContactAddress } },
    metrics: { securityNotices: { inc } },
    log: { error },
  } as unknown as FastifyInstance;
  return { fastify, ownContactAddress, inc, error, mailer };
}

describe('where a security notice goes (#693)', () => {
  it('goes to the contact address of the account’s own row, by realm and user', async () => {
    const h = harness(ADDRESS);

    await tellAccount(h.fastify, h.mailer, REALM, USER, {
      template: 'totp_removed',
    });

    expect(h.ownContactAddress).toHaveBeenCalledExactlyOnceWith(REALM.id, USER);
    expect(h.mailer.sendUncounted).toHaveBeenCalledExactlyOnceWith(
      REALM,
      ADDRESS,
      {
        template: 'totp_removed',
      }
    );
    // The realm's mail service counts what became of it.
    expect(h.inc).not.toHaveBeenCalled();
  });

  it('mails nobody and counts the notice when the account has no contact address', async () => {
    const h = harness(null);

    expect(await noticeAddressOf(h.fastify, REALM.id, USER)).toBeUndefined();
    await tellAccount(h.fastify, h.mailer, REALM, USER, {
      template: 'totp_removed',
    });

    expect(h.mailer.sendUncounted).not.toHaveBeenCalled();
    expect(h.inc).toHaveBeenCalledExactlyOnceWith({
      notice: 'credential_removed',
      result: 'no_address',
    });
  });

  it('never rejects: an address that cannot be read is logged, and the notice counted as failed', async () => {
    const h = harness(ADDRESS);
    h.ownContactAddress.mockRejectedValueOnce(new Error('database down'));

    await expect(
      tellAccount(h.fastify, h.mailer, REALM, USER, {
        template: 'password_changed',
      })
    ).resolves.toBeUndefined();

    expect(h.mailer.sendUncounted).not.toHaveBeenCalled();
    expect(h.error).toHaveBeenCalledExactlyOnceWith(
      {
        err: expect.any(Error),
        realmId: REALM.id,
        template: 'password_changed',
      },
      'an account changed, but its security notice failed'
    );
    expect(h.inc).toHaveBeenCalledExactlyOnceWith({
      notice: 'password_changed',
      result: 'failed',
    });
  });

  it('counts no mail that is no notice', () => {
    const h = harness(null);
    countUnsentNotice(h.fastify, null, 'failed');
    expect(h.inc).not.toHaveBeenCalled();
    countUnsentNotice(h.fastify, 'account_deleted', 'failed');
    expect(h.inc).toHaveBeenCalledExactlyOnceWith({
      notice: 'account_deleted',
      result: 'failed',
    });
  });
});
