import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { adminUserListQuerySchema, realmCanMail } from './account-routes';

vi.mock('../../../config/env', () => ({ env: { NODE_ENV: 'test' } }));

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';

/** A request whose server holds `emailService`, and a log that records its warnings. */
function requestWith(
  emailService: { canSend: (...args: unknown[]) => Promise<boolean> } | null
) {
  const warnings: unknown[][] = [];
  const request = {
    server: {
      hasDecorator: (name: string) =>
        name === 'emailService' && emailService !== null,
      emailService,
    },
    log: { warn: (...args: unknown[]) => warnings.push(args) },
  } as unknown as FastifyRequest;
  return { request, warnings };
}

describe('whether an invitation can be mailed from this server (#1322)', () => {
  it('asks the realm mail sender, a mock counting outside production', async () => {
    const canSend = vi.fn(async () => true);
    const { request } = requestWith({ canSend });
    expect(await realmCanMail(request, REALM)).toBe(true);
    expect(canSend).toHaveBeenCalledWith(REALM, { mockSends: true });
  });

  it('refuses where no mail sender is registered', async () => {
    expect(await realmCanMail(requestWith(null).request, REALM)).toBe(false);
  });

  it('refuses, and logs no value, where the transport cannot be opened: a secret the signer does not open for the admin role', async () => {
    const refusal = Object.assign(
      new Error(
        'The signer refused decrypt for realm_secrets:mail.smtp.password'
      ),
      { name: 'SignerAccessDeniedError' }
    );
    const { request, warnings } = requestWith({
      canSend: async () => {
        throw refusal;
      },
    });
    expect(await realmCanMail(request, REALM)).toBe(false);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]?.[0]).toEqual({
      realmId: REALM,
      error: 'SignerAccessDeniedError',
    });
  });
});

describe('the user list query (#1322)', () => {
  it('refuses a control character in a filter, which Postgres would refuse as a parameter', () => {
    for (const member of ['q', 'attribute', 'credentialType']) {
      expect(
        adminUserListQuerySchema.safeParse({ [member]: 'a\u0000b' }).success,
        member
      ).toBe(false);
    }
    expect(
      adminUserListQuerySchema.safeParse({
        attribute: 'dept',
        attributeValue: 'x\u0007',
      }).success
    ).toBe(false);
    expect(
      adminUserListQuerySchema.safeParse({ q: 'Grace Hopper' }).success
    ).toBe(true);
  });

  it('refuses an attribute value without its attribute', () => {
    expect(
      adminUserListQuerySchema.safeParse({ attributeValue: 'sales' }).success
    ).toBe(false);
    expect(
      adminUserListQuerySchema.safeParse({
        attribute: 'dept',
        attributeValue: 'sales',
      }).success
    ).toBe(true);
  });
});
