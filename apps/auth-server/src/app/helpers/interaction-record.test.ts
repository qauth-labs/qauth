import { describe, expect, it } from 'vitest';

import {
  keepsUpstreamAttributes,
  keptMappedAttributes,
  type KeptUpstreamAttribute,
  UPSTREAM_LINK_ATTRIBUTES_MAX_BYTES,
  upstreamLinkSchema,
} from './interaction-record';

/**
 * What a `choosing` upstream link keeps for a new account (#670): what fits
 * the interaction record. The AuthMethod contract allows more, so a
 * provider's answer that does not fit offers no new account instead of
 * failing the record's write.
 */
describe('keepsUpstreamAttributes (#670)', () => {
  const attribute = (
    attrKey: string,
    attrValue: string
  ): KeptUpstreamAttribute => ({
    attrKey,
    attrValue,
    verified: false,
  });

  it('keeps the claims of an ordinary provider', () => {
    expect(
      keepsUpstreamAttributes([
        { attrKey: 'email', attrValue: 'ada@example.com', verified: true },
        attribute('name', 'Ada Lovelace'),
      ])
    ).toBe(true);
    expect(keepsUpstreamAttributes([])).toBe(true);
  });

  it.each([
    ['an empty value, which a plugin may answer', [attribute('nickname', '')]],
    [
      'more than 32 attributes',
      Array.from({ length: 33 }, (_, index) =>
        attribute(`claim_${index}`, 'x')
      ),
    ],
    [
      'more than the byte budget',
      Array.from({ length: 3 }, (_, index) =>
        attribute(
          `claim_${index}`,
          'x'.repeat(UPSTREAM_LINK_ATTRIBUTES_MAX_BYTES / 2)
        )
      ),
    ],
    [
      'an expiry before 1970',
      [
        {
          attrKey: 'email',
          attrValue: 'ada@example.com',
          verified: true,
          expiresAt: -1,
        },
      ],
    ],
  ])('keeps none of %s', (_label, attributes) => {
    expect(keepsUpstreamAttributes(attributes)).toBe(false);
  });
});

/**
 * What a link keeps of the provider's mapped attributes (#713): they share
 * the byte budget of its own ones, and one too many never keeps the person
 * from an account.
 */
describe('keptMappedAttributes (#713)', () => {
  const EMAIL = {
    attrKey: 'email',
    attrValue: 'ada@example.com',
    verified: true,
  };

  it('keeps every mapped attribute of an ordinary provider, in order, as the record holds them', () => {
    const mapped = [
      { attribute: 'department', value: 'Research' },
      { attribute: 'givenName', value: 'Ada' },
    ];
    const kept = keptMappedAttributes([EMAIL], mapped);
    expect(kept).toEqual(mapped);
    const identity = {
      provider: 'oidc_corp',
      name: 'Corp',
      externalSub: 'corp-user-1',
      iss: 'https://idp.example',
    };
    const link = {
      state: 'choosing',
      ...identity,
      create: true,
      attributes: [EMAIL],
    };
    expect(upstreamLinkSchema.parse({ ...link, mapped: kept })).toEqual({
      ...link,
      mapped,
    });
    // A record of a release before the mappers has none.
    expect(upstreamLinkSchema.parse(link)).toEqual(link);
    // The sign-in to an existing account carries them on, without the provider's own.
    const signingIn = { state: 'signing_in', ...identity };
    expect(upstreamLinkSchema.parse({ ...signingIn, mapped: kept })).toEqual({
      ...signingIn,
      mapped,
    });
    expect(upstreamLinkSchema.parse(signingIn)).toEqual(signingIn);
  });

  it('leaves out the ones that do not fit beside the attributes, and keeps the ones that do', () => {
    const own = [
      {
        ...EMAIL,
        attrValue: 'x'.repeat(UPSTREAM_LINK_ATTRIBUTES_MAX_BYTES - 600),
      },
    ];
    const kept = keptMappedAttributes(own, [
      { attribute: 'department', value: 'R'.repeat(255) },
      { attribute: 'team', value: '\u0000'.repeat(255) },
      { attribute: 'givenName', value: 'Ada' },
    ]);
    expect(kept.map(({ attribute }) => attribute)).toEqual([
      'department',
      'givenName',
    ]);
    expect(
      Buffer.byteLength(JSON.stringify(own), 'utf8') +
        Buffer.byteLength(JSON.stringify(kept), 'utf8')
    ).toBeLessThanOrEqual(UPSTREAM_LINK_ATTRIBUTES_MAX_BYTES + 2);
  });
});
