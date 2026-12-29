import { describe, expect, it } from 'vitest';

import { QAUTH_MAIL_LOGO_IMAGE } from '../templates/qauth-logo';
import {
  DEFAULT_MAIL_BRAND,
  isSameOriginPath,
  mailImagesOf,
  resolveMailBrand,
} from './brand';
import {
  isMailBaseUrl,
  isMailPass,
  mailLink,
  mailPassUrl,
  mailSecurityLogUrl,
} from './links';

describe('resolveMailBrand (#637)', () => {
  it('keeps every member in shape', () => {
    expect(
      resolveMailBrand({
        name: 'Acme',
        logo: { path: '/assets/logo.png', width: 100, height: 30 },
        colors: { primary: '#123456', background: '#abcdef' },
        footer: 'Acme Inc.',
      })
    ).toEqual({
      name: 'Acme',
      logo: { path: '/assets/logo.png', width: 100, height: 30 },
      colors: { primary: '#123456', background: '#abcdef' },
      footer: 'Acme Inc.',
    });
  });

  it('falls back to the defaults for a realm that set nothing', () => {
    expect(resolveMailBrand(undefined)).toEqual(DEFAULT_MAIL_BRAND);
    expect(resolveMailBrand(null)).toEqual(DEFAULT_MAIL_BRAND);
    expect(resolveMailBrand({})).toEqual(DEFAULT_MAIL_BRAND);
  });

  it.each([
    '//evil.example/logo.png',
    'https://evil.example/logo.png',
    '/\\evil.example/logo.png',
    '/assets/../../logo.png',
    '/assets/%2e%2e/logo.png',
    '/logo.png?x=1',
    '/logo.png#x',
    'logo.png',
    '',
  ])('drops a logo at %s, which could leave the realm origin', (path) => {
    expect(isSameOriginPath(path)).toBe(false);
    expect(
      resolveMailBrand({ name: 'Acme', logo: { path, width: 10, height: 10 } })
        .logo
    ).toBe(undefined);
    // Under QAuth's name, QAuth's logo stands in.
    expect(
      resolveMailBrand({ logo: { path, width: 10, height: 10 } }).logo
    ).toBe(DEFAULT_MAIL_BRAND.logo);
  });

  it('drops a logo of an impossible size', () => {
    expect(
      resolveMailBrand({
        name: 'Acme',
        logo: { path: '/l.png', width: 0, height: 10 },
      }).logo
    ).toBeUndefined();
    expect(
      resolveMailBrand({
        name: 'Acme',
        logo: { path: '/l.png', width: 10, height: 4096 },
      }).logo
    ).toBeUndefined();
  });

  describe('an uploaded logo (#693)', () => {
    const PNG = Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      Buffer.from('pixels'),
    ]);

    it.each([
      [100, 30, 100, 30],
      [2048, 2048, 48, 48],
      [1000, 100, 200, 20],
      [2048, 1, 200, 1],
    ])(
      'is carried in the mail: %i × %i is drawn at %i × %i',
      (width, height, w, h) => {
        const brand = resolveMailBrand({
          name: 'Acme',
          logo: { png: PNG, width, height },
        });
        expect(brand.logo).toMatchObject({ width: w, height: h });
        expect(mailImagesOf(brand)).toEqual([
          {
            contentId: 'brand-logo@qauth.mail',
            filename: 'logo.png',
            contentType: 'image/png',
            content: PNG,
          },
        ]);
      }
    );

    it('takes the place of QAuth’s mark, whatever the name', () => {
      const brand = resolveMailBrand({
        logo: { png: PNG, width: 10, height: 10 },
      });
      expect(mailImagesOf(brand)[0]?.content).toBe(PNG);
    });

    it.each([
      ['no PNG', Buffer.from('<svg onload="alert(1)"/>')],
      ['no bytes', 'iVBORw0KGgo='],
      ['too large', Buffer.concat([PNG, Buffer.alloc(1_048_576)])],
    ])('is dropped when it is %s', (_why, png) => {
      expect(
        resolveMailBrand({ name: 'Acme', logo: { png, width: 10, height: 10 } })
          .logo
      ).toBeUndefined();
    });
  });

  it('keeps a primary only when a button’s label and a link can be read with it (#693)', () => {
    // Legible on the brand's own black background, not on the mail's white card.
    const colors = { primary: '#ffff00', background: '#000000' };
    expect(resolveMailBrand({ colors }).colors).toEqual({
      primary: DEFAULT_MAIL_BRAND.colors.primary,
      background: '#000000',
    });
  });

  it('gives QAuth’s logo to QAuth’s name only', () => {
    expect(DEFAULT_MAIL_BRAND.logo).toMatchObject({ width: 28, height: 28 });
    expect(mailImagesOf(DEFAULT_MAIL_BRAND)).toEqual([QAUTH_MAIL_LOGO_IMAGE]);
    expect(resolveMailBrand({ colors: { primary: '#123456' } }).logo).toBe(
      DEFAULT_MAIL_BRAND.logo
    );
    const acme = resolveMailBrand({ name: 'Acme' });
    expect(acme.logo).toBeUndefined();
    expect(mailImagesOf(acme)).toEqual([]);
  });

  it('carries QAuth’s logo as a PNG of three pixels to a point', () => {
    const png = QAUTH_MAIL_LOGO_IMAGE.content;
    expect(png.subarray(0, 8)).toEqual(
      Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])
    );
    // The IHDR chunk: width, then height, big-endian, after the signature and chunk header.
    expect(png.readUInt32BE(16)).toBe(84);
    expect(png.readUInt32BE(20)).toBe(84);
    expect(QAUTH_MAIL_LOGO_IMAGE.contentId).toMatch(
      /^[a-z0-9.-]+@[a-z0-9.-]+$/
    );
  });

  it('keeps a name as long as the realm’s sender name may be', () => {
    // `mail.fromName` takes up to 100 characters; none falls back to QAuth's name and mark.
    const name = 'n'.repeat(100);
    expect(resolveMailBrand({ name })).toMatchObject({ name });
    expect(resolveMailBrand({ name }).logo).toBeUndefined();
    expect(resolveMailBrand({ name: 'delur.io' })).toMatchObject({
      name: 'delur.io',
    });
    expect(resolveMailBrand({ name: 'delur.io' }).logo).toBeUndefined();
  });

  it('keeps only colours of the stored form', () => {
    const brand = resolveMailBrand({
      colors: { primary: 'red', background: '#ABCDEF' },
    });
    expect(brand.colors).toEqual(DEFAULT_MAIL_BRAND.colors);
  });

  it('strips control and bidirectional characters from the strings', () => {
    const brand = resolveMailBrand({ name: 'Ac‮me\u0000 Inc', footer: '⁦x⁩' });
    expect(brand.name).toBe('Ac me Inc');
    expect(brand.footer).toBe('x');
  });

  it('drops a string too long or not a string', () => {
    expect(resolveMailBrand({ name: 'x'.repeat(101) }).name).toBe(
      DEFAULT_MAIL_BRAND.name
    );
    expect(resolveMailBrand({ name: 42 }).name).toBe(DEFAULT_MAIL_BRAND.name);
    expect(
      resolveMailBrand({ footer: 'x'.repeat(281) }).footer
    ).toBeUndefined();
  });
});

describe('the mail links (#637)', () => {
  it('builds the pass link on the realm issuer', () => {
    const pass = 'p'.repeat(43);
    expect(mailPassUrl('https://auth.example', pass)).toBe(
      `https://auth.example/auth/pass?pass=${pass}`
    );
    expect(mailPassUrl('https://auth.example/realms/a', pass)).toBe(
      `https://auth.example/realms/a/auth/pass?pass=${pass}`
    );
  });

  it('builds the security-log link on the realm issuer (#693)', () => {
    expect(mailSecurityLogUrl('https://auth.example/realms/a')).toBe(
      'https://auth.example/realms/a/auth/security-log'
    );
    expect(() => mailSecurityLogUrl('https://auth.example?x=1')).toThrow();
  });

  it('refuses a pass out of shape', () => {
    expect(isMailPass('p'.repeat(42))).toBe(false);
    expect(isMailPass('p'.repeat(42) + '=')).toBe(false);
    expect(() => mailPassUrl('https://auth.example', 'p'.repeat(44))).toThrow();
  });

  it('refuses a path that would leave the issuer', () => {
    expect(() => mailLink('https://auth.example', '//evil.example')).toThrow();
    expect(() => mailLink('https://auth.example', 'evil')).toThrow();
  });

  it('takes only an issuer as the base', () => {
    expect(isMailBaseUrl('https://auth.example')).toBe(true);
    expect(isMailBaseUrl('http://localhost:3000')).toBe(true);
    expect(isMailBaseUrl('https://auth.example/')).toBe(false);
    expect(isMailBaseUrl('ftp://auth.example')).toBe(false);
    expect(isMailBaseUrl('not a url')).toBe(false);
  });
});
