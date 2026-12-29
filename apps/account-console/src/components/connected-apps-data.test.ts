import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  connectedAppRemoveInputOf,
  connectedAppsOf,
  hostParts,
  plainText,
} from './connected-apps-data';

/**
 * The connected apps as the page reads them from the account API's answer
 * (#691): what the server verified first, nothing claimed about an app it
 * cannot read, and no value an app chose able to fail the page.
 */

const A = '4c0e1d2f-3a4b-4c5d-8e6f-7a8b9c0d1e2f';

const VERIFIED = {
  kind: 'cimd',
  verifiedDomain: {
    host: 'notes.example.com',
    registrableDomain: 'example.com',
    sharedHosting: false,
  },
  declaredName: 'Example Notes',
  newClient: false,
};

const item = (client: unknown, extra: Record<string, unknown> = {}) => ({
  id: A,
  client_id: 'https://notes.example.com/client.json',
  client_name: 'Raw Name',
  client,
  scopes: ['openid', 'notes:read'],
  grantedAt: '2026-12-12T15:03:27Z',
  ...extra,
});

/** The one app of an answer that lists `client`. */
const read = (client: unknown, extra: Record<string, unknown> = {}) =>
  connectedAppsOf({ items: [item(client, extra)], nextCursor: null })?.items[0];

describe('connectedAppsOf', () => {
  it('reads the published contract’s own example', () => {
    const { paths } = JSON.parse(
      readFileSync(
        join(
          import.meta.dirname,
          '../../../docs-site/public/account/v1-rc.1/openapi.json'
        ),
        'utf8'
      )
    ) as {
      paths: {
        '/account/v1-rc.1/consents': {
          get: {
            responses: {
              200: { content: { 'application/json': { example: unknown } } };
            };
          };
        };
      };
    };
    const { content } = paths['/account/v1-rc.1/consents'].get.responses[200];
    expect(
      connectedAppsOf(content['application/json'].example)?.items
    ).toMatchObject([
      {
        verified: {
          how: 'published',
          host: 'app.example.com',
          registrableDomain: 'example.com',
        },
        declaredName: 'Example Notes',
        newClient: false,
        scopes: ['openid', 'profile', 'notes:read'],
      },
    ]);
  });

  it('reads an app by what the server verified, and drops the raw name', () => {
    expect(
      connectedAppsOf({ items: [item(VERIFIED)], nextCursor: 'bmV4dA' })
    ).toEqual({
      items: [
        {
          id: A,
          clientId: 'https://notes.example.com/client.json',
          verified: {
            how: 'published',
            host: 'notes.example.com',
            registrableDomain: 'example.com',
            sharedHosting: false,
          },
          declaredName: 'Example Notes',
          newClient: false,
          scopes: ['openid', 'notes:read'],
          grantedAt: '2026-12-12T15:03:27Z',
        },
      ],
      nextCursor: 'bmV4dA',
    });
    expect(read({ ...VERIFIED, kind: 'admin_registered' })?.verified?.how).toBe(
      'operator'
    );
    expect(read({ kind: 'unverified', newClient: true })).toMatchObject({
      newClient: true,
    });
  });

  it('claims nothing about an app it was told nothing verified of', () => {
    const { verifiedDomain } = VERIFIED;
    for (const client of [
      undefined,
      null,
      'cimd',
      {},
      { kind: 'unverified', newClient: false },
      // A domain beside a kind that has none, or that the page does not know.
      { ...VERIFIED, kind: 'unverified' },
      { ...VERIFIED, kind: 'federation' },
      { ...VERIFIED, kind: 'platform_verified' },
      { kind: 'cimd', newClient: false },
      {
        ...VERIFIED,
        verifiedDomain: { ...verifiedDomain, host: 'Notes.Example.com' },
      },
      {
        ...VERIFIED,
        verifiedDomain: { ...verifiedDomain, host: 'nоtes.example.com' },
      },
      {
        ...VERIFIED,
        verifiedDomain: { ...verifiedDomain, host: 'example.com/evil' },
      },
      {
        ...VERIFIED,
        verifiedDomain: { ...verifiedDomain, registrableDomain: '' },
      },
    ]) {
      const app = read(client);
      expect(app, JSON.stringify(client)).toBeDefined();
      expect(app?.verified, JSON.stringify(client)).toBeUndefined();
    }
  });

  it('flags a host whose shared hosting flag is missing', () => {
    const { host, registrableDomain } = VERIFIED.verifiedDomain;
    expect(
      read({ ...VERIFIED, verifiedDomain: { host, registrableDomain } })
        ?.verified?.sharedHosting
    ).toBe(true);
  });

  it('lets nothing an app chose fail the page: its name, its id and its scopes', () => {
    const many = Array.from({ length: 300 }, (_, index) => `scope:${index}`);
    expect(
      read(
        { kind: 'unverified', declaredName: 'x'.repeat(5000) },
        { scopes: many }
      )
    ).toMatchObject({ declaredName: 'x'.repeat(5000), scopes: many });
    expect(
      read(VERIFIED, { client_id: `https://${'a'.repeat(4000)}` })
    ).toBeDefined();
    expect(
      read({ kind: 'unverified', declaredName: 7 })?.declaredName
    ).toBeUndefined();
    expect(
      read({ kind: 'unverified', declaredName: '' })?.declaredName
    ).toBeUndefined();
  });

  it('refuses an answer that is no page of consents', () => {
    for (const answer of [
      null,
      [],
      { items: 'none', nextCursor: null },
      { items: [], nextCursor: 3 },
      { items: [], nextCursor: 'not a cursor' },
      { items: [], nextCursor: '' },
      { items: [item(VERIFIED, { id: 'not-an-id' })], nextCursor: null },
      { items: [item(VERIFIED, { client_id: 7 })], nextCursor: null },
      { items: [item(VERIFIED, { scopes: 'openid' })], nextCursor: null },
      { items: [item(VERIFIED, { scopes: ['openid', 7] })], nextCursor: null },
      { items: [item(VERIFIED, { grantedAt: 'yesterday' })], nextCursor: null },
      {
        items: Array.from({ length: 201 }, () => item(VERIFIED)),
        nextCursor: null,
      },
    ]) {
      expect(
        connectedAppsOf(answer),
        JSON.stringify(answer)?.slice(0, 80)
      ).toBeUndefined();
    }
  });
});

describe('hostParts', () => {
  const parts = (host: string, registrableDomain: string) =>
    hostParts({
      how: 'published',
      host,
      registrableDomain,
      sharedHosting: false,
    });

  it('highlights the registrable domain, and only when the host ends in it', () => {
    expect(parts('notes.example.com', 'example.com')).toEqual({
      prefix: 'notes.',
      registrable: 'example.com',
    });
    expect(parts('example.com', 'example.com')).toEqual({
      prefix: '',
      registrable: 'example.com',
    });
    expect(parts('evilexample.com', 'example.com')).toEqual({
      prefix: 'evilexample.com',
      registrable: '',
    });
  });
});

describe('plainText', () => {
  it('writes out the characters that could reorder a line or hide', () => {
    expect(plainText('Ex\u202Eample\u200B\n')).toBe(
      'Ex\\u{202E}ample\\u{200B}\\u{000A}'
    );
    expect(plainText('Çağrı Notları')).toBe('Çağrı Notları');
  });
});

describe('connectedAppRemoveInputOf', () => {
  it('takes a consent id alone', () => {
    expect(connectedAppRemoveInputOf({ consentId: A })).toEqual({
      consentId: A,
    });
    expect(
      connectedAppRemoveInputOf({ consentId: A.toUpperCase() })
    ).toBeUndefined();
    expect(
      connectedAppRemoveInputOf({ consentId: '../sessions/end-all' })
    ).toBeUndefined();
    expect(
      connectedAppRemoveInputOf({ consentId: A, other: true })
    ).toBeUndefined();
    expect(connectedAppRemoveInputOf([A])).toBeUndefined();
  });
});
