import { describe, expect, it } from 'vitest';

import {
  DEFAULT_INTERNAL_HOST,
  DEFAULT_INTERNAL_PORT,
  INTERNAL_PEER_ROLE_NAMES,
  internalListenerEnvSchema,
  isInternalPeerRole,
  METRICS_PEER_ROLE,
  parseCertificateFingerprint,
  parsePeerSan,
  peerSanKey,
} from './internal-listener';

/** The internal listener's settings (issue #496). */

describe('parsePeerSan', () => {
  it('reads a value with a colon as a URI SAN, exactly as written', () => {
    expect(parsePeerSan('spiffe://example.org/qauth/Web')).toEqual({
      san: { type: 'uri', value: 'spiffe://example.org/qauth/Web' },
    });
    expect(parsePeerSan('urn:qauth:peer:web')).toEqual({
      san: { type: 'uri', value: 'urn:qauth:peer:web' },
    });
  });

  it('reads any other value as a DNS name, in lower case', () => {
    expect(parsePeerSan('API.qauth.Internal')).toEqual({
      san: { type: 'dns', value: 'api.qauth.internal' },
    });
    expect(parsePeerSan('signer')).toEqual({
      san: { type: 'dns', value: 'signer' },
    });
  });

  it('refuses a wildcard, an IP address and a value that is neither', () => {
    for (const value of [
      '*.qauth.internal',
      '10.0.0.7',
      '::1',
      '[::1]',
      'fe80::1',
      'api..internal',
      '-api.internal',
      'api_internal',
      '__proto__',
      'spiffe ://example.org/web',
      'spiffe://example.org/we b',
      '://missing-scheme',
      '',
      `${'a'.repeat(2049)}`,
    ]) {
      expect('problem' in parsePeerSan(value), value).toBe(true);
    }
  });

  it('keys a DNS name without regard to case and a URI exactly', () => {
    expect(peerSanKey({ type: 'dns', value: 'Web.Internal' })).toBe(
      'dns:web.internal'
    );
    expect(peerSanKey({ type: 'uri', value: 'spiffe://x/Web' })).toBe(
      'uri:spiffe://x/Web'
    );
  });
});

describe('internalListenerEnvSchema', () => {
  it('binds to loopback on its default port, with no peer, when nothing is set', () => {
    const parsed = internalListenerEnvSchema.parse({});
    expect(parsed.INTERNAL_HOST).toBe(DEFAULT_INTERNAL_HOST);
    expect(DEFAULT_INTERNAL_HOST).toBe('127.0.0.1');
    expect(parsed.INTERNAL_PORT).toBe(DEFAULT_INTERNAL_PORT);
    expect(DEFAULT_INTERNAL_PORT).toBe(3443);
    expect(parsed.INTERNAL_PEER_ROLES.size).toBe(0);
  });

  it('reads blank settings as unset', () => {
    const parsed = internalListenerEnvSchema.parse({
      INTERNAL_HOST: ' ',
      INTERNAL_PORT: '',
      INTERNAL_PEER_ROLES: '  ',
    });
    expect(parsed.INTERNAL_HOST).toBe(DEFAULT_INTERNAL_HOST);
    expect(parsed.INTERNAL_PORT).toBe(DEFAULT_INTERNAL_PORT);
    expect(parsed.INTERNAL_PEER_ROLES.size).toBe(0);
  });

  it('reads SIGNER_SAN as a peer SAN, and leaves a blank one unset (#497)', () => {
    expect(internalListenerEnvSchema.parse({}).SIGNER_SAN).toBeUndefined();
    expect(
      internalListenerEnvSchema.parse({ SIGNER_SAN: ' ' }).SIGNER_SAN
    ).toBeUndefined();
    for (const value of [
      'signer.qauth.internal',
      'spiffe://example.org/qauth/signer',
    ]) {
      expect(
        internalListenerEnvSchema.parse({ SIGNER_SAN: value }).SIGNER_SAN
      ).toBe(value);
    }
    for (const value of ['10.0.0.5', '*.qauth.internal', 'not a san']) {
      const result = internalListenerEnvSchema.safeParse({ SIGNER_SAN: value });
      expect(result.success, value).toBe(false);
      expect(result.error?.issues[0]?.path).toEqual(['SIGNER_SAN']);
      expect(result.error?.issues[0]?.message).toMatch(/^SIGNER_SAN: /);
    }
  });

  it('refuses a port out of range', () => {
    for (const value of ['0', '65536', 'https']) {
      const result = internalListenerEnvSchema.safeParse({
        INTERNAL_PORT: value,
      });
      expect(result.success, value).toBe(false);
      expect(result.error?.issues[0]?.path).toEqual(['INTERNAL_PORT']);
    }
  });

  it('maps each SAN to its role', () => {
    const { INTERNAL_PEER_ROLES: roles } = internalListenerEnvSchema.parse({
      INTERNAL_PEER_ROLES: JSON.stringify({
        'spiffe://example.org/qauth/web': 'web',
        'API.qauth.internal': 'api',
        'delivery.qauth.internal': 'delivery',
      }),
    });
    expect([...roles]).toEqual([
      ['uri:spiffe://example.org/qauth/web', 'web'],
      ['dns:api.qauth.internal', 'api'],
      ['dns:delivery.qauth.internal', 'delivery'],
    ]);
  });

  it('maps a metrics scraper to the metrics peer role, which is no service role (#500)', () => {
    const { INTERNAL_PEER_ROLES: roles } = internalListenerEnvSchema.parse({
      INTERNAL_PEER_ROLES: JSON.stringify({
        'spiffe://example.org/prometheus': 'metrics',
      }),
    });
    expect([...roles]).toEqual([
      ['uri:spiffe://example.org/prometheus', METRICS_PEER_ROLE],
    ]);
    expect(INTERNAL_PEER_ROLE_NAMES).toEqual([
      'web',
      'api',
      'admin',
      'delivery',
      'metrics',
    ]);
    expect(isInternalPeerRole('metrics')).toBe(true);
    expect(isInternalPeerRole('signer')).toBe(true);
    expect(isInternalPeerRole('all')).toBe(false);
  });

  it('accepts two spellings of one DNS name that name the same role', () => {
    const { INTERNAL_PEER_ROLES: roles } = internalListenerEnvSchema.parse({
      INTERNAL_PEER_ROLES: JSON.stringify({
        'web.internal': 'web',
        'WEB.internal': 'web',
      }),
    });
    expect([...roles]).toEqual([['dns:web.internal', 'web']]);
  });

  it.each([
    ['not JSON', '{web.internal: web}', 'must be a JSON object'],
    ['an array', '["web.internal"]', 'JSON object keyed by SAN'],
    ['a string', '"web.internal"', 'JSON object keyed by SAN'],
    ['null', 'null', 'JSON object keyed by SAN'],
    ['an unknown role', '{"web.internal":"browser"}', 'must name one role'],
    ['all', '{"web.internal":"all"}', 'must name one role'],
    ['a role list', '{"web.internal":["web","api"]}', 'must name one role'],
    [
      'the signer role',
      '{"signer.internal":"signer"}',
      'names signer: the signer serves',
    ],
    ['a wildcard SAN', '{"*.internal":"web"}', 'no wildcard'],
    ['an IP SAN', '{"10.1.2.3":"web"}', 'an IP address is not a peer name'],
    ['the prototype', '{"__proto__":"web"}', '"__proto__"'],
    [
      'one DNS name in two roles',
      '{"web.internal":"web","Web.Internal":"api"}',
      'to both web and api',
    ],
  ])('refuses %s, naming the variable', (_case, value, message) => {
    const result = internalListenerEnvSchema.safeParse({
      INTERNAL_PEER_ROLES: value,
    });
    expect(result.success).toBe(false);
    expect(result.error?.issues[0]?.path).toEqual(['INTERNAL_PEER_ROLES']);
    expect(result.error?.issues[0]?.message).toContain('INTERNAL_PEER_ROLES');
    expect(result.error?.issues[0]?.message).toContain(message);
  });

  it('refuses more SANs than it takes', () => {
    const many = Object.fromEntries(
      Array.from({ length: 257 }, (_, index) => [
        `peer-${index}.internal`,
        'web',
      ])
    );
    const result = internalListenerEnvSchema.safeParse({
      INTERNAL_PEER_ROLES: JSON.stringify(many),
    });
    expect(result.error?.issues[0]?.message).toContain('more than the 256');
  });
});

/** A SHA-256 fingerprint as Node.js writes one, and another. */
const FINGERPRINT = Array.from({ length: 32 }, (_, index) =>
  (0xa0 + index).toString(16).toUpperCase()
).join(':');
const OTHER_FINGERPRINT = FINGERPRINT.replace(/^A0/, 'FF');

describe('parseCertificateFingerprint (#1859)', () => {
  it('reads the four ways to write a fingerprint as the same certificate', () => {
    const bare = FINGERPRINT.replaceAll(':', '');
    for (const text of [
      FINGERPRINT,
      FINGERPRINT.toLowerCase(),
      bare,
      bare.toLowerCase(),
    ]) {
      expect(parseCertificateFingerprint(text), text).toBe(FINGERPRINT);
    }
  });

  it("takes a fingerprint copied whole from openssl's output or from the server's log", () => {
    for (const text of [
      `sha256 Fingerprint=${FINGERPRINT}`,
      `SHA256 Fingerprint=${FINGERPRINT}`,
      `sha256:${FINGERPRINT}`,
      `sha256:${FINGERPRINT.replaceAll(':', '').toLowerCase()}`,
    ]) {
      expect(parseCertificateFingerprint(text), text).toBe(FINGERPRINT);
    }
  });

  it('refuses anything else', () => {
    const bare = FINGERPRINT.replaceAll(':', '');
    for (const text of [
      '',
      'sha256:',
      bare.slice(2),
      `${bare}00`,
      `${FINGERPRINT}:00`,
      FINGERPRINT.slice(0, -1),
      `${FINGERPRINT}:`,
      // A SHA-1 fingerprint.
      bare.slice(0, 40),
      `sha1:${bare.slice(0, 40)}`,
      // Colons in some places only.
      FINGERPRINT.replace(':', ''),
      FINGERPRINT.replaceAll(':', '-'),
      FINGERPRINT.replace('A0', 'G0'),
      `${FINGERPRINT}\n`,
    ]) {
      expect(parseCertificateFingerprint(text), text).toBeUndefined();
    }
  });
});

describe('INTERNAL_TLS_DENIED_CERTIFICATES (#1859)', () => {
  it('denies no certificate when unset or blank', () => {
    for (const environment of [{}, { INTERNAL_TLS_DENIED_CERTIFICATES: ' ' }]) {
      expect(
        internalListenerEnvSchema.parse(environment)
          .INTERNAL_TLS_DENIED_CERTIFICATES.size
      ).toBe(0);
    }
  });

  it('lists each certificate once, however it is written', () => {
    const { INTERNAL_TLS_DENIED_CERTIFICATES: denied } =
      internalListenerEnvSchema.parse({
        INTERNAL_TLS_DENIED_CERTIFICATES: `${FINGERPRINT}, sha256:${OTHER_FINGERPRINT} ,${FINGERPRINT.replaceAll(':', '').toLowerCase()}`,
      });
    expect([...denied]).toEqual([FINGERPRINT, OTHER_FINGERPRINT]);
  });

  it('refuses the boot for each entry that is no fingerprint, naming the setting and the entry', () => {
    const short = FINGERPRINT.slice(3);
    const result = internalListenerEnvSchema.safeParse({
      INTERNAL_TLS_DENIED_CERTIFICATES: `${short},${FINGERPRINT},web.crt`,
    });
    expect(result.success).toBe(false);
    expect(result.error?.issues.map((issue) => issue.path)).toEqual([
      ['INTERNAL_TLS_DENIED_CERTIFICATES'],
      ['INTERNAL_TLS_DENIED_CERTIFICATES'],
    ]);
    const messages = result.error?.issues.map((issue) => issue.message) ?? [];
    expect(messages[0]).toContain(
      `INTERNAL_TLS_DENIED_CERTIFICATES entry "${short}" is not a SHA-256 fingerprint`
    );
    expect(messages[1]).toContain(
      'INTERNAL_TLS_DENIED_CERTIFICATES entry "web.crt" is not a SHA-256 fingerprint'
    );
  });

  it('refuses an empty entry', () => {
    for (const value of [',', `${FINGERPRINT},`]) {
      const result = internalListenerEnvSchema.safeParse({
        INTERNAL_TLS_DENIED_CERTIFICATES: value,
      });
      expect(result.error?.issues[0]?.message, value).toBe(
        'INTERNAL_TLS_DENIED_CERTIFICATES has an empty entry; list fingerprints separated by single commas'
      );
    }
  });
});
