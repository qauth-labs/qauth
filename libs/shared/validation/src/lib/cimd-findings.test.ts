import { describe, expect, it } from 'vitest';

import {
  CIMD_FINDING_CODES,
  cimdDisabledFinding,
  cimdDocumentFindings,
  cimdFetchFinding,
  type CimdFetchProblem,
  type CimdFindingCode,
  cimdReservedClientIdFinding,
  type CimdRuleFinding,
  cimdTrustPolicyFindings,
  cimdUrlFindings,
  cimdVerdict,
  toCimdFinding,
} from './cimd-findings';

const URL_ = 'https://app.example.com/oauth/client.json';
const OPTIONS = { allowedRedirectSchemes: [] as string[] };

/** A document every rule passes. */
function doc(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    client_id: URL_,
    client_name: 'Example MCP client',
    redirect_uris: ['https://app.example.com/callback'],
    ...overrides,
  };
}

/** An EC P-256 public key. */
const PUBLIC_KEY = {
  kty: 'EC',
  crv: 'P-256',
  x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
};

function codesOf(
  findings: readonly { code: CimdFindingCode }[]
): CimdFindingCode[] {
  return findings.map((finding) => finding.code);
}

function documentCodes(json: unknown, options = OPTIONS): CimdFindingCode[] {
  return codesOf(cimdDocumentFindings(URL_, json, options).findings);
}

describe('cimdUrlFindings: the URL (CIMD -03 §3)', () => {
  it.each<[CimdFindingCode, string]>([
    ['url_too_long', `https://app.example.com/${'a'.repeat(2048)}`],
    ['url_characters', 'https://app.example.com/client metadata.json'],
    // The parser keeps each of these in a query as it is; no URI holds them (RFC 3986 §2).
    ['url_characters', 'https://app.example.com/client.json?a=\\'],
    ['url_characters', 'https://app.example.com/client.json?a={b}'],
    ['url_characters', 'https://app.example.com/client.json?a=^`|'],
    ['url_unparseable', 'app.example.com/client.json'],
    ['url_not_https', 'http://app.example.com/client.json'],
    ['url_not_normal_form', 'https://APP.example.com/client.json'],
    ['url_not_normal_form', 'https://app.example.com:443/client.json'],
    ['url_not_normal_form', 'https://app.example.com/a/../client.json'],
    ['url_userinfo', 'https://user@app.example.com/client.json'],
    ['url_no_path', 'https://app.example.com/'],
    ['url_fragment', 'https://app.example.com/client.json#'],
  ])('%s for %s', (code, url) => {
    const findings = cimdUrlFindings(url);
    expect(codesOf(findings)).toEqual([code]);
    expect(findings[0]).toMatchObject({ severity: 'error', field: 'url' });
  });

  it('finds nothing for a URL QAuth fetches as it is', () => {
    expect(cimdUrlFindings(URL_)).toEqual([]);
    expect(
      cimdUrlFindings(
        "https://app.example.com/a-b_c.~/x!$&'()*+,;=:@%7B?q=/?[1]&r=%5C"
      )
    ).toEqual([]);
  });
});

describe('the realm policy (#534, #696)', () => {
  const ANY = {
    trustPolicy: 'accept-any-https',
    trustedDomains: [],
    deniedDomains: [],
  } as const;

  it('host_denied: a host on the deny list, whatever the policy and the allow list say', () => {
    expect(
      codesOf(
        cimdTrustPolicyFindings('app.example.com.', {
          ...ANY,
          deniedDomains: ['*.example.com'],
        })
      )
    ).toEqual(['host_denied']);
    expect(cimdTrustPolicyFindings('app.example.com', ANY)).toEqual([]);
  });

  it('compares a host without its trailing dots, in linear time on a long run of dots', () => {
    const denied = { ...ANY, deniedDomains: ['app.example.com'] };
    expect(
      codesOf(cimdTrustPolicyFindings('app.example.com...', denied))
    ).toEqual(['host_denied']);
    const started = performance.now();
    expect(cimdTrustPolicyFindings(`a${'.'.repeat(100_000)}b`, denied)).toEqual(
      []
    );
    expect(performance.now() - started).toBeLessThan(1_000);
  });

  it('host_not_trusted: a host the allow list does not name, under the allowlist policy', () => {
    const allowlist = {
      ...ANY,
      trustPolicy: 'allowlist' as const,
      trustedDomains: ['*.example.com'],
    };
    expect(
      codesOf(cimdTrustPolicyFindings('app.example.org', allowlist))
    ).toEqual(['host_not_trusted']);
    expect(cimdTrustPolicyFindings('app.example.com', allowlist)).toEqual([]);
    expect(
      codesOf(
        cimdTrustPolicyFindings('app.example.com', {
          ...allowlist,
          trustedDomains: [],
        })
      )
    ).toEqual(['host_not_trusted']);
  });

  it('cimd_disabled and client_id_reserved are errors', () => {
    expect(cimdDisabledFinding()).toMatchObject({
      code: 'cimd_disabled',
      severity: 'error',
    });
    expect(cimdReservedClientIdFinding()).toMatchObject({
      code: 'client_id_reserved',
      severity: 'error',
      field: 'url',
    });
  });
});

describe('cimdFetchFinding: the fetch (ADR-019 Decision 8)', () => {
  it.each<[CimdFetchProblem, CimdFindingCode]>([
    [{ kind: 'address' }, 'fetch_address_not_public'],
    [{ kind: 'redirect' }, 'fetch_redirect'],
    [{ kind: 'refused' }, 'fetch_refused'],
    [{ kind: 'size', maxBytes: 65536 }, 'document_too_large'],
    [{ kind: 'timeout' }, 'fetch_timeout'],
    [{ kind: 'network' }, 'fetch_network'],
    [{ kind: 'busy' }, 'fetch_busy'],
    [{ kind: 'status', status: 404 }, 'http_status'],
    [{ kind: 'status', status: 503 }, 'http_unavailable'],
    [{ kind: 'status', status: 429 }, 'http_unavailable'],
    [{ kind: 'not_json' }, 'document_not_json'],
  ])('%j is %s', (problem, code) => {
    expect(cimdFetchFinding(problem)).toMatchObject({
      code,
      severity: 'error',
    });
  });

  it('says why an address is refused, without naming the address', () => {
    const finding = cimdFetchFinding({ kind: 'address' });
    expect(finding.message).toMatch(/private, loopback, link-local/);
    expect(finding.message).toMatch(/not even for a development client/);
  });

  it('names the size limit it applied', () => {
    expect(
      cimdFetchFinding({ kind: 'size', maxBytes: 4096 }).message
    ).toContain('4096 bytes');
  });

  it('reads a fetch that may pass as unavailable, not refused (CIMD -03 §6.1)', () => {
    expect(cimdVerdict([cimdFetchFinding({ kind: 'timeout' })])).toBe(
      'unavailable'
    );
    expect(
      cimdVerdict([cimdFetchFinding({ kind: 'status', status: 503 })])
    ).toBe('unavailable');
    expect(
      cimdVerdict([cimdFetchFinding({ kind: 'status', status: 404 })])
    ).toBe('refused');
  });

  it('reads an address that is not public as unavailable, as a host that does not resolve', () => {
    expect(cimdVerdict([cimdFetchFinding({ kind: 'network' })])).toBe(
      'unavailable'
    );
    expect(cimdVerdict([cimdFetchFinding({ kind: 'address' })])).toBe(
      'unavailable'
    );
  });
});

/**
 * Each document rule with a fixture that breaks it and one that passes it:
 * the failing fixture's findings hold the code, the passing one's do not.
 */
const DOCUMENT_RULES: readonly {
  code: CimdFindingCode;
  failing: unknown;
  passing: unknown;
  severity: 'error' | 'warning' | 'info';
  field?: string | null;
  options?: typeof OPTIONS;
}[] = [
  {
    code: 'document_not_object',
    failing: ['not', 'an', 'object'],
    passing: doc(),
    severity: 'error',
  },
  {
    code: 'required_field_missing',
    failing: doc({ client_name: undefined }),
    passing: doc(),
    severity: 'error',
    field: 'client_name',
  },
  {
    code: 'field_invalid',
    failing: doc({ client_uri: 'x'.repeat(2049) }),
    passing: doc({ client_uri: 'https://app.example.com' }),
    severity: 'error',
    field: 'client_uri',
  },
  {
    code: 'field_ignored',
    failing: doc({ backchannel_logout_session_required: 'yes' }),
    passing: doc({ backchannel_logout_session_required: true }),
    severity: 'warning',
    field: 'backchannel_logout_session_required',
  },
  {
    code: 'jwks_key_refused',
    failing: doc({
      token_endpoint_auth_methods_supported: ['private_key_jwt'],
      jwks: { keys: [{ ...PUBLIC_KEY, d: 'private' }] },
    }),
    passing: doc({
      token_endpoint_auth_methods_supported: ['private_key_jwt'],
      jwks: { keys: [PUBLIC_KEY] },
    }),
    severity: 'error',
    field: 'jwks.keys[0]',
  },
  {
    code: 'client_id_mismatch',
    failing: doc({ client_id: 'https://other.example.com/oauth/client.json' }),
    passing: doc(),
    severity: 'error',
    field: 'client_id',
  },
  {
    code: 'redirect_uri_line_break',
    failing: doc({ redirect_uris: ['https://app.example.com/call\nback'] }),
    passing: doc(),
    severity: 'error',
    field: 'redirect_uris[0]',
  },
  {
    code: 'redirect_uri_characters',
    failing: doc({ redirect_uris: ['https://app.example.com/ca llback'] }),
    passing: doc(),
    severity: 'error',
  },
  {
    code: 'redirect_uri_unparseable',
    failing: doc({ redirect_uris: ['/callback'] }),
    passing: doc(),
    severity: 'error',
  },
  {
    code: 'redirect_uri_fragment',
    failing: doc({
      redirect_uris: [
        'https://app.example.com/ok',
        'https://app.example.com/cb#x',
      ],
    }),
    passing: doc({
      redirect_uris: [
        'https://app.example.com/ok',
        'https://app.example.com/cb',
      ],
    }),
    severity: 'error',
    field: 'redirect_uris[1]',
  },
  {
    code: 'redirect_uri_target',
    failing: doc({ redirect_uris: ['https://-bad-.example.com/cb'] }),
    passing: doc(),
    severity: 'error',
  },
  {
    code: 'redirect_uri_http_not_loopback',
    failing: doc({ redirect_uris: ['http://app.example.com/cb'] }),
    passing: doc({ redirect_uris: ['http://127.0.0.1/cb'] }),
    severity: 'error',
  },
  {
    code: 'redirect_uri_scheme',
    failing: doc({ redirect_uris: ['myapp:/cb'] }),
    passing: doc({ redirect_uris: ['com.example.app:/cb'] }),
    severity: 'error',
  },
  {
    code: 'redirect_uri_scheme',
    failing: doc({ redirect_uris: ['otherapp:/cb'] }),
    passing: doc({ redirect_uris: ['myapp:/cb'] }),
    severity: 'error',
    // A bare scheme passes only where the deployment lists it (#774).
    options: { allowedRedirectSchemes: ['myapp'] },
  },
  {
    code: 'redirect_uri_response_parameter',
    failing: doc({ redirect_uris: ['https://app.example.com/cb?state=1'] }),
    passing: doc({ redirect_uris: ['https://app.example.com/cb?tenant=1'] }),
    severity: 'error',
  },
  {
    code: 'post_logout_redirect_uris_ignored',
    failing: doc({ post_logout_redirect_uris: ['http://app.example.com/bye'] }),
    passing: doc({
      post_logout_redirect_uris: ['https://app.example.com/bye?state=ok'],
    }),
    severity: 'warning',
    field: 'post_logout_redirect_uris[0]',
  },
  {
    code: 'backchannel_logout_uri_ignored',
    failing: doc({ backchannel_logout_uri: 'http://app.example.com/logout' }),
    passing: doc({ backchannel_logout_uri: 'https://app.example.com/logout' }),
    severity: 'warning',
    field: 'backchannel_logout_uri',
  },
  {
    code: 'grant_types_unsupported',
    failing: doc({
      grant_types: ['urn:ietf:params:oauth:grant-type:jwt-bearer'],
    }),
    passing: doc({
      grant_types: [
        'urn:ietf:params:oauth:grant-type:jwt-bearer',
        'authorization_code',
      ],
    }),
    severity: 'error',
  },
  {
    code: 'grant_type_ignored',
    failing: doc({ grant_types: ['authorization_code', 'implicit'] }),
    passing: doc({ grant_types: ['authorization_code'] }),
    severity: 'info',
    field: 'grant_types[1]',
  },
  {
    code: 'response_types_unsupported',
    failing: doc({ response_types: ['token'] }),
    passing: doc({ response_types: ['code'] }),
    severity: 'error',
  },
  {
    code: 'response_type_ignored',
    failing: doc({ response_types: ['code', 'token'] }),
    passing: doc({ response_types: ['code'] }),
    severity: 'info',
    field: 'response_types[1]',
  },
  {
    code: 'jwks_and_jwks_uri',
    failing: doc({
      token_endpoint_auth_methods_supported: ['private_key_jwt'],
      jwks: { keys: [PUBLIC_KEY] },
      jwks_uri: 'https://app.example.com/jwks.json',
    }),
    passing: doc({
      token_endpoint_auth_methods_supported: ['private_key_jwt'],
      jwks_uri: 'https://app.example.com/jwks.json',
    }),
    severity: 'error',
  },
  {
    code: 'auth_method_not_listed',
    failing: doc({
      token_endpoint_auth_methods_supported: ['none'],
      token_endpoint_auth_method: 'private_key_jwt',
    }),
    passing: doc({
      token_endpoint_auth_methods_supported: ['none'],
      token_endpoint_auth_method: 'none',
    }),
    severity: 'error',
  },
  {
    code: 'private_key_jwt_without_keys',
    failing: doc({
      token_endpoint_auth_methods_supported: ['private_key_jwt'],
    }),
    passing: doc({
      token_endpoint_auth_methods_supported: ['private_key_jwt'],
      jwks: { keys: [PUBLIC_KEY] },
    }),
    severity: 'error',
  },
  {
    code: 'private_key_jwt_without_keys',
    // A jwks_uri the egress client could never fetch is no key source.
    failing: doc({
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: 'http://app.example.com/jwks.json',
    }),
    passing: doc({
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: 'https://app.example.com/jwks.json',
    }),
    severity: 'error',
    field: 'jwks_uri',
  },
  {
    code: 'auth_method_unsupported',
    failing: doc({ token_endpoint_auth_method: 'client_secret_basic' }),
    passing: doc({ token_endpoint_auth_method: 'none' }),
    severity: 'error',
  },
  {
    code: 'auth_method_ignored',
    failing: doc({
      token_endpoint_auth_methods_supported: ['client_secret_post', 'none'],
    }),
    passing: doc({ token_endpoint_auth_methods_supported: ['none'] }),
    severity: 'info',
    field: 'token_endpoint_auth_methods_supported[0]',
  },
  {
    code: 'jwks_ignored',
    failing: doc({ jwks: { keys: [PUBLIC_KEY] } }),
    passing: doc(),
    severity: 'warning',
  },
  {
    code: 'token_exchange_ignored',
    failing: doc({
      grant_types: [
        'authorization_code',
        'urn:ietf:params:oauth:grant-type:token-exchange',
      ],
    }),
    passing: doc({
      grant_types: [
        'authorization_code',
        'urn:ietf:params:oauth:grant-type:token-exchange',
      ],
      token_endpoint_auth_methods_supported: ['private_key_jwt'],
      jwks: { keys: [PUBLIC_KEY] },
    }),
    severity: 'warning',
    field: 'grant_types[1]',
  },
  {
    code: 'token_exchange_only',
    failing: doc({
      grant_types: ['urn:ietf:params:oauth:grant-type:token-exchange'],
    }),
    passing: doc({
      grant_types: ['urn:ietf:params:oauth:grant-type:token-exchange'],
      token_endpoint_auth_methods_supported: ['private_key_jwt'],
      jwks: { keys: [PUBLIC_KEY] },
    }),
    severity: 'error',
  },
  {
    code: 'scope_ignored',
    failing: doc({ scope: 'openid profile' }),
    passing: doc(),
    severity: 'info',
    field: 'scope',
  },
];

describe('cimdDocumentFindings: each rule has a failing and a passing fixture', () => {
  it.each(DOCUMENT_RULES.map((rule) => [rule.code, rule] as const))(
    '%s',
    (code, { failing, passing, severity, field, options }) => {
      const found = cimdDocumentFindings(
        URL_,
        failing,
        options ?? OPTIONS
      ).findings.filter((finding) => finding.code === code);
      expect(found.length).toBeGreaterThan(0);
      expect(found[0]?.severity).toBe(severity);
      if (field !== undefined) expect(found[0]?.field).toBe(field);
      expect(documentCodes(passing, options ?? OPTIONS)).not.toContain(code);
    }
  );

  it('covers every code with a fixture, in this file', () => {
    const covered = new Set<CimdFindingCode>([
      ...DOCUMENT_RULES.map((rule) => rule.code),
      'url_too_long',
      'url_characters',
      'url_unparseable',
      'url_not_https',
      'url_not_normal_form',
      'url_userinfo',
      'url_no_path',
      'url_fragment',
      'cimd_disabled',
      'client_id_reserved',
      'host_denied',
      'host_not_trusted',
      'fetch_address_not_public',
      'fetch_redirect',
      'fetch_refused',
      'fetch_timeout',
      'fetch_network',
      'fetch_busy',
      'document_too_large',
      'http_status',
      'http_unavailable',
      'document_not_json',
    ]);
    expect(CIMD_FINDING_CODES.filter((code) => !covered.has(code))).toEqual([]);
  });

  it('finds no error in a valid document, and reads it', () => {
    const result = cimdDocumentFindings(URL_, doc(), OPTIONS);
    expect(result.findings).toEqual([]);
    expect(result.document).toMatchObject({
      client_id: URL_,
      client_name: 'Example MCP client',
    });
    expect(cimdVerdict(result.findings)).toBe('accepted');
  });

  it('puts a client_id mismatch first, even in a document the schema refuses (CIMD -03 §6.1)', () => {
    const { findings, document } = cimdDocumentFindings(
      URL_,
      doc({ client_id: 'https://other.example.com/c.json', client_name: '' }),
      OPTIONS
    );
    expect(document).toBeUndefined();
    expect(codesOf(findings)).toEqual(['client_id_mismatch', 'field_invalid']);
  });

  it('keeps both refusals of an oct key that publishes k, the rotation among them', () => {
    const { findings } = cimdDocumentFindings(
      URL_,
      doc({
        token_endpoint_auth_methods_supported: ['private_key_jwt'],
        jwks: { keys: [{ kty: 'oct', k: 'c2VjcmV0' }] },
      }),
      OPTIONS
    );
    const refused = findings.filter(
      (entry) => entry.code === 'jwks_key_refused'
    );
    expect(refused).toHaveLength(2);
    expect(refused.map((entry) => entry.hint)).toEqual(
      expect.arrayContaining([expect.stringMatching(/^Rotate the key/)])
    );
  });

  it('reports every problem, not only the first', () => {
    const codes = documentCodes(
      doc({
        redirect_uris: [
          'http://app.example.com/cb',
          'https://app.example.com/cb#f',
        ],
        grant_types: ['implicit'],
        scope: 'openid',
      })
    );
    expect(codes).toEqual(
      expect.arrayContaining([
        'grant_types_unsupported',
        'redirect_uri_http_not_loopback',
        'redirect_uri_fragment',
        'scope_ignored',
      ])
    );
  });
});

describe('a finding quotes nothing of the document', () => {
  const HOSTILE = '<script>alert(1)</script>';

  it('names a member the document made up nowhere, and quotes no value', () => {
    const { findings } = cimdDocumentFindings(
      URL_,
      doc({
        client_name: 42,
        redirect_uris: [`https://app.example.com/cb#${HOSTILE}`, `${HOSTILE}`],
        jwks: { keys: [{ ...PUBLIC_KEY, [HOSTILE]: 1, d: HOSTILE }] },
        token_endpoint_auth_methods_supported: ['private_key_jwt'],
        [HOSTILE]: HOSTILE,
      }),
      OPTIONS
    );
    expect(findings.length).toBeGreaterThan(0);
    const shown = JSON.stringify(findings.map(toCimdFinding));
    expect(shown).not.toContain('script');
    expect(shown).not.toContain('alert');
  });

  it('keeps the server reason out of what a caller is shown', () => {
    const [finding] = cimdDocumentFindings(
      URL_,
      doc({ redirect_uris: ['https://app.example.com/cb#x'] }),
      OPTIONS
    ).findings as CimdRuleFinding[];
    expect(finding?.reason).toMatch(
      /^CIMD document refused: invalid_redirect_uri: /
    );
    expect(
      Object.keys(toCimdFinding(finding as CimdRuleFinding)).sort()
    ).toEqual(['code', 'field', 'hint', 'message', 'severity']);
  });
});
