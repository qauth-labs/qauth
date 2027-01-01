import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import {
  PQC_PARALLEL_HYBRID_ID_V1_RC_0,
  PQC_VERSIONS_METADATA_MEMBER,
} from '@qauth-labs/core-crypto';
import {
  type BuiltServerItemId,
  EXPERIMENTAL_ITEMS,
} from '@qauth-labs/shared-stability';
import { AGENT_TASK_TYPE } from '@qauth-labs/shared-validation';
import { describe, expect, it } from 'vitest';

import {
  ASSERTION_SIGNING_ALG_VALUES_SUPPORTED,
  authorizeQuerySchema,
  DEVICE_CODE_GRANT_TYPE,
  ID_JAG_GRANT_PROFILE,
  JWT_BEARER_GRANT_TYPE,
} from '../schemas/oauth';
import { ADMIN_SCOPE_LIST } from './admin-scopes';
import {
  buildAuthorizationServerMetadata,
  buildOpenIdConfiguration,
  DEFAULT_SCOPES_SUPPORTED,
  type DiscoveryMetadataInput,
  EXPERIMENTAL_MEMBER_VALUES,
  type ExperimentalDiscoveryItem,
  experimentalDiscoveryMembers,
  type ExperimentalMemberValues,
  resolveIssuerIdentifier,
} from './discovery';

const ISSUER = 'https://auth.example.com';

describe('buildAuthorizationServerMetadata', () => {
  it('emits RFC 8414 §2 required fields anchored on the issuer', () => {
    const meta = buildAuthorizationServerMetadata({ issuer: ISSUER });

    expect(meta['issuer']).toBe(ISSUER);
    expect(meta['authorization_endpoint']).toBe(`${ISSUER}/oauth/authorize`);
    expect(meta['token_endpoint']).toBe(`${ISSUER}/oauth/token`);
    expect(meta['jwks_uri']).toBe(`${ISSUER}/.well-known/jwks.json`);
    expect(meta['userinfo_endpoint']).toBe(`${ISSUER}/oauth/userinfo`);
    expect(meta['introspection_endpoint']).toBe(`${ISSUER}/oauth/introspect`);
    expect(meta['registration_endpoint']).toBe(`${ISSUER}/oauth/register`);
  });

  it('leaves the registration endpoint out while the realm takes no dynamic registrations (#696)', () => {
    for (const meta of [
      buildAuthorizationServerMetadata({
        issuer: ISSUER,
        dynamicRegistrationEnabled: false,
      }),
      buildOpenIdConfiguration({
        issuer: ISSUER,
        dynamicRegistrationEnabled: false,
      }),
    ]) {
      expect(meta).not.toHaveProperty('registration_endpoint');
      // The rest of the document is unchanged.
      expect(meta['token_endpoint']).toBe(`${ISSUER}/oauth/token`);
    }
    for (const meta of [
      buildAuthorizationServerMetadata({
        issuer: ISSUER,
        dynamicRegistrationEnabled: true,
      }),
      buildOpenIdConfiguration({ issuer: ISSUER }),
    ]) {
      expect(meta['registration_endpoint']).toBe(`${ISSUER}/oauth/register`);
    }
  });

  it('lists the device authorization endpoint and the device grant (RFC 8628 §4, #659)', () => {
    for (const meta of [
      buildAuthorizationServerMetadata({ issuer: ISSUER }),
      buildOpenIdConfiguration({ issuer: ISSUER }),
    ]) {
      expect(meta['device_authorization_endpoint']).toBe(
        `${ISSUER}/oauth/device_authorization`
      );
      expect(meta['grant_types_supported']).toContain(DEVICE_CODE_GRANT_TYPE);
    }
  });

  it('advertises only OAuth 2.1-compliant response types, grants, and PKCE methods (RFC 8414 §2)', () => {
    const meta = buildAuthorizationServerMetadata({ issuer: ISSUER });

    expect(meta['response_types_supported']).toEqual(['code']);
    expect(meta['grant_types_supported']).toEqual([
      'authorization_code',
      'client_credentials',
      'refresh_token',
      'urn:ietf:params:oauth:grant-type:token-exchange',
      'urn:ietf:params:oauth:grant-type:device_code',
    ]);
    expect(meta['code_challenge_methods_supported']).toEqual(['S256']);
    expect(meta['token_endpoint_auth_methods_supported']).toEqual([
      'client_secret_basic',
      'client_secret_post',
      'private_key_jwt',
      'none',
    ]);
    expect(meta['id_token_signing_alg_values_supported']).toEqual(['EdDSA']);
    expect(meta['subject_types_supported']).toEqual(['public']);
  });

  describe('private_key_jwt client authentication (#384)', () => {
    it('advertises private_key_jwt unconditionally — it is opt-in per client, not feature-flagged', () => {
      for (const idJagEnabled of [true, false]) {
        const meta = buildAuthorizationServerMetadata({
          issuer: ISSUER,
          idJagEnabled,
        });
        expect(meta['token_endpoint_auth_methods_supported']).toContain(
          'private_key_jwt'
        );
      }
    });

    it('publishes exactly the signing algorithms the assertion verifier accepts', () => {
      const meta = buildAuthorizationServerMetadata({ issuer: ISSUER });

      // RFC 8414 §2 requires this member whenever a JWT-based client auth
      // method is advertised. It MUST be the verifier's own allowlist —
      // a hand-maintained copy would drift and publish a false capability.
      expect(meta['token_endpoint_auth_signing_alg_values_supported']).toEqual([
        ...ASSERTION_SIGNING_ALG_VALUES_SUPPORTED,
      ]);
    });

    it('never advertises a symmetric or "none" client-assertion algorithm', () => {
      const meta = buildAuthorizationServerMetadata({ issuer: ISSUER });
      const algs = meta[
        'token_endpoint_auth_signing_alg_values_supported'
      ] as string[];

      // `HS*` would be client_secret_jwt (not implemented); `none` would be an
      // unsigned assertion. Either would let a caller authenticate without
      // proving possession of the registered private key.
      expect(algs.some((a) => a.startsWith('HS'))).toBe(false);
      expect(algs).not.toContain('none');
      expect(algs.length).toBeGreaterThan(0);
    });
  });

  /**
   * The revocation and introspection endpoints accept `private_key_jwt` as the
   * token endpoint does (#626), and RFC 8414 §2 requires each endpoint's
   * signing-algorithm member once the method is listed for it.
   */
  describe('private_key_jwt at the revocation and introspection endpoints (RFC 8414 §2, #626)', () => {
    it('lists private_key_jwt and the signing algorithms of the revocation endpoint', () => {
      const meta = buildAuthorizationServerMetadata({ issuer: ISSUER });

      expect(meta['revocation_endpoint_auth_methods_supported']).toEqual([
        'client_secret_basic',
        'client_secret_post',
        'private_key_jwt',
        // A public client revokes its own tokens.
        'none',
      ]);
      expect(
        meta['revocation_endpoint_auth_signing_alg_values_supported']
      ).toEqual([...ASSERTION_SIGNING_ALG_VALUES_SUPPORTED]);
    });

    it('lists private_key_jwt and the signing algorithms of the introspection endpoint', () => {
      const meta = buildAuthorizationServerMetadata({ issuer: ISSUER });

      expect(meta['introspection_endpoint_auth_methods_supported']).toEqual([
        'client_secret_basic',
        'client_secret_post',
        'private_key_jwt',
      ]);
      expect(
        meta['introspection_endpoint_auth_signing_alg_values_supported']
      ).toEqual([...ASSERTION_SIGNING_ALG_VALUES_SUPPORTED]);
    });

    it('lists `none` at revocation alone, and a symmetric algorithm at neither endpoint', () => {
      const meta = buildAuthorizationServerMetadata({ issuer: ISSUER });

      // A public client revokes its own tokens; introspection takes none.
      expect(meta['revocation_endpoint_auth_methods_supported']).toContain(
        'none'
      );
      expect(
        meta['introspection_endpoint_auth_methods_supported']
      ).not.toContain('none');
      for (const endpoint of ['revocation', 'introspection']) {
        const algs = meta[
          `${endpoint}_endpoint_auth_signing_alg_values_supported`
        ] as string[];
        expect(algs).not.toContain('none');
        expect(algs.some((alg) => alg.startsWith('HS'))).toBe(false);
      }
    });

    it("carries both endpoints' members into the OIDC config", () => {
      const oidc = buildOpenIdConfiguration({ issuer: ISSUER });

      for (const endpoint of ['revocation', 'introspection']) {
        expect(oidc[`${endpoint}_endpoint_auth_methods_supported`]).toContain(
          'private_key_jwt'
        );
        expect(
          oidc[`${endpoint}_endpoint_auth_signing_alg_values_supported`]
        ).toEqual([...ASSERTION_SIGNING_ALG_VALUES_SUPPORTED]);
      }
    });
  });

  describe('ID-JAG gating (ADR-011) — discovery must never advertise a disabled capability', () => {
    it('omits the jwt-bearer grant and the grant-profile member when ID-JAG is disabled', () => {
      const off = buildAuthorizationServerMetadata({
        issuer: ISSUER,
        idJagEnabled: false,
      });
      const defaulted = buildAuthorizationServerMetadata({ issuer: ISSUER });

      for (const meta of [off, defaulted]) {
        // Default-off must behave identically to explicitly-off: the config
        // default is false, so an unwired caller cannot accidentally advertise.
        expect(meta['grant_types_supported']).not.toContain(
          JWT_BEARER_GRANT_TYPE
        );
        expect('authorization_grant_profiles_supported' in meta).toBe(false);
      }
    });

    it('advertises both once ID-JAG is enabled', () => {
      const meta = buildAuthorizationServerMetadata({
        issuer: ISSUER,
        idJagEnabled: true,
      });

      expect(meta['grant_types_supported']).toContain(JWT_BEARER_GRANT_TYPE);
      expect(meta['authorization_grant_profiles_supported']).toEqual([
        ID_JAG_GRANT_PROFILE,
      ]);
    });

    it('keeps the pre-existing grants untouched in both states', () => {
      // Enabling a new grant must never remove or reorder an advertised one.
      const base = [
        'authorization_code',
        'client_credentials',
        'refresh_token',
      ];
      for (const idJagEnabled of [true, false]) {
        const grants = buildAuthorizationServerMetadata({
          issuer: ISSUER,
          idJagEnabled,
        })['grant_types_supported'] as string[];
        expect(grants.slice(0, 3)).toEqual(base);
        expect(grants).toContain(
          'urn:ietf:params:oauth:grant-type:token-exchange'
        );
      }
    });
  });

  describe('pqc_signature_endpoint (ADR-022 §2, #1232) — named only while hybrid signing is on', () => {
    it('is absent by default and with hybrid signing off, on both documents', () => {
      for (const input of [
        { issuer: ISSUER },
        { issuer: ISSUER, hybridSigningEnabled: false },
      ]) {
        expect(buildAuthorizationServerMetadata(input)).not.toHaveProperty(
          'pqc_signature_endpoint'
        );
        expect(buildOpenIdConfiguration(input)).not.toHaveProperty(
          'pqc_signature_endpoint'
        );
      }
    });

    it('is the reference endpoint on the issuer with hybrid signing on, on both documents', () => {
      const input = { issuer: `${ISSUER}/`, hybridSigningEnabled: true };
      const expected = `${ISSUER}/pqc/signature`;
      expect(
        buildAuthorizationServerMetadata(input)['pqc_signature_endpoint']
      ).toBe(expected);
      expect(buildOpenIdConfiguration(input)['pqc_signature_endpoint']).toBe(
        expected
      );
    });

    it('leaves every other member as it is', () => {
      const off = buildAuthorizationServerMetadata({ issuer: ISSUER });
      const on = buildAuthorizationServerMetadata({
        issuer: ISSUER,
        hybridSigningEnabled: true,
      });
      const {
        pqc_signature_endpoint: _added,
        pqc_ver_values_supported: _version,
        ...rest
      } = on;
      expect(JSON.stringify(rest)).toBe(JSON.stringify(off));
    });
  });

  describe('pqc_ver_values_supported (ADR-018 §3, #1199) — the carrier version, named only while hybrid signing is on', () => {
    it('is absent by default and with hybrid signing off, on both documents', () => {
      for (const input of [
        { issuer: ISSUER },
        { issuer: ISSUER, hybridSigningEnabled: false },
      ]) {
        expect(buildAuthorizationServerMetadata(input)).not.toHaveProperty(
          PQC_VERSIONS_METADATA_MEMBER
        );
        expect(buildOpenIdConfiguration(input)).not.toHaveProperty(
          PQC_VERSIONS_METADATA_MEMBER
        );
      }
    });

    it('lists the identifier every hybrid token carries in pqc_ver, on both documents', () => {
      const input = { issuer: ISSUER, hybridSigningEnabled: true };
      for (const document of [
        buildAuthorizationServerMetadata(input),
        buildOpenIdConfiguration(input),
      ]) {
        expect(document[PQC_VERSIONS_METADATA_MEMBER]).toEqual([
          PQC_PARALLEL_HYBRID_ID_V1_RC_0,
        ]);
        expect(document['pqc_ver_values_supported']).toEqual([
          'urn:qauth:jws:parallel-hybrid:v1-rc.0',
        ]);
      }
    });

    it('lists v1-rc.1 too while the realm publishes an SLH-DSA token key (#1248)', () => {
      const input = {
        issuer: ISSUER,
        hybridSigningEnabled: true,
        hashBasedKeyPublished: true,
      };
      for (const document of [
        buildAuthorizationServerMetadata(input),
        buildOpenIdConfiguration(input),
      ]) {
        expect(document['pqc_ver_values_supported']).toEqual([
          'urn:qauth:jws:parallel-hybrid:v1-rc.0',
          'urn:qauth:jws:parallel-hybrid:v1-rc.1',
        ]);
      }
      // Never with hybrid signing off: the server signs no hybrid token then.
      expect(
        buildAuthorizationServerMetadata({
          issuer: ISSUER,
          hashBasedKeyPublished: true,
        })
      ).not.toHaveProperty(PQC_VERSIONS_METADATA_MEMBER);
    });
  });

  it('publishes authorization_details_types_supported when types are passed, on both documents, and changes nothing else (#1695)', () => {
    const member = 'authorization_details_types_supported';
    for (const build of [
      buildAuthorizationServerMetadata,
      buildOpenIdConfiguration,
    ]) {
      const off = build({ issuer: ISSUER });
      const { [member]: types, ...rest } = build({
        issuer: ISSUER,
        authorizationDetailsTypesSupported: [AGENT_TASK_TYPE],
      });
      expect(types).toEqual([AGENT_TASK_TYPE]);
      expect(member in off).toBe(false);
      expect(JSON.stringify(rest)).toBe(JSON.stringify(off));
    }
  });

  describe('DPoP (RFC 9449 §5.1, #480) — advertised only while DPOP_ENABLED is on', () => {
    it('omits dpop_signing_alg_values_supported when no algorithms are passed', () => {
      const meta = buildAuthorizationServerMetadata({ issuer: ISSUER });
      expect('dpop_signing_alg_values_supported' in meta).toBe(false);
      expect(
        'dpop_signing_alg_values_supported' in
          buildOpenIdConfiguration({ issuer: ISSUER })
      ).toBe(false);
    });

    it('leaves every other member as it is with DPoP off, key order included', () => {
      const off = buildAuthorizationServerMetadata({ issuer: ISSUER });
      const on = buildAuthorizationServerMetadata({
        issuer: ISSUER,
        dpopSigningAlgValuesSupported: ['ES256'],
      });
      const rest = Object.fromEntries(
        Object.entries(on).filter(
          ([member]) => member !== 'dpop_signing_alg_values_supported'
        )
      );
      expect(JSON.stringify(rest)).toBe(JSON.stringify(off));
    });

    it('publishes the algorithms passed in, on both documents', () => {
      const algorithms = ['ES256', 'EdDSA', 'PS256'];
      const input = {
        issuer: ISSUER,
        dpopSigningAlgValuesSupported: algorithms,
      };
      expect(
        buildAuthorizationServerMetadata(input)[
          'dpop_signing_alg_values_supported'
        ]
      ).toEqual(algorithms);
      expect(
        buildOpenIdConfiguration(input)['dpop_signing_alg_values_supported']
      ).toEqual(algorithms);
    });
  });

  it('advertises the ID-token signing algorithms passed in (#309 RS256 + EdDSA)', () => {
    const meta = buildAuthorizationServerMetadata({
      issuer: ISSUER,
      idTokenSigningAlgValuesSupported: ['RS256', 'EdDSA'],
    });

    expect(meta['id_token_signing_alg_values_supported']).toEqual([
      'RS256',
      'EdDSA',
    ]);
  });

  it('defaults the ID-token signing algorithms to EdDSA-only when none is passed (#309)', () => {
    const meta = buildAuthorizationServerMetadata({ issuer: ISSUER });

    expect(meta['id_token_signing_alg_values_supported']).toEqual(['EdDSA']);
  });

  it('falls back to the default scope list when none is provided (OIDC Discovery 1.0 §3)', () => {
    const meta = buildAuthorizationServerMetadata({ issuer: ISSUER });

    expect(meta['scopes_supported']).toEqual([...DEFAULT_SCOPES_SUPPORTED]);
  });

  it('honours a custom scope list', () => {
    const meta = buildAuthorizationServerMetadata({
      issuer: ISSUER,
      scopesSupported: ['openid', 'custom:read'],
    });

    expect(meta['scopes_supported']).toEqual(['openid', 'custom:read']);
  });

  // #507: QAuth's own scopes (the qauth: namespace) are never advertised;
  // other servers' admin: scopes are ordinary scopes.
  it('never advertises a scope in the qauth: namespace, whatever list it is given', () => {
    expect(
      DEFAULT_SCOPES_SUPPORTED.filter((scope) => scope.startsWith('qauth:'))
    ).toEqual([]);
    const input = {
      issuer: ISSUER,
      scopesSupported: [
        'openid',
        ...ADMIN_SCOPE_LIST,
        'QAuth:other',
        'admin:org',
        'agent:admin',
      ],
    };
    for (const meta of [
      buildAuthorizationServerMetadata(input),
      buildOpenIdConfiguration(input),
    ]) {
      expect(meta['scopes_supported']).toEqual([
        'openid',
        'admin:org',
        'agent:admin',
      ]);
    }
  });

  it('strips a trailing slash on the issuer so URLs are not double-slashed', () => {
    const meta = buildAuthorizationServerMetadata({ issuer: `${ISSUER}/` });

    expect(meta['issuer']).toBe(ISSUER);
    expect(meta['token_endpoint']).toBe(`${ISSUER}/oauth/token`);
  });

  it('advertises client_id_metadata_document_supported when CIMD is enabled (MCP 2025-11-25)', () => {
    const meta = buildAuthorizationServerMetadata({
      issuer: ISSUER,
      clientIdMetadataDocumentSupported: true,
    });

    expect(meta['client_id_metadata_document_supported']).toBe(true);
  });

  it('advertises authorization_response_iss_parameter_supported (RFC 9207 §2.3, #282)', () => {
    const meta = buildAuthorizationServerMetadata({ issuer: ISSUER });

    // Unconditional: /oauth/authorize emits `iss` on every authorization
    // response, so the flag can never be a lie regardless of deployment config.
    expect(meta['authorization_response_iss_parameter_supported']).toBe(true);
  });

  it('states request/request_uri support explicitly rather than inheriting the defaults (#286)', () => {
    const meta = buildAuthorizationServerMetadata({ issuer: ISSUER });

    // The members must be PRESENT, not merely falsy. RFC 8414 §2 defaults an
    // omitted `request_uri_parameter_supported` to TRUE, so omission is what
    // published the wrong claim in the first place.
    expect('request_parameter_supported' in meta).toBe(true);
    expect('request_uri_parameter_supported' in meta).toBe(true);
    expect(meta['request_parameter_supported']).toBe(false);
    expect(meta['request_uri_parameter_supported']).toBe(false);
  });

  it('omits the CIMD flag entirely when disabled (does not over-advertise)', () => {
    const enabledDefault = buildAuthorizationServerMetadata({ issuer: ISSUER });
    const explicitlyOff = buildAuthorizationServerMetadata({
      issuer: ISSUER,
      clientIdMetadataDocumentSupported: false,
    });

    expect('client_id_metadata_document_supported' in enabledDefault).toBe(
      false
    );
    expect('client_id_metadata_document_supported' in explicitlyOff).toBe(
      false
    );
  });
});

describe('buildOpenIdConfiguration', () => {
  it('extends AS metadata with OIDC-only fields without dropping the base fields', () => {
    const oidc = buildOpenIdConfiguration({ issuer: ISSUER });

    // Base fields preserved.
    expect(oidc['issuer']).toBe(ISSUER);
    expect(oidc['jwks_uri']).toBe(`${ISSUER}/.well-known/jwks.json`);
    expect(oidc['id_token_signing_alg_values_supported']).toEqual(['EdDSA']);

    // OIDC-only.
    expect(oidc['claims_supported']).toEqual(
      expect.arrayContaining([
        'sub',
        'iss',
        'aud',
        'exp',
        'iat',
        'email',
        'email_verified',
      ])
    );
  });

  it('lists auth_time and amr among the claims it supplies (#662)', () => {
    // How and when the user signed in: on the ID token and the JWT access
    // token of a browser sign-in.
    expect(
      buildOpenIdConfiguration({ issuer: ISSUER })['claims_supported']
    ).toEqual(expect.arrayContaining(['auth_time', 'amr']));
    // Not an OAuth AS metadata member (RFC 8414): the OIDC document alone lists claims.
    expect(
      buildAuthorizationServerMetadata({ issuer: ISSUER })
    ).not.toHaveProperty('claims_supported');
  });

  it('lists qauth_upstream among the claims it supplies (#1176)', () => {
    // The upstream provider a browser sign-in went through, on the same
    // tokens as `amr`.
    expect(
      buildOpenIdConfiguration({ issuer: ISSUER })['claims_supported']
    ).toContain('qauth_upstream');
  });

  it('carries the RS256+EdDSA signing algorithms into the OIDC config (#309)', () => {
    const oidc = buildOpenIdConfiguration({
      issuer: ISSUER,
      idTokenSigningAlgValuesSupported: ['RS256', 'EdDSA'],
    });

    expect(oidc['id_token_signing_alg_values_supported']).toEqual([
      'RS256',
      'EdDSA',
    ]);
  });

  it('carries the CIMD flag into the OIDC config too (advertised on BOTH documents)', () => {
    const oidc = buildOpenIdConfiguration({
      issuer: ISSUER,
      clientIdMetadataDocumentSupported: true,
    });

    expect(oidc['client_id_metadata_document_supported']).toBe(true);
  });

  it('carries the explicit request/request_uri flags into the OIDC config (#286, OIDC Discovery 1.0 §3)', () => {
    // OIDC Discovery §3 repeats RFC 8414's asymmetric defaults, so the same
    // false-capability claim would appear on this document if the base builder
    // stopped emitting them.
    const oidc = buildOpenIdConfiguration({ issuer: ISSUER });

    expect('request_uri_parameter_supported' in oidc).toBe(true);
    expect(oidc['request_parameter_supported']).toBe(false);
    expect(oidc['request_uri_parameter_supported']).toBe(false);
  });

  it('carries the ID-JAG gating into the OIDC config in BOTH directions (ADR-011)', () => {
    // `buildOpenIdConfiguration` spreads the AS metadata, so a client that only
    // reads /.well-known/openid-configuration must see the same truth.
    const on = buildOpenIdConfiguration({ issuer: ISSUER, idJagEnabled: true });
    expect(on['grant_types_supported']).toContain(JWT_BEARER_GRANT_TYPE);
    expect(on['authorization_grant_profiles_supported']).toEqual([
      ID_JAG_GRANT_PROFILE,
    ]);

    const off = buildOpenIdConfiguration({
      issuer: ISSUER,
      idJagEnabled: false,
    });
    expect(off['grant_types_supported']).not.toContain(JWT_BEARER_GRANT_TYPE);
    expect('authorization_grant_profiles_supported' in off).toBe(false);
  });

  it('carries the private_key_jwt auth method and its algorithms into the OIDC config (#384)', () => {
    const oidc = buildOpenIdConfiguration({ issuer: ISSUER });

    expect(oidc['token_endpoint_auth_methods_supported']).toContain(
      'private_key_jwt'
    );
    expect(oidc['token_endpoint_auth_signing_alg_values_supported']).toEqual([
      ...ASSERTION_SIGNING_ALG_VALUES_SUPPORTED,
    ]);
  });

  it('carries authorization_response_iss_parameter_supported into the OIDC config (RFC 9207 §2.3, #282)', () => {
    // RFC 9207 §2.3 requires the flag wherever the AS publishes metadata; an MCP
    // client that only reads /.well-known/openid-configuration must still learn
    // that `iss` is emitted and therefore worth validating.
    const oidc = buildOpenIdConfiguration({ issuer: ISSUER });

    expect(oidc['authorization_response_iss_parameter_supported']).toBe(true);
  });

  it('lists end_session_endpoint on the https issuer in the OIDC config only (RP-Initiated Logout 1.0 §2.1, #675)', () => {
    const oidc = buildOpenIdConfiguration({ issuer: ISSUER });
    expect(oidc['end_session_endpoint']).toBe(`${ISSUER}/oauth/end-session`);
    expect(new URL(oidc['end_session_endpoint'] as string).protocol).toBe(
      'https:'
    );
    // On the issuer as discovery publishes it: no double slash.
    expect(
      buildOpenIdConfiguration({ issuer: `${ISSUER}/` })['end_session_endpoint']
    ).toBe(`${ISSUER}/oauth/end-session`);
    // An OpenID Provider member: the RFC 8414 document does not carry it.
    expect(
      buildAuthorizationServerMetadata({ issuer: ISSUER })
    ).not.toHaveProperty('end_session_endpoint');
  });

  it('lists the prompt values the endpoint accepts, with create only while the realm offers sign-up (Prompt Create 1.0 §4.2, #640)', () => {
    // Without the realm's say-so nothing registers, so create is not claimed.
    expect(
      buildOpenIdConfiguration({ issuer: ISSUER })['prompt_values_supported']
    ).toEqual(['none', 'login', 'consent', 'select_account']);
    expect(
      buildOpenIdConfiguration({ issuer: ISSUER, registrationOffered: false })[
        'prompt_values_supported'
      ]
    ).toEqual(['none', 'login', 'consent', 'select_account']);
    expect(
      buildOpenIdConfiguration({ issuer: ISSUER, registrationOffered: true })[
        'prompt_values_supported'
      ]
    ).toEqual(['none', 'login', 'consent', 'create', 'select_account']);
    // An OpenID Provider member: the RFC 8414 document does not carry it.
    expect(
      buildAuthorizationServerMetadata({
        issuer: ISSUER,
        registrationOffered: true,
      })
    ).not.toHaveProperty('prompt_values_supported');
  });

  it('lists every prompt value the authorization endpoint accepts, and no other, while the realm offers sign-up (#657)', () => {
    const accepted = authorizeQuerySchema.shape.prompt.unwrap().options;
    expect(
      buildOpenIdConfiguration({ issuer: ISSUER, registrationOffered: true })[
        'prompt_values_supported'
      ]
    ).toEqual(accepted);
  });

  it('lists select_account, which shows the account chooser (OpenID Connect Core 1.0 §3.1.2.1, #657)', () => {
    expect(
      buildOpenIdConfiguration({ issuer: ISSUER })['prompt_values_supported']
    ).toEqual(['none', 'login', 'consent', 'select_account']);
  });

  it('lists backchannel_logout_supported and backchannel_logout_session_supported only once delivery is there (Back-Channel Logout 1.0 §2.1, #624)', () => {
    // Without the delivery route nothing is sent, so nothing is claimed.
    const without = buildOpenIdConfiguration({ issuer: ISSUER });
    expect(without).not.toHaveProperty('backchannel_logout_supported');
    expect(without).not.toHaveProperty('backchannel_logout_session_supported');
    expect(
      buildOpenIdConfiguration({
        issuer: ISSUER,
        backchannelLogoutSupported: false,
      })
    ).not.toHaveProperty('backchannel_logout_supported');

    const oidc = buildOpenIdConfiguration({
      issuer: ISSUER,
      backchannelLogoutSupported: true,
    });
    expect(oidc['backchannel_logout_supported']).toBe(true);
    // The logout token carries sid, as the ID tokens do (#549).
    expect(oidc['backchannel_logout_session_supported']).toBe(true);
    // OpenID Provider members: the RFC 8414 document does not carry them.
    expect(
      buildAuthorizationServerMetadata({
        issuer: ISSUER,
        backchannelLogoutSupported: true,
      })
    ).not.toHaveProperty('backchannel_logout_supported');
  });
});

/**
 * ADR-018 §5 (#477): discovery does not mention an experimental item unless
 * its switch is on. Each registry item lists the members it adds.
 */
describe('experimental items', () => {
  /** Every member a registry item adds, with the item that lists it. */
  const REGISTRY_MEMBERS = EXPERIMENTAL_ITEMS.flatMap((item) =>
    item.discoveryMembers.map((member) => [member, item.id] as const)
  );

  /** Every stable option of the builders turned on. */
  const EVERY_STABLE_OPTION: DiscoveryMetadataInput = {
    issuer: ISSUER,
    scopesSupported: [
      'openid',
      'profile',
      'email',
      'offline_access',
      'agent:act',
    ],
    clientIdMetadataDocumentSupported: true,
    idTokenSigningAlgValuesSupported: ['RS256', 'EdDSA'],
    idJagEnabled: true,
    dpopSigningAlgValuesSupported: ['ES256', 'EdDSA'],
  };

  const BUILDERS = [
    ['the authorization server metadata', buildAuthorizationServerMetadata],
    ['the OpenID configuration', buildOpenIdConfiguration],
  ] as const;

  it('has members to check', () => {
    expect(REGISTRY_MEMBERS.map(([member]) => member)).toContain(
      'authorization_challenge_endpoint'
    );
  });

  describe.each(BUILDERS)('%s', (_label, build) => {
    // The first acceptance criterion of #477, over the whole registry.
    it.each(REGISTRY_MEMBERS)(
      'omits %s (from %s) under the default configuration',
      (member) => {
        expect(Object.keys(build({ issuer: ISSUER }))).not.toContain(member);
      }
    );

    // A registry member that shared a stable member's name would replace it
    // while its item is on; with every stable option on, none is present.
    it.each(REGISTRY_MEMBERS)(
      'has no stable member named %s (from %s)',
      (member) => {
        expect(Object.keys(build(EVERY_STABLE_OPTION))).not.toContain(member);
      }
    );
  });

  describe('each built server item', () => {
    const builtServerItems = EXPERIMENTAL_ITEMS.filter(
      (item) => item.built && item.surface === 'server'
    );

    it.each(builtServerItems.map((item) => [item.id, item] as const))(
      '%s adds exactly the members its registry entry lists',
      (id, item) => {
        const added =
          EXPERIMENTAL_MEMBER_VALUES[id as BuiltServerItemId](ISSUER);
        expect(Object.keys(added).sort()).toEqual(
          [...item.discoveryMembers].sort()
        );
        expect(Object.values(added)).not.toContain(null);
        expect(Object.values(added)).not.toContain(false);
      }
    );

    it.each(builtServerItems.map((item) => [item.id, item] as const))(
      '%s puts its members into both documents while it is on',
      (_id, item) => {
        for (const [, build] of BUILDERS) {
          const document = build({ issuer: ISSUER, experimentalItems: [item] });
          for (const member of item.discoveryMembers)
            expect(document).toHaveProperty(member);
        }
      }
    );
  });

  // The registry's only built item adds no member today, so the mechanism is
  // checked with an item made up for the test.
  describe('an item that adds members', () => {
    const ITEM: ExperimentalDiscoveryItem = {
      id: 'sample-feature',
      discoveryMembers: ['sample_endpoint', 'sample_values_supported'],
    };
    const VALUES: ExperimentalMemberValues = {
      'sample-feature': (issuer) => ({
        sample_endpoint: `${issuer}/oauth/sample`,
        sample_values_supported: ['one', 'two'],
        sample_unlisted: true,
      }),
    };
    const on = (issuer = ISSUER) =>
      buildAuthorizationServerMetadata({
        issuer,
        experimentalItems: [ITEM],
        experimentalMemberValues: VALUES,
      });
    const off = buildAuthorizationServerMetadata({
      issuer: ISSUER,
      experimentalMemberValues: VALUES,
    });

    it('adds the members it lists while it is on', () => {
      expect(on()).toMatchObject({
        sample_endpoint: `${ISSUER}/oauth/sample`,
        sample_values_supported: ['one', 'two'],
      });
    });

    it('adds nothing while it is off: its members are absent, not null or false', () => {
      expect(Object.keys(off)).not.toContain('sample_endpoint');
      expect(Object.keys(off)).not.toContain('sample_values_supported');
      expect(JSON.stringify(off)).toBe(
        JSON.stringify(buildAuthorizationServerMetadata({ issuer: ISSUER }))
      );
    });

    it('leaves every other member as it is, key order included', () => {
      const rest = Object.fromEntries(
        Object.entries(on()).filter(
          ([member]) => !ITEM.discoveryMembers.includes(member)
        )
      );
      expect(JSON.stringify(rest)).toBe(JSON.stringify(off));
    });

    it('drops a value whose name its registry entry does not list', () => {
      expect(Object.keys(on())).not.toContain('sample_unlisted');
    });

    it('builds its values from the issuer identifier, without a trailing slash', () => {
      expect(on(`${ISSUER}/`)['sample_endpoint']).toBe(
        `${ISSUER}/oauth/sample`
      );
    });

    it('reaches the OpenID configuration too', () => {
      const oidc = buildOpenIdConfiguration({
        issuer: ISSUER,
        experimentalItems: [ITEM],
        experimentalMemberValues: VALUES,
      });
      expect(oidc['sample_endpoint']).toBe(`${ISSUER}/oauth/sample`);
    });

    it('adds nothing for an item the server has no values for', () => {
      expect(experimentalDiscoveryMembers(ISSUER, [ITEM], {})).toEqual({});
    });

    it('skips a listed member whose value is undefined', () => {
      expect(
        experimentalDiscoveryMembers(ISSUER, [ITEM], {
          'sample-feature': () => ({
            sample_endpoint: undefined,
            sample_values_supported: [],
          }),
        })
      ).toEqual({ sample_values_supported: [] });
    });
  });
});

describe('resolveIssuerIdentifier (RFC 9207 §2 verbatim contract, #282)', () => {
  it('strips exactly one trailing slash and nothing else (RFC 8414 §2)', () => {
    expect(resolveIssuerIdentifier(ISSUER)).toBe(ISSUER);
    expect(resolveIssuerIdentifier(`${ISSUER}/`)).toBe(ISSUER);
  });

  it('does NOT normalise the issuer — case, default port, and encoding survive', () => {
    // These are precisely the rewrites `new URL(...).toString()` would apply.
    // RFC 9207 §2.4 has clients compare `iss` to their configured issuer by
    // simple string comparison (RFC 3986 §6.2.1) with NO normalisation, so any
    // rewrite here silently breaks every conforming client.
    expect(resolveIssuerIdentifier('https://Auth.EXAMPLE.com')).toBe(
      'https://Auth.EXAMPLE.com'
    );
    expect(resolveIssuerIdentifier('https://auth.example.com:443')).toBe(
      'https://auth.example.com:443'
    );
    expect(
      resolveIssuerIdentifier('https://auth.example.com/tenant%2Done')
    ).toBe('https://auth.example.com/tenant%2Done');
    expect(resolveIssuerIdentifier('https://auth.example.com/a/../b')).toBe(
      'https://auth.example.com/a/../b'
    );
  });

  it('is the exact function that produces the advertised `issuer` member (RFC 9207 §2.3)', () => {
    // The invariant #282 rests on: whatever /oauth/authorize puts in `iss` is
    // byte-identical to discovery's `issuer` because both go through here.
    for (const raw of [
      ISSUER,
      `${ISSUER}/`,
      'https://Auth.EXAMPLE.com:8443/idp',
    ]) {
      expect(buildAuthorizationServerMetadata({ issuer: raw })['issuer']).toBe(
        resolveIssuerIdentifier(raw)
      );
      expect(buildOpenIdConfiguration({ issuer: raw })['issuer']).toBe(
        resolveIssuerIdentifier(raw)
      );
    }
  });
});

/**
 * The two discovery documents the builders give for an issuer alone, kept as
 * a file snapshot (#626). A change to either document shows as a change to
 * the snapshot, so a pull request is seen to change discovery by exactly the
 * members it means to and by no other. After a deliberate change, regenerate
 * the file with `pnpm nx test auth-server -- -u` and review its diff.
 */
describe('the discovery documents, as a snapshot', () => {
  it('are the committed snapshot (regenerate with `pnpm nx test auth-server -- -u`)', async () => {
    const documents = {
      'oauth-authorization-server': buildAuthorizationServerMetadata({
        issuer: ISSUER,
      }),
      'openid-configuration': buildOpenIdConfiguration({ issuer: ISSUER }),
    };

    await expect(`${JSON.stringify(documents, null, 2)}\n`).toMatchFileSnapshot(
      './__snapshots__/discovery-documents.json'
    );
  });

  // #666: the first-party login switch changes discovery by its one member.
  // With it off, the documents are the snapshot above; with it on, they are
  // the snapshot plus `authorization_challenge_endpoint` and nothing else.
  it('are the committed snapshot plus authorization_challenge_endpoint alone while the first-party login switch is on (FiPA draft-04 §8)', () => {
    const snapshot = JSON.parse(
      readFileSync(
        resolve(__dirname, '__snapshots__/discovery-documents.json'),
        'utf8'
      )
    ) as Record<
      'oauth-authorization-server' | 'openid-configuration',
      Record<string, unknown>
    >;
    const fipa = EXPERIMENTAL_ITEMS.find(
      (item) => item.id === 'fipa-challenge-endpoint'
    );
    if (fipa === undefined)
      throw new Error('fipa-challenge-endpoint is not in the registry');

    const on = {
      'oauth-authorization-server': buildAuthorizationServerMetadata({
        issuer: ISSUER,
        experimentalItems: [fipa],
      }),
      'openid-configuration': buildOpenIdConfiguration({
        issuer: ISSUER,
        experimentalItems: [fipa],
      }),
    };

    for (const name of [
      'oauth-authorization-server',
      'openid-configuration',
    ] as const) {
      expect(on[name]).toEqual({
        ...snapshot[name],
        authorization_challenge_endpoint: `${ISSUER}/oauth/authorize-challenge`,
      });
    }
  });
});
