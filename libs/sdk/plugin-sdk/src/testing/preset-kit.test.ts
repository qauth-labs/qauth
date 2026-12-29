import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { AuthMethodContractError } from '../lib/errors.js';
import {
  defineUpstreamOidcPreset,
  MAX_UPSTREAM_RESPONSE_MEMBER_LENGTH,
  type UpstreamOidcPresetOptions,
} from '../lib/upstream-oidc-preset.js';
import { checkUpstreamOidcPreset } from './preset-kit.js';

/**
 * The preset kit (#671): it passes a correct preset, and for a wrong one it
 * names each problem it can find without the server.
 */

const configSchema = z.strictObject({
  clientId: z.string().min(1),
  clientSecret: z.string().min(1).meta({ writeOnly: true }),
  tenant: z
    .string()
    .regex(/^[a-z0-9-]{1,36}$/)
    .default('common'),
});
type Config = z.output<typeof configSchema>;

const OPTIONS: UpstreamOidcPresetOptions<Config> = {
  id: 'example-idp',
  type: 'example_idp',
  display: { name: 'Example IdP' },
  origins: ['https://idp.example.com'],
  configSchema,
  upstreamConfig: (config) => ({
    issuer: `https://idp.example.com/${config.tenant}/v2`,
    clientId: config.clientId,
    clientAuthentication: {
      method: 'client_secret_post',
      clientSecret: config.clientSecret,
    },
    tenantIssuer: {
      template: 'https://idp.example.com/{tenantid}/v2',
      tenantClaim: 'tid',
    },
  }),
  responseMembers: {
    // Keeps the member's `name` and drops the rest: given its own output, it
    // gives the same back.
    user: (value) => {
      const parsed = JSON.parse(value) as { name?: unknown };
      return typeof parsed.name === 'string'
        ? JSON.stringify({ name: parsed.name })
        : undefined;
    },
  },
  identityClaims: ({ response }) =>
    response['user'] === undefined
      ? {}
      : { name: (JSON.parse(response['user']) as { name: string }).name },
};

const SCENARIO = {
  configs: [{ clientId: 'kit-client', clientSecret: 'kit-secret-value-0123' }],
  response: { user: JSON.stringify({ name: 'Ada', email: 'ada@example.com' }) },
};

/** The problems the kit names for `options`, or `[]` when it passes. */
function kitProblems(
  options: Partial<UpstreamOidcPresetOptions<Config>>,
  scenario: Parameters<typeof checkUpstreamOidcPreset>[1] = SCENARIO
): readonly string[] {
  try {
    checkUpstreamOidcPreset(
      defineUpstreamOidcPreset({
        ...OPTIONS,
        ...options,
      } as UpstreamOidcPresetOptions<Config>),
      scenario
    );
    return [];
  } catch (error) {
    if (error instanceof AuthMethodContractError) return error.problems;
    throw error;
  }
}

describe('checkUpstreamOidcPreset (#671)', () => {
  it('passes a correct preset and says what it checked', () => {
    expect(
      checkUpstreamOidcPreset(defineUpstreamOidcPreset(OPTIONS), SCENARIO)
        .checks
    ).toEqual([
      'static',
      'config-schema',
      'manifest',
      'upstream-config',
      'secret',
      'client-assertions',
      'secret-destination',
      'response-members',
      'identity-claims',
    ]);
  });

  it('runs the static checks first, on a value that is no preset', () => {
    expect(() => checkUpstreamOidcPreset({ ...OPTIONS }, SCENARIO)).toThrow(
      /contract must be qauth-auth-method/
    );
  });

  it('needs a config, and every config must pass the schema', () => {
    expect(kitProblems({}, { configs: [] })).toEqual([
      'the scenario must give at least one config',
    ]);
    expect(kitProblems({}, { configs: [{ clientId: 'kit-client' }] })).toEqual([
      'configs[0] does not pass configSchema at clientSecret',
    ]);
  });

  it('refuses a provider config off the origins, or a template without its placeholder in the path', () => {
    expect(
      kitProblems({
        upstreamConfig: (config) => ({
          issuer: 'https://other.example.com',
          clientId: config.clientId,
          clientAuthentication: {
            method: 'client_secret_post',
            clientSecret: config.clientSecret,
          },
          endpoints: {
            authorization: 'https://idp.example.com/authorize',
            token: 'http://idp.example.com/token',
            jwks: 'https://other.example.com/jwks',
          },
          tenantIssuer: {
            template: 'https://{tenantid}.example.com/v2',
            tenantClaim: 'tid',
          },
        }),
      })
    ).toEqual([
      "configs[0]: issuer is off the preset's origins",
      'configs[0]: endpoints.token must be an https URL',
      "configs[0]: endpoints.jwks is off the preset's origins",
      "configs[0]: tenantIssuer.template is off the preset's origins",
      'configs[0]: tenantIssuer.template holds the tenant id outside its path',
    ]);
  });

  it('refuses an upstreamConfig that throws, or a client authentication a preset may not use', () => {
    expect(
      kitProblems({
        upstreamConfig: () => {
          throw new Error('no');
        },
      })
    ).toEqual(['upstreamConfig throws for configs[0]']);
    expect(
      kitProblems({
        upstreamConfig: (config) =>
          ({
            issuer: 'https://idp.example.com',
            clientId: config.clientId,
            clientAuthentication: { method: 'none' },
          }) as never,
      })
    ).toEqual([
      'configs[0]: clientAuthentication.method must be one of client_secret_basic, client_secret_post, private_key_jwt, signed_client_secret',
    ]);
  });

  it("takes a signed client secret's assertionIssuer, and refuses a malformed one or one on another method (#1073)", () => {
    const signed = (authentication: Record<string, unknown>) =>
      kitProblems({
        upstreamConfig: (config) =>
          ({
            issuer: 'https://idp.example.com',
            clientId: config.clientId,
            clientAuthentication: authentication,
          }) as never,
        clientAssertions: [
          {
            clientIdMember: 'clientId',
            assertionIssuerMember: 'tenant',
            algorithm: 'ES256',
          },
        ],
      });
    expect(
      signed({
        method: 'signed_client_secret',
        signingAlgorithm: 'ES256',
        assertionIssuer: 'common',
      })
    ).toEqual([]);
    expect(
      signed({ method: 'signed_client_secret', assertionIssuer: '' })
    ).toEqual([
      'configs[0]: clientAuthentication.assertionIssuer must be a string of 1 to 255 characters, no control character',
    ]);
    expect(
      signed({
        method: 'signed_client_secret',
        assertionIssuer: 'x'.repeat(256),
      })
    ).toEqual([
      'configs[0]: clientAuthentication.assertionIssuer must be a string of 1 to 255 characters, no control character',
    ]);
    expect(
      signed({ method: 'signed_client_secret', assertionIssuer: 'TEAM\n1' })
    ).toEqual([
      'configs[0]: clientAuthentication.assertionIssuer must be a string of 1 to 255 characters, no control character',
    ]);
    expect(
      signed({ method: 'private_key_jwt', assertionIssuer: 'TEAM123456' })
    ).toEqual([
      'configs[0]: clientAuthentication.assertionIssuer is taken only with signed_client_secret',
    ]);
  });

  // #950: what the admin side reads in place of upstreamConfig.
  it('refuses clientAssertions that do not say what upstreamConfig makes', () => {
    const signs = (algorithm: 'RS256' | 'EdDSA') => ({
      issuer: 'https://idp.example.com',
      clientAuthentication: {
        method: 'private_key_jwt' as const,
        signingAlgorithm: algorithm,
      },
    });
    const drift =
      'configs[0]: clientAssertions does not name the client id, the assertionIssuer and the signing algorithm upstreamConfig makes, so the signer would not sign for this config';
    const upstreamConfig = (config: Config) => ({
      ...signs('EdDSA'),
      clientId: config.clientId,
    });
    expect(kitProblems({ upstreamConfig })).toEqual([drift]);
    expect(
      kitProblems({
        upstreamConfig,
        clientAssertions: [{ clientIdMember: 'clientId', algorithm: 'RS256' }],
      })
    ).toEqual([drift]);
    expect(
      kitProblems({
        upstreamConfig,
        clientAssertions: [{ clientIdMember: 'tenant', algorithm: 'EdDSA' }],
      })
    ).toEqual([drift]);
    expect(
      kitProblems({
        upstreamConfig,
        clientAssertions: [{ clientIdMember: 'clientId', algorithm: 'EdDSA' }],
      })
    ).toEqual([]);
    // A default the schema fills in is read as the schema fills it in.
    expect(
      kitProblems({
        upstreamConfig,
        clientAssertions: [
          {
            when: { tenant: 'common' },
            clientIdMember: 'clientId',
            algorithm: 'EdDSA',
          },
        ],
      })
    ).toEqual([]);
    expect(
      kitProblems({
        clientAssertions: [{ clientIdMember: 'clientId', algorithm: 'RS256' }],
      })
    ).toEqual([
      'configs[0]: clientAssertions names a client for a config whose client authenticates with a client secret',
    ]);
  });

  it('finds a member that moves the secret and is not among secretDestinationMembers', () => {
    const configs = [{ ...SCENARIO.configs[0], tenant: 'acme' }];
    const moves = (path: string) =>
      `configs[0]: ${path} moves the issuer or the token endpoint, and secretDestinationMembers does not list it: a configure could send the stored secret elsewhere`;
    expect(
      kitProblems({ secretDestinationMembers: [] }, { ...SCENARIO, configs })
    ).toEqual([moves('tenant')]);
    expect(
      kitProblems(
        { secretDestinationMembers: ['tenant'] },
        { ...SCENARIO, configs }
      )
    ).toEqual([]);
    // A list of values is tried value by value.
    const regional = z.strictObject({
      clientId: z.string().min(1),
      clientSecret: z.string().min(1).meta({ writeOnly: true }),
      region: z.enum(['eu', 'us']),
    });
    const upstreamConfig = (config: z.output<typeof regional>) => ({
      issuer: `https://idp.example.com/${config.region}`,
      clientId: config.clientId,
      clientAuthentication: {
        method: 'client_secret_post' as const,
        clientSecret: config.clientSecret,
      },
    });
    expect(
      kitProblems(
        {
          configSchema: regional,
          upstreamConfig,
          secretDestinationMembers: [],
        } as never,
        { configs: [{ ...SCENARIO.configs[0], region: 'eu' }] }
      )
    ).toEqual([moves('region')]);
  });

  // Each is a member the sample configs show with one value, or not at all.
  it.each<[string, z.ZodType, unknown, (value: never) => string]>([
    [
      'a boolean',
      z.boolean(),
      false,
      (sandbox: boolean) => (sandbox ? '/sandbox' : ''),
    ],
    [
      'a boolean left out',
      z.boolean().optional(),
      undefined,
      (on?: boolean) => (on ? '/on' : ''),
    ],
    ['a number', z.int().min(1), 2, (version: number) => `/v${version}`],
    [
      'a string left out',
      z.string().optional(),
      undefined,
      (tenant?: string) => `/${tenant ?? 'common'}`,
    ],
    [
      'a string set',
      z.string().default('common'),
      'common',
      (tenant: string) => `/${tenant}`,
    ],
    [
      'a string of a fixed length',
      z.string().regex(/^[0-9a-f]{8}$/),
      '0123abcd',
      (tenant: string) => `/${tenant}`,
    ],
    [
      'a member of a union',
      z.union([
        z.object({ name: z.literal('eu') }),
        z.object({ name: z.literal('us') }),
      ]),
      { name: 'eu' },
      (region: { name: string }) => `/${region.name}`,
    ],
    [
      'a token endpoint left out',
      z.url().optional(),
      undefined,
      (endpoint?: string) =>
        new URL(endpoint ?? 'https://idp.example.com').pathname,
    ],
  ])('finds %s that moves the secret', (_case, member, value, pathOf) => {
    const configSchema = z.strictObject({
      clientId: z.string().min(1),
      clientSecret: z.string().min(1).meta({ writeOnly: true }),
      place: member,
    });
    const upstreamConfig = (config: z.output<typeof configSchema>) => ({
      issuer: `https://idp.example.com${pathOf(config.place as never)}`,
      clientId: config.clientId,
      clientAuthentication: {
        method: 'client_secret_post' as const,
        clientSecret: config.clientSecret,
      },
    });
    const { tenant: _tenant, ...sample } = SCENARIO.configs[0] as Record<
      string,
      unknown
    >;
    const problems = (secretDestinationMembers: readonly string[]) =>
      kitProblems(
        { configSchema, upstreamConfig, secretDestinationMembers } as never,
        {
          configs: [
            { ...sample, ...(value === undefined ? {} : { place: value }) },
          ],
        }
      );
    expect(problems([])).toEqual([
      expect.stringMatching(
        /^configs\[0\]: place(\.name)? moves the issuer or the token endpoint, and secretDestinationMembers does not list it/
      ),
    ]);
    expect(problems(['place'])).toEqual([]);
  });

  it('refuses a client secret taken from a plain member, and a secret anywhere else', () => {
    expect(
      kitProblems({
        upstreamConfig: (config) => ({
          issuer: 'https://idp.example.com',
          clientId: config.clientId,
          clientAuthentication: {
            method: 'client_secret_post',
            clientSecret: config.clientId,
          },
        }),
      })
    ).toEqual([
      'configs[0]: the client secret is not the value of a config member the schema marks writeOnly, so the server would store it in the clear',
    ]);
    expect(
      kitProblems({
        upstreamConfig: (config) => ({
          issuer: 'https://idp.example.com',
          clientId: config.clientId,
          clientAuthentication: {
            method: 'client_secret_post',
            clientSecret: config.clientSecret,
          },
          scopes: ['openid', `x-${config.clientSecret}`],
        }),
      })
    ).toEqual([
      'configs[0]: the provider config carries the value of a writeOnly member at scopes.1, which would be sent in the clear',
    ]);
  });

  it('refuses a response member map that throws, makes too long a value or changes its own output', () => {
    expect(
      kitProblems({
        responseMembers: {
          user: () => 'x'.repeat(MAX_UPSTREAM_RESPONSE_MEMBER_LENGTH + 1),
        },
      })
    ).toEqual([
      'responseMembers.user makes a value longer than 1024 characters, which the bounce drops',
    ]);
    expect(
      kitProblems({ responseMembers: { user: (value) => `prefix:${value}` } })
    ).toEqual([
      'responseMembers.user does not give its own output back unchanged: the callback maps the value the bounce carried again',
    ]);
    expect(
      kitProblems({
        responseMembers: {
          user: () => {
            throw new Error('no');
          },
        },
      })
    ).toEqual(["responseMembers.user throws for the scenario's value"]);
  });

  it('refuses identityClaims that set sub, a claim only the ID token carries or a vouched claim', () => {
    expect(
      kitProblems({
        identityClaims: () => ({
          sub: 'other',
          acr: 'high',
          email: 'made-up@example.com',
          email_verified: true,
          name: 'Ada',
          phone_number: undefined,
        }),
      })
    ).toEqual(
      ['sub', 'acr', 'email', 'email_verified'].map(
        (name) =>
          `identityClaims sets ${name}, which the client keeps as the provider's: a preset may remove a claim the provider vouches for, never set one, and sets neither sub nor a claim only the ID token carries`
      )
    );
  });
});
