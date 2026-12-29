import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { createSampleAuthMethod } from '../../testing/sample-auth-method.fixture';
import { AUTH_METHOD_CONTRACT } from './contract.js';
import { AuthMethodContractError } from './errors.js';
import {
  AUTH_METHOD_PLUGIN_MANIFEST_FILE,
  AUTH_METHOD_PLUGIN_MANIFEST_FORMAT,
  authMethodPluginManifest,
  authMethodPluginManifestProblems,
} from './manifest.js';
import { defineUpstreamOidcPreset } from './upstream-oidc-preset.js';

/**
 * The manifest a plugin package ships beside its code (#950): made from the
 * package's exports when it is built, checked again when the server reads it.
 */

const preset = defineUpstreamOidcPreset({
  id: 'example-idp',
  type: 'example_idp',
  display: { name: 'Example IdP' },
  origins: ['https://idp.example.com'],
  configSchema: z.strictObject({
    tenant: z.string().regex(/^[a-z]+$/),
    clientId: z.string().min(1),
    clientSecret: z.string().min(1).meta({ writeOnly: true }).optional(),
  }),
  upstreamConfig: (config) => ({
    issuer: `https://idp.example.com/${config.tenant}`,
    clientId: config.clientId,
    clientAuthentication: { method: 'private_key_jwt' },
  }),
  secretDestinationMembers: ['tenant'],
  clientAssertions: [
    {
      when: { clientSecret: null },
      clientIdMember: 'clientId',
      algorithm: 'RS256',
    },
  ],
});

const made = authMethodPluginManifest({ upstreamOidcPreset: preset });
const problemsWith = (changes: Record<string, unknown>) =>
  authMethodPluginManifestProblems({ ...made, ...changes });

/** The problems the generator names for `plugin`. */
function refusal(plugin: Record<string, unknown>): readonly string[] {
  try {
    authMethodPluginManifest(plugin);
  } catch (error) {
    if (error instanceof AuthMethodContractError) return error.problems;
    throw error;
  }
  return [];
}

describe('authMethodPluginManifest (#950)', () => {
  it('names the file and the format', () => {
    expect(AUTH_METHOD_PLUGIN_MANIFEST_FILE).toBe('qauth-plugin.json');
    expect(AUTH_METHOD_PLUGIN_MANIFEST_FORMAT).toBe(
      'qauth-plugin-manifest/1-rc.0'
    );
  });

  it('describes a method as data, the same after the file is written and read', () => {
    const manifest = authMethodPluginManifest({
      authMethod: createSampleAuthMethod(),
    });
    expect(manifest).toMatchObject({
      format: AUTH_METHOD_PLUGIN_MANIFEST_FORMAT,
      contract: AUTH_METHOD_CONTRACT,
      kind: 'auth-method',
      id: createSampleAuthMethod().id,
      type: createSampleAuthMethod().type,
      displayName: createSampleAuthMethod().display.name,
      secretPaths: ['clientSecret'],
      configSchema: { type: 'object' },
    });
    expect(manifest).not.toHaveProperty('secretDestinationMembers');
    expect(manifest).not.toHaveProperty('clientAssertions');
    expect(JSON.parse(JSON.stringify(manifest))).toEqual(manifest);
    expect(authMethodPluginManifestProblems(manifest)).toEqual([]);
  });

  it('describes a preset, with what its upstreamConfig would say', () => {
    expect(made).toMatchObject({
      kind: 'upstream-oidc-preset',
      type: 'example_idp',
      secretPaths: ['clientSecret'],
      secretDestinationMembers: ['tenant'],
      clientAssertions: [
        {
          when: { clientSecret: null },
          clientIdMember: 'clientId',
          algorithm: 'RS256',
        },
      ],
    });
  });

  it('refuses a package that exports neither, or both, or one that fails its checks', () => {
    const one = 'it must export one of authMethod and upstreamOidcPreset';
    expect(refusal({})).toEqual([one]);
    expect(
      refusal({
        authMethod: createSampleAuthMethod(),
        upstreamOidcPreset: preset,
      })
    ).toEqual([one]);
    expect(
      refusal({ authMethod: { ...createSampleAuthMethod(), id: 'Bad Id' } })
    ).toEqual([expect.stringContaining('id must match')]);
  });

  it('refuses a config schema whose checks the manifest could not carry', () => {
    const withSchema = (configSchema: z.ZodType) =>
      refusal({ authMethod: { ...createSampleAuthMethod(), configSchema } });
    expect(withSchema(z.object({ since: z.date() }))).toEqual([
      expect.stringContaining('configSchema has no JSON Schema form'),
    ]);
    expect(withSchema(z.object({ token: z.jwt() }))).toEqual([
      expect.stringContaining('configSchema holds the format "jwt"'),
    ]);
    expect(
      withSchema(z.object({ note: z.string().meta({ unit: 'px' }) }))
    ).toEqual([
      expect.stringContaining('configSchema holds the keyword "unit"'),
    ]);
  });

  // Zod writes a pattern without its flags: the admin side would refuse what the plugin takes.
  it('refuses a pattern whose flags change what it matches', () => {
    const tenant = (pattern: RegExp) =>
      z.object({
        mtls: z.object({ tenant: z.string().min(1).regex(pattern) }).optional(),
      });
    const manifestOf = (configSchema: z.ZodType) => ({
      authMethod: { ...createSampleAuthMethod(), configSchema },
    });
    for (const pattern of [/^[a-f]+$/i, /^a$/m, /a.b/s, /a/y]) {
      expect(refusal(manifestOf(tenant(pattern)))).toEqual([
        `configSchema has the pattern ${String(pattern)}, whose flags JSON Schema cannot carry: write it without them, such as [A-Za-z], or (?i:...) for i`,
      ]);
    }
    expect(
      refusal(
        manifestOf(z.object({ tenant: z.stringFormat('tenant', /^[a-f]+$/i) }))
      )
    ).toEqual([
      expect.stringContaining('whose flags JSON Schema cannot carry'),
    ]);
    // As a string: a literal with (?i:...) does not type-check below ES2025.
    for (const pattern of [
      /^\p{L}+$/u,
      /^[a-f]+$/g,
      new RegExp('^(?i:[a-f]+)$'),
    ]) {
      expect(
        authMethodPluginManifest(manifestOf(tenant(pattern)))
      ).toBeDefined();
    }
  });
});

describe('authMethodPluginManifestProblems (#950)', () => {
  it('finds none in a made manifest', () => {
    expect(problemsWith({})).toEqual([]);
  });

  it('refuses what is no manifest, or one of another format', () => {
    for (const value of [null, [], 'x', 1]) {
      expect(authMethodPluginManifestProblems(value)).toEqual([
        'it is not an object',
      ]);
    }
    expect(problemsWith({ format: 'qauth-plugin-manifest/2' })).toEqual([
      'format must be qauth-plugin-manifest/1-rc.0',
    ]);
  });

  it('refuses a member it does not know, and each member that is wrong', () => {
    expect(problemsWith({ secretPath: ['clientSecret'] })).toEqual([
      'it holds "secretPath", which is no member of a manifest',
    ]);
    expect(problemsWith({ contract: 'qauth-auth-method/1-rc.0' })).toEqual([
      expect.stringContaining(
        'it is written against the contract qauth-auth-method/1-rc.0'
      ),
    ]);
    expect(problemsWith({ kind: 'method' })).toContain(
      'kind must be auth-method or upstream-oidc-preset'
    );
    expect(
      problemsWith({ id: 'Bad Id', type: 'password', displayName: '' })
    ).toHaveLength(3);
    expect(problemsWith({ secretPaths: 'clientSecret' })).toEqual([
      'secretPaths must list the paths of the secret members, at most 16, each once',
    ]);
    expect(problemsWith({ configSchema: { type: 'string' } })).toEqual([
      'configSchema must describe an object of members',
    ]);
    expect(problemsWith({ kind: 'auth-method' })).toEqual([
      'clientAssertions is taken only with kind upstream-oidc-preset',
    ]);
  });

  it('refuses a secret the schema marks and secretPaths leaves out, which would be stored in the clear', () => {
    expect(problemsWith({ secretPaths: [] })).toContain(
      'configSchema marks clientSecret writeOnly, and secretPaths does not list it'
    );
  });

  // A path splits at the dot: the admin side would compare another member, and
  // never see this one change.
  it('refuses a member whose own name holds a dot', () => {
    const configSchema = z.toJSONSchema(
      z.object({
        clientId: z.string(),
        clientSecret: z.string().meta({ writeOnly: true }),
        tenant: z.string(),
        'idp.host': z.string(),
        mode: z.union([
          z.object({ 'a.b': z.string() }),
          z.object({ c: z.string() }),
        ]),
      }),
      { io: 'input' }
    );
    const dotted = (member: string) =>
      `configSchema has the member ${member}, whose name holds a dot: no path of a manifest can name it`;
    expect(
      problemsWith({ configSchema, secretDestinationMembers: ['idp.host'] })
    ).toEqual([dotted('idp.host'), dotted('mode.a.b')]);
  });

  it('refuses a path that names no member, or a member of the wrong kind', () => {
    expect(problemsWith({ secretPaths: ['clientSecret', 'other'] })).toEqual([
      'secretPaths lists other, which is no string member of configSchema',
    ]);
    expect(problemsWith({ secretDestinationMembers: ['region'] })).toEqual([
      'secretDestinationMembers lists region, which is no member of configSchema',
    ]);
    expect(
      problemsWith({
        clientAssertions: [
          {
            when: { clientSecret: 'x', region: 'eu' },
            clientIdMember: 'clientSecret',
            assertionIssuerMember: 'team',
            algorithm: 'ES256',
          },
        ],
      })
    ).toEqual([
      'clientAssertions[0].clientIdMember names clientSecret, which is no plain string member of configSchema',
      'clientAssertions[0].assertionIssuerMember names team, which is no plain string member of configSchema',
      'clientAssertions[0].when may give the secret member clientSecret only null',
      'clientAssertions[0].when names region, which is no member of configSchema',
    ]);
  });
});
