import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  claimProblems,
  parseSdkClaims,
  runSdkVectors,
  SDK_CLAIMS_SCHEMA_ID,
  type SdkClaims,
  sdkRunFailures,
} from './claims';
import {
  SCHEMA_EXPORT_COMMAND,
  SDK_CLAIMS_JSON_SCHEMA_PATH,
  sdkClaimsJsonSchema,
  sdkClaimsJsonSchemaText,
} from './json-schema';
import { findRepositoryRoot } from './validate';

const root = findRepositoryRoot();

const claims = (
  families: string[],
  extra: Partial<SdkClaims> = {}
): SdkClaims => ({
  schema: SDK_CLAIMS_SCHEMA_ID,
  sdk: '@example/sdk',
  language: 'typescript',
  adapter: 'adapter.ts',
  families,
  ...extra,
});

/** A correct pkce/s256 function, from the file's description. */
async function pkce(
  input: Record<string, unknown>
): Promise<Record<string, unknown>> {
  const verifier = input['code_verifier'] as string;
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) {
    return { computed_challenge: null, accepted: false };
  }
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(verifier)
  );
  const computed = Buffer.from(digest).toString('base64url');
  return {
    computed_challenge: computed,
    accepted: computed === input['code_challenge'],
  };
}

describe('parseSdkClaims', () => {
  it('accepts a valid claims file', () => {
    expect(parseSdkClaims(claims(['pkce/s256'])).families).toEqual([
      'pkce/s256',
    ]);
  });

  it('accepts an SDK that claims nothing and names no adapter', () => {
    const none: Partial<SdkClaims> = claims([]);
    delete none.adapter;
    expect(parseSdkClaims(none).families).toEqual([]);
  });

  it.each([
    [
      'a family claimed twice',
      claims(['pkce/s256', 'pkce/s256']),
      'claimed twice',
    ],
    [
      'a claim without an adapter',
      claims(['pkce/s256'], { adapter: undefined }),
      'adapter',
    ],
    [
      'another format version',
      { ...claims([]), schema: 'qauth-vector-claims/2' },
      'schema',
    ],
    ['an unknown member', { ...claims([]), extra: true }, 'extra'],
    ['a family id that is not a file id', claims(['PKCE']), 'families'],
    [
      'a language in capitals',
      claims([], { language: 'TypeScript' }),
      'language',
    ],
  ])('refuses %s', (_label, value, message) => {
    expect(() => parseSdkClaims(value, 'demo')).toThrow(message);
  });
});

describe('claimProblems', () => {
  const families = new Set(['pkce/s256', 'agent/act-chain']);

  it('finds none when the adapter serves exactly what is claimed', () => {
    expect(
      claimProblems(claims(['pkce/s256']), { 'pkce/s256': pkce }, families)
    ).toEqual([]);
  });

  it('names a claimed family the adapter has no function for', () => {
    expect(
      claimProblems(
        claims(['pkce/s256', 'agent/act-chain']),
        { 'pkce/s256': pkce },
        families
      )
    ).toEqual([
      '@example/sdk claims agent/act-chain, but its adapter has no function for it',
    ]);
  });

  it('names an adapter function for a family the SDK does not claim', () => {
    expect(claimProblems(claims([]), { 'pkce/s256': pkce }, families)).toEqual([
      "@example/sdk's adapter has a function for pkce/s256, which its claims file does not list",
    ]);
  });

  it('names a claim that is no vector file', () => {
    expect(
      claimProblems(claims(['pkce/s512']), { 'pkce/s512': pkce }, families)
    ).toEqual([
      '@example/sdk claims pkce/s512, which is not a vector file under test-vectors/',
    ]);
  });
});

describe('runSdkVectors', () => {
  const vectorFamilies = new Set(['pkce/s256', 'agent/act-chain']);

  it('passes an SDK whose adapter passes every case it claims', async () => {
    const report = await runSdkVectors(
      claims(['pkce/s256']),
      { 'pkce/s256': pkce },
      {
        vectorFamilies,
        root,
      }
    );
    expect(report.families.map((f) => f.family)).toEqual(['pkce/s256']);
    expect(sdkRunFailures(report)).toEqual([]);
  });

  it('fails an SDK that claims a family without an adapter, and still runs the others', async () => {
    const report = await runSdkVectors(
      claims(['agent/act-chain', 'pkce/s256']),
      { 'pkce/s256': pkce },
      { vectorFamilies, root }
    );
    expect(report.families.map((f) => f.family)).toEqual(['pkce/s256']);
    expect(sdkRunFailures(report)).toEqual([
      '@example/sdk claims agent/act-chain, but its adapter has no function for it',
    ]);
  });

  it('reports every failing case by family and id', async () => {
    const acceptsEverything = async (input: Record<string, unknown>) => ({
      ...(await pkce(input)),
      accepted: true,
    });
    const report = await runSdkVectors(
      claims(['pkce/s256']),
      { 'pkce/s256': acceptsEverything },
      { vectorFamilies, root }
    );
    const failures = sdkRunFailures(report);
    expect(failures).toContain(
      'pkce/s256 wrong-verifier: accepted: expected false, got true'
    );
    expect(failures.every((line) => line.startsWith('pkce/s256 '))).toBe(true);
  });
});

describe('the published claims JSON Schema', () => {
  it(`is the committed ${SDK_CLAIMS_JSON_SCHEMA_PATH} (regenerate with: ${SCHEMA_EXPORT_COMMAND})`, () => {
    const committed = readFileSync(
      join(root, SDK_CLAIMS_JSON_SCHEMA_PATH),
      'utf8'
    );
    expect(committed).toBe(sdkClaimsJsonSchemaText());
  });

  it('names the format version and is closed', () => {
    const schema = sdkClaimsJsonSchema() as {
      $id: string;
      additionalProperties: boolean;
      required: string[];
    };
    expect(schema.$id).toBe(`urn:qauth:schema:${SDK_CLAIMS_SCHEMA_ID}`);
    expect(schema.additionalProperties).toBe(false);
    expect(schema.required).toEqual(['schema', 'sdk', 'language', 'families']);
  });
});
