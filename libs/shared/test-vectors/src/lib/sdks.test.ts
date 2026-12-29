import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import { SDK_CLAIMS_SCHEMA_ID } from './claims';
import { checkSdk, findSdkProjects } from './sdks';
import { findRepositoryRoot } from './validate';

/**
 * The CI job's own logic on a made-up repository: two vector families
 * (`pkce/s256` and `agent/act-chain`, copied from the real tree) and a few
 * SDKs, each wrong in one way.
 */
const scratch = mkdtempSync(join(tmpdir(), 'qauth-sdk-vectors-'));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

const realRoot = findRepositoryRoot();
mkdirSync(join(scratch, 'test-vectors', 'schema'), { recursive: true });
for (const id of ['pkce/s256', 'agent/act-chain']) {
  mkdirSync(join(scratch, 'test-vectors', id.split('/')[0] ?? ''), {
    recursive: true,
  });
  cpSync(
    join(realRoot, 'test-vectors', `${id}.json`),
    join(scratch, 'test-vectors', `${id}.json`)
  );
}

/** A pkce/s256 adapter as a plain module, the way an SDK writes one. */
const PKCE_ADAPTER = `
import { createHash } from 'node:crypto';
export function pkce({ code_verifier, code_challenge }) {
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(code_verifier)) return { computed_challenge: null, accepted: false };
  const computed = createHash('sha256').update(code_verifier, 'ascii').digest('base64url');
  return { computed_challenge: computed, accepted: computed === code_challenge };
}
`;

function sdk(
  name: string,
  options: { tags?: string[]; claims?: unknown; adapter?: string } = {}
): void {
  const dir = join(scratch, 'libs', 'sdk', name);
  mkdirSync(join(dir, 'vectors'), { recursive: true });
  writeFileSync(
    join(dir, 'project.json'),
    JSON.stringify({ name, tags: options.tags ?? ['scope:sdk', 'type:sdk'] })
  );
  if (options.claims !== undefined) {
    writeFileSync(
      join(dir, 'vectors', 'claims.json'),
      JSON.stringify(options.claims)
    );
  }
  if (options.adapter !== undefined) {
    writeFileSync(join(dir, 'vectors', 'adapter.mjs'), options.adapter);
  }
}

const claims = (families: string[], language = 'typescript') => ({
  schema: SDK_CLAIMS_SCHEMA_ID,
  sdk: '@example/sdk',
  language,
  adapter: 'adapter.mjs',
  families,
});

sdk('passing', {
  claims: claims(['pkce/s256']),
  adapter: `${PKCE_ADAPTER}\nexport const adapters = { 'pkce/s256': pkce };\n`,
});
sdk('claims-without-adapter', {
  claims: claims(['pkce/s256', 'agent/act-chain']),
  adapter: `${PKCE_ADAPTER}\nexport const adapters = { 'pkce/s256': pkce };\n`,
});
sdk('failing-case', {
  claims: claims(['pkce/s256']),
  adapter: `${PKCE_ADAPTER}\nexport const adapters = { 'pkce/s256': (input) => ({ ...pkce(input), accepted: true }) };\n`,
});
sdk('no-adapters-export', {
  claims: claims(['pkce/s256']),
  adapter: `${PKCE_ADAPTER}\nexport default { 'pkce/s256': pkce };\n`,
});
sdk('no-claims-file');
sdk('claims-nothing', { claims: { ...claims([]), adapter: undefined } });
sdk('other-language', { claims: claims(['pkce/s256'], 'python') });
sdk('not-an-sdk', { tags: ['scope:shared'] });

const projects = findSdkProjects(scratch);
const check = (name: string) => {
  const project = projects.find((p) => p.name === name);
  if (project === undefined) throw new Error(`no SDK project ${name}`);
  return checkSdk(project, { root: scratch });
};

describe('findSdkProjects', () => {
  it('finds every project under libs/sdk tagged type:sdk', () => {
    expect(projects.map((p) => p.name)).toEqual([
      'claims-nothing',
      'claims-without-adapter',
      'failing-case',
      'no-adapters-export',
      'no-claims-file',
      'other-language',
      'passing',
    ]);
  });
});

describe('checkSdk', () => {
  it('passes an SDK whose adapter passes every family it claims', async () => {
    expect((await check('passing')).failures).toEqual([]);
  });

  it('fails an SDK that claims a family without an adapter', async () => {
    expect((await check('claims-without-adapter')).failures).toEqual([
      '@example/sdk claims agent/act-chain, but its adapter has no function for it',
    ]);
  });

  it('fails an SDK with a failing case, naming the case and the difference', async () => {
    expect((await check('failing-case')).failures).toContain(
      'pkce/s256 wrong-verifier: accepted: expected false, got true'
    );
  });

  it('fails an SDK whose adapter module has no adapters export', async () => {
    const [failure] = (await check('no-adapters-export')).failures;
    expect(failure).toMatch(
      /adapter did not load: .* does not export `adapters`/
    );
  });

  it('fails an SDK without a claims file', async () => {
    expect((await check('no-claims-file')).failures).toEqual([
      'no-claims-file has no vectors/claims.json: every SDK says which vector families it runs, even none (test-vectors/SDKS.md)',
    ]);
  });

  it('passes an SDK that claims nothing', async () => {
    expect((await check('claims-nothing')).failures).toEqual([]);
  });

  it('fails an SDK in a language this repository has no runner for', async () => {
    expect((await check('other-language')).failures).toEqual([
      'other-language is written in python, and this repository has no python vector runner: add one (test-vectors/SDKS.md) and list the language in RUNNER_LANGUAGES',
    ]);
  });
});
