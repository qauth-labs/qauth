import { readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

import Ajv2020 from 'ajv/dist/2020';
import {
  API,
  ModuleKind,
  ModuleResolutionKind,
  ScriptTarget,
  SymbolFlags,
} from 'typescript/sync';
import { assert, describe, expect, it } from 'vitest';

import * as firstParty from './first-party';
import { readStepView, stepUrn } from './lib/first-party/steps';

/**
 * `@qauth-labs/node/first-party` as it is published (#717): marked
 * experimental wherever a reader meets it, and its `StepView` JSON Schema and
 * message catalogue the same on the docs site as in the package.
 */

const LIBRARY_ROOT = fileURLToPath(new URL('..', import.meta.url));
const PUBLISHED = join(
  LIBRARY_ROOT,
  '../../../apps/docs-site/public/first-party/v1-rc.0'
);
const json = (value: unknown) => `${JSON.stringify(value, null, 2)}\n`;

describe('the subpath is marked experimental', () => {
  it(
    'in the types: every name it declares carries @experimental',
    { timeout: 60_000 },
    () => {
      const entry = join(LIBRARY_ROOT, 'src/first-party.ts');
      using compiler = new API();
      const program = compiler.createProgram([entry], {
        target: ScriptTarget.ES2022,
        module: ModuleKind.ESNext,
        moduleResolution: ModuleResolutionKind.Bundler,
        strict: true,
        noEmit: true,
        skipLibCheck: true,
        types: ['node'],
      });
      const { checker } = program.getProject();
      const source = program.getSourceFile(entry);
      assert.isDefined(source);
      const module = checker.getSymbolAtLocation(source);
      assert.isDefined(module);
      const own = checker
        .getExportsOfModule(module)
        .map((symbol) =>
          symbol.flags & SymbolFlags.Alias
            ? checker.getAliasedSymbol(symbol)
            : symbol
        )
        .filter((symbol) =>
          relative(
            LIBRARY_ROOT,
            symbol.declarations[0]?.resolve()?.getSourceFile().fileName ?? ''
          ).startsWith('src/lib/first-party/')
        );
      expect(own.length).toBeGreaterThan(40);
      const unmarked = own.filter(
        (symbol) =>
          !symbol
            .getJsDocTags(checker)
            .some((tag) => tag.name === 'experimental')
      );
      expect(unmarked.map((symbol) => symbol.name)).toEqual([]);
    }
  );

  it('in the README', () => {
    const readme = readFileSync(join(LIBRARY_ROOT, 'README.md'), 'utf8');
    const section =
      /^## [^\n]*first-party[^\n]*\n([\s\S]*?)(?=^## )/im.exec(readme)?.[1] ??
      '';
    expect(section).toContain('**Experimental.**');
    expect(section).toContain('@qauth-labs/node/first-party');
  });
});

// `pnpm nx test node -- -u` rewrites both files.
describe('what the docs site publishes', () => {
  it('is the StepView JSON Schema of the package', async () => {
    await expect(json(firstParty.STEP_VIEW_JSON_SCHEMA)).toMatchFileSnapshot(
      join(PUBLISHED, 'step-view.json')
    );
  });

  it('is the message catalogue of the package', async () => {
    await expect(json(firstParty.FIRST_PARTY_MESSAGES)).toMatchFileSnapshot(
      join(PUBLISHED, 'messages.en.json')
    );
  });
});

/** Every step as the server may send it, with every optional member once. */
const STEPS: Record<firstParty.StepName, Record<string, unknown>[]> = {
  identifier: [{}],
  password: [{}],
  email_code: [
    { purpose: 'recovery', length: 8, expires_in: 600, resend_after: 60 },
  ],
  new_password: [
    { purpose: 'reset', min_length: 15, max_length: 128 },
    {
      purpose: 'update_required',
      min_length: 15,
      max_length: 128,
      cause: 'breached',
      reasons: ['too_short', 'too_weak'],
    },
  ],
  password_reset: [{}],
  captcha: [
    { provider: 'pow', challenge: 'c'.repeat(43), difficulty: 18 },
    { provider: 'hosted', name: 'turnstile', site_key: '0x4AAAA' },
  ],
  webauthn_get: [
    {
      challenge: 'c'.repeat(43),
      rpId: 'example.com',
      userVerification: 'required',
    },
    {
      challenge: 'c'.repeat(43),
      rpId: 'example.com',
      timeout: 60_000,
      userVerification: 'required',
    },
  ],
  webauthn_create: [
    {
      optional: true,
      options: {
        challenge: 'c'.repeat(43),
        rp: { id: 'example.com', name: 'Example Shop' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        timeout: 60_000,
        authenticatorSelection: {
          residentKey: 'required',
          userVerification: 'required',
        },
        attestation: 'none',
      },
    },
  ],
  totp: [{ digits: 6 }],
};

describe('the StepView JSON Schema', () => {
  const validate = new Ajv2020({ strict: true, allErrors: true }).compile(
    firstParty.STEP_VIEW_JSON_SCHEMA
  );
  const offered = Object.entries(STEPS).flatMap(([name, variants]) =>
    variants.map((params) => [name as firstParty.StepName, params] as const)
  );
  const view = (name: firstParty.StepName, params: unknown, error?: string) =>
    readStepView({
      interaction_type_required: stepUrn(name),
      qauth_interaction_types_offered: [
        stepUrn(name),
        stepUrn(name === 'password_reset' ? 'password' : 'password_reset'),
      ],
      qauth_interaction_params: {
        [stepUrn('password')]: {},
        [stepUrn('password_reset')]: {},
        [stepUrn(name)]: params,
      },
      ...(error === undefined ? {} : { qauth_interaction_error: error }),
    });

  it.each(offered)('describes the view of %s: %j', (name, params) => {
    const shown = view(name, params);
    expect(shown).toBeDefined();
    expect(validate(shown), JSON.stringify(validate.errors)).toBe(true);
    // Closed: a handle or any other member that slips into a view shows here.
    expect(validate({ ...shown, auth_session: 'x' })).toBe(false);
  });

  it('describes the error of a step, and no other step’s', () => {
    const shown = view('password', {}, 'invalid_credentials');
    expect(validate(shown)).toBe(true);
    expect(validate({ ...shown, error: 'invalid_format' })).toBe(true);
    expect(validate({ ...shown, error: 'code_expired' })).toBe(false);
  });
});

describe('firstPartyMessage', () => {
  it('has a title and the errors of a view, with its numbers filled in', () => {
    const alternatives: [] = [];
    expect(
      firstParty.firstPartyMessage({
        type: 'totp',
        length: 6,
        alternatives,
        error: 'invalid_format',
      })
    ).toEqual({
      title: 'Enter the code from your authenticator app',
      errors: ['The code has 6 digits.'],
    });
    const newPassword = {
      type: 'new_password',
      purpose: 'reset',
      minLength: 15,
      maxLength: 128,
      reasons: ['too_short', 'blocklisted'],
      alternatives,
      error: 'password_rejected',
    } as const;
    expect(firstParty.firstPartyMessage(newPassword).errors).toEqual([
      'Use at least 15 characters.',
      'This is your current password, a common one, or one that has appeared in a data breach.',
    ]);
    expect(
      firstParty.firstPartyMessage({ type: 'password', alternatives }).errors
    ).toEqual([]);
  });

  it('takes a translated catalogue, and English for a key it has not', () => {
    const view = {
      type: 'password',
      alternatives: [],
      error: 'invalid_credentials',
    } as const;
    expect(
      firstParty.firstPartyMessage(view, { 'password.title': 'Parola' })
    ).toEqual({
      title: 'Parola',
      errors: ['The email address or the password is not right.'],
    });
  });
});
