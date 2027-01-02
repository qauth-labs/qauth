import { describe, expect, it } from 'vitest';
import { z } from 'zod';

import { sampleCredentialAdapter } from '../../testing/sample-credential-adapter.fixture';
import { readAnswer } from './answers';
import {
  CredentialAdapterContractError,
  CredentialAdapterError,
  credentialAdapterErrorCode,
  type CredentialAdapterIdentified,
  credentialAdapterManifest,
  credentialAdapterManifestProblems,
  credentialAdapterProblems,
  MAX_CREDENTIAL_ADAPTER_PROOF_BYTES,
  type VendedCredential,
} from './index';

const made = credentialAdapterManifest({
  credentialAdapter: sampleCredentialAdapter,
});

/** The problems the generator names for an adapter with `configSchema`. */
function refusal(configSchema: unknown): readonly string[] {
  try {
    credentialAdapterManifest({
      credentialAdapter: { ...sampleCredentialAdapter, configSchema },
    });
  } catch (error) {
    if (error instanceof CredentialAdapterContractError) return error.problems;
    throw error;
  }
  return [];
}

describe('the manifest of a credential adapter (#1657)', () => {
  it('describes the adapter as data, the same after the file is written and read', () => {
    expect(made).toEqual({
      contract: 'qauth-credential-adapter/1-rc.0',
      name: 'sample-host',
      deletable: true,
      configSchema: expect.objectContaining({
        type: 'object',
        properties: { origin: expect.objectContaining({ type: 'string' }) },
      }),
    });
    expect(JSON.parse(JSON.stringify(made))).toEqual(made);
    expect(credentialAdapterManifestProblems(made)).toEqual([]);
  });

  it('is refused without the contract id', () => {
    const { contract: _contract, ...rest } = made;
    expect(credentialAdapterManifestProblems(rest)).toEqual([
      'contract must be qauth-credential-adapter/1-rc.0',
    ]);
  });

  it.each([
    [
      'qauth-credential-adapter/1-rc.1',
      'it is written against the contract qauth-credential-adapter/1-rc.1, and this version of QAuth implements qauth-credential-adapter/1-rc.0',
    ],
    [
      'qauth-auth-method/1-rc.1',
      'contract must be qauth-credential-adapter/1-rc.0',
    ],
    [1, 'contract must be qauth-credential-adapter/1-rc.0'],
  ])('is refused with the contract id %s', (contract, reason) => {
    expect(credentialAdapterManifestProblems({ ...made, contract })).toEqual([
      reason,
    ]);
  });

  it('is refused with an unknown member', () => {
    expect(
      credentialAdapterManifestProblems({ ...made, secretPaths: [] })
    ).toEqual(['it holds "secretPaths", which is no member of a manifest']);
  });

  it.each([null, 'text', [made]])('is refused as %j', (value) => {
    expect(credentialAdapterManifestProblems(value)).toEqual([
      'it is not an object',
    ]);
  });

  it('is refused with a name, a deletable or a config schema that is none', () => {
    expect(
      credentialAdapterManifestProblems({
        contract: made.contract,
        name: 'Code Host',
      })
    ).toEqual([
      'name must be 1 to 32 lower-case letters, digits and hyphens, and start with no hyphen',
      'deletable must be true or false',
      'configSchema must describe an object of members',
    ]);
  });

  it('is refused, and not made, with a secret in the config', () => {
    const reason =
      "configSchema marks a member writeOnly: an adapter's config holds no secret, as QAuth would store and show it in the clear";
    expect(
      credentialAdapterManifestProblems({
        ...made,
        configSchema: {
          type: 'object',
          properties: { apiKey: { type: 'string', writeOnly: true } },
        },
      })
    ).toEqual([reason]);
    expect(
      refusal(z.object({ apiKey: z.string().meta({ writeOnly: true }) }))
    ).toEqual([reason]);
    // A mark the JSON Schema of the input does not show.
    expect(
      refusal(
        z.object({
          apiKey: z.string().pipe(z.string().meta({ writeOnly: true })),
        })
      )
    ).toEqual([reason]);
  });

  it('is not made for a config schema it could not carry, nor without an adapter', () => {
    expect(refusal(z.object({ since: z.date() }))).toEqual([
      expect.stringContaining('configSchema has no JSON Schema form'),
    ]);
    expect(refusal(z.object({ host: z.string().regex(/^a$/i) }))).toEqual([
      expect.stringContaining('configSchema has the pattern /^a$/i'),
    ]);
    expect(() => credentialAdapterManifest({})).toThrow(
      'it must export credentialAdapter'
    );
  });
});

describe('credentialAdapterProblems (#1657)', () => {
  it('has none for the sample, with ownIdentities and without', () => {
    expect(credentialAdapterProblems(sampleCredentialAdapter)).toEqual([]);
    expect(
      credentialAdapterProblems({
        ...sampleCredentialAdapter,
        ownIdentities: undefined,
      })
    ).toEqual([]);
  });

  it('names each member an adapter lacks', () => {
    expect(credentialAdapterProblems({})).toEqual([
      'contract must be qauth-credential-adapter/1-rc.0',
      'name must be 1 to 32 lower-case letters, digits and hyphens, and start with no hyphen',
      'configSchema must be a Zod schema',
      'deletable must be true or false',
      'origins must be a function',
      'resolveResource must be a function',
      'vend must be a function',
      'deleteCredential must be a function',
    ]);
    expect(credentialAdapterProblems(undefined)).toEqual([
      'it is not an object',
    ]);
  });

  it('refuses an implied permission no right could name', () => {
    expect(
      credentialAdapterProblems({
        ...sampleCredentialAdapter,
        impliedPermissions: ['metadata read'],
      })
    ).toEqual([expect.stringContaining('impliedPermissions must list')]);
  });

  it('takes ownIdentities whole or not at all', () => {
    const { removeInstallation: _removed, ...part } =
      sampleCredentialAdapter.ownIdentities ?? {};
    expect(
      credentialAdapterProblems({
        ...sampleCredentialAdapter,
        ownIdentities: part,
      })
    ).toEqual([
      'ownIdentities.removeInstallation must be a function: an adapter has all of ownIdentities, or none',
    ]);
  });

  it.each([
    [{ signatureHeader: 'X-Signature' }, 'signatureHeader must be'],
    [{ signaturePrefix: 'sha256 ' }, 'signaturePrefix must be'],
    [{ algorithm: 'hmac-sha1' }, 'algorithm must be hmac-sha256'],
    [{ installationIdMember: '/installation/id' }, 'installationIdMember must'],
    [{ encoding: 'base64' }, 'holds "encoding", which is no member'],
  ])('refuses the installation notice %j', (change, reason) => {
    const own = sampleCredentialAdapter.ownIdentities;
    expect(
      credentialAdapterProblems({
        ...sampleCredentialAdapter,
        ownIdentities: {
          ...own,
          installationNotice: { ...own?.installationNotice, ...change },
        },
      })
    ).toEqual([expect.stringContaining(reason)]);
  });
});

describe('credentialAdapterErrorCode (#1657)', () => {
  it('reads the code of an error, also one of another copy of the SDK', () => {
    expect(
      credentialAdapterErrorCode(new CredentialAdapterError('refused', 'no'))
    ).toBe('refused');
    const fromAnotherCopy = Object.assign(new Error('no'), {
      name: 'CredentialAdapterError',
      code: 'not_found',
    });
    expect(credentialAdapterErrorCode(fromAnotherCopy)).toBe('not_found');
  });

  it('answers none for another error, and for a code that is not in the list', () => {
    expect(
      credentialAdapterErrorCode(
        Object.assign(new Error('no'), { code: 'refused' })
      )
    ).toBeUndefined();
    expect(
      credentialAdapterErrorCode(
        new CredentialAdapterError('denied' as never, 'no')
      )
    ).toBeUndefined();
    expect(credentialAdapterErrorCode({ code: 'refused' })).toBeUndefined();
  });
});

describe('readAnswer (#1657)', () => {
  const vended: VendedCredential = {
    credential: 'token-1',
    expiresAt: 1_800_000_000_000,
    resourceIds: ['9007199254740995'],
    permissions: ['contents:read'],
    attribution: null,
    usage: { gitUsername: null, deletion: null },
  };
  const identified: CredentialAdapterIdentified = {
    upstreamId: '4711',
    externalId: '9007199254740999',
    login: null,
    email: null,
    proof: {},
  };
  const problemsOf = (...call: Parameters<typeof readAnswer>) => {
    const read = readAnswer(...call);
    return 'problems' in read ? read.problems : [];
  };
  const deletion = (url: string) => ({
    ...vended,
    usage: { gitUsername: null, deletion: { method: 'DELETE', url } },
  });

  it('answers a copy of what meets the contract', () => {
    expect(readAnswer('vend', vended)).toEqual({ answer: vended });
    expect(readAnswer('identify', identified)).toEqual({ answer: identified });
  });

  // `git` reads a credential line by line: a line break would forge a line.
  it.each([
    [
      { ...vended, credential: 'token\npassword=x' },
      'vend() answered credential',
    ],
    [
      { ...vended, usage: { gitUsername: 'a\nb', deletion: null } },
      'vend() answered usage.gitUsername',
    ],
    [{ ...vended, expiresAt: '2027-01-01' }, 'vend() answered expiresAt'],
    // No time that an answer can say: "never", or microseconds.
    [
      { ...vended, expiresAt: Number.MAX_SAFE_INTEGER },
      'vend() answered expiresAt',
    ],
    [
      { ...vended, expiresAt: 1_800_000_000_000_000 },
      'vend() answered expiresAt',
    ],
    [
      { ...vended, permissions: ['a', 'a'] },
      'vend() answered permissions: must be a list of text that names each entry once',
    ],
    [deletion('http://code.example/token'), 'usage.deletion.url'],
    [deletion('https://user@code.example/token'), 'usage.deletion.url'],
    [deletion('https://code.example/a\nusername=x'), 'usage.deletion.url'],
    [
      deletion('https://code.example/tokens/token-1'),
      'usage.deletion.url: must not hold the credential',
    ],
    [
      {
        ...deletion('https://code.example/a%2Fb%3D'),
        credential: 'a/b=',
      },
      'usage.deletion.url: must not hold the credential',
    ],
    [
      { ...vended, usage: { gitUsername: 'token-1', deletion: null } },
      'usage.gitUsername: must not be the credential',
    ],
    [
      { ...vended, usage: { gitUsername: 'a:b', deletion: null } },
      'usage.gitUsername: must hold no colon',
    ],
    [
      { ...vended, grantedBy: 'x' },
      'holds a member the contract does not name',
    ],
    [null, 'vend() answered something else than the contract asks'],
  ])('refuses %j', (answer, reason) => {
    expect(problemsOf('vend', answer)).toEqual([
      expect.stringContaining(reason),
    ]);
  });

  it("takes 'all' for what the platform granted without a list", () => {
    const all = { ...vended, resourceIds: 'all', permissions: 'all' };
    expect(readAnswer('vend', all)).toEqual({ answer: all });
  });

  it('takes an installation whose account the platform does not name', () => {
    const list = [{ id: '1', account: null }];
    expect(readAnswer('listInstallations', list)).toEqual({ answer: list });
  });

  it.each([
    [[]],
    [['http://code.example']],
    [['https://code.example/api']],
    ['https://code.example'],
  ])('refuses the origins %j', (origins) => {
    expect(problemsOf('origins', origins)).not.toEqual([]);
  });

  it('refuses a proof that is too large, or no JSON data', () => {
    const proof = { text: 'x'.repeat(MAX_CREDENTIAL_ADAPTER_PROOF_BYTES) };
    expect(problemsOf('identify', { ...identified, proof })).toEqual([
      'identify() answered proof: must be at most 16384 bytes as JSON',
    ]);
    expect(
      problemsOf('identify', { ...identified, proof: { at: new Date() } })
    ).toHaveLength(1);
  });

  it('never repeats a value, which may be the credential', () => {
    const secret = 'a secret with spaces';
    expect(
      JSON.stringify(problemsOf('vend', { ...vended, credential: secret }))
    ).not.toContain(secret);
  });
});
