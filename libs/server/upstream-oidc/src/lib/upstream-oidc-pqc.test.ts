import { jwsSigningInputDigest } from '@qauth-labs/core-crypto';
import {
  authMethodParameters,
  completeUpstreamStep,
  startUpstreamStep,
} from '@qauth-labs/server-federation';
import { describe, expect, it } from 'vitest';

import {
  createFakeProvider,
  type FakeProviderOptions,
} from '../testing/fake-provider';
import { TEST_ORIGIN, testHost } from '../testing/test-host';
import { createUpstreamOidcMethod } from './upstream-oidc-method';

/**
 * QAUTH VERIFYING AN UPSTREAM PROVIDER'S HYBRID ID TOKEN (ADR-022 §4, #1235,
 * #601). Once the provider's key set requires a post-quantum signature, the
 * ID token is accepted only with a valid one: from the token response's
 * `id_token_pqc_signature`, else from the provider's reference endpoint.
 */

const ISSUER = 'https://idp.example.com';
const TYPE = 'oidc_corp';
const CLIENT_ID = 'qauth-client';
const CLIENT_SECRET = 'a-client-secret-of-some-length';

async function setup(
  postQuantum: FakeProviderOptions['postQuantum'],
  pqcAlgs?: FakeProviderOptions['pqcAlgs']
) {
  const provider = await createFakeProvider({
    issuer: ISSUER,
    ...(postQuantum === undefined ? {} : { postQuantum }),
    ...(pqcAlgs === undefined ? {} : { pqcAlgs }),
  });
  const method = createUpstreamOidcMethod({
    type: TYPE,
    display: { name: 'Example Corp' },
  });
  const host = await testHost(
    method,
    {
      issuer: ISSUER,
      clientId: CLIENT_ID,
      clientAuthentication: {
        method: 'client_secret_basic',
        clientSecret: CLIENT_SECRET,
      },
    },
    provider,
    { signerClientId: CLIENT_ID }
  );
  provider.register({
    clientId: CLIENT_ID,
    method: 'client_secret_basic',
    clientSecret: CLIENT_SECRET,
    redirectUris: [`${TEST_ORIGIN}/upstream/${TYPE}/callback`],
  });
  return { provider, method, host };
}

type Setup = Awaited<ReturnType<typeof setup>>;

async function signIn({ provider, method, host }: Setup) {
  const start = await startUpstreamStep(
    method,
    { uiLocales: [] },
    host.context
  );
  const response = provider.authorize(new URL(start.redirectTo), {
    sub: 'user-1',
  });
  const route = method.routes.find(
    (r) => r.kind === 'callback' && r.method === 'GET'
  );
  if (route === undefined || route.kind !== 'callback')
    throw new Error('no callback route');
  return route.handle(
    {
      method: 'GET',
      query: authMethodParameters(response),
      form: authMethodParameters(undefined),
      transaction: start.transaction,
    },
    host.context
  );
}

/** The reference fetches the method made. */
function referenceCalls(host: Setup['host']): string[] {
  return host.egressCalls
    .filter((call) => call.purpose === 'upstream-pqc-signature')
    .map((call) => call.url);
}

describe('an upstream ID token whose provider requires a post-quantum signature (#1235)', () => {
  it('is accepted with the signature the token response carries, fetching nothing more', async () => {
    const s = await setup({ body: true, reference: false });
    const outcome = await signIn(s);
    expect(outcome.kind).toBe('result');
    const completion = await completeUpstreamStep(s.method, outcome);
    expect(completion.kind).toBe('identity');
    expect(referenceCalls(s.host)).toEqual([]);
  });

  it('is accepted with the signature from the provider’s reference endpoint', async () => {
    const s = await setup({ body: false, reference: true });
    const outcome = await signIn(s);
    expect(outcome.kind).toBe('result');
    const calls = referenceCalls(s.host);
    expect(calls).toHaveLength(1);
    expect(new URL(calls[0] ?? '').pathname).toBe('/pqc/signature');
    expect(new URL(calls[0] ?? '').searchParams.get('digest')).toMatch(
      /^[A-Za-z0-9_-]{43}$/
    );
  });

  it.each([
    ['no signature anywhere', 'omit'],
    ['a signature over another token', 'forged'],
  ] as const)('is refused with %s', async (_name, tampering) => {
    const s = await setup({ body: true, reference: true });
    s.provider.tamper.pqcSignature = tampering;
    const outcome = await signIn(s);
    expect(outcome).toEqual({ kind: 'failed', reason: 'invalid_response' });
  });

  it('requires it by the whole-set rule when the provider’s key names no set', async () => {
    const s = await setup({ body: true, reference: true, namesSet: false });
    s.provider.tamper.pqcSignature = 'omit';
    await expect(signIn(s)).resolves.toEqual({
      kind: 'failed',
      reason: 'invalid_response',
    });

    s.provider.tamper.pqcSignature = undefined;
    await expect(signIn(s)).resolves.toMatchObject({ kind: 'result' });
  });

  // #1852: the provider publishes no post-quantum key, and its list alone
  // says that its tokens carry a post-quantum signature.
  it('is refused without a signature when the provider names only an algorithm QAuth does not know, and the log says so', async () => {
    const s = await setup(undefined, ['SLH-DSA-SHA2-256f']);

    await expect(signIn(s)).resolves.toEqual({
      kind: 'failed',
      reason: 'invalid_response',
    });

    expect(s.host.logLines).toContainEqual(
      expect.objectContaining({
        fields: {
          authMethod: expect.objectContaining({
            problem:
              'id_token: the provider keeps no post-quantum signature for it (the issuer names a post-quantum algorithm that QAuth cannot check)',
          }),
        },
      })
    );
  });

  it('is accepted on its classical signature when the provider’s key is outside any set', async () => {
    const s = await setup(undefined, []);
    await expect(signIn(s)).resolves.toMatchObject({ kind: 'result' });
    expect(referenceCalls(s.host)).toEqual([]);
  });

  it('checks a provider whose key set has no post-quantum key as before', async () => {
    const s = await setup(undefined);
    await expect(signIn(s)).resolves.toMatchObject({ kind: 'result' });
    expect(referenceCalls(s.host)).toEqual([]);
  });

  it('keys the reference fetch by the digest of the ID token’s signing input', async () => {
    const s = await setup({ body: false, reference: true });
    let idToken = '';
    const answer = s.provider.answer.bind(s.provider);
    s.provider.answer = async (request) => {
      const result = await answer(request);
      if (request.url.endsWith('/token')) {
        idToken = JSON.parse(Buffer.from(result.body).toString('utf8'))
          .id_token as string;
      }
      return result;
    };
    await signIn(s);
    expect(
      new URL(referenceCalls(s.host)[0] ?? '').searchParams.get('digest')
    ).toBe(jwsSigningInputDigest(idToken));
  });
});
