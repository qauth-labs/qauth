import { describe, expect, it, vi } from 'vitest';

import { createFakeProvider } from '../testing/fake-provider';
import {
  checkUpstreamOidcProvider,
  UpstreamProviderCheckBusyError,
  type UpstreamRegistrationEgress,
} from './registration-check';

/**
 * The test of a provider's settings (#601, #714; ADR-019 Decision 8):
 * discovery as the method runs it, then the egress client's address checks on
 * every endpoint, with the source that decides whether the allowlist applies.
 */

const ISSUER = 'https://idp.example.com';
const CONFIG = {
  issuer: ISSUER,
  clientId: 'qauth-client',
  clientAuthentication: { method: 'client_secret_basic' },
};

/** An egress client's error, as `EgressError` carries its reason. */
const egressError = (reason: string) =>
  Object.assign(new Error(`egress: ${reason}`), { reason });

async function hostEgress(
  refuse: (url: string, source: string) => boolean = () => false
) {
  const provider = await createFakeProvider({ issuer: ISSUER });
  const egress = {
    request: vi.fn(
      (request: Parameters<UpstreamRegistrationEgress['request']>[0]) =>
        provider.answer(request)
    ),
    validateDestination: vi.fn(
      async (url: string, options: { source: string }) => {
        if (refuse(url, options.source)) throw egressError('address');
        return { url };
      }
    ),
  };
  return { provider, egress };
}

describe('checkUpstreamOidcProvider', () => {
  it('passes a provider whose discovered endpoints all pass the egress checks', async () => {
    const { provider, egress } = await hostEgress();
    const check = await checkUpstreamOidcProvider(egress, 'acme', CONFIG);
    expect(check.ok).toBe(true);
    expect(egress.request).toHaveBeenCalledWith(
      expect.objectContaining({
        source: 'admin',
        realm: 'acme',
        limits: { maxRedirects: 0 },
      })
    );
    expect(
      egress.validateDestination.mock.calls.map(([url, options]) => [
        url,
        options,
      ])
    ).toEqual([
      [
        provider.authorizationEndpoint,
        {
          purpose: 'upstream-authorization',
          source: 'remote_document',
          realm: 'acme',
        },
      ],
      [
        provider.tokenEndpoint,
        { purpose: 'upstream-token', source: 'remote_document', realm: 'acme' },
      ],
      [
        provider.jwksUri,
        { purpose: 'upstream-jwks', source: 'remote_document', realm: 'acme' },
      ],
      [
        provider.userinfoEndpoint,
        {
          purpose: 'upstream-userinfo',
          source: 'remote_document',
          realm: 'acme',
        },
      ],
    ]);
  });

  it('reports a discovered endpoint the egress client refuses', async () => {
    const { egress } = await hostEgress((url) => url.endsWith('/token'));
    expect(await checkUpstreamOidcProvider(egress, 'acme', CONFIG)).toEqual({
      ok: false,
      finding: 'address_refused',
      target: 'token',
      detail: expect.stringContaining('the egress allowlist never opens'),
    });
  });

  it('tells an endpoint whose host does not resolve from one on a private address', async () => {
    const { egress } = await hostEgress();
    egress.validateDestination.mockRejectedValueOnce(egressError('network'));
    expect(
      await checkUpstreamOidcProvider(egress, 'acme', CONFIG)
    ).toMatchObject({
      ok: false,
      finding: 'host_unreachable',
      target: 'authorization',
    });
  });

  it('checks endpoints set by hand as admin destinations', async () => {
    const { egress } = await hostEgress();
    const check = await checkUpstreamOidcProvider(egress, 'acme', {
      ...CONFIG,
      endpoints: {
        authorization: 'https://idp.internal.example/a',
        token: 'https://idp.internal.example/t',
        jwks: 'https://idp.internal.example/j',
      },
    });
    expect(check.ok).toBe(true);
    expect(egress.request).not.toHaveBeenCalled();
    for (const [, options] of egress.validateDestination.mock.calls) {
      expect(options.source).toBe('admin');
    }
  });

  it('tells a wrong issuer, an unreachable host, a private address and a bad config apart', async () => {
    const { provider, egress } = await hostEgress();
    provider.tamper.discovery = { issuer: 'https://evil.example.com' };
    expect(
      await checkUpstreamOidcProvider(egress, 'acme', CONFIG)
    ).toMatchObject({
      ok: false,
      finding: 'issuer_mismatch',
      target: 'issuer',
    });

    for (const [reason, finding] of [
      ['network', 'host_unreachable'],
      ['timeout', 'host_unreachable'],
      ['address', 'address_refused'],
      ['redirect', 'discovery_failed'],
    ] as const) {
      egress.request.mockRejectedValueOnce(egressError(reason));
      expect(
        await checkUpstreamOidcProvider(egress, 'acme', CONFIG),
        reason
      ).toMatchObject({
        ok: false,
        finding,
        target: 'issuer',
      });
    }

    expect(
      await checkUpstreamOidcProvider(egress, 'acme', {
        ...CONFIG,
        issuer: 'http://idp.example.com',
      })
    ).toEqual({
      ok: false,
      finding: 'invalid_config',
      target: null,
      detail: 'issuer: custom',
    });
  });

  it('reports a host that answers with no discovery document', async () => {
    const { egress } = await hostEgress();
    egress.request.mockResolvedValueOnce({
      status: 404,
      headers: {},
      body: new Uint8Array(),
      url: `${ISSUER}/.well-known/openid-configuration`,
    });
    expect(await checkUpstreamOidcProvider(egress, 'acme', CONFIG)).toEqual({
      ok: false,
      finding: 'discovery_failed',
      target: 'issuer',
      detail: expect.stringContaining('404'),
    });
  });

  it('makes no finding of an egress client with no room: it says nothing of the provider', async () => {
    const { egress } = await hostEgress();
    egress.request.mockRejectedValueOnce(egressError('busy'));
    await expect(
      checkUpstreamOidcProvider(egress, 'acme', CONFIG)
    ).rejects.toThrow(UpstreamProviderCheckBusyError);
  });

  it('takes no client secret: a config with one does not parse, and its value is not repeated', async () => {
    const { egress } = await hostEgress();
    const check = await checkUpstreamOidcProvider(egress, 'acme', {
      ...CONFIG,
      clientAuthentication: {
        method: 'client_secret_basic',
        clientSecret: 'a-secret-value',
      },
    });
    expect(check).toMatchObject({ ok: false, finding: 'invalid_config' });
    expect(JSON.stringify(check)).not.toContain('a-secret-value');
    expect(egress.request).not.toHaveBeenCalled();
  });

  it('reports userinfo reads without a userinfo endpoint set by hand as invalid_config', async () => {
    const { egress } = await hostEgress();
    expect(
      await checkUpstreamOidcProvider(egress, 'acme', {
        ...CONFIG,
        fetchUserinfo: true,
        endpoints: {
          authorization: 'https://idp.internal.example/a',
          token: 'https://idp.internal.example/t',
          jwks: 'https://idp.internal.example/j',
        },
      })
    ).toEqual({
      ok: false,
      finding: 'invalid_config',
      target: null,
      detail: 'endpoints.userinfo: custom',
    });
    expect(egress.validateDestination).not.toHaveBeenCalled();
  });

  it('reports a client assertion algorithm the provider does not list as invalid_document', async () => {
    const { provider, egress } = await hostEgress();
    provider.tamper.discovery = {
      token_endpoint_auth_signing_alg_values_supported: ['RS256'],
    };
    expect(
      await checkUpstreamOidcProvider(egress, 'acme', {
        ...CONFIG,
        clientAuthentication: {
          method: 'private_key_jwt',
          signingAlgorithm: 'EdDSA',
        },
      })
    ).toEqual({
      ok: false,
      finding: 'invalid_document',
      target: 'issuer',
      detail: expect.stringContaining('EdDSA'),
    });
    expect(egress.validateDestination).not.toHaveBeenCalled();
  });
});
