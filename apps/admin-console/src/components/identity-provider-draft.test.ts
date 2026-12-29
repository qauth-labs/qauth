import type { AdminSchemas } from '@qauth-labs/admin';
import { describe, expect, it } from 'vitest';

import {
  createBodyOf,
  displayProblems,
  draftOf,
  draftProblems,
  NEW_PROVIDER,
  patchOf,
  type ProviderDraft,
  redirectUriOf,
  secretNeedOf,
  trimmed,
  trustChanges,
} from './identity-provider-draft';

/**
 * WHAT THE FORM OF AN IDENTITY PROVIDER SENDS (#714): which fields are wrong,
 * when a change needs the client secret again, when it ends the links of the
 * accounts, and that a patch names only what changed.
 */

const oidc: AdminSchemas.AdminUpstreamProviderOidc = {
  issuer: 'https://login.example',
  client_id: 'qauth',
  token_endpoint_auth_method: 'client_secret_basic',
  token_endpoint_auth_signing_alg: null,
  clientSecretSet: true,
  scopes: ['openid', 'email', 'profile'],
  endpoints: null,
  responseMode: 'query',
  idTokenSigningAlgorithms: ['RS256', 'PS256', 'ES256', 'EdDSA'],
  fetchUserinfo: false,
};

const manual = {
  authorization: 'https://login.example/authorize',
  token: 'https://login.example/token',
  jwks: 'https://login.example/keys',
  userinfo: null,
  issParameterSupported: false,
};

const provider = (
  fields: Partial<AdminSchemas.AdminUpstreamProviderDetail> = {}
): AdminSchemas.AdminUpstreamProviderDetail => ({
  provider: 'oidc_work',
  kind: 'oidc',
  alias: 'work',
  plugin: null,
  displayName: 'Work',
  icon: null,
  order: 10,
  hidden: false,
  enabled: true,
  marksVerified: true,
  oidc,
  redirectUri: 'https://id.example/upstream/oidc_work/callback',
  version: 1,
  createdAt: '2026-11-20T09:00:00.000Z',
  updatedAt: '2026-11-20T09:00:00.000Z',
  linkedCredentials: 0,
  ...fields,
});

const typed: ProviderDraft = {
  ...NEW_PROVIDER,
  alias: 'work',
  displayName: 'Work',
  issuer: 'https://login.example',
  clientId: 'qauth',
  secret: 'a secret',
};

describe('the form of a new provider', () => {
  it('takes a filled form, and sends the admin API its body with the sealed secret alone', () => {
    expect(draftProblems(typed, { before: null, taken: [] })).toEqual({});
    const body = createBodyOf(typed, 'v1.sealed');
    expect(body).toMatchObject({
      alias: 'work',
      displayName: 'Work',
      enabled: true,
      marksVerified: true,
      hidden: false,
      oidc: {
        issuer: 'https://login.example',
        client_id: 'qauth',
        scopes: oidc.scopes,
      },
      clientSecret: { sealed: 'v1.sealed' },
    });
    expect(body.oidc).not.toHaveProperty('endpoints');
    expect(JSON.stringify(body)).not.toContain('a secret');
  });

  it('names each field that is wrong', () => {
    expect(draftProblems(NEW_PROVIDER, { before: null, taken: [] })).toEqual({
      alias: 'alias',
      displayName: 'name',
      issuer: 'issuer',
      clientId: 'client-id',
      secret: 'secret-needed',
    });
    expect(
      draftProblems(typed, { before: null, taken: ['oidc_work'] })
    ).toEqual({
      alias: 'alias-taken',
    });
  });

  it.each(['Work', 'work-1', '_work', 'w'.repeat(59)])(
    'refuses the alias %s',
    (alias) => {
      expect(
        draftProblems({ ...typed, alias }, { before: null, taken: [] })
      ).toEqual({
        alias: 'alias',
      });
    }
  );

  it.each([
    'http://login.example',
    'login.example',
    'https://login.example?tenant=1',
    'https://login.example#top',
    'https://user:pass@login.example',
  ])('refuses the issuer %s', (issuer) => {
    expect(
      draftProblems({ ...typed, issuer }, { before: null, taken: [] })
    ).toEqual({
      issuer: 'issuer',
    });
  });

  it('needs openid among the scopes, and one ID token algorithm', () => {
    expect(
      draftProblems(
        { ...typed, scopes: 'email profile', idTokenAlgorithms: [] },
        { before: null, taken: [] }
      )
    ).toEqual({ scopes: 'scopes', idTokenAlgorithms: 'algorithms' });
  });

  it('checks the endpoints set by hand only when they are', () => {
    const wrong = {
      ...typed,
      authorization: 'http://login.example/a',
      token: '',
      jwks: '',
    };
    expect(draftProblems(wrong, { before: null, taken: [] })).toEqual({});
    expect(
      draftProblems({ ...wrong, manual: true }, { before: null, taken: [] })
    ).toEqual({
      authorization: 'url',
      token: 'url',
      jwks: 'url',
    });
  });

  it('refuses an address whose host is not written as it is called, before its review', () => {
    for (const issuer of [
      'https://l\u043egin.example',
      'https://good.example\\@evil.example',
      'https://%6cogin.example',
      'https:///login.example',
    ]) {
      expect(
        draftProblems({ ...typed, issuer }, { before: null, taken: [] })
      ).toEqual({
        issuer: 'issuer',
      });
    }
    for (const issuer of [
      'https://Login.example:443/a',
      'https://xn--bcher-kva.example',
    ]) {
      expect(
        draftProblems({ ...typed, issuer }, { before: null, taken: [] })
      ).toEqual({});
    }
  });

  it('asks for no secret with a signed assertion, and names its algorithm', () => {
    const assertion: ProviderDraft = {
      ...typed,
      method: 'private_key_jwt',
      secret: '',
    };
    expect(draftProblems(assertion, { before: null, taken: [] })).toEqual({});
    expect(createBodyOf(assertion, null).oidc).toMatchObject({
      token_endpoint_auth_method: 'private_key_jwt',
      token_endpoint_auth_signing_alg: 'RS256',
    });
  });

  it('is not sent while an upload has no file', () => {
    expect(displayProblems({ ...typed, icon: { kind: 'pending' } })).toEqual({
      icon: 'icon',
    });
  });

  it('takes the spaces off what was typed, but not off the secret', () => {
    expect(
      trimmed({ ...typed, issuer: ' https://login.example ', secret: ' s ' })
    ).toMatchObject({
      issuer: 'https://login.example',
      secret: ' s ',
    });
  });
});

describe('a change of a stored provider', () => {
  const draft = draftOf(provider());

  it('sends nothing when nothing changed', () => {
    expect(patchOf(provider(), draft)).toEqual({
      patch: {},
      needsSeal: false,
      unlinks: false,
    });
    const byHand = provider({ oidc: { ...oidc, endpoints: manual } });
    expect(patchOf(byHand, draftOf(byHand)).patch).toEqual({});
  });

  it('sends only what changed', () => {
    expect(
      patchOf(provider(), {
        ...draft,
        displayName: 'Office',
        icon: { kind: 'builtin', name: 'key' },
        scopes: 'openid email',
      })
    ).toEqual({
      patch: {
        displayName: 'Office',
        icon: { builtin: 'key' },
        oidc: { scopes: ['openid', 'email'] },
      },
      needsSeal: false,
      unlinks: false,
    });
  });

  it('needs the client secret again when it would go elsewhere', () => {
    expect(secretNeedOf(oidc, draft)).toBeNull();
    const moved = { ...draft, issuer: 'https://other.example' };
    expect(secretNeedOf(oidc, moved)).toBe('moved');
    expect(draftProblems(moved, { before: oidc })).toEqual({
      secret: 'secret-moved',
    });
    const byHand = { ...oidc, endpoints: manual };
    const token = {
      ...draftOf(provider({ oidc: byHand })),
      token: 'https://login.example/t2',
    };
    expect(secretNeedOf(byHand, token)).toBe('moved');
    // Another key set sends the secret nowhere new.
    expect(
      secretNeedOf(byHand, {
        ...token,
        token: manual.token,
        jwks: manual.token,
      })
    ).toBeNull();
  });

  it('needs one when the provider had none to send', () => {
    const assertion = {
      ...oidc,
      token_endpoint_auth_method: 'private_key_jwt' as const,
    };
    expect(secretNeedOf(assertion, draft)).toBe('none-stored');
    expect(secretNeedOf(null, draft)).toBe('none-stored');
    // An imported provider's is still to be entered: its name may change without it.
    expect(secretNeedOf({ ...oidc, clientSecretSet: false }, draft)).toBeNull();
  });

  it('says it unlinks the accounts when the provider becomes another one', () => {
    const linked = provider({ linkedCredentials: 3 });
    const moved = { ...draft, issuer: 'https://other.example', secret: 'new' };
    expect(trustChanges(oidc, moved)).toBe(true);
    expect(patchOf(linked, moved)).toEqual({
      patch: {
        oidc: { issuer: 'https://other.example' },
        unlinkCredentials: true,
      },
      needsSeal: true,
      unlinks: true,
    });
    // No account is linked: there is nothing to unlink, and nothing to say.
    expect(patchOf(provider(), moved)).toMatchObject({ unlinks: false });
    expect(patchOf(provider(), moved).patch).not.toHaveProperty(
      'unlinkCredentials'
    );
  });

  it('counts a switch to endpoints set by hand, and back, as another provider', () => {
    const byHand = { ...oidc, endpoints: manual };
    const switched = { ...draftOf(provider({ oidc: byHand })) };
    expect(trustChanges(oidc, switched)).toBe(true);
    expect(trustChanges(byHand, draft)).toBe(true);
    expect(trustChanges(byHand, switched)).toBe(false);
    // Where people sign in and where their claims are read are not who says who they are.
    expect(
      trustChanges(byHand, {
        ...switched,
        authorization: 'https://login.example/authorize2',
      })
    ).toBe(false);
    expect(patchOf(provider({ oidc: byHand }), draft).patch).toEqual({
      oidc: { endpoints: null },
    });
  });

  it('sends a plugin’s display settings alone', () => {
    const plugin = provider({
      kind: 'plugin',
      alias: null,
      plugin: 'campus',
      oidc: null,
    });
    expect(
      patchOf(plugin, {
        ...draftOf(plugin),
        hidden: true,
        issuer: 'https://x.example',
      })
    ).toEqual({ patch: { hidden: true }, needsSeal: false, unlinks: false });
  });
});

describe('the redirect URI', () => {
  it('stands on the origin of the realm’s issuer', () => {
    expect(redirectUriOf('https://id.example/realms/a', 'oidc_work')).toBe(
      'https://id.example/upstream/oidc_work/callback'
    );
    expect(redirectUriOf(null, 'oidc_work')).toBeNull();
  });
});
