import { describe, expect, it } from 'vitest';

import {
  convertRealm,
  mappedFieldsOf,
  realmLine,
} from '../../../testing/keycloak-realm';
import type { Conversion } from './convert';
import type { ReportLine } from './report';

/**
 * The identity providers of an export and their mappers (#1339): each rule, on
 * a realm of its own. `../migrate.test.ts` runs the command on whole exports.
 */

const SECRET = 'fixture-only-idp-secret';
const CONFIG = {
  issuer: 'https://login.corp.example',
  clientId: 'acme-at-corp',
  clientSecret: SECRET,
  clientAuthMethod: 'client_secret_basic',
};
type Members = Readonly<Record<string, unknown>>;

const corp = (members: Members = {}, config: Members = {}) => ({
  alias: 'corp',
  displayName: 'Acme Corp',
  providerId: 'oidc',
  enabled: true,
  trustEmail: true,
  ...members,
  config: { ...CONFIG, ...config },
});

/** Convert a realm whose one provider is `corp`, with `members` and `config`. */
async function convertCorp(
  members: Members = {},
  config: Members = {},
  realm: Members = {}
) {
  const result = await convertRealm({
    ...realm,
    identityProviders: [corp(members, config)],
  });
  const [entry] = result.file.identityProviders ?? [];
  const line = (name: string): ReportLine | undefined =>
    realmLine(result, `identityProviders["corp"]${name}`);
  return { result, entry, line };
}

const aliasesOf = ({ file }: Conversion): string[] | undefined =>
  file.identityProviders?.map(({ alias }) => alias);

describe('an OpenID Connect provider', () => {
  it.each(['oidc', 'keycloak-oidc'])(
    'of the type %s is an entry of the file',
    async (type) => {
      const { entry, line } = await convertCorp({ providerId: type });
      expect(entry).toEqual({
        alias: 'corp',
        display_name: 'Acme Corp',
        enabled: true,
        marks_verified: true,
        issuer: 'https://login.corp.example',
        client_id: 'acme-at-corp',
        token_endpoint_auth_method: 'client_secret_basic',
        scopes: ['openid'],
      });
      expect(line('')).toMatchObject({
        status: 'changed',
        value: type,
        target: 'identityProviders["corp"]',
      });
    }
  );

  it('has a line with the redirect URI to register, by its alias in QAuth', async () => {
    const result = await convertRealm({
      identityProviders: [corp({ alias: 'Acme-ID' })],
    });
    expect(aliasesOf(result)).toEqual(['acme_id']);
    expect(
      realmLine(result, 'identityProviders["Acme-ID"].redirectUri')
    ).toMatchObject({
      status: 'needs-operator',
      value: 'https://<realm host>/upstream/oidc_acme_id/callback',
      detail: expect.stringContaining(
        '/realms/<realm>/broker/<alias>/endpoint'
      ),
    });
    expect(realmLine(result, 'identityProviders["Acme-ID"]')?.detail).toContain(
      'has the one'
    );
  });

  it.each([
    ['an alias QAuth has no form of', [corp({ alias: 'şirket' })]],
    ['a type the export does not name', [{ alias: 'corp', config: CONFIG }]],
    [
      'the alias of another one, in QAuth',
      [corp({ alias: 'a.b' }), corp({ alias: 'a-b' })],
    ],
    [
      'an alias that is a secret',
      [corp({ alias: 'corp' }, { clientSecret: 'corp' })],
    ],
  ])('stays out with %s', async (_, identityProviders) => {
    const result = await convertRealm({ identityProviders });
    expect(result.file.identityProviders).toBeUndefined();
    const about = result.report.realm.filter(({ element }) =>
      /^identityProviders\[[^\]]+\]$/.test(element)
    );
    expect(about).toHaveLength(identityProviders.length);
    for (const line of about)
      expect(line.status).toMatch(/^(needs-operator|unsupported)$/);
  });

  it('is one of at most 32', async () => {
    const identityProviders = Array.from({ length: 33 }, (_, index) =>
      corp({ alias: `corp${index}` })
    );
    const result = await convertRealm({ identityProviders });
    expect(result.file.identityProviders).toHaveLength(32);
    expect(realmLine(result, 'identityProviders["corp32"]')).toMatchObject({
      status: 'needs-operator',
      detail: expect.stringContaining('at most 32'),
    });
  });

  it('has no line, or one that says so, when the realm has none', async () => {
    expect(
      realmLine(await convertRealm({}), 'identityProviders')
    ).toBeUndefined();
    const none = await convertRealm({
      identityProviders: [],
      identityProviderMappers: [],
    });
    expect(none.file.identityProviders).toBeUndefined();
    expect(realmLine(none, 'identityProviders')?.status).toBe('dropped');
    expect(realmLine(none, 'identityProviderMappers')?.status).toBe('dropped');
  });
});

describe('where a provider is', () => {
  it('is its issuer, and QAuth finds the addresses itself', async () => {
    const { entry, line } = await convertCorp(
      {},
      {
        issuer: ' https://login.corp.example/realms/main ',
        authorizationUrl: 'https://login.corp.example/authorize',
        tokenUrl: 'https://login.corp.example/token',
        jwksUrl: 'https://login.corp.example/jwks',
      }
    );
    expect(entry?.issuer).toBe('https://login.corp.example/realms/main');
    expect(entry?.endpoints).toBeUndefined();
    for (const name of ['authorizationUrl', 'tokenUrl', 'jwksUrl']) {
      expect(line(`.config.${name}`)).toMatchObject({
        status: 'changed',
        detail: expect.stringContaining('`endpoints`'),
      });
    }
  });

  it.each([
    [undefined, 'names no issuer'],
    [' , ', 'names no issuer'],
    ['https://a.example, https://b.example', 'more than one issuer'],
    ['http://login.corp.example', 'an `https` URL'],
    ['https://login.corp.example/?tenant=1', 'an `https` URL'],
    ['https://login.corp.example/#top', 'an `https` URL'],
    ['https://lögin.example', 'an `https` URL'],
    ['https://0x7f.1', 'an `https` URL'],
    ['login.corp.example', 'an `https` URL'],
    ['https://me:pw-in-clear@login.corp.example', 'a user name or a password'],
    [`https://login.corp.example/${SECRET}`, 'holds a secret'],
    // The server would refuse the whole import.
    ['https://192.168.1.5/realms/x', 'at a private address'],
    ['https://[fd00::1]:8443', 'at a private address'],
    ['https://localhost/realms/x', 'at a private address'],
  ])('keeps it out when its issuer is %s', async (issuer, reason) => {
    const { entry, line, result } = await convertCorp({}, { issuer });
    expect(entry).toBeUndefined();
    expect(line('')).toMatchObject({ status: 'needs-operator', value: 'oidc' });
    expect(line('.config.issuer')).toMatchObject({
      status: 'needs-operator',
      detail: expect.stringContaining(reason),
    });
    expect(line('.config.clientSecret')?.status).toBe('needs-secret');
    expect(line('.redirectUri')).toBeUndefined();
    expect(JSON.stringify(result.report)).not.toMatch(
      /pw-in-clear|fixture-only/
    );
  });

  it.each([
    [
      'userInfoUrl',
      { userInfoUrl: 'https://login.corp.example/userinfo' },
      true,
    ],
    [
      'disableUserInfo',
      { userInfoUrl: 'https://x.example', disableUserInfo: 'true' },
      undefined,
    ],
    ['neither', {}, undefined],
  ])(
    'is asked for userinfo when Keycloak does: %s',
    async (_, config, fetched) => {
      expect((await convertCorp({}, config)).entry?.fetch_userinfo).toBe(
        fetched
      );
    }
  );
});

describe('how QAuth signs in to a provider', () => {
  it.each([
    [undefined, 'client_secret_post', 'mapped'],
    ['client_secret_post', 'client_secret_post', 'mapped'],
    ['client_secret_basic', 'client_secret_basic', 'mapped'],
    ['client_secret_basic_unencoded', 'client_secret_basic', 'changed'],
    ['private_key_jwt', 'private_key_jwt', 'needs-operator'],
  ])('takes %s as %s', async (clientAuthMethod, method, status) => {
    const { entry, line } = await convertCorp({}, { clientAuthMethod });
    expect(entry?.token_endpoint_auth_method).toBe(method);
    expect(line('.config.clientAuthMethod')?.status).toBe(status);
  });

  it.each([
    ['client_secret_jwt', 'unsupported'],
    ['tls_client_auth', 'needs-operator'],
  ])('keeps a provider that takes %s out', async (clientAuthMethod, status) => {
    const { entry, line } = await convertCorp({}, { clientAuthMethod });
    expect(entry).toBeUndefined();
    expect(line('.config.clientAuthMethod')?.status).toBe(status);
  });

  it.each([
    [undefined, undefined, undefined],
    ['ES256', 'ES256', 'mapped'],
    ['PS512', undefined, 'needs-operator'],
  ])('signs with a key and %s as %s', async (given, algorithm, status) => {
    const { entry, line } = await convertCorp(
      {},
      { clientAuthMethod: 'private_key_jwt', clientAssertionSigningAlg: given }
    );
    expect(entry?.token_endpoint_auth_signing_alg).toBe(algorithm);
    expect(line('.config.clientAssertionSigningAlg')?.status).toBe(status);
    expect(line('.config.clientSecret')?.status).toBe('dropped');
  });

  it.each([
    [SECRET, 'It stays in the export.'],
    ['**********', 'The export masks it.'],
    ['${vault.corp}', 'It is in Keycloak’s vault.'],
    [undefined, 'The export holds none.'],
  ])(
    'needs the client secret, and never copies it: %s',
    async (clientSecret, place) => {
      const { result, line } = await convertCorp({}, { clientSecret });
      expect(line('.config.clientSecret')).toMatchObject({
        status: 'needs-secret',
        detail: expect.stringContaining(place),
      });
      expect(line('.config.clientSecret')?.value).toBeUndefined();
      if (clientSecret !== undefined) {
        expect(result.text).not.toContain(clientSecret);
        expect(JSON.stringify(result.report)).not.toContain(clientSecret);
      }
    }
  );

  it.each([undefined, 'x'.repeat(256), SECRET, 'ü'.repeat(120)])(
    'keeps a provider out when no file can hold its client id: %s',
    async (clientId) => {
      const { result, entry } = await convertCorp({}, { clientId });
      expect(entry).toBeUndefined();
      expect(JSON.stringify(result.report)).not.toContain(SECRET);
    }
  );

  it.each([
    [undefined, ['openid'], 'mapped'],
    ['email profile', ['openid', 'email', 'profile'], 'mapped'],
    [' openid  email email ', ['openid', 'email'], 'mapped'],
    ['openid "email" groups', ['openid', 'groups'], 'needs-operator'],
    [`openid ${SECRET}`, ['openid'], 'needs-operator'],
  ])(
    'asks for the scopes Keycloak does: %s',
    async (defaultScope, scopes, status) => {
      const { entry, line } = await convertCorp({}, { defaultScope });
      expect(entry?.scopes).toEqual(scopes);
      expect(line('.config.defaultScope')?.status).toBe(status);
    }
  );

  it.each([
    [{ pkceEnabled: 'true', pkceMethod: 'S256' }, 'dropped', 'dropped'],
    [{ pkceEnabled: 'true', pkceMethod: 'plain' }, 'dropped', 'changed'],
    [{ pkceEnabled: 'false' }, 'changed', undefined],
    [{}, 'changed', undefined],
  ])('always uses PKCE with S256: %o', async (config, enabled, method) => {
    const { line } = await convertCorp({}, config);
    expect(line('.config.pkceEnabled')?.status).toBe(enabled);
    expect(line('.config.pkceMethod')?.status).toBe(method);
  });
});

describe('the button of a provider', () => {
  it.each([
    [undefined, 'corp', 'mapped'],
    [' ', 'corp', 'mapped'],
    ['Acme Corp', 'Acme Corp', 'mapped'],
    [' Acme\n<b>Corp</b>\u202e ', 'Acme b Corp /b', 'changed'],
    ['x'.repeat(70), 'x'.repeat(64), 'changed'],
    ['\u200b', 'corp', 'mapped'],
    [`Corp ${SECRET}`, 'corp', 'needs-operator'],
  ])('has the name %s as %s', async (displayName, name, status) => {
    const { entry, line, result } = await convertCorp({ displayName });
    expect(entry?.display_name).toBe(name);
    expect(line('.displayName')?.status).toBe(status);
    expect(JSON.stringify(result)).not.toContain(SECRET);
  });

  it('has the place Keycloak gives it, and one without a place comes last', async () => {
    const place = async (...orders: (string | undefined)[]) => {
      const { file } = await convertRealm({
        identityProviders: orders.map((guiOrder, index) =>
          corp(
            { alias: `corp${index}` },
            guiOrder === undefined ? {} : { guiOrder }
          )
        ),
      });
      return file.identityProviders?.map(({ order }) => order);
    };
    expect(await place('2', undefined, '1', '')).toEqual([2, 9999, 1, 9999]);
    expect(await place('-5', '123456', 'first')).toEqual([0, 9999, 9999]);
    expect(await place(undefined, '')).toEqual([undefined, undefined]);
  });

  it.each([
    [{ hideOnLogin: true }, {}, true],
    [{}, { hideOnLoginPage: 'true' }, true],
    [{ hideOnLogin: false }, { hideOnLoginPage: 'false' }, undefined],
    [{}, {}, undefined],
  ])(
    'is hidden when Keycloak hides it: %o %o',
    async (members, config, hidden) => {
      expect((await convertCorp(members, config)).entry?.hidden).toBe(hidden);
    }
  );
});

describe('who signs in with a provider', () => {
  it.each([
    [{ enabled: false }, {}, '.enabled', 'mapped'],
    // What keeps people out in Keycloak, and has no counterpart.
    [{ linkOnly: true }, {}, '.linkOnly', 'needs-operator'],
    [
      { firstBrokerLoginFlowAlias: 'own' },
      {},
      '.firstBrokerLoginFlowAlias',
      'needs-operator',
    ],
    [{ organizationId: 'o-1' }, {}, '.organizationId', 'needs-operator'],
    [
      { organizationLinks: [{ id: 'o-1' }] },
      {},
      '.organizationLinks',
      'needs-operator',
    ],
    [
      {},
      { 'kc.org.domain': 'acme.example' },
      '.config.kc.org.domain',
      'needs-operator',
    ],
    [
      {},
      { hostedDomain: 'acme.example' },
      '.config.hostedDomain',
      'needs-operator',
    ],
    [
      { postBrokerLoginFlowAlias: 'otp' },
      {},
      '.postBrokerLoginFlowAlias',
      'needs-operator',
    ],
    [
      {},
      {
        filteredByClaim: 'true',
        claimFilterName: 'hd',
        claimFilterValue: 'acme.example',
      },
      '.config.filteredByClaim',
      'needs-operator',
    ],
  ])(
    'is nobody until the operator turns it on: %o %o',
    async (members, config, name, status) => {
      const { entry, line } = await convertCorp(members, config);
      expect(entry?.enabled).toBe(false);
      expect(line(name)?.status).toBe(status);
      expect(line('.enabled')?.status).toBe(
        name === '.enabled' ? 'mapped' : 'changed'
      );
    }
  );

  describe('depends on the flow of a first sign-in, which', () => {
    const FIRST = 'first broker login';
    /** Keycloak's own flow, whose step that makes an account is within another flow. */
    const flows = (step: string, inner = 'REQUIRED', builtIn = true) => ({
      authenticationFlows: [
        {
          alias: FIRST,
          builtIn,
          authenticationExecutions: [
            { authenticator: 'idp-review-profile', requirement: 'REQUIRED' },
            { flowAlias: 'User creation or linking', requirement: inner },
          ],
        },
        {
          alias: 'User creation or linking',
          builtIn,
          authenticationExecutions: [
            { authenticator: 'idp-create-user-if-unique', requirement: step },
            {
              flowAlias: 'Handle Existing Account',
              requirement: 'ALTERNATIVE',
            },
          ],
        },
      ],
    });

    it.each([
      ['is Keycloak’s own', {}, flows('ALTERNATIVE'), true],
      ['is not in the export', {}, {}, true],
      ['is the realm’s', {}, { firstBrokerLoginFlow: FIRST }, true],
      ['makes no account', {}, flows('DISABLED'), false],
      [
        'makes no account, by the flow around the step',
        {},
        flows('ALTERNATIVE', 'DISABLED'),
        false,
      ],
      [
        'has the name of the built-in one, and is not built in',
        {},
        flows('ALTERNATIVE', 'REQUIRED', false),
        false,
      ],
      [
        'is the realm’s, and of its own',
        {},
        { firstBrokerLoginFlow: 'own' },
        false,
      ],
      [
        'is the provider’s, whatever the realm’s is',
        { firstBrokerLoginFlowAlias: FIRST },
        { firstBrokerLoginFlow: 'own' },
        true,
      ],
    ])('%s', async (_, members, realm, enabled) => {
      const { entry, line } = await convertCorp(members, {}, realm);
      expect(entry?.enabled).toBe(enabled);
      const status = line('.firstBrokerLoginFlowAlias')?.status;
      if (enabled) expect(status).not.toBe('needs-operator');
      else expect(status).toBe('needs-operator');
    });
  });

  it.each([
    ['google', { hostedDomain: 'acme.example' }, 'config.hostedDomain'],
    ['microsoft', { tenantId: 't-1' }, 'config.tenantId'],
    ['gitlab', { filteredByClaim: 'true' }, 'config.filteredByClaim'],
    // One that stays out for another reason.
    [
      'oidc',
      { clientAuthMethod: 'client_secret_jwt', filteredByClaim: 'true' },
      'config.filteredByClaim',
    ],
  ])(
    'is said of one that is not in the file too: %s',
    async (providerId, config, name) => {
      const { entry, line } = await convertCorp(
        { providerId, enabled: false, linkOnly: true, trustEmail: false },
        config
      );
      expect(entry).toBeUndefined();
      for (const of of ['enabled', 'trustEmail', 'linkOnly', name]) {
        expect(line(`.${of}`)?.status, of).toBe('needs-operator');
      }
      expect(line('.linkOnly')?.detail).toContain('add it turned off');
    }
  );

  it('is no matter for one that nobody can add: a SAML one', async () => {
    const { line } = await convertCorp({ providerId: 'saml', linkOnly: true });
    expect(line('.linkOnly')).toBeUndefined();
  });

  it('is everybody when Google takes any domain', async () => {
    const { line } = await convertCorp(
      { providerId: 'google' },
      { hostedDomain: '*' }
    );
    expect(line('.config.hostedDomain')).toBeUndefined();
    expect(line('')?.detail).toContain('/upstream/oidc_<alias>/callback');
  });

  it('is everybody when those rules are off', async () => {
    const { entry, line } = await convertCorp(
      { linkOnly: false, postBrokerLoginFlowAlias: '', enabled: undefined },
      { filteredByClaim: 'false', claimFilterName: '' }
    );
    expect(entry?.enabled).toBe(true);
    for (const name of [
      '.linkOnly',
      '.postBrokerLoginFlowAlias',
      '.config.filteredByClaim',
    ]) {
      expect(line(name)?.status).toBe('dropped');
    }
  });

  it.each([
    [true, true, 'changed'],
    [false, false, 'mapped'],
    [undefined, false, 'mapped'],
  ])(
    'counts as verified with trustEmail %s: %s',
    async (trustEmail, marked, status) => {
      const { entry, line } = await convertCorp({ trustEmail });
      expect(entry?.marks_verified).toBe(marked);
      expect(line('.trustEmail')?.status).toBe(status);
    }
  );
});

describe('the other settings of a provider', () => {
  it.each([
    [{ storeToken: true }, {}, '.storeToken', 'unsupported'],
    [{ storeToken: false }, {}, '.storeToken', 'dropped'],
    [
      { firstBrokerLoginFlowAlias: 'first broker login' },
      {},
      '.firstBrokerLoginFlowAlias',
      'dropped',
    ],
    [
      { firstBrokerLoginFlowAlias: null },
      {},
      '.firstBrokerLoginFlowAlias',
      'dropped',
    ],
    [{}, { syncMode: 'IMPORT' }, '.config.syncMode', 'changed'],
    [{}, { validateSignature: 'true' }, '.config.validateSignature', 'dropped'],
    [
      {},
      { validateSignature: 'false' },
      '.config.validateSignature',
      'changed',
    ],
    [{}, {}, '.config.validateSignature', 'changed'],
    [
      {},
      { logoutUrl: 'https://x.example' },
      '.config.logoutUrl',
      'unsupported',
    ],
    [
      {},
      { jwtAuthorizationGrantEnabled: 'true' },
      '.config.jwtAuthorizationGrantEnabled',
      'unsupported',
    ],
    [
      {},
      { jwtAuthorizationGrantAny: '1' },
      '.config.jwtAuthorizationGrantAny',
      'dropped',
    ],
    [
      {},
      { 'kc.org.broker.public': 'true' },
      '.config.kc.org.broker.public',
      'unsupported',
    ],
  ])('go to the report: %o %o', async (members, config, name, status) => {
    const { entry, line } = await convertCorp(members, config);
    expect(entry).toBeDefined();
    expect(line(name)?.status).toBe(status);
  });

  it.each([
    ['keycloak-oidc', {}, 'needs-operator'],
    ['keycloak-oidc', { isAccessTokenJWT: 'false' }, 'needs-operator'],
    ['oidc', { isAccessTokenJWT: 'true' }, 'needs-operator'],
    ['oidc', { isAccessTokenJWT: 'false' }, 'dropped'],
    ['oidc', {}, undefined],
  ])(
    'say that no mapper reads the access token of %s: %o',
    async (providerId, config, status) => {
      const { line } = await convertCorp({ providerId }, config);
      expect(line('.config.isAccessTokenJWT')?.status).toBe(status);
    }
  );

  it('are named, and never quoted, when the converter does not know them', async () => {
    const { result, line } = await convertCorp(
      { own: 'value-one' },
      { ownSetting: 'value-two' }
    );
    expect(line('.own')?.status).toBe('needs-operator');
    expect(line('.config.ownSetting')?.status).toBe('needs-operator');
    expect(JSON.stringify(result.report)).not.toMatch(/value-(one|two)/);
  });

  /**
   * The members of `IdentityProviderRepresentation` and the settings of an
   * OpenID Connect provider (`OIDCIdentityProviderConfig`, its parents and the
   * admin console's form) of 24.0.5 and 26.8.2.
   */
  const MEMBERS = `
    addReadTokenRoleOnCreate alias authenticateByDefault config displayName enabled
    firstBrokerLoginFlowAlias hideOnLogin internalId linkOnly organizationId organizationLinks
    postBrokerLoginFlowAlias providerId storeToken trustEmail types updateProfileFirstLoginMode
  `;
  const SETTINGS = `
    acceptsPromptNoneForwardFromClient allowAdminRoleMapping allowClientIdAsAudience
    allowedClockSkew authorizationUrl backchannelSupported caseSensitiveOriginalUsername
    claimFilterName claimFilterValue clientAssertionAudience clientAssertionSigningAlg
    clientAuthMethod clientId clientSecret defaultScope disableNonce disableTypeClaimCheck
    disableUserInfo doNotStoreUsers fedClientAssertionMaxExp filteredByClaim forwardParameters
    guiOrder hideOnLoginPage isAccessTokenJWT issuer jwksUrl jwtAuthorizationGrantEnabled
    jwtX509HeadersEnabled loginHint logoutUrl metadataDescriptorUrl minValidityToken passMaxAge
    pkceEnabled pkceMethod prompt publicKeySignatureVerifier publicKeySignatureVerifierKeyId
    requiresShortStateParameter sendClientIdOnLogout sendIdTokenOnLogout showInAccountConsole
    storeTokenInSession supportsClientAssertionReuse supportsClientAssertions syncMode
    tokenIntrospectionUrl tokenUrl uiLocales useJwksUrl userInfoUrl validateSignature
  `;
  const names = (list: string) => list.trim().split(/\s+/);

  it('have a rule each, set, blank or null', async () => {
    const unknown = async (value: unknown) => {
      const given = Object.fromEntries(
        names(SETTINGS).map((name) => [name, value])
      );
      const { entry, result } = await convertCorp(
        Object.fromEntries(
          names(MEMBERS)
            .filter((name) => !['alias', 'config', 'providerId'].includes(name))
            .map((name) => [name, null])
        ),
        { ...given, ...CONFIG }
      );
      expect(entry).toBeDefined();
      return result.report.realm
        .filter(({ detail }) => detail.includes('does not know'))
        .map(({ element }) => element);
    };
    for (const value of ['1', '', null])
      expect(await unknown(value), `${value}`).toEqual([]);
  });
});

describe('a provider of another type', () => {
  it.each(['google', 'microsoft', 'apple', 'github'])(
    'is left to a plugin of QAuth: %s',
    async (providerId) => {
      const { result, entry, line } = await convertCorp({ providerId });
      expect(entry).toBeUndefined();
      expect(line('')).toMatchObject({
        status: 'needs-operator',
        value: providerId,
        detail: expect.stringContaining('provider plugins'),
      });
      expect(line('.redirectUri')?.value).toBe(
        `https://<realm host>/upstream/${providerId}/callback`
      );
      expect(line('.config.clientSecret')?.status).toBe('needs-secret');
      expect(JSON.stringify(result.report)).not.toContain(SECRET);
    }
  );

  it.each([
    ['google', 'https://accounts.google.com'],
    ['gitlab', 'https://gitlab.com'],
    ['github', undefined],
    ['facebook', undefined],
  ])(
    'says whether links to it need an entry in the file: %s',
    async (providerId, issuer) => {
      const detail = (await convertCorp({ providerId })).line('')?.detail;
      if (issuer === undefined) expect(detail).not.toContain('linked to it');
      else expect(detail).toContain(`the issuer \`${issuer}\``);
    }
  );

  it.each(['saml', 'facebook', 'gitlab', 'oauth2'])(
    'is unsupported: %s',
    async (providerId) => {
      const { entry, line } = await convertCorp({ providerId });
      expect(entry).toBeUndefined();
      expect(line('')).toMatchObject({
        status: 'unsupported',
        value: providerId,
      });
      expect(line('.redirectUri')).toBeUndefined();
    }
  );
});

describe('a mapper of a provider', () => {
  const ATTRIBUTE = 'oidc-user-attribute-idp-mapper';
  const mapper = (
    type: string,
    config: Members = {},
    members: Members = {}
  ) => ({
    name: 'team',
    identityProviderAlias: 'corp',
    identityProviderMapper: type,
    config: { syncMode: 'INHERIT', ...config },
    ...members,
  });
  const copies = (claim: string, attribute: string) =>
    mapper(ATTRIBUTE, { claim, 'user.attribute': attribute });

  /** Convert `identityProviderMappers` of a realm whose provider is `corp`. */
  async function convertMappers(
    identityProviderMappers: readonly Members[],
    realm: Members = {}
  ) {
    const { result, entry } = await convertCorp(
      {},
      {},
      { ...realm, identityProviderMappers }
    );
    return {
      result,
      mappers: entry?.mappers,
      line: realmLine(result, 'identityProviderMappers["corp/team"]'),
      fields: mappedFieldsOf(result).map(({ name }) => name),
    };
  }

  it('of a claim to an attribute is one of its entry, with the field it writes', async () => {
    const { mappers, line, fields } = await convertMappers([
      copies('org.cost\\.center', 'cost_center'),
    ]);
    expect(mappers).toEqual([
      {
        name: 'team',
        definition: { claim: ['org', 'cost.center'], attribute: 'costCenter' },
      },
    ]);
    expect(fields).toEqual(['costCenter']);
    expect(line).toMatchObject({
      status: 'changed',
      value: 'org.cost\\.center → cost_center',
      target: 'policies.userProfile.fields["costCenter"]',
    });
  });

  it('writes the same field that a token mapper of a client reads', async () => {
    const { mappers, fields } = await convertMappers(
      [copies('dept', 'department')],
      {
        clients: [
          {
            clientId: 'app',
            redirectUris: ['https://app.example/cb'],
            protocolMappers: [
              {
                name: 'department',
                protocolMapper: 'oidc-usermodel-attribute-mapper',
                config: {
                  'user.attribute': 'department',
                  'claim.name': 'department',
                  'id.token.claim': 'true',
                },
              },
            ],
          },
        ],
      }
    );
    expect(mappers?.[0]?.definition.attribute).toBe('department');
    expect(fields).toEqual(['department']);
  });

  it.each([
    // QAuth reads these itself, or has no such thing.
    ['email', 'email', 'dropped'],
    ['given_name', 'firstName', 'dropped'],
    ['family_name', 'LASTNAME', 'dropped'],
    ['preferred_username', 'username', 'dropped'],
    ['mail', 'Email', 'needs-operator'],
    ['first', 'firstName', 'needs-operator'],
    ['', 'team', 'dropped'],
    ['team', '', 'dropped'],
    // An attribute no claim of a provider writes, or a claim QAuth cannot read.
    ['groups', 'groups', 'needs-operator'],
    ['checked', 'phoneVerified', 'needs-operator'],
    ['a.b.c.d.e', 'deep', 'needs-operator'],
    ['team', 'tëam', 'needs-operator'],
    [SECRET, 'team', 'needs-operator'],
  ])('of %s to %s stays out: %s', async (claim, attribute, status) => {
    const { result, mappers, line, fields } = await convertMappers([
      copies(claim, attribute),
    ]);
    expect(mappers).toBeUndefined();
    expect(fields).toEqual([]);
    expect(line?.status).toBe(status);
    expect(JSON.stringify(result.report)).not.toContain(SECRET);
  });

  it.each([
    ['oidc-role-idp-mapper', 'unsupported'],
    ['oidc-advanced-role-idp-mapper', 'unsupported'],
    ['oidc-hardcoded-role-idp-mapper', 'unsupported'],
    ['keycloak-oidc-role-to-role-idp-mapper', 'unsupported'],
    ['oidc-advanced-group-idp-mapper', 'unsupported'],
    ['oidc-hardcoded-group-idp-mapper', 'unsupported'],
    ['hardcoded-attribute-idp-mapper', 'unsupported'],
    ['hardcoded-user-session-attribute-idp-mapper', 'unsupported'],
    ['oidc-user-session-note-idp-mapper', 'unsupported'],
    ['oidc-username-idp-mapper', 'dropped'],
    ['own-mapper', 'needs-operator'],
  ])('of the type %s goes to the report: %s', async (type, status) => {
    const { mappers, line } = await convertMappers([
      mapper(type, {
        role: 'admin',
        attribute: 'tier',
        'attribute.value': 'gold-value',
      }),
    ]);
    expect(mappers).toBeUndefined();
    expect(line).toMatchObject({ status, value: type });
  });

  it('has a name of its own, and at most 50 are on one provider', async () => {
    const { mappers, result } = await convertMappers(
      Array.from({ length: 51 }, (_, index) => ({
        ...copies(`c${index}`, `a${index}`),
        name: index < 2 ? 'same\nname' : `m${index}`,
      }))
    );
    expect(mappers).toHaveLength(50);
    expect(mappers?.slice(0, 2).map(({ name }) => name)).toEqual([
      'same name',
      'same name (2)',
    ]);
    expect(
      realmLine(result, 'identityProviderMappers["corp/m50"]')?.status
    ).toBe('needs-operator');
  });

  it('stays out with its provider, and goes to the plugin of one', async () => {
    const result = await convertRealm({
      identityProviders: [
        corp({ alias: 'sso', providerId: 'saml' }),
        corp({ alias: 'google', providerId: 'google' }),
      ],
      identityProviderMappers: ['sso', 'google', 'gone'].map((alias) => ({
        ...copies('team', 'team'),
        identityProviderAlias: alias,
      })),
    });
    const statusOf = (alias: string) =>
      realmLine(result, `identityProviderMappers["${alias}/team"]`)?.status;
    expect(statusOf('sso')).toBe('dropped');
    expect(statusOf('google')).toBe('needs-operator');
    expect(statusOf('gone')).toBe('dropped');
    expect(mappedFieldsOf(result)).toEqual([]);
  });

  it('names its secret-looking self by its place alone', async () => {
    const { result, mappers } = await convertMappers([
      { ...copies('team', 'team'), name: `of ${SECRET}` },
    ]);
    expect(mappers?.map(({ name }) => name)).toEqual(['mapper']);
    expect(realmLine(result, 'identityProviderMappers[0]')?.status).toBe(
      'changed'
    );
    expect(result.text).not.toContain(SECRET);
  });
});

describe('the links of the people (#1343)', () => {
  const linkedAt = (identityProvider: string) => [
    {
      id: '52be61a7-cf53-40c2-8189-73a0cfe52606',
      username: 'jane',
      email: 'jane@acme.example',
      emailVerified: true,
      enabled: true,
      federatedIdentities: [{ identityProvider, userId: 'u-7' }],
    },
  ];

  it.each([
    ['BROKER_ID', 'needs-operator', 0],
    ['BROKER_USERNAME', 'dropped', 1],
    ['LOCAL', 'dropped', 1],
    [undefined, 'dropped', 1],
  ])(
    'stay behind when a mapper replaces the `sub`: %s',
    async (target, status, count) => {
      const result = await convertRealm({
        identityProviders: [corp()],
        identityProviderMappers: [
          {
            name: 'number',
            identityProviderAlias: 'corp',
            identityProviderMapper: 'oidc-username-idp-mapper',
            config: { template: '${CLAIM.employee_id}', target },
          },
        ],
        users: linkedAt('corp'),
      });
      expect(
        result.users.flatMap(({ upstream_links }) => upstream_links ?? [])
      ).toHaveLength(count);
      expect(
        realmLine(result, 'identityProviderMappers["corp/number"]')?.status
      ).toBe(status);
      expect(
        realmLine(result, 'users.federatedIdentities["corp"]')?.status
      ).toBe(count === 0 ? 'needs-operator' : 'mapped');
    }
  );

  it('name the provider as its entry does, with the same issuer', async () => {
    const { users, file } = await convertRealm({
      identityProviders: [corp({ alias: 'Acme-ID' })],
      users: linkedAt('Acme-ID'),
    });
    const [entry] = file.identityProviders ?? [];
    expect(users[0]?.upstream_links).toEqual([
      { alias: entry?.alias, subject: 'u-7', issuer: entry?.issuer },
    ]);
  });
});
