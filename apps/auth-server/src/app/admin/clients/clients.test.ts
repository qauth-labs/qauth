import { NotFoundError } from '@qauth-labs/shared-errors';
import { getEventType } from '@qauth-labs/shared-events';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';
import type { z } from 'zod';

import {
  ClientManagedByDocumentError,
  ClientOfServiceAccountError,
} from '../../helpers/admin-client-errors';
import {
  classifyRequest,
  OPERATION_REGISTRY,
} from '../../helpers/admin-operations';
import { RESERVED_OPERATIONS } from '../../helpers/admin-operations-reserved';
import { renderOperation } from '../approvals/display';
import type { AdminRateLimitCheck } from '../pipeline';
import {
  CLIENT_HEADER_LINES,
  clientChangeLines,
  clientCreateLines,
  CREATE_HEADER_LINES,
  LINES_MAX,
  shownValue,
} from './approval-lines';
import {
  applyClientPatch,
  classifyClientPatch,
  CLIENT_FIELD_DEFAULTS,
  CLIENT_FIELDS,
  listDirection,
  mergePatch,
  PATCHABLE_CLIENT_FIELDS,
} from './fields';
import {
  assertShownInFull,
  classifyClientDisable,
  classifyClientSecretDelete,
  CLIENT_OPERATION_IDS,
  type ClientCheckContext,
  clientSettingsProblems,
  type ClientUpdateState,
  refuseDocumentClient,
} from './operations';
import { previewClientPatch } from './preview';
import {
  type AdminClient,
  adminClientOf,
  adminClientSchema,
  adminClientVersion,
  CLIENT_GRANT_TYPES,
  type OAuthClientRecord,
  storedFirstPartyPolicy,
} from './representation';
import { clientCreateBodySchema, clientPatchBodySchema } from './routes';

/**
 * The client operations of the admin API (#632), without a listener: the
 * field table and the classification it gives an update, the patch and the
 * checks of a client's settings, the representation, what an approver is
 * shown, and the routes in the admin document. The routes behind the
 * pipeline, their approvals and their writes are exercised against real
 * containers in `admin-clients.integration.test.ts`.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const CLIENT = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e71';
const DEVELOPER = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e72';
const SECRET_HASH =
  '$argon2id$v=19$m=19456,t=2,p=1$c2VjcmV0LXNhbHQ$aGFzaC1vZi10aGUtc2VjcmV0';

/** A stored client, as the repository returns it. */
function clientRow(overrides: Record<string, unknown> = {}): OAuthClientRecord {
  return {
    id: CLIENT,
    realmId: REALM,
    clientId: 'reports',
    clientSecretHash: SECRET_HASH,
    name: 'Reports',
    description: null,
    developerId: null,
    provisionedByOperator: true,
    dynamicRegisteredAt: null,
    metadata: null,
    enabled: true,
    suspended: false,
    suspendedAt: null,
    redirectUris: ['https://reports.example.com/callback'],
    postLogoutRedirectUris: [],
    backchannelLogoutUri: null,
    backchannelLogoutUriSource: null,
    backchannelLogoutSessionRequired: false,
    scopes: ['openid', 'reports:read'],
    clientCredentialsScopes: null,
    grantTypes: ['authorization_code', 'refresh_token'],
    responseTypes: ['code'],
    tokenEndpointAuthMethod: 'client_secret_basic',
    jwks: null,
    jwksUri: null,
    requirePkce: true,
    dpopBoundAccessTokens: false,
    environment: 'production',
    isAgent: false,
    maxAgentMode: null,
    spawnAllowlist: [],
    registeredRights: {},
    eventAudiences: null,
    verifiedDomain: null,
    firstPartyProfile: null,
    firstPartyPolicy: null,
    firstPartyReason: null,
    accessTokenLifespanSeconds: null,
    refreshTokenLifespanSeconds: null,
    introspectionRateLimit: null,
    signInPolicy: null,
    createdAt: Date.UTC(2026, 10, 1),
    updatedAt: Date.UTC(2026, 10, 2),
    lastUsedAt: null,
    ...overrides,
  } as unknown as OAuthClientRecord;
}

const client = (overrides: Record<string, unknown> = {}): AdminClient =>
  adminClientOf(clientRow(overrides));

/** A first-party client as the operator provisions one (#631). */
const firstParty = (): AdminClient =>
  client({
    tokenEndpointAuthMethod: 'private_key_jwt',
    jwksUri: 'https://reports.example.com/jwks.json',
    firstPartyProfile: 'web_redirect',
    firstPartyReason: 'The operator runs the reports app.',
  });

const patch = (body: Record<string, unknown>) => ({
  method: 'PATCH',
  params: { realmId: REALM, clientId: CLIENT },
  query: {},
  body,
});

const context: ClientCheckContext = {
  customSchemes: [],
  realmAccessLifetime: (environment) =>
    environment === 'development' ? 3600 : 900,
  realmRefreshLifetime: 2_592_000,
  idTokenSigningAlgorithms: ['EdDSA', 'ES384', 'ML-DSA-65'],
  realmSignIn: {
    methods: ['password', 'passkey', 'upstream'],
    mfa: 'optional',
    passkeyFirst: true,
    stepUp: { freshSignInSeconds: 300 },
  },
  authorityTreeEnabled: false,
};

/** A client's own sign-in policy with what `members` sets (#1511). */
const signIn = (members: Record<string, unknown> = {}) => ({
  methods: null,
  mfa: null,
  passkeyFirst: null,
  stepUp: { freshSignInSeconds: null },
  ...members,
});

const operation = (id: string) => {
  const found = OPERATION_REGISTRY.get(id);
  if (found === undefined) throw new Error(`${id} is not registered`);
  return found;
};

/** What `id` shows an approver of `body` against `state`. */
const render = (id: string, body: unknown, state?: ClientUpdateState) => {
  const entry = operation(id);
  if (entry.render === undefined) throw new Error(`${id} renders nothing`);
  return entry.render({
    operationId: id,
    method: 'PATCH',
    params: { realmId: REALM, clientId: CLIENT },
    query: {},
    body,
    ...(state === undefined ? {} : { state }),
  });
};

describe('the client field table (#632)', () => {
  it('holds every member of the representation, in its order, and nothing else', () => {
    expect(Object.keys(CLIENT_FIELDS)).toEqual(
      Object.keys(adminClientSchema.shape)
    );
  });

  it('lists each field with its class', () => {
    const classes = Object.fromEntries(
      Object.entries(CLIENT_FIELDS).map(([name, field]) => [name, field.class])
    );
    expect(classes).toEqual({
      id: 'read-only',
      client_id: 'read-only',
      name: 'write',
      description: 'write',
      developerId: 'read-only',
      provisionedByOperator: 'read-only',
      dynamicallyRegistered: 'read-only',
      metadataDocument: 'read-only',
      enabled: 'read-only',
      suspended: 'read-only',
      suspendedAt: 'read-only',
      redirectUris: 'security',
      postLogoutRedirectUris: 'security',
      backchannelLogoutUri: 'security-when',
      backchannelLogoutUriSource: 'read-only',
      backchannelLogoutSessionRequired: 'write',
      scopes: 'security-when',
      clientCredentialsScopes: 'security-when',
      grantTypes: 'security-when',
      responseTypes: 'security-when',
      tokenEndpointAuthMethod: 'security',
      jwks: 'security',
      jwksUri: 'security',
      requirePkce: 'security-when',
      dpopBoundAccessTokens: 'security-when',
      environment: 'security-when',
      idTokenSignedResponseAlg: 'write',
      isAgent: 'security',
      maxAgentMode: 'security',
      spawnAllowlist: 'security',
      registeredRights: 'security',
      eventAudiences: 'security',
      verifiedDomain: 'security',
      firstPartyProfile: 'security',
      firstPartyPolicy: 'security',
      firstPartyReason: 'security',
      accessTokenLifespanSeconds: 'security-when',
      refreshTokenLifespanSeconds: 'security-when',
      introspectionRateLimit: 'security-when',
      signInPolicy: 'security-when',
      createdAt: 'read-only',
      updatedAt: 'read-only',
      lastUsedAt: 'read-only',
    });
  });

  it('gives every security field its effects and a rule, and the others none', () => {
    for (const [name, field] of Object.entries(CLIENT_FIELDS)) {
      expect(field.rule, name).not.toBe('');
      if (field.class === 'security' || field.class === 'security-when') {
        expect(field.effects.length, name).toBeGreaterThan(0);
      } else {
        expect(field.effects, name).toEqual([]);
      }
      if (field.class === 'security-when')
        expect(field.securityWhen, name).toBeTypeOf('function');
    }
  });

  it('makes every field that is not read-only patchable, and the bodies take exactly those', () => {
    const shapeOf = (schema: z.ZodType) =>
      Object.keys((schema as z.ZodObject).shape);
    expect(PATCHABLE_CLIENT_FIELDS).toEqual(
      Object.keys(CLIENT_FIELDS).filter(
        (name) => CLIENT_FIELDS[name as keyof AdminClient].class !== 'read-only'
      )
    );
    expect(shapeOf(clientPatchBodySchema())).toEqual(PATCHABLE_CLIENT_FIELDS);
    expect(shapeOf(clientCreateBodySchema())).toEqual(PATCHABLE_CLIENT_FIELDS);
  });

  it('has a default for every patchable field but the name, the authentication method and the grant types', () => {
    expect(
      PATCHABLE_CLIENT_FIELDS.filter(
        (name) => !Object.hasOwn(CLIENT_FIELD_DEFAULTS, name)
      )
    ).toEqual(['name', 'grantTypes', 'tokenEndpointAuthMethod']);
  });

  it('reads a list as a set: only removals tighten, an addition loosens', () => {
    expect(listDirection(['a', 'b'], ['b'])).toBe('tightening');
    expect(listDirection(['a'], ['a', 'b'])).toBe('loosening');
    expect(listDirection(['a'], ['b'])).toBe('loosening');
    expect(listDirection(['a', 'b'], ['b', 'a'])).toBe('neutral');
    expect(listDirection(null, ['a'])).toBe('tightening');
    expect(listDirection(['a'], null)).toBe('loosening');
  });
});

describe('the classification of a client update (#632)', () => {
  const classify = (state: AdminClient, body: Record<string, unknown>) =>
    classifyClientPatch(patch(body), state);

  it('makes a general field a write, which needs clients.write and clients.read', () => {
    expect(
      classify(client(), {
        name: 'Monthly reports',
        description: 'For finance',
      })
    ).toEqual({
      class: 'write',
      effects: [],
      permissions: ['clients.read', 'clients.write'],
    });
  });

  it.each([
    [
      'the redirect URIs',
      { redirectUris: ['https://evil.example/cb'] },
      ['token-content'],
    ],
    [
      'the authentication method',
      { tokenEndpointAuthMethod: 'none' },
      ['token-content'],
    ],
    [
      'the post-logout redirect URIs',
      { postLogoutRedirectUris: ['https://r.example/'] },
      ['posture-loosening'],
    ],
    [
      'the verified domain',
      { verifiedDomain: 'example.com' },
      ['token-content'],
    ],
    ['the agent flag', { isAgent: true }, ['token-content']],
  ])('makes a change of %s a security change', (_label, body, effects) => {
    expect(classify(client(), body)).toEqual({
      class: 'security',
      effects,
      permissions: ['clients.read', 'clients.security'],
    });
  });

  it('makes first-party trust a security change, granting it and removing it', () => {
    const granted = classify(
      client({ tokenEndpointAuthMethod: 'private_key_jwt' }),
      {
        firstPartyProfile: 'web_redirect',
        firstPartyReason: 'The operator runs it.',
      }
    );
    expect(granted.class).toBe('security');
    expect(classify(firstParty(), { firstPartyProfile: null })).toMatchObject({
      class: 'security',
      permissions: ['clients.read', 'clients.security'],
    });
  });

  it('needs both scopes for a mixed change', () => {
    expect(
      classify(client(), {
        name: 'Reports',
        redirectUris: ['https://new.example/cb'],
      })
    ).toEqual({
      class: 'security',
      effects: ['token-content'],
      permissions: ['clients.read', 'clients.write', 'clients.security'],
    });
  });

  it('makes a stricter environment a write and a laxer one a security change', () => {
    expect(
      classify(client({ environment: 'development' }), {
        environment: 'production',
      })
    ).toEqual({
      class: 'write',
      effects: [],
      permissions: ['clients.read', 'clients.write'],
    });
    expect(classify(client(), { environment: 'development' })).toEqual({
      class: 'security',
      effects: ['posture-loosening'],
      permissions: ['clients.read', 'clients.security'],
    });
  });

  it('makes switching PKCE or DPoP off a security change, and on a write', () => {
    expect(classify(client(), { requirePkce: false }).class).toBe('security');
    expect(
      classify(client({ requirePkce: false }), { requirePkce: true }).class
    ).toBe('write');
    expect(
      classify(client({ dpopBoundAccessTokens: true }), {
        dpopBoundAccessTokens: false,
      }).class
    ).toBe('security');
    expect(classify(client(), { dpopBoundAccessTokens: true }).class).toBe(
      'write'
    );
  });

  it('makes a shorter token lifetime a write, and a longer one or the realm’s a security change', () => {
    const own = client({
      accessTokenLifespanSeconds: 600,
      refreshTokenLifespanSeconds: 86_400,
    });
    expect(classify(own, { accessTokenLifespanSeconds: 300 }).class).toBe(
      'write'
    );
    expect(classify(client(), { accessTokenLifespanSeconds: 300 }).class).toBe(
      'write'
    );
    expect(classify(own, { accessTokenLifespanSeconds: 900 }).class).toBe(
      'security'
    );
    expect(classify(own, { refreshTokenLifespanSeconds: null }).class).toBe(
      'security'
    );
  });

  it('makes a lower introspection budget a write, and a higher one, a first one or the deployment’s a security change (#750)', () => {
    const own = client({ introspectionRateLimit: 600 });
    expect(classify(own, { introspectionRateLimit: 300 }).class).toBe('write');
    expect(classify(own, { introspectionRateLimit: 6000 }).class).toBe(
      'security'
    );
    expect(classify(own, { introspectionRateLimit: null }).class).toBe(
      'security'
    );
    // The deployment's budget is not known here: a first budget may be a raise.
    expect(classify(client(), { introspectionRateLimit: 300 }).class).toBe(
      'security'
    );
  });

  it('makes a stricter sign-in policy of the client’s own a write, and any loosening of it a security change (#1511)', () => {
    const own = client({
      signInPolicy: signIn({ methods: ['passkey'], mfa: 'required' }),
    });
    const loosened = {
      class: 'security',
      effects: ['credential-path'],
      permissions: ['clients.read', 'clients.security'],
    };
    expect(
      classify(client(), { signInPolicy: { mfa: 'required' } }).class
    ).toBe('write');
    expect(
      classify(own, { signInPolicy: { stepUp: { freshSignInSeconds: 60 } } })
        .class
    ).toBe('write');
    expect(classify(own, { signInPolicy: { mfa: 'required' } }).class).toBe(
      'write'
    );
    for (const signInPolicy of [
      null,
      { mfa: null },
      { mfa: 'optional' },
      { methods: ['passkey', 'password'] },
      { methods: null },
      // Stricter in one member and looser in another.
      { mfa: null, stepUp: { freshSignInSeconds: 60 } },
    ]) {
      expect(
        classify(own, { signInPolicy }),
        JSON.stringify(signInPolicy)
      ).toEqual(loosened);
    }
  });

  it('makes a scope a write, unless the patch adds one of the qauth: namespace', () => {
    expect(
      classify(client(), {
        scopes: ['openid', 'reports:read', 'reports:write'],
      }).class
    ).toBe('write');
    expect(classify(client(), { scopes: ['openid'] }).class).toBe('write');
    // The client then obtains admin tokens: who administers changes too.
    expect(
      classify(client(), { scopes: ['openid', 'qauth:admin:read'] })
    ).toMatchObject({
      class: 'security',
      effects: ['token-content', 'administration'],
    });
  });

  it('makes an added grant type a security change, and a removed one a write', () => {
    expect(
      classify(client(), { grantTypes: ['authorization_code'] }).class
    ).toBe('write');
    expect(
      classify(client(), {
        grantTypes: [
          'authorization_code',
          'refresh_token',
          'client_credentials',
        ],
      }).class
    ).toBe('security');
  });

  it('makes a back-channel logout URI set a security change, and removed a write', () => {
    expect(
      classify(client(), { backchannelLogoutUri: 'https://r.example/logout' })
        .class
    ).toBe('security');
    expect(
      classify(client({ backchannelLogoutUri: 'https://r.example/logout' }), {
        backchannelLogoutUri: null,
      }).class
    ).toBe('write');
  });

  it('makes a patch that changes nothing a write', () => {
    expect(classify(client(), {})).toEqual({
      class: 'write',
      effects: [],
      permissions: ['clients.read', 'clients.write'],
    });
    expect(
      classify(client(), {
        redirectUris: ['https://reports.example.com/callback'],
      }).class
    ).toBe('write');
  });

  it('makes every change of a client that holds an admin scope a security change', () => {
    const console = client({
      scopes: ['openid', 'qauth:admin:read', 'qauth:admin:security'],
    });
    expect(classify(console, { name: 'Console' })).toEqual({
      class: 'security',
      effects: ['administration'],
      permissions: ['clients.read', 'clients.security', 'admins.security'],
    });
    // A narrowing too: without the scope no token could add it back.
    expect(
      classify(console, { scopes: ['openid', 'qauth:admin:read'] })
    ).toMatchObject({
      class: 'security',
      effects: ['administration'],
    });
    expect(
      classify(console, { accessTokenLifespanSeconds: 1 }).effects
    ).toEqual(['administration']);
    expect(
      classify(console, { redirectUris: ['https://c.example/cb'] }).effects
    ).toEqual(['token-content', 'administration']);
  });

  it('suspends a client as a write, unless it holds an admin scope', () => {
    expect(classifyClientDisable(client())).toEqual({
      class: 'write',
      effects: [],
      permissions: ['clients.write'],
    });
    expect(
      classifyClientDisable(client({ scopes: ['qauth:admin:read'] }))
    ).toEqual({
      class: 'security',
      effects: ['administration'],
      permissions: ['clients.security'],
    });
  });

  it("retires a client's secret as a write, unless the client holds an admin scope", () => {
    expect(classifyClientSecretDelete(client())).toEqual({
      class: 'write',
      effects: [],
      permissions: ['clients.write'],
    });
    expect(
      classifyClientSecretDelete(client({ scopes: ['qauth:admin:write'] }))
    ).toEqual({
      class: 'security',
      effects: ['administration'],
      permissions: ['clients.security'],
    });
  });

  it('makes a scope added to a client_credentials client without a list a security change', () => {
    const machine = client({
      grantTypes: ['client_credentials'],
      responseTypes: [],
      redirectUris: [],
      scopes: ['reports:read'],
    });
    expect(
      classify(machine, { scopes: ['reports:read', 'reports:write'] })
    ).toMatchObject({
      class: 'security',
      effects: ['token-content'],
    });
    // With a list, a scope it leaves out is not issued to the client as itself.
    const listed = client({
      grantTypes: ['client_credentials'],
      responseTypes: [],
      redirectUris: [],
      scopes: ['reports:read'],
      clientCredentialsScopes: ['reports:read'],
    });
    expect(
      classify(listed, { scopes: ['reports:read', 'reports:write'] }).class
    ).toBe('write');
    expect(classify(machine, { scopes: [] }).class).toBe('write');
  });

  it('makes a scope added to a first-party client a security change, and one removed a write', () => {
    for (const trusted of [
      { firstPartyProfile: 'web_redirect', firstPartyPolicy: null },
      {
        firstPartyProfile: 'native_backend',
        firstPartyPolicy: { flows: ['login'] },
      },
    ]) {
      const own = client({
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwksUri: 'https://r.example/jwks',
        firstPartyReason: 'The operator ships the app.',
        scopes: ['openid', 'reports:read'],
        dpopBoundAccessTokens: true,
        ...trusted,
      });
      expect(
        classify(own, { scopes: ['openid', 'reports:read', 'reports:write'] })
      ).toMatchObject({
        class: 'security',
        effects: ['token-content'],
      });
      expect(classify(own, { scopes: ['openid'] }).class).toBe('write');
    }
  });

  it('leaves a member the patch does not name as stored, and classifies one its rules change', () => {
    const native = client({
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwksUri: 'https://r.example/jwks',
      firstPartyProfile: 'native_backend',
      // Written by hand, a member missing.
      firstPartyPolicy: { flows: ['login', 'register'] },
      firstPartyReason: 'The operator ships the app.',
      redirectUris: ['https://r.example/cb', 'https://r.example/cb'],
    });
    const applied = applyClientPatch(native, { name: 'Renamed' });
    expect(applied.client.firstPartyPolicy).toEqual(native.firstPartyPolicy);
    expect(applied.client.redirectUris).toEqual(native.redirectUris);
    expect(classify(native, { name: 'Renamed' }).class).toBe('write');
    // A rule that changes a member the patch did not name: the policy the
    // profile clears is classified as its own change.
    expect(
      classify(native, { firstPartyReason: null, firstPartyProfile: null })
    ).toMatchObject({
      class: 'security',
    });
  });

  it('fails closed through the registry on a member the table does not take', () => {
    const update = operation(CLIENT_OPERATION_IDS.update);
    const state = client();
    for (const body of [
      { clientSecretHash: 'x' },
      { enabled: true },
      { developerId: DEVELOPER },
    ]) {
      const result = classifyRequest(
        OPERATION_REGISTRY,
        update,
        patch(body),
        state,
        adminClientVersion(state)
      );
      expect(result.failedClosed, JSON.stringify(body)).toBe('unknown-field');
      expect(result.class).toBe('security');
      expect([...result.permissions].sort()).toEqual([
        'admins.security',
        'clients.read',
        'clients.security',
        'clients.write',
      ]);
    }
  });

  it('classifies through the registry as it does alone, bound to the state version', () => {
    const update = operation(CLIENT_OPERATION_IDS.update);
    const state = client();
    const body = { name: 'Reports' };
    const result = classifyRequest(
      OPERATION_REGISTRY,
      update,
      patch(body),
      state,
      adminClientVersion(state)
    );
    const alone = classify(state, body);
    expect(result.failedClosed).toBeNull();
    expect(result).toMatchObject({
      class: alone.class,
      effects: alone.effects,
      stateVersion: adminClientVersion(state),
    });
    expect([...result.permissions].sort()).toEqual(
      [...alone.permissions].sort()
    );
  });
});

describe('a merge patch of a client (#632)', () => {
  it('applies RFC 7396: null removes a member, an object merges', () => {
    expect(
      mergePatch({ a: 1, b: { c: 2, d: 3 } }, { a: null, b: { c: null, e: 4 } })
    ).toEqual({
      b: { d: 3, e: 4 },
    });
    expect(mergePatch({ a: [1, 2] }, { a: [3] })).toEqual({ a: [3] });
  });

  it('gives a null member its default, and refuses null on a member without one', () => {
    const applied = applyClientPatch(
      client({
        description: 'Old',
        environment: 'development',
        accessTokenLifespanSeconds: 60,
      }),
      {
        description: null,
        environment: null,
        accessTokenLifespanSeconds: null,
        name: null,
      }
    );
    expect(applied.client).toMatchObject({
      description: null,
      environment: 'production',
      accessTokenLifespanSeconds: null,
      name: 'Reports',
    });
    expect(applied.problems).toEqual([
      { pointer: '/name', message: 'name is required and has no default' },
    ]);
  });

  it('drops repeats from the lists and stores the verified domain in its stored form', () => {
    const applied = applyClientPatch(client(), {
      redirectUris: ['https://a.example/cb', 'https://a.example/cb'],
      scopes: ['openid', 'openid'],
      verifiedDomain: 'Reports.Example.COM',
    });
    expect(applied.client.redirectUris).toEqual(['https://a.example/cb']);
    expect(applied.client.scopes).toEqual(['openid']);
    expect(applied.client.verifiedDomain).toBe('reports.example.com');
  });

  it('removes the policy and the reason with the first-party profile', () => {
    const native = client({
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwksUri: 'https://r.example/jwks',
      firstPartyProfile: 'native_backend',
      firstPartyPolicy: {
        flows: ['login'],
        email_code_after_password: true,
        pkce_required: true,
      },
      firstPartyReason: 'The operator ships the app.',
    });
    expect(
      applyClientPatch(native, { firstPartyProfile: null }).client
    ).toMatchObject({
      firstPartyProfile: null,
      firstPartyPolicy: null,
      firstPartyReason: null,
    });
  });

  it('shows a stored policy in camelCase and stores a patched one as the column names it', () => {
    const native = client({
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwksUri: 'https://r.example/jwks',
      firstPartyProfile: 'native_backend',
      firstPartyPolicy: {
        flows: ['login', 'reset'],
        email_code_after_password: false,
        pkce_required: true,
      },
      firstPartyReason: 'The operator ships the app.',
    });
    expect(native.firstPartyPolicy).toEqual({
      flows: ['login', 'reset'],
      emailCodeAfterPassword: false,
      pkceRequired: true,
    });
    expect(storedFirstPartyPolicy(native.firstPartyPolicy)).toEqual({
      flows: ['login', 'reset'],
      email_code_after_password: false,
      pkce_required: true,
    });
    // A patch that names only the profile gets every member, its defaults.
    const made = applyClientPatch(client(), {
      firstPartyProfile: 'native_backend',
    });
    expect(made.client.firstPartyPolicy).toEqual({
      flows: ['login'],
      emailCodeAfterPassword: false,
      pkceRequired: true,
    });
  });

  // ADR-017 question 24 (#716): on for a native_backend client unless the
  // operator switches it off, which is a looser posture and needs security.
  it('switches DPoP on for a client that takes the native_backend profile, unless the patch says otherwise', () => {
    const bound = (state: AdminClient, body: Record<string, unknown>) =>
      applyClientPatch(state, body).client.dpopBoundAccessTokens;
    const plain = client();
    expect(plain.dpopBoundAccessTokens).toBe(false);
    expect(bound(plain, { firstPartyProfile: 'native_backend' })).toBe(true);
    expect(
      bound(plain, {
        firstPartyProfile: 'native_backend',
        dpopBoundAccessTokens: false,
      })
    ).toBe(false);
    expect(bound(plain, { firstPartyProfile: 'web_redirect' })).toBe(false);

    const native = client({
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwksUri: 'https://r.example/jwks',
      firstPartyProfile: 'native_backend',
      firstPartyPolicy: {
        flows: ['login'],
        email_code_after_password: false,
        pkce_required: true,
      },
      firstPartyReason: 'The operator ships the app.',
      dpopBoundAccessTokens: true,
    });
    expect(bound(native, { name: 'Renamed' })).toBe(true);
    expect(
      bound({ ...native, dpopBoundAccessTokens: false }, { name: 'Renamed' })
    ).toBe(false);
    expect(
      bound(
        { ...native, dpopBoundAccessTokens: false },
        { dpopBoundAccessTokens: null }
      )
    ).toBe(true);
    expect(
      classifyClientPatch(patch({ dpopBoundAccessTokens: false }), native)
    ).toMatchObject({
      class: 'security',
      effects: ['posture-loosening'],
    });
  });

  it('merges a native_backend policy member by member and fills in its defaults', () => {
    const native = client({
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwksUri: 'https://r.example/jwks',
      firstPartyProfile: 'native_backend',
      firstPartyPolicy: {
        flows: ['login'],
        email_code_after_password: true,
        pkce_required: true,
      },
      firstPartyReason: 'The operator ships the app.',
    });
    const applied = applyClientPatch(native, {
      firstPartyPolicy: { pkceRequired: false },
    });
    expect(applied.client.firstPartyPolicy).toEqual({
      flows: ['login'],
      emailCodeAfterPassword: true,
      pkceRequired: false,
    });
  });

  it('records an admin as the source of a back-channel logout URI it sets', () => {
    const set = applyClientPatch(client(), {
      backchannelLogoutUri: 'https://r.example/logout',
    });
    expect(set.client.backchannelLogoutUriSource).toBe('admin');
    const cleared = applyClientPatch(
      client({
        backchannelLogoutUri: 'https://r.example/logout',
        backchannelLogoutUriSource: 'client',
      }),
      { backchannelLogoutUri: null }
    );
    expect(cleared.client.backchannelLogoutUriSource).toBeNull();
  });

  it('merges a sign-in policy member by member, and stores one that sets nothing as none (#1511)', () => {
    const first = applyClientPatch(client(), {
      signInPolicy: {
        methods: ['passkey', 'password'],
        stepUp: { freshSignInSeconds: 60 },
      },
    }).client;
    // The methods in the realm's order, whatever order the patch gives.
    expect(first.signInPolicy).toEqual(
      signIn({
        methods: ['password', 'passkey'],
        stepUp: { freshSignInSeconds: 60 },
      })
    );
    const second = applyClientPatch(first, {
      signInPolicy: { methods: null, mfa: 'required' },
    });
    expect(second.client.signInPolicy).toEqual(
      signIn({ mfa: 'required', stepUp: { freshSignInSeconds: 60 } })
    );
    for (const signInPolicy of [null, { mfa: null, stepUp: null }]) {
      expect(
        applyClientPatch(second.client, { signInPolicy }).client.signInPolicy
      ).toBeNull();
    }
    expect(
      applyClientPatch(client(), { signInPolicy: {} }).client.signInPolicy
    ).toBeNull();
  });

  it('changes neither the state nor the body', () => {
    const state = client();
    const body = { redirectUris: ['https://b.example/cb'] };
    const before = structuredClone({ state, body });
    applyClientPatch(state, body);
    expect({ state, body }).toEqual(before);
  });
});

describe('the checks of a client’s settings (#632)', () => {
  const problems = (
    state: AdminClient,
    body: Record<string, unknown>,
    all = false
  ) => clientSettingsProblems(applyClientPatch(state, body), context, all);

  it("refuses a token lifetime longer than the realm's, by the client's environment", () => {
    expect(problems(client(), { accessTokenLifespanSeconds: 901 })).toEqual([
      {
        pointer: '/accessTokenLifespanSeconds',
        message:
          "accessTokenLifespanSeconds is longer than the realm's access token lifetime for this environment, 900 seconds: a client's own lifetime may only be shorter",
      },
    ]);
    expect(problems(client(), { accessTokenLifespanSeconds: 900 })).toEqual([]);
    expect(
      problems(client({ environment: 'development' }), {
        accessTokenLifespanSeconds: 3600,
      })
    ).toEqual([]);
    expect(
      problems(client(), { refreshTokenLifespanSeconds: 2_592_001 })
    ).toMatchObject([{ pointer: '/refreshTokenLifespanSeconds' }]);
  });

  it('refuses an ID-token algorithm the realm does not sign with, as registration does (#1241)', () => {
    expect(
      problems(client(), { idTokenSignedResponseAlg: 'ML-DSA-87' })
    ).toEqual([
      {
        pointer: '/idTokenSignedResponseAlg',
        message:
          'idTokenSignedResponseAlg must be one of the algorithms this realm signs ID tokens with: EdDSA, ES384, ML-DSA-65',
      },
    ]);
    expect(
      problems(client(), { idTokenSignedResponseAlg: 'ML-DSA-65' })
    ).toEqual([]);
    expect(problems(client(), { idTokenSignedResponseAlg: null })).toEqual([]);
    // A value stored before the realm lost its key is checked only when named.
    expect(
      problems(client({ idTokenSignedResponseAlg: 'RS256' }), { name: 'x' })
    ).toEqual([]);
  });

  it('refuses a sign-in policy looser than the realm’s, member by member (#1511)', () => {
    const own = (signInPolicy: unknown) => problems(client(), { signInPolicy });
    expect(
      own({ methods: ['passkey'], mfa: 'required', passkeyFirst: true })
    ).toEqual([]);
    expect(
      own({ mfa: 'optional', stepUp: { freshSignInSeconds: 300 } })
    ).toEqual([]);
    expect(own(null)).toEqual([]);
    expect(
      own({
        methods: ['passkey', 'wallet'],
        mfa: 'off',
        passkeyFirst: false,
        stepUp: { freshSignInSeconds: 301 },
      }).map(({ pointer }) => pointer)
    ).toEqual([
      '/signInPolicy/methods',
      '/signInPolicy/mfa',
      '/signInPolicy/passkeyFirst',
      '/signInPolicy/stepUp/freshSignInSeconds',
    ]);
    expect(own({ mfa: 'off' })).toEqual([
      {
        pointer: '/signInPolicy/mfa',
        message:
          "signInPolicy.mfa asks for less MFA than the realm does; a client's sign-in policy can only be stricter",
      },
    ]);
    // A realm tightened after it was set does not block another change.
    expect(
      problems(client({ signInPolicy: signIn({ mfa: 'off' }) }), { name: 'x' })
    ).toEqual([]);
  });

  it('keeps passkey among the methods of a client that obtains admin tokens (#1511)', () => {
    const admin = client({ scopes: ['openid', 'qauth:admin:read'] });
    const refusal = [{ pointer: '/signInPolicy/methods' }];
    expect(
      problems(admin, { signInPolicy: { methods: ['password'] } })
    ).toMatchObject(refusal);
    expect(problems(admin, { signInPolicy: { methods: ['passkey'] } })).toEqual(
      []
    );
    expect(problems(admin, { signInPolicy: { mfa: 'required' } })).toEqual([]);
    expect(
      problems(client({ signInPolicy: signIn({ methods: ['password'] }) }), {
        scopes: ['openid', 'qauth:admin:read'],
      })
    ).toMatchObject(refusal);
  });

  it('checks the redirect URIs as every registration path does', () => {
    expect(
      problems(client(), {
        redirectUris: [
          'https://ok.example/cb',
          'http://reports.example.com/cb',
          'https://x.example/#f',
        ],
      }).map(({ pointer }) => pointer)
    ).toEqual(['/redirectUris/1', '/redirectUris/2']);
  });

  it('refuses first-party trust for a client a developer owns, a secret client and no reason', () => {
    const owned = client({
      developerId: DEVELOPER,
      provisionedByOperator: false,
    });
    expect(
      problems(owned, { firstPartyProfile: 'web_redirect' }).map(
        ({ pointer }) => pointer
      )
    ).toEqual([
      '/firstPartyProfile',
      '/tokenEndpointAuthMethod',
      '/firstPartyReason',
    ]);
  });

  it('accepts first-party trust for an operator client with private_key_jwt, keys and a reason', () => {
    expect(
      problems(client(), {
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwksUri: 'https://reports.example.com/jwks.json',
        firstPartyProfile: 'web_redirect',
        firstPartyReason: 'The operator runs the reports app.',
      })
    ).toEqual([]);
  });

  it('refuses the email code after the password, which is not available, and takes it switched off', () => {
    const native = client({
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwksUri: 'https://r.example/jwks',
      redirectUris: ['https://r.example/cb'],
      firstPartyProfile: 'native_backend',
      firstPartyPolicy: {
        flows: ['login'],
        email_code_after_password: false,
        pkce_required: true,
      },
      firstPartyReason: 'The operator ships the app.',
    });
    const set = (emailCodeAfterPassword: boolean) =>
      problems(native, { firstPartyPolicy: { emailCodeAfterPassword } });
    expect(set(true)).toMatchObject([
      { pointer: '/firstPartyPolicy/emailCodeAfterPassword' },
    ]);
    expect(set(false)).toEqual([]);
  });

  it('needs keys for private_key_jwt, one key set at most, and an https jwksUri', () => {
    expect(
      problems(client(), { tokenEndpointAuthMethod: 'private_key_jwt' })
    ).toMatchObject([
      {
        pointer: '/tokenEndpointAuthMethod',
        message: 'private_key_jwt requires jwks or jwksUri',
      },
    ]);
    expect(
      problems(client(), { jwksUri: 'http://r.example/jwks' }).map(
        ({ pointer }) => pointer
      )
    ).toEqual(['/jwksUri']);
  });

  it('keeps the grant, response and client_credentials rules', () => {
    expect(
      problems(client(), { grantTypes: ['client_credentials'] }).map(
        ({ pointer }) => pointer
      )
    ).toEqual(['/responseTypes']);
    expect(
      problems(
        client({
          grantTypes: ['client_credentials'],
          responseTypes: [],
          redirectUris: [],
        }),
        {
          clientCredentialsScopes: ['reports:write'],
        }
      ).map(({ pointer }) => pointer)
    ).toEqual(['/clientCredentialsScopes']);
  });

  it('lets a device client go without a redirect URI, refresh tokens included (RFC 8628, #659)', () => {
    const DEVICE_CODE = 'urn:ietf:params:oauth:grant-type:device_code';
    const device = client({
      grantTypes: [DEVICE_CODE],
      responseTypes: [],
      redirectUris: [],
      tokenEndpointAuthMethod: 'none',
    });
    expect(
      problems(device, { grantTypes: [DEVICE_CODE, 'refresh_token'] })
    ).toEqual([]);
    expect(
      problems(device, { grantTypes: ['refresh_token'] }).map(
        ({ pointer }) => pointer
      )
    ).toEqual(['/redirectUris']);
    expect(CLIENT_GRANT_TYPES).toContain(DEVICE_CODE);
  });

  it('gives a verified domain only to a client an operator provisioned', () => {
    expect(
      problems(client({ provisionedByOperator: false }), {
        verifiedDomain: 'example.com',
      })
    ).toMatchObject([{ pointer: '/verifiedDomain' }]);
    expect(problems(client(), { verifiedDomain: 'example.com' })).toEqual([]);
  });

  describe('an agent type (ADR-014 §1, §3 and §4(e), #1673, #1691)', () => {
    const agentType = (changes: Record<string, unknown> = {}) =>
      client({
        isAgent: true,
        maxAgentMode: 'readonly',
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwksUri: 'https://agent.example.com/jwks.json',
        grantTypes: ['authorization_code', 'refresh_token'],
        dpopBoundAccessTokens: true,
        ...changes,
      });
    const withTree = { ...context, authorityTreeEnabled: true };
    /** Where the settings are refused while the tree is on, and while it is off. */
    const refusedAt = (
      state: AdminClient,
      body: Record<string, unknown>,
      all = false
    ) =>
      [withTree, context].map((checks) =>
        clientSettingsProblems(
          applyClientPatch(state, body, checks),
          checks,
          all
        ).map(({ pointer }) => pointer)
      );

    it.each<[string, Record<string, unknown>, string[]]>([
      [
        'a secret',
        { tokenEndpointAuthMethod: 'client_secret_basic' },
        ['/tokenEndpointAuthMethod'],
      ],
      [
        'client_credentials',
        { grantTypes: ['authorization_code', 'client_credentials'] },
        ['/grantTypes'],
      ],
      [
        'a secret, no key set and another grant',
        {
          tokenEndpointAuthMethod: 'client_secret_post',
          jwksUri: null,
          grantTypes: ['authorization_code', 'client_credentials'],
        },
        ['/tokenEndpointAuthMethod', '/jwks', '/grantTypes'],
      ],
      [
        'tokens bound to no key',
        { dpopBoundAccessTokens: false },
        ['/dpopBoundAccessTokens'],
      ],
    ])(
      'is refused with %s while the tree is on, on a patch and on a creation',
      (_what, body, pointers) => {
        expect(refusedAt(agentType(), body)).toEqual([pointers, []]);
        expect(refusedAt(agentType(body), {}, true)).toEqual([pointers, []]);
      }
    );

    it('is refused when a client with a secret becomes one', () => {
      const agent = client({
        isAgent: true,
        tokenEndpointAuthMethod: 'client_secret_basic',
        grantTypes: ['authorization_code', 'client_credentials'],
      });
      expect(refusedAt(agent, { maxAgentMode: 'readonly' })).toEqual([
        ['/tokenEndpointAuthMethod', '/jwks', '/grantTypes'],
        [],
      ]);
      // Without a mode it is no agent type, and keeps what it has.
      expect(
        refusedAt(agent, {
          grantTypes: [
            'authorization_code',
            'client_credentials',
            'refresh_token',
          ],
        })
      ).toEqual([[], []]);
    });

    it('has DPoP on once a patch names what makes it one, unless the patch says otherwise, while the tree is on', () => {
      const bound = (state: AdminClient, body: Record<string, unknown>) =>
        [withTree, context].map(
          (options) =>
            applyClientPatch(state, body, options).client.dpopBoundAccessTokens
        );
      const mode = { maxAgentMode: 'readonly' };
      const agent = agentType({
        maxAgentMode: null,
        dpopBoundAccessTokens: false,
      });
      expect(bound(agent, mode)).toEqual([true, false]);
      expect(bound({ ...agent, isAgent: false }, mode)).toEqual([false, false]);
      expect(bound(agent, { ...mode, dpopBoundAccessTokens: false })).toEqual([
        false,
        false,
      ]);
      // Stored before: a change that does not name it leaves it.
      const unbound = agentType({ dpopBoundAccessTokens: false });
      expect(bound(unbound, { name: 'Renamed' })).toEqual([false, false]);
      // One that names a setting the rules read mends it, and is not refused.
      for (const body of [
        { jwksUri: 'https://agent.example.com/new-jwks.json' },
        { maxAgentMode: 'exec' },
        { grantTypes: ['authorization_code'] },
      ]) {
        expect(bound(unbound, body)).toEqual([true, false]);
        expect(refusedAt(unbound, body)).toEqual([[], []]);
      }
      expect(bound(unbound, { dpopBoundAccessTokens: null })).toEqual([
        true,
        false,
      ]);
    });

    it('has the change of DPoP in its preview, which needs no more than the mode does', () => {
      const agent = agentType({
        maxAgentMode: null,
        dpopBoundAccessTokens: false,
      });
      const preview = previewClientPatch(
        OPERATION_REGISTRY,
        { realmId: REALM, clientId: CLIENT },
        { maxAgentMode: 'readonly' },
        agent,
        withTree
      );
      expect(preview.changes).toEqual([
        expect.objectContaining({
          path: 'dpopBoundAccessTokens',
          before: false,
          after: true,
          direction: 'tightening',
          classification: expect.objectContaining({ class: 'write' }),
        }),
        expect.objectContaining({ path: 'maxAgentMode' }),
      ]);
      expect(preview.classification).toMatchObject({
        class: 'security',
        effects: ['token-content'],
      });
    });

    it('is taken with the token exchange and no scopes: a registered resource may define what it delegates (#753)', () => {
      const body = {
        grantTypes: [
          'authorization_code',
          'urn:ietf:params:oauth:grant-type:token-exchange',
        ],
        scopes: [],
      };
      expect(refusedAt(agentType(), body)).toEqual([[], []]);
      expect(refusedAt(agentType(body), {}, true)).toEqual([[], []]);
    });

    it('is taken when the change mends it, ends it, or names no setting the rules read', () => {
      const breaking = agentType({ grantTypes: ['client_credentials'] });
      expect(
        refusedAt(breaking, {
          grantTypes: ['authorization_code'],
          responseTypes: ['code'],
        })
      ).toEqual([[], []]);
      expect(refusedAt(breaking, { maxAgentMode: null })).toEqual([[], []]);
      expect(refusedAt(breaking, { name: 'Renamed' })).toEqual([[], []]);
    });
  });

  it('checks a client lifetime against the tier of the environment a patch moves it to', () => {
    const local = client({
      environment: 'development',
      accessTokenLifespanSeconds: 3000,
    });
    expect(problems(local, { environment: 'production' })).toMatchObject([
      { pointer: '/accessTokenLifespanSeconds' },
    ]);
    expect(
      problems(local, {
        environment: 'production',
        accessTokenLifespanSeconds: 600,
      })
    ).toEqual([]);
  });

  it('checks only what the patch names: a stored value does not block an unrelated change', () => {
    const stored = client({ accessTokenLifespanSeconds: 3600 });
    expect(problems(stored, { name: 'Renamed' })).toEqual([]);
    expect(problems(stored, {}, true)).toMatchObject([
      { pointer: '/accessTokenLifespanSeconds' },
    ]);
  });
});

describe('a CIMD client (#632, ADR-012 Decision 3)', () => {
  const DOCUMENT = 'https://app.example.com/oauth/client.json';
  const cimd = () =>
    client({ clientId: DOCUMENT, metadata: { registrationType: 'cimd' } });

  it('names its document, and is refused a change with 409 naming it', () => {
    expect(cimd().metadataDocument).toBe(DOCUMENT);
    expect(client().metadataDocument).toBeNull();
    let refusal: unknown;
    try {
      refuseDocumentClient(cimd());
    } catch (error) {
      refusal = error;
    }
    expect(refusal).toBeInstanceOf(ClientManagedByDocumentError);
    expect(refusal).toMatchObject({ statusCode: 409, document: DOCUMENT });
    expect((refusal as Error).message).toContain(DOCUMENT);
    expect(() => refuseDocumentClient(client())).not.toThrow();
  });

  it('is refused by the update’s and the deletion’s state, not by the enable’s', async () => {
    const row = clientRow({
      clientId: DOCUMENT,
      metadata: { registrationType: 'cimd' },
    });
    const request = {
      adminPipeline: { authority: { targetRealm: { id: REALM } } },
      server: {
        repositories: { oauthClients: { findById: vi.fn(async () => row) } },
      },
    } as unknown as FastifyRequest;
    const input = { ...patch({ name: 'x' }) };
    for (const id of [
      CLIENT_OPERATION_IDS.update,
      CLIENT_OPERATION_IDS.delete,
    ]) {
      await expect(
        operation(id).loadState?.(request, input)
      ).rejects.toBeInstanceOf(ClientManagedByDocumentError);
    }
    for (const id of [
      CLIENT_OPERATION_IDS.enable,
      CLIENT_OPERATION_IDS.disable,
    ]) {
      await expect(
        operation(id).loadState?.(request, { ...input, body: {} })
      ).resolves.toMatchObject({ metadataDocument: DOCUMENT });
    }
  });
});

describe('the state of a client operation (#632)', () => {
  it('is 404 for a client the realm does not have, one of another realm included', async () => {
    const findById = vi.fn(async () => undefined);
    const request = {
      adminPipeline: {
        authority: { targetRealm: { id: REALM } },
        transaction: 'tx',
      },
      server: { repositories: { oauthClients: { findById } } },
    } as unknown as FastifyRequest;
    await expect(
      operation(CLIENT_OPERATION_IDS.delete).loadState?.(request, {
        ...patch({}),
        body: {},
      })
    ).rejects.toBeInstanceOf(NotFoundError);
    // Keyed by the realm of the path, in the handler's transaction.
    expect(findById).toHaveBeenCalledWith(REALM, CLIENT, 'tx');
    await expect(
      operation(CLIENT_OPERATION_IDS.delete).loadState?.(request, {
        ...patch({}),
        params: { realmId: REALM, clientId: 'reports' },
      })
    ).rejects.toBeInstanceOf(NotFoundError);
  });

  // #522: a service account's client goes only with the service account.
  it("refuses to delete a service account's client with 409, before anything is filed", async () => {
    const findByClient = vi.fn(async (_realmId: string, clientRowId: string) =>
      clientRowId === CLIENT ? { id: 'sa-1', clientId: CLIENT } : undefined
    );
    const request = (row: OAuthClientRecord) =>
      ({
        adminPipeline: {
          authority: { targetRealm: { id: REALM } },
          transaction: 'tx',
        },
        server: {
          repositories: {
            oauthClients: { findById: vi.fn(async () => row) },
            serviceAccounts: { findByClient },
          },
        },
      }) as unknown as FastifyRequest;
    const refused = operation(CLIENT_OPERATION_IDS.delete).loadState?.(
      request(clientRow()),
      patch({})
    );
    await expect(refused).rejects.toBeInstanceOf(ClientOfServiceAccountError);
    await expect(refused).rejects.toMatchObject({ statusCode: 409 });
    expect(findByClient).toHaveBeenCalledWith(REALM, CLIENT, 'tx');

    const other = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e72';
    await expect(
      operation(CLIENT_OPERATION_IDS.delete).loadState?.(
        request(clientRow({ id: other })),
        {
          ...patch({}),
          params: { realmId: REALM, clientId: other },
        }
      )
    ).resolves.toMatchObject({ id: other });
  });
});

describe('the client representation (#632)', () => {
  it('never holds the secret hash, nor a private member of a key', () => {
    const shown = adminClientOf(
      clientRow({
        jwks: {
          keys: [
            {
              kty: 'OKP',
              crv: 'Ed25519',
              x: 'cHVibGlj',
              d: 'cHJpdmF0ZQ',
              kid: 'k1',
            },
          ],
        },
      })
    );
    const text = JSON.stringify(shown);
    expect(text).not.toContain(SECRET_HASH);
    expect(text).not.toContain('argon2');
    expect(Object.keys(shown)).not.toContain('clientSecretHash');
    expect(Object.keys(adminClientSchema.shape)).not.toContain(
      'clientSecretHash'
    );
    expect(shown.jwks).toEqual({
      keys: [{ kty: 'OKP', crv: 'Ed25519', x: 'cHVibGlj', kid: 'k1' }],
    });
    expect(adminClientSchema.parse(shown)).toEqual(shown);
  });

  it('versions every member but the last use', () => {
    const base = client();
    expect(
      adminClientVersion(client({ lastUsedAt: Date.UTC(2026, 10, 3) }))
    ).toBe(adminClientVersion(base));
    expect(adminClientVersion(client({ name: 'Other' }))).not.toBe(
      adminClientVersion(base)
    );
    expect(adminClientVersion(base)).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it('tells a client that registered itself', () => {
    expect(
      client({ dynamicRegisteredAt: Date.UTC(2026, 10, 1) })
        .dynamicallyRegistered
    ).toBe(true);
    expect(
      client({ metadata: { registrationType: 'dynamic' } })
        .dynamicallyRegistered
    ).toBe(true);
    expect(client().dynamicallyRegistered).toBe(false);
  });
});

describe('the client operations in the registry (#632)', () => {
  it('reads with clients.read, and writes by the class of what changes', () => {
    const shape = Object.values(CLIENT_OPERATION_IDS).map((id) => {
      const entry = operation(id);
      return [entry.id, entry.class, entry.effects, entry.permissions];
    });
    expect(shape).toEqual([
      ['clients.list', 'read', [], ['clients.read']],
      ['clients.get', 'read', [], ['clients.read']],
      ['clients.create', 'security', ['token-content'], ['clients.security']],
      [
        'clients.update',
        'security',
        [
          'token-content',
          'posture-loosening',
          'credential-path',
          'administration',
        ],
        [
          'clients.write',
          'clients.security',
          'clients.read',
          'admins.security',
        ],
      ],
      ['clients.preview', 'read', [], ['clients.read']],
      ['clients.delete', 'security', ['token-content'], ['clients.security']],
      ['clients.enable', 'security', ['token-content'], ['clients.security']],
      [
        'clients.disable',
        'security',
        ['administration'],
        ['clients.write', 'clients.security'],
      ],
      ['clients.secrets.list', 'read', [], ['clients.read']],
      [
        'clients.secrets.create',
        'security',
        ['token-content'],
        ['clients.security'],
      ],
      [
        'clients.secrets.delete',
        'security',
        ['administration'],
        ['clients.write', 'clients.security'],
      ],
      ['clients.refreshFamilies.list', 'read', [], ['clients.read']],
      ['clients.refreshFamilies.delete', 'write', [], ['clients.write']],
      ['clients.sessions.list', 'read', [], ['clients.read']],
      ['clients.sessions.delete', 'write', [], ['clients.write']],
      // Every user of the client must sign in to it again (ADR-020 §3, #625).
      [
        'clients.sessions.revokeAll',
        'security',
        ['bulk-revocation'],
        ['clients.security'],
      ],
    ]);
    for (const [permission, cls] of [
      ['clients.read', 'read'],
      ['clients.write', 'write'],
      ['clients.security', 'security'],
    ]) {
      expect(
        OPERATION_REGISTRY.permissions.get(defined(permission))?.class
      ).toBe(cls);
    }
  });

  it("reserves the security operations, and only the update, the suspension and a secret's retirement classify", () => {
    for (const id of ['clients.create', 'clients.update', 'clients.delete']) {
      expect(
        RESERVED_OPERATIONS.find((entry) => entry.id === id),
        id
      ).toBeDefined();
    }
    expect(
      RESERVED_OPERATIONS.find((entry) => entry.id === 'clients.update')
        ?.requestDependent
    ).toBeDefined();
    const classifying = Object.values(CLIENT_OPERATION_IDS).filter(
      (id) => operation(id).classify !== undefined
    );
    expect(classifying).toEqual([
      'clients.update',
      'clients.disable',
      'clients.secrets.delete',
    ]);
  });

  it('names the admin as the cause of a new client’s event', () => {
    const created = getEventType('urn:qauth:event:client.created:v1-rc.0');
    expect(
      created?.data.safeParse({
        registration: 'admin_api',
        isPublic: false,
        isAgent: false,
        grantTypes: ['client_credentials'],
        scopes: ['reports:read'],
        authMethod: 'client_secret_basic',
      }).success
    ).toBe(true);
  });
});

describe('what an approver is shown of a client operation (#632)', () => {
  it('shows a list as each entry it removes and adds, and any other field beside the value it replaces', () => {
    const shown = render(
      CLIENT_OPERATION_IDS.update,
      {
        name: 'Monthly reports',
        redirectUris: [
          'https://reports.example.com/callback',
          'https://new.example/cb',
        ],
        scopes: ['openid'],
      },
      client()
    );
    expect(shown.title).toBe('Change the settings of a client');
    expect(shown.fields).toEqual([
      { label: 'client', value: 'reports (Reports)' },
      {
        label: 'owner',
        value: 'no developer: an operator or an admin manages it',
      },
      { label: 'name', before: 'Reports', value: 'Monthly reports' },
      { label: 'redirectUris added', value: 'https://new.example/cb' },
      { label: 'scopes removed', value: 'reports:read' },
    ]);
  });

  it('shows every entry of a padded list whole, so none hides behind another', () => {
    const padded = `https://reports.example.com/callback/${'a'.repeat(480)}`;
    const shown = render(
      CLIENT_OPERATION_IDS.update,
      {
        redirectUris: [
          'https://reports.example.com/callback',
          padded,
          'https://evil.example/cb',
        ],
      },
      client()
    );
    expect(shown.fields?.slice(CLIENT_HEADER_LINES)).toEqual([
      { label: 'redirectUris added', value: padded },
      { label: 'redirectUris added', value: 'https://evil.example/cb' },
    ]);
  });

  it('refuses a security change an approver could not be shown whole, and holds a write to nothing', () => {
    const long = `https://reports.example.com/${'a'.repeat(1000)}`;
    const body = { redirectUris: [long] };
    const state = client();
    const applied = applyClientPatch(state, body);
    expect(
      clientChangeLines(state, applied.client, CLIENT_HEADER_LINES).problems
    ).toMatchObject([{ pointer: '/redirectUris' }]);
    expect(() => assertShownInFull(patch(body), state, applied)).toThrow(
      expect.objectContaining({ statusCode: 422 })
    );
    // More lines than one approval holds.
    const many = {
      scopes: Array.from({ length: 50 }, (_, index) => `scope:${index}`),
    };
    const own = client({
      grantTypes: ['client_credentials'],
      responseTypes: [],
      redirectUris: [],
    });
    expect(() =>
      assertShownInFull(patch(many), own, applyClientPatch(own, many))
    ).toThrow(expect.objectContaining({ statusCode: 422 }));
    // A write needs no approval: a long description is shown to nobody.
    const description = { description: 'é'.repeat(2000) };
    expect(() =>
      assertShownInFull(
        patch(description),
        state,
        applyClientPatch(state, description)
      )
    ).not.toThrow();
  });

  it('shows the client whose access a revocation of all ends, and that every user signs in again (#625)', () => {
    const shown = render(
      CLIENT_OPERATION_IDS.sessionsRevokeAll,
      null,
      client()
    );
    expect(shown.title).toBe(
      'Revoke every session and refresh family of a client'
    );
    expect(shown.fields?.slice(0, CLIENT_HEADER_LINES)).toEqual([
      { label: 'client', value: 'reports (Reports)' },
      {
        label: 'owner',
        value: 'no developer: an operator or an admin manages it',
      },
    ]);
    expect(shown.fields?.at(-1)?.value).toMatch(
      /every user of the client must sign in to it again/
    );
  });

  it('refuses to show an update, a deletion, an enable or a revocation of all without the client it was filed against', () => {
    for (const id of [
      CLIENT_OPERATION_IDS.update,
      CLIENT_OPERATION_IDS.delete,
      CLIENT_OPERATION_IDS.enable,
      CLIENT_OPERATION_IDS.sessionsRevokeAll,
    ]) {
      expect(() => render(id, {}), id).toThrow();
    }
  });

  it('shows a new client’s settings, never a secret, and what deleting one does', () => {
    const created = render(CLIENT_OPERATION_IDS.create, {
      name: 'Batch',
      tokenEndpointAuthMethod: 'client_secret_basic',
      grantTypes: ['client_credentials'],
    });
    expect(created.title).toBe('Register a client');
    expect((created.fields ?? []).map((field) => field.label)).toEqual([
      'effect',
      'name',
      'grantTypes',
      'tokenEndpointAuthMethod',
    ]);
    const deleted = render(CLIENT_OPERATION_IDS.delete, {}, client());
    expect((deleted.fields ?? []).at(-1)?.value).toContain('refresh tokens');
    expect(JSON.stringify(deleted)).not.toContain(SECRET_HASH);
  });

  it('shows a string as it is and any other value as JSON', () => {
    expect(shownValue('x'.repeat(600))).toHaveLength(600);
    expect(shownValue(['a'])).toBe('["a"]');
    expect(shownValue(null)).toBe('null');
  });

  it('refuses a registration an approver could not be shown whole, or one with a private key', () => {
    const body = clientCreateBodySchema();
    const base = {
      name: 'Batch',
      tokenEndpointAuthMethod: 'private_key_jwt',
      grantTypes: ['client_credentials'],
    };
    expect(body.safeParse(base).success).toBe(true);
    expect(
      body.safeParse({
        ...base,
        scopes: Array.from({ length: 50 }, (_, index) => `s:${index}`),
      }).success
    ).toBe(false);
    expect(
      body.safeParse({
        ...base,
        redirectUris: [`https://r.example/${'a'.repeat(1100)}`],
      }).success
    ).toBe(false);
    const privateKey = {
      kty: 'OKP',
      crv: 'Ed25519',
      x: 'cHVibGlj',
      d: 'cHJpdmF0ZQ',
    };
    expect(
      body.safeParse({ ...base, jwks: { keys: [privateKey] } }).success
    ).toBe(false);
    expect(
      clientPatchBodySchema().safeParse({ jwks: { keys: [privateKey] } })
        .success
    ).toBe(false);
  });
});

// A client held `false` before it became a first-party one: the stored value
// does not move, and the switch must still reach whoever reviews the change.
describe('a client that becomes native_backend without DPoP (#716)', () => {
  const state = client({
    tokenEndpointAuthMethod: 'private_key_jwt',
    jwksUri: 'https://r.example/jwks',
  });
  const trust = {
    firstPartyProfile: 'native_backend',
    firstPartyReason: 'Ours.',
  };
  const declined = { ...trust, dpopBoundAccessTokens: false };
  const shown = (body: Record<string, unknown>, before = state) =>
    render(CLIENT_OPERATION_IDS.update, body, before).fields?.filter(
      ({ label }) => label === 'dpopBoundAccessTokens'
    );

  it('shows the approver the switch, and classifies it as a looser posture', () => {
    expect(state.dpopBoundAccessTokens).toBe(false);
    expect(shown(declined)).toEqual([
      {
        label: 'dpopBoundAccessTokens',
        before: 'false',
        value:
          'false: off, though a native_backend client has it on by default',
      },
    ]);
    expect(classifyClientPatch(patch(declined), state)).toMatchObject({
      class: 'security',
      effects: expect.arrayContaining(['posture-loosening']),
    });
  });

  it('shows the default taken as the plain change it is', () => {
    expect(shown(trust)).toEqual([
      { label: 'dpopBoundAccessTokens', before: 'false', value: 'true' },
    ]);
    expect(classifyClientPatch(patch(trust), state).effects).not.toContain(
      'posture-loosening'
    );
  });

  it('is loosening in the preview, and says nothing once the client has the profile', () => {
    const preview = previewClientPatch(
      OPERATION_REGISTRY,
      { realmId: REALM, clientId: CLIENT },
      declined,
      state
    );
    expect(
      preview.changes.find(({ path }) => path === 'dpopBoundAccessTokens')
    ).toMatchObject({
      before: false,
      after: false,
      direction: 'loosening',
      classification: { class: 'security', effects: ['posture-loosening'] },
    });
    const native = applyClientPatch(state, declined).client;
    expect(
      shown({ name: 'Renamed', dpopBoundAccessTokens: false }, native)
    ).toEqual([]);
  });
});

describe('the preview of a client update (#632)', () => {
  it('lists each change with its direction, class and whether it is bound to the environment', () => {
    const state = client();
    const preview = previewClientPatch(
      OPERATION_REGISTRY,
      { realmId: REALM, clientId: CLIENT },
      {
        name: 'Renamed',
        environment: 'development',
        redirectUris: ['http://127.0.0.1:8080/cb'],
      },
      state
    );
    expect(preview.classification).toMatchObject({
      class: 'security',
      failedClosed: null,
      stateVersion: adminClientVersion(state),
    });
    expect(
      preview.changes.map(
        ({ path, direction, classification, environmentBound }) => [
          path,
          direction,
          classification.class,
          environmentBound,
        ]
      )
    ).toEqual([
      ['name', 'neutral', 'write', false],
      ['redirectUris', 'loosening', 'security', true],
      ['environment', 'loosening', 'security', true],
    ]);
  });
});

describe('what an operator gives an agent type, and who may report on agents (#1741)', () => {
  const RIGHTS = {
    github: {
      actions: ['contents:read', 'pulls:write'],
      locations: ['https://git.example.com/acme/widgets'],
    },
    linear: { actions: ['issues:read'] },
  };
  const NOTES = 'https://notes.example.com/api';
  const agentType = (changes: Record<string, unknown> = {}) =>
    client({
      clientId: 'lead',
      name: 'Lead',
      isAgent: true,
      maxAgentMode: 'exec',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwksUri: 'https://lead.example.com/jwks.json',
      spawnAllowlist: ['reviewer'],
      registeredRights: RIGHTS,
      ...changes,
    });
  const agentTypes = new Set(['lead', 'reviewer', 'tester']);
  /** Where the patch `body` of `state` is refused, each with the start of why. */
  const refused = (
    state: AdminClient,
    body: Record<string, unknown>,
    checks: ClientCheckContext = { ...context, agentTypes }
  ) =>
    clientSettingsProblems(applyClientPatch(state, body), checks).map(
      ({ pointer, message }) => [pointer, message.split(':')[0]]
    );
  const NO_TYPE = 'names no agent type';

  it.each<[string, AdminClient, Record<string, unknown>, string]>([
    [
      'added',
      agentType(),
      { spawnAllowlist: ['reviewer', 'tester'] },
      'loosening',
    ],
    ['taken off', agentType(), { spawnAllowlist: [] }, 'tightening'],
    [
      'a right added',
      agentType(),
      { registeredRights: { jira: { actions: ['x'] } } },
      'loosening',
    ],
    [
      'a right taken away',
      agentType(),
      { registeredRights: { linear: null } },
      'tightening',
    ],
    [
      'the places unbound',
      agentType(),
      { registeredRights: { github: { locations: null } } },
      'loosening',
    ],
    [
      'the places bound',
      agentType(),
      { registeredRights: { linear: { locations: [] } } },
      'tightening',
    ],
    [
      'a resource to report about',
      client(),
      { eventAudiences: [NOTES] },
      'loosening',
    ],
    [
      'none to report about',
      client({ eventAudiences: [NOTES] }),
      { eventAudiences: null },
      'tightening',
    ],
  ])(
    'makes every change a security change, whatever its direction: %s',
    (_what, state, body, direction) => {
      const preview = previewClientPatch(
        OPERATION_REGISTRY,
        { realmId: REALM, clientId: CLIENT },
        body,
        state
      );
      expect(preview.classification).toMatchObject({
        class: 'security',
        effects: ['token-content'],
        permissions: ['clients.security', 'clients.read'],
      });
      expect(preview.changes).toMatchObject([
        { path: Object.keys(body)[0], direction, secret: false },
      ]);
    }
  );

  it('merges the rights adapter by adapter (RFC 7396), and null takes all of them', () => {
    const rights = (body: unknown) =>
      applyClientPatch(agentType(), { registeredRights: body }).client
        .registeredRights;
    expect(
      rights({
        github: { actions: ['contents:read'], locations: null },
        linear: null,
        jira: { actions: [], locations: [] },
      })
    ).toEqual({
      github: { actions: ['contents:read'] },
      jira: { actions: [], locations: [] },
    });
    expect(rights({})).toEqual(RIGHTS);
    expect(rights(null)).toEqual({});
    const body = clientPatchBodySchema();
    expect(
      body.safeParse({
        registeredRights: { github: { locations: null }, linear: null },
      }).success
    ).toBe(true);
    for (const registeredRights of [
      { GitHub: null },
      { github: { actions: null } },
      { github: { scopes: [] } },
      { github: { actions: ['with space'] } },
      { github: { actions: ['a', 'a'] } },
    ])
      expect(
        body.safeParse({ registeredRights }).success,
        JSON.stringify(registeredRights)
      ).toBe(false);
  });

  it('holds what a patch of the rights makes to the rules of the whole', () => {
    expect(
      refused(agentType(), { registeredRights: { jira: { locations: [] } } })
    ).toMatchObject([['/registeredRights/jira/actions', expect.any(String)]]);
    const fifteen = Object.fromEntries(
      Array.from({ length: 15 }, (_, i) => [`a-${i}`, { actions: [] }])
    );
    expect(refused(agentType(), { registeredRights: fifteen })).toMatchObject([
      ['/registeredRights', 'names more than 16 credential adapters'],
    ]);
    expect(
      refused(agentType(), { registeredRights: { ...fifteen, github: null } })
    ).toEqual([]);
  });

  it('takes the types and the rights on an agent type alone', () => {
    const plain = client();
    expect(refused(plain, { spawnAllowlist: ['reviewer'] })).toEqual([
      [
        '/spawnAllowlist',
        'lists agent types to start on a client that is no agent type',
      ],
    ]);
    expect(refused(plain, { registeredRights: RIGHTS })).toEqual([
      [
        '/registeredRights',
        'registers rights for a client that is no agent type',
      ],
    ]);
    // One that says it is an agent, and has no mode, is none.
    expect(
      refused(client({ isAgent: true }), { spawnAllowlist: ['reviewer'] })
    ).toHaveLength(1);
    expect(
      refused(plain, { spawnAllowlist: [], registeredRights: {} })
    ).toEqual([]);
    // All of it at once, in the change that makes it one.
    expect(
      refused(plain, {
        isAgent: true,
        maxAgentMode: 'readonly',
        spawnAllowlist: ['reviewer'],
        registeredRights: RIGHTS,
      })
    ).toEqual([]);
  });

  it('takes an entry only when it is an agent type of the realm, and only asks when the list is named', () => {
    const state = agentType({ spawnAllowlist: ['gone', 'reviewer'] });
    expect(
      refused(state, { spawnAllowlist: ['gone', 'reviewer', 'elsewhere'] })
    ).toEqual([
      ['/spawnAllowlist/0', NO_TYPE],
      ['/spawnAllowlist/2', NO_TYPE],
    ]);
    // An entry that stopped being one holds off no other change, a lower mode above all.
    expect(refused(state, { maxAgentMode: 'readonly' })).toEqual([]);
    expect(
      refused(state, { spawnAllowlist: ['reviewer', 'reviewer'] })
    ).toEqual([]);
  });

  it('takes the types and the rights away with what makes the client an agent type, unless the patch names them', () => {
    for (const body of [{ isAgent: false }, { maxAgentMode: null }]) {
      const { client: after } = applyClientPatch(agentType(), body);
      expect(after).toMatchObject({ spawnAllowlist: [], registeredRights: {} });
      expect(refused(agentType(), body)).toEqual([]);
      expect(
        render(CLIENT_OPERATION_IDS.update, body, agentType()).fields?.map(
          ({ label }) => label
        )
      ).toEqual(
        expect.arrayContaining([
          'spawnAllowlist removed',
          'registeredRights linear action removed',
        ])
      );
    }
    expect(
      refused(agentType(), { isAgent: false, spawnAllowlist: ['reviewer'] })
    ).toMatchObject([['/spawnAllowlist', expect.any(String)]]);
    // A lower mode leaves an agent type, and what it has.
    expect(
      applyClientPatch(agentType(), { maxAgentMode: 'readonly' }).client
    ).toMatchObject({ spawnAllowlist: ['reviewer'], registeredRights: RIGHTS });
  });

  it('fits what a client loses in one approval, however much it held', () => {
    const entries = (count: number, of: (i: number) => string) =>
      Array.from({ length: count }, (_, i) => of(i));
    const held = agentType({
      spawnAllowlist: entries(50, (i) => `type-${i}`),
      registeredRights: Object.fromEntries(
        entries(16, (i) => `adapter-${i}`).map((adapter) => [
          adapter,
          {
            actions: entries(64, (i) => `action:${i}`),
            locations: entries(64, (i) => `https://${adapter}.example/${i}`),
          },
        ])
      ),
    });
    for (const body of [{ isAgent: false }, { maxAgentMode: null }]) {
      const applied = applyClientPatch(held, body);
      expect(() => assertShownInFull(patch(body), held, applied)).not.toThrow();
      expect(
        render(CLIENT_OPERATION_IDS.update, body, held).fields?.slice(-2)
      ).toEqual([
        {
          label: 'spawnAllowlist',
          before: '50 entries',
          value: 'none: every one of them is removed',
        },
        {
          label: 'registeredRights',
          before: expect.stringMatching(
            /^1024 actions and 1024 locations of adapter-0, adapter-1, .*adapter-9$/
          ),
          value: 'none: every one of them is removed',
        },
      ]);
    }
    const reporter = client({
      eventAudiences: entries(60, (i) => `https://notes.example/${i}`),
    });
    const open = { tokenEndpointAuthMethod: 'none' };
    expect(
      render(CLIENT_OPERATION_IDS.update, open, reporter).fields
    ).toContainEqual({
      label: 'eventAudiences',
      before: '60 entries',
      value: 'none: every one of them is removed',
    });
    // What stays in part, or is gained, is shown entry by entry, or not filed.
    for (const body of [
      { registeredRights: { 'adapter-0': null } },
      { spawnAllowlist: ['type-0'] },
    ])
      expect(() =>
        assertShownInFull(patch(body), held, applyClientPatch(held, body))
      ).toThrow(expect.objectContaining({ statusCode: 422 }));
  });

  it('shows a list an earlier release left stored as gained, when a change gives it effect again', () => {
    const left = agentType({ maxAgentMode: null });
    const body = { maxAgentMode: 'exec' };
    const preview = previewClientPatch(
      OPERATION_REGISTRY,
      { realmId: REALM, clientId: CLIENT },
      body,
      left
    );
    expect(preview.changes).toMatchObject([
      { path: 'maxAgentMode', before: null, after: 'exec' },
      {
        path: 'spawnAllowlist',
        before: [],
        after: ['reviewer'],
        direction: 'loosening',
      },
      {
        path: 'registeredRights',
        before: {},
        after: RIGHTS,
        direction: 'loosening',
      },
    ]);
    const labels = (state: AdminClient, patched: unknown) =>
      render(CLIENT_OPERATION_IDS.update, patched, state).fields?.map(
        ({ label }) => label
      );
    expect(labels(left, body)).toEqual(
      expect.arrayContaining([
        'spawnAllowlist added',
        'registeredRights github action added',
      ])
    );
    // Naming the very list that is stored hides it no more than leaving it out.
    expect(labels(left, { ...body, spawnAllowlist: ['reviewer'] })).toContain(
      'spawnAllowlist added'
    );
    // Taken away in the same change, it is shown to go.
    expect(labels(left, { ...body, spawnAllowlist: [] })).toContain(
      'spawnAllowlist removed'
    );
    const open = client({
      tokenEndpointAuthMethod: 'none',
      eventAudiences: [NOTES],
    });
    expect(
      labels(open, { tokenEndpointAuthMethod: 'client_secret_basic' })
    ).toContain('eventAudiences added');
  });

  it('lets only a confidential client report on agents, and takes the list away from one made public', () => {
    const reporter = client({ eventAudiences: [NOTES] });
    expect(
      refused(client({ tokenEndpointAuthMethod: 'none' }), {
        eventAudiences: [NOTES],
      })
    ).toEqual([
      ['/eventAudiences', 'lets a public client report what an agent did'],
    ]);
    expect(
      applyClientPatch(reporter, { tokenEndpointAuthMethod: 'none' }).client
        .eventAudiences
    ).toEqual([]);
    expect(
      refused(reporter, {
        tokenEndpointAuthMethod: 'none',
        eventAudiences: [NOTES],
      })
    ).toMatchObject([['/eventAudiences', expect.any(String)]]);
    const body = clientPatchBodySchema();
    expect(body.safeParse({ eventAudiences: [NOTES] }).success).toBe(true);
    for (const entry of ['notes', 'urn:qauth:aud:admin:v1-rc.0', `${NOTES}#a`])
      expect(body.safeParse({ eventAudiences: [entry] }).success, entry).toBe(
        false
      );
  });

  it('refuses a URL with a user name or password, which no realm file could hold', () => {
    const url = 'https://reader:s3cret@git.example.com/acme';
    for (const [state, body, pointer] of [
      [
        agentType(),
        { registeredRights: { github: { locations: [url] } } },
        '/registeredRights/github/locations/0',
      ],
      [client(), { eventAudiences: [NOTES, url] }, '/eventAudiences/1'],
    ] as const) {
      const problems = clientSettingsProblems(applyClientPatch(state, body), {
        ...context,
        agentTypes,
      });
      expect(problems.map((problem) => problem.pointer)).toEqual([pointer]);
      expect(JSON.stringify(problems)).not.toContain('s3cret');
    }
    // A creation reads no state to be checked against, so its body is refused
    // before an approval that would show the password is filed.
    const { error } = clientCreateBodySchema().safeParse({
      name: 'Lead',
      tokenEndpointAuthMethod: 'private_key_jwt',
      grantTypes: ['authorization_code'],
      registeredRights: { tracker: { actions: ['a'], locations: [url] } },
      eventAudiences: [NOTES, url],
    });
    expect(error?.issues.map((issue) => issue.path)).toEqual([
      ['registeredRights', 'tracker', 'locations', 0],
      ['eventAudiences', 1],
    ]);
    expect(JSON.stringify(error)).not.toContain('s3cret');
  });

  it('shows an approver each type with its name, and each action and place, added and removed', () => {
    const names = {
      reviewer: 'Code reviewer',
      tester: 'Test runner',
      long: 'ş'.repeat(200),
    };
    const shown = render(
      CLIENT_OPERATION_IDS.update,
      {
        spawnAllowlist: ['tester', 'long'],
        registeredRights: {
          github: {
            actions: ['contents:read', 'contents:write'],
            locations: null,
          },
          jira: { actions: ['issues:read'], locations: ['https://j.example'] },
          linear: null,
        },
      },
      {
        ...agentType({ spawnAllowlist: ['reviewer', 'gone'] }),
        agentTypeNames: names,
      }
    );
    expect(shown.fields?.slice(CLIENT_HEADER_LINES)).toEqual([
      { label: 'spawnAllowlist removed', value: 'reviewer (Code reviewer)' },
      {
        label: 'spawnAllowlist removed',
        value: 'gone (no agent type of the realm now)',
      },
      { label: 'spawnAllowlist added', value: 'tester (Test runner)' },
      {
        label: 'spawnAllowlist added',
        value: 'long (its name is too long to show here)',
      },
      {
        label: 'registeredRights github',
        before: 'only the places listed',
        value: 'every place',
      },
      { label: 'registeredRights github action removed', value: 'pulls:write' },
      {
        label: 'registeredRights github action added',
        value: 'contents:write',
      },
      {
        label: 'registeredRights github location removed',
        value: 'https://git.example.com/acme/widgets',
      },
      {
        label: 'registeredRights jira',
        before: 'no right of this adapter',
        value: 'only the places listed',
      },
      { label: 'registeredRights jira action added', value: 'issues:read' },
      {
        label: 'registeredRights jira location added',
        value: 'https://j.example',
      },
      {
        label: 'registeredRights linear',
        before: 'every place',
        value: 'no right of this adapter',
      },
      { label: 'registeredRights linear action removed', value: 'issues:read' },
    ]);
  });

  it('shows an approver a registration the same way, and files none it cannot show whole', () => {
    const create = {
      name: 'Lead',
      tokenEndpointAuthMethod: 'private_key_jwt',
      grantTypes: ['authorization_code'],
      isAgent: true,
      maxAgentMode: 'exec',
      spawnAllowlist: ['reviewer'],
      registeredRights: { tracker: { actions: ['a', 'b'], locations: [] } },
    };
    expect(
      clientCreateLines(create, CREATE_HEADER_LINES).fields.slice(-5)
    ).toEqual([
      { label: 'maxAgentMode', value: 'exec' },
      { label: 'spawnAllowlist', value: 'reviewer' },
      { label: 'registeredRights tracker', value: 'no place' },
      { label: 'registeredRights tracker action added', value: 'a' },
      { label: 'registeredRights tracker action added', value: 'b' },
    ]);
    // As the approval is filed: it takes no `before` of an operation that reads no state.
    expect(
      renderOperation(
        {
          operationId: CLIENT_OPERATION_IDS.create,
          request: {
            method: 'POST',
            params: { realmId: REALM },
            query: {},
            body: create,
          },
          reason: null,
        },
        OPERATION_REGISTRY
      ).fields
    ).toContainEqual({ label: 'registeredRights tracker', value: 'no place' });
    const body = clientCreateBodySchema();
    expect(body.safeParse(create).success).toBe(true);
    expect(
      body.safeParse({
        ...create,
        registeredRights: {
          tracker: {
            actions: Array.from({ length: LINES_MAX }, (_, i) => `a:${i}`),
          },
        },
      }).success
    ).toBe(false);
  });

  it('binds an approval to the client, whatever its agent types are called', () => {
    const update = operation(CLIENT_OPERATION_IDS.update);
    const state = agentType();
    expect(
      update.stateVersion?.({ ...state, agentTypeNames: { reviewer: 'R' } })
    ).toBe(adminClientVersion(state));
    for (const changed of [
      { spawnAllowlist: [] },
      { registeredRights: {} },
      { eventAudiences: [NOTES] },
    ])
      expect(adminClientVersion(agentType(changed))).not.toBe(
        adminClientVersion(state)
      );
  });

  it('shows stored rights it cannot read as none', () => {
    expect(
      agentType({ registeredRights: { github: ['contents:read'] } })
        .registeredRights
    ).toEqual({});
  });
});

describe('the client routes in the admin OpenAPI document (#632)', () => {
  it("pass the API conventions against the server's own registry, and publish no secret hash", async () => {
    const [
      { default: Fastify },
      { default: swagger },
      zod,
      { adminOpenapiOptions },
      pipeline,
    ] = await Promise.all([
      import('fastify'),
      import('@fastify/swagger'),
      import('fastify-type-provider-zod'),
      import('../openapi-options'),
      import('../pipeline'),
    ]);
    const { checkApiConventions } =
      await import('../../api-conventions/openapi-conventions');
    const { clientRoutes } = await import('./routes');

    const app = Fastify({ logger: false });
    try {
      app.setValidatorCompiler(zod.validatorCompiler);
      app.setSerializerCompiler(zod.serializerCompiler);
      await app.register(swagger, adminOpenapiOptions);
      const uncounted: AdminRateLimitCheck = async () => ({
        isAllowed: true,
        key: 'uncounted',
      });
      await app.register(pipeline.adminPipeline, {
        registry: OPERATION_REGISTRY,
        refusalsByAddress: uncounted,
        tokenRefusalsByAddress: uncounted,
        callsBySubject: uncounted,
        routes: async (scope) => {
          await scope.register(clientRoutes);
        },
      });
      await app.ready();

      const document = app.swagger() as unknown as {
        paths: Record<string, Record<string, Record<string, unknown>>>;
        components?: unknown;
      };
      expect(Object.keys(document.paths)).toEqual([
        '/admin/v1-rc.0/realms/{realmId}/clients',
        '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}',
        '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/preview',
        '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/enable',
        '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/disable',
        '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/secrets',
        '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/secrets/{secretId}',
        '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/refresh-families',
        '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/refresh-families/{familyId}',
        '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/sessions',
        '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/sessions/{sessionId}',
        '/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/sessions/revoke-all',
      ]);
      const one = defined(
        document.paths['/admin/v1-rc.0/realms/{realmId}/clients/{clientId}']
      );
      expect(one['patch']).toMatchObject({
        operationId: 'clients.update',
        'x-qauth-class': 'security',
      });
      expect(JSON.stringify(defined(one['patch'])['requestBody'])).toContain(
        'AdminClientPatch'
      );
      expect(JSON.stringify(defined(one['get'])['responses'])).toContain(
        'AdminClient'
      );
      expect(JSON.stringify(document)).not.toMatch(/secretHash|secret_hash/i);
      // A client's sessions and families (#625): never a token or its hash.
      expect(JSON.stringify(document)).not.toMatch(
        /tokenHash|token_hash|refreshToken"/i
      );
      const report = checkApiConventions(document, {
        operations: OPERATION_REGISTRY,
      });
      expect(report.violations).toEqual([]);
      expect(report.checkedOperations).toBe(16);
    } finally {
      await app.close();
    }
  });
});
