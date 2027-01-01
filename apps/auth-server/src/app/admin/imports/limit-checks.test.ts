import { defaultsFromEnv } from '@qauth-labs/fastify-plugin-realm-policy';
import { parseRealmFile, type RealmFile } from '@qauth-labs/realm-file';
import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  UnprocessableContentError,
  type UnprocessableField,
} from '../../helpers/api-request-errors';
import { clientCreateBodySchema } from '../clients/routes';
import {
  assertImportLimits,
  importedClientValueProblems,
  importedResourceKeyProblems,
} from './limit-checks';
import { planImport } from './plan';
import { promotionRefusal } from './promotion';
import type { RequestPlan } from './request-plan';
import type { ImportState } from './section';

/**
 * The limits of the single operations an import is held to (#1851), without a
 * listener: the values `clients.create` and `clients.update` take of a client,
 * and the active key a resource's algorithm needs. The dry run's and the
 * apply's answers are in `admin-realm-import-apply.integration.test.ts`, a
 * promotion's in `admin-realm-promotion.integration.test.ts`.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';

const APP = {
  client_id: 'app',
  name: 'App',
  grant_types: ['authorization_code', 'refresh_token'],
  redirect_uris: ['https://app.example.com/callback'],
  scopes: ['openid', 'profile'],
};

const NOTES = {
  resource: 'https://notes.example.com',
  scopes: [{ scope: 'notes:read', text: { en: 'Read your notes' } }],
  clients: 'any_client',
};

/** `count` values of `prefix`, in code unit order. */
const numbered = (count: number, prefix: string): string[] =>
  Array.from(
    { length: count },
    (_, index) => `${prefix}${String(index).padStart(3, '0')}`
  );

const fileOf = (sections: Record<string, unknown>): RealmFile =>
  parseRealmFile({ realm: 'acme', ...sections });

/** A realm that holds what `held` lists. */
function stateOf(held: Record<string, unknown> = {}): ImportState {
  const file = fileOf(held);
  return {
    realmId: REALM,
    realmName: 'acme',
    policiesVersion: 4,
    policies: structuredClone(defaultsFromEnv({})) as unknown as Record<
      string,
      unknown
    >,
    setSecrets: [],
    clients: [...(file.clients ?? [])],
    unmanagedClients: new Map(),
    agentTypes: new Set(),
    scopes: [],
    roles: [],
    groups: [],
    resources: [...(file.resources ?? [])],
    unmanagedResources: new Map(),
    approvedResources: new Set(),
    mappers: [],
    identityProviders: [],
    unmanagedIdentityProviders: new Map(),
    reservedClientId: () => undefined,
  };
}

/** What the value rules refuse of importing `clients` into a realm that holds `held`. */
function valueProblems(
  clients: readonly Record<string, unknown>[],
  held: readonly Record<string, unknown>[] = []
): UnprocessableField[] {
  const file = fileOf({ clients });
  return importedClientValueProblems(
    file,
    planImport(stateOf({ clients: held }), file, { prune: false })
  );
}

const pointers = (problems: readonly UnprocessableField[]) =>
  problems.map(({ pointer }) => pointer);

describe('the values of a client an import writes (#1851)', () => {
  it('refuses a created client with more scopes or URIs than clients.create takes', () => {
    expect(
      pointers(valueProblems([{ ...APP, scopes: numbered(51, 'files:') }]))
    ).toEqual(['/file/clients/0/scopes']);
    const uris = numbered(51, 'https://app.example.com/');
    expect(
      pointers(
        valueProblems([
          { ...APP, redirect_uris: uris, post_logout_redirect_uris: uris },
        ])
      )
    ).toEqual([
      '/file/clients/0/redirect_uris',
      '/file/clients/0/post_logout_redirect_uris',
    ]);
    expect(
      valueProblems([
        {
          ...APP,
          scopes: numbered(50, 'files:'),
          redirect_uris: uris.slice(0, 50),
        },
      ])
    ).toEqual([]);
  });

  it('counts a value the file repeats once, as it is stored', () => {
    const scopes = numbered(50, 'files:');
    expect(valueProblems([{ ...APP, scopes: [...scopes, ...scopes] }])).toEqual(
      []
    );
  });

  it('refuses a scope that is no scope token, at its place in the file and without its value', () => {
    const problems = valueProblems([
      // Stored in code unit order, each once: openid is last there.
      { ...APP, scopes: ['openid', 'openid', 'read files', 'a"b'] },
    ]);
    expect(pointers(problems).sort()).toEqual([
      '/file/clients/0/scopes/2',
      '/file/clients/0/scopes/3',
    ]);
    expect(JSON.stringify(problems)).not.toContain('read files');
  });

  it('refuses a URI longer than clients.create takes', () => {
    const long = `https://app.example.com/${'x'.repeat(2048)}`;
    expect(
      pointers(
        valueProblems([
          {
            ...APP,
            redirect_uris: [...APP.redirect_uris, long],
            post_logout_redirect_uris: [long],
          },
        ])
      )
    ).toEqual([
      '/file/clients/0/redirect_uris/1',
      '/file/clients/0/post_logout_redirect_uris/0',
    ]);
  });

  it('names every problem of every client together', () => {
    const problems = valueProblems([
      // As in clients.create, a list that is too long is named alone.
      {
        ...APP,
        scopes: [...numbered(51, 'files:'), 'read files'],
        redirect_uris: numbered(51, 'https://app.example.com/'),
      },
      { ...APP, client_id: 'fine' },
      {
        ...APP,
        client_id: 'machine',
        grant_types: ['client_credentials'],
        scopes: ['two words'],
        client_credentials_scopes: ['two words'],
      },
    ]);
    expect(pointers(problems).sort()).toEqual([
      '/file/clients/0/redirect_uris',
      '/file/clients/0/scopes',
      '/file/clients/2/client_credentials_scopes/0',
      '/file/clients/2/scopes/0',
    ]);
  });

  it('says what the body of clients.create is refused with: one schema for both', () => {
    const body = (scopes: string[]) => ({
      name: APP.name,
      grantTypes: APP.grant_types,
      tokenEndpointAuthMethod: 'client_secret_basic',
      redirectUris: APP.redirect_uris,
      scopes,
    });
    for (const scopes of [
      numbered(51, 'files:'),
      ['read files'],
      ['x'.repeat(256)],
    ]) {
      const refused = clientCreateBodySchema().safeParse(body(scopes));
      const messages = valueProblems([{ ...APP, scopes }]).map(
        ({ message }) => message
      );
      expect(messages).toHaveLength(1);
      expect(refused.error?.issues.map(({ message }) => message)).toEqual(
        expect.arrayContaining(messages)
      );
    }
  });

  it('takes a client with every member set', () => {
    expect(
      valueProblems([
        {
          ...APP,
          description: 'An app',
          grant_types: ['authorization_code', 'client_credentials'],
          response_types: ['code'],
          client_credentials_scopes: ['openid'],
          post_logout_redirect_uris: ['https://app.example.com/bye'],
          backchannel_logout_uri: 'https://app.example.com/logout',
          backchannel_logout_session_required: true,
          id_token_signed_response_alg: 'RS256',
          token_endpoint_auth_method: 'private_key_jwt',
          jwks_uri: 'https://app.example.com/jwks',
          dpop_bound_access_tokens: true,
          verified_domain: 'app.example.com',
          first_party_profile: 'native_backend',
          first_party_reason: 'The operator runs the app.',
          environment: 'staging',
          sign_in_policy: {
            methods: ['passkey', 'password'],
            mfa: 'required',
            passkey_first: true,
            step_up: { fresh_sign_in_seconds: 60 },
          },
        },
        {
          client_id: 'agent',
          name: 'Agent',
          grant_types: ['client_credentials'],
          response_types: [],
          is_agent: true,
          max_agent_mode: 'readonly',
          sign_in_policy: { mfa: 'required' },
        },
      ])
    ).toEqual([]);
  });

  it('checks only the members an import changes of a client the realm holds', () => {
    const held = {
      ...APP,
      scopes: numbered(60, 'files:'),
      redirect_uris: numbered(60, 'https://app.example.com/'),
    };
    // Left as it is, or renamed.
    expect(valueProblems([held], [held])).toEqual([]);
    expect(valueProblems([{ ...held, name: 'Renamed' }], [held])).toEqual([]);
    // A member that changes is held to its rule, and the others are not.
    expect(
      pointers(
        valueProblems([{ ...held, scopes: numbered(55, 'files:') }], [held])
      )
    ).toEqual(['/file/clients/0/scopes']);
    expect(
      valueProblems([{ ...held, scopes: numbered(50, 'files:') }], [held])
    ).toEqual([]);
  });
});

/** A server whose realm holds active keys of `algorithms`, each list read counted. */
function serverHolding(...algorithms: string[]) {
  const getVerificationKeys = vi.fn(async () =>
    algorithms.map((algorithm) => ({ status: 'active', algorithm }))
  );
  const getIdTokenSigningAlgorithms = vi.fn(async () => algorithms);
  return {
    getVerificationKeys,
    getIdTokenSigningAlgorithms,
    server: {
      signer: { getVerificationKeys },
      jwtUtils: { getIdTokenSigningAlgorithms },
    } as unknown as Parameters<typeof importedResourceKeyProblems>[0],
  };
}

/** What a realm that holds `held` and keys of `keys` refuses of importing `resources`. */
async function keyProblems(
  resources: readonly Record<string, unknown>[],
  { keys = ['EdDSA'], held = [], prune = false } = {} as {
    keys?: readonly string[];
    held?: readonly Record<string, unknown>[];
    prune?: boolean;
  }
) {
  const file = fileOf({ resources });
  const plan = planImport(stateOf({ resources: held }), file, { prune });
  const realm = serverHolding(...keys);
  return {
    ...realm,
    problems: await importedResourceKeyProblems(
      realm.server,
      REALM,
      file,
      plan
    ),
  };
}

describe('the key of a resource an import writes (#1851)', () => {
  const PQ = { ...NOTES, access_token_signing_alg: 'ML-DSA-65' };
  const RSA = {
    ...NOTES,
    resource: 'https://rsa.example.com',
    scopes: [{ scope: 'rsa:read', text: { en: 'Read' } }],
    access_token_signing_alg: 'RS256',
  };

  it('refuses a resource whose algorithm the realm holds no active key of, naming the key and the command', async () => {
    const { problems } = await keyProblems([NOTES, RSA].reverse());
    expect(problems).toEqual([
      {
        pointer: '/file/resources/0/access_token_signing_alg',
        message: expect.stringContaining(
          'keys:create --realm=<realm> --purpose=token_signing --algorithm=RS256'
        ),
      },
    ]);
    const pq = await keyProblems([RSA, PQ], { keys: ['EdDSA', 'RS256'] });
    expect(pq.problems).toEqual([
      {
        pointer: '/file/resources/1/access_token_signing_alg',
        message: expect.stringContaining(
          'no active ML-DSA-65 ml_dsa_token_signing key'
        ),
      },
    ]);
    expect(pq.problems[0]?.message).toContain(
      '--purpose=ml_dsa_token_signing --algorithm=ML-DSA-65'
    );
  });

  it('takes it once the realm holds the key, and reads each algorithm once', async () => {
    const second = {
      ...PQ,
      resource: 'https://files.example.com',
      scopes: [{ scope: 'files:read', text: { en: 'Read' } }],
    };
    const held = await keyProblems([PQ, second, RSA], {
      keys: ['EdDSA', 'RS256', 'ML-DSA-65'],
    });
    expect(held.problems).toEqual([]);
    expect(held.getIdTokenSigningAlgorithms).toHaveBeenCalledOnce();
    expect(held.getVerificationKeys).toHaveBeenCalledOnce();
  });

  it('reads no key for a resource on the realm’s own algorithm', async () => {
    const { problems, getVerificationKeys, getIdTokenSigningAlgorithms } =
      await keyProblems([NOTES]);
    expect(problems).toEqual([]);
    expect(getVerificationKeys).not.toHaveBeenCalled();
    expect(getIdTokenSigningAlgorithms).not.toHaveBeenCalled();
  });

  it('checks a resource the realm holds only when its algorithm changes', async () => {
    // Its key went away after it was registered: the import does not touch it.
    for (const wanted of [
      PQ,
      { ...PQ, name: 'Notes' },
      { ...PQ, status: 'disabled' },
    ]) {
      expect((await keyProblems([wanted], { held: [PQ] })).problems).toEqual(
        []
      );
    }
    expect(
      (await keyProblems([], { held: [PQ], prune: true })).problems
    ).toEqual([]);
    // Back to the realm's own algorithm.
    expect((await keyProblems([NOTES], { held: [PQ] })).problems).toEqual([]);
    expect(
      pointers((await keyProblems([PQ], { held: [NOTES] })).problems)
    ).toEqual(['/file/resources/0/access_token_signing_alg']);
  });
});

describe('the refusal of an import past the limits (#1851)', () => {
  const file = fileOf({
    clients: [{ ...APP, scopes: ['read files'] }],
    resources: [{ ...NOTES, access_token_signing_alg: 'ML-DSA-65' }],
  });
  const planned = (refusal: RequestPlan['refusal']) =>
    ({
      file,
      plan: planImport(stateOf(), file, { prune: false }),
      refusal,
      refusedMessage: 'refused',
    }) as unknown as RequestPlan;
  const requestOf = (...keys: string[]) =>
    ({ server: serverHolding(...keys).server }) as unknown as FastifyRequest;

  it('names the clients and the resources at fault in one 422', async () => {
    await expect(
      assertImportLimits(
        requestOf('EdDSA'),
        REALM,
        planned((error) => error)
      )
    ).rejects.toMatchObject({
      statusCode: 422,
      message: 'refused',
      fields: [
        { pointer: '/file/clients/0/scopes/0' },
        { pointer: '/file/resources/0/access_token_signing_alg' },
      ],
    });
  });

  it('points under /source for a promotion, a client by its client_id and a resource by its indicator', async () => {
    const refused = await assertImportLimits(
      requestOf('EdDSA'),
      REALM,
      planned((error) => promotionRefusal(error, file))
    ).catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(UnprocessableContentError);
    expect(pointers((refused as UnprocessableContentError).fields)).toEqual([
      '/source/clients/app/scopes/0',
      '/source/resources/https:~1~1notes.example.com/access_token_signing_alg',
    ]);
  });

  it('refuses nothing of an import within them', async () => {
    const fine = fileOf({
      clients: [APP],
      resources: [{ ...NOTES, access_token_signing_alg: 'ML-DSA-65' }],
    });
    await expect(
      assertImportLimits(requestOf('ML-DSA-65'), REALM, {
        file: fine,
        plan: planImport(stateOf(), fine, { prune: false }),
        refusal: (error: unknown) => error,
        refusedMessage: 'refused',
      } as unknown as RequestPlan)
    ).resolves.toBeUndefined();
  });
});
