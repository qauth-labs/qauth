import { defaultsFromEnv } from '@qauth-labs/fastify-plugin-realm-policy';
import {
  parseRealmFile,
  type RealmFileClient,
  realmFileClientSchema,
} from '@qauth-labs/realm-file';
import { defined } from '@qauth-labs/shared-testing/defined';
import { describe, expect, it } from 'vitest';

import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { importRecordOf } from './audit';
import { isEnvironmentBoundUri } from './client-fields';
import {
  environmentBoundPaths,
  type ImportSource,
  maskPathCredentials,
  planImport,
  withheldFile,
} from './plan';
import {
  promotionPointer,
  promotionRefusal,
  promotionSelection,
  sandboxPointer,
} from './promotion';
import {
  changePath,
  type ImportState,
  promotionPath,
  promotionPathSegments,
} from './section';

/**
 * A promotion's plan (#555, ADR-019 Decision 11), without a listener: the
 * environment-bound values each section declares, the `withheld` input of
 * the planner (a withheld path is unchanged, never deleted), the `selected`
 * mark, the selection's refusal of a path that is none of them, and where a
 * refusal of the sandbox's file points.
 */

const LIVE = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const SANDBOX = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e70';

type Document = Record<string, Record<string, unknown>>;

/** The policies of an empty environment, edited. */
function policiesOf(
  edit: (document: Document) => void = () => undefined
): Document {
  const document = structuredClone(defaultsFromEnv({})) as unknown as Document;
  edit(document);
  return document;
}

const client = (entry: Record<string, unknown>): RealmFileClient =>
  realmFileClientSchema.parse(entry);

const APP = {
  client_id: 'app',
  name: 'App',
  grant_types: ['authorization_code', 'refresh_token'],
  redirect_uris: ['https://app.example.com/callback'],
  scopes: ['openid', 'profile'],
};

const NATIVE = {
  client_id: 'native',
  name: 'Native app',
  grant_types: ['authorization_code'],
  redirect_uris: ['http://127.0.0.1/callback'],
  token_endpoint_auth_method: 'none',
};

/** The live realm: production ceiling, smtp mail, APP and NATIVE (a loopback native app). */
function liveState(edit: Partial<ImportState> = {}): ImportState {
  return {
    realmId: LIVE,
    realmName: 'acme',
    policiesVersion: 3,
    policies: policiesOf((document) => {
      defined(document['posture'])['maxEnvironmentLaxity'] = 'production';
    }),
    setSecrets: [],
    clients: [client(APP), client(NATIVE)],
    unmanagedClients: new Map(),
    agentTypes: new Set(),
    scopes: [],
    roles: [],
    groups: [],
    resources: [],
    unmanagedResources: new Map(),
    approvedResources: new Set(),
    mappers: [],
    identityProviders: [],
    unmanagedIdentityProviders: new Map(),
    reservedClientId: () => undefined,
    ...edit,
  };
}

/** The sandbox's file: the `staging` ceiling, the mock transport, and the clients given. */
const sandboxFile = (
  clients: Record<string, unknown>[],
  edit?: (document: Document) => void
) =>
  parseRealmFile({
    realm: 'acme-sandbox',
    policies: policiesOf((document) => {
      defined(document['posture'])['maxEnvironmentLaxity'] = 'staging';
      edit?.(document);
    }),
    clients,
  });

const promotion = (select: readonly string[] = []): ImportSource => ({
  type: 'sandbox',
  realmId: SANDBOX,
  select,
});

const DEV_CLIENT = {
  client_id: 'dev-tool',
  name: 'Developer tool',
  grant_types: ['authorization_code'],
  redirect_uris: ['https://tool.example.com/callback'],
  token_endpoint_auth_method: 'none',
  environment: 'development',
};

describe('the environment-bound values of a sandbox file (#555)', () => {
  it('lists the ceiling, every mail field, the CIMD trust list and the CI issuers that differ, and no other policy', () => {
    const file = sandboxFile([APP, NATIVE], (document) => {
      defined(document['mail'])['provider'] = 'smtp';
      defined(document['mail'])['fromAddress'] = 'sandbox@example.com';
      (defined(document['registration'])['cimd'] as Record<string, unknown>)[
        'trustedDomains'
      ] = ['example.com'];
      defined(document['admin'])['workloadIssuers'] = [
        {
          issuer: 'https://ci.example.com',
          audience: 'qauth',
          subject: 'repo:main',
          serviceAccount: 'deployer',
        },
      ];
      defined(document['password'])['minScore'] = 4;
    });
    const paths = environmentBoundPaths(liveState(), file).map(
      (entry) => entry.path
    );
    expect(paths).toEqual(
      expect.arrayContaining([
        '/policies/posture/maxEnvironmentLaxity',
        '/policies/mail/provider',
        '/policies/mail/fromAddress',
        '/policies/registration/cimd/trustedDomains',
        '/policies/admin/workloadIssuers',
      ])
    );
    expect(paths.filter((path) => path.startsWith('/policies/'))).toHaveLength(
      5
    );
    expect(paths).not.toContain('/policies/password/minScore');
  });

  it("lists a development client whole, a client's environment, and each http or loopback redirect URI apart", () => {
    const file = sandboxFile([
      {
        ...APP,
        environment: 'staging',
        redirect_uris: [
          ...APP.redirect_uris,
          'https://app.example.com/new',
          'http://localhost:3000/callback',
          'https://localhost/callback',
        ],
      },
      NATIVE,
      DEV_CLIENT,
    ]);
    const bound = environmentBoundPaths(liveState(), file);
    expect(bound.map((entry) => entry.path)).toEqual([
      '/policies/posture/maxEnvironmentLaxity',
      '/clients/app/redirect_uris/http:~1~1localhost:3000~1callback',
      '/clients/app/redirect_uris/https:~1~1localhost~1callback',
      '/clients/app/environment',
      '/clients/dev-tool',
    ]);
    expect(
      bound.find((entry) => entry.path === '/clients/dev-tool')?.reason
    ).toContain('its environment is development');
    // The new https URI is no environment's: it is promoted as it is.
    expect(bound.map((entry) => entry.path).join('\n')).not.toContain(
      'app.example.com~1new'
    );
  });

  it('reads a URI as environment-bound when it uses http or a loopback host', () => {
    expect(isEnvironmentBoundUri('http://app.example.com/callback')).toBe(true);
    expect(isEnvironmentBoundUri('https://127.0.0.2/callback')).toBe(true);
    expect(isEnvironmentBoundUri('https://[::1]:8443/callback')).toBe(true);
    expect(isEnvironmentBoundUri('https://dev.localhost/callback')).toBe(true);
    expect(isEnvironmentBoundUri('https://app.example.com/callback')).toBe(
      false
    );
    expect(isEnvironmentBoundUri('com.example.app:/callback')).toBe(false);
  });
});

describe('the withheld input of the planner (#555)', () => {
  it('does not delete a withheld path from the live realm, even when the import prunes', () => {
    // The sandbox has neither NATIVE nor its loopback URI, nor the ceiling.
    const file = sandboxFile([APP]);
    const state = liveState();
    const unwithheld = planImport(state, file, { prune: true });
    expect(
      unwithheld.changes.map(({ section, key, path, op }) => [
        section,
        key,
        path,
        op,
      ])
    ).toEqual([
      ['policies', null, 'posture.maxEnvironmentLaxity', 'update'],
      ['clients', 'native', '', 'delete'],
    ]);

    const withheld = [
      { path: '/policies/posture/maxEnvironmentLaxity', reason: 'the ceiling' },
      { path: '/clients/native', reason: 'a loopback native app' },
    ];
    const plan = planImport(state, file, {
      prune: true,
      source: promotion(),
      withheld,
    });
    expect(plan.changes).toEqual([]);
    expect(plan.withheld).toEqual(withheld);
    expect(
      withheldFile(state, file, new Set(withheld.map((entry) => entry.path)))
        .clients
    ).toEqual(
      expect.arrayContaining([expect.objectContaining({ client_id: 'native' })])
    );
  });

  it('keeps a withheld redirect URI the live realm has, and promotes the others of the same change', () => {
    const state = liveState({
      clients: [
        client({
          ...APP,
          redirect_uris: [
            ...APP.redirect_uris,
            'http://localhost:9000/callback',
          ],
        }),
      ],
    });
    const file = sandboxFile([
      {
        ...APP,
        redirect_uris: [...APP.redirect_uris, 'https://app.example.com/new'],
      },
    ]);
    const withheld = [
      {
        path: promotionPath(
          'clients',
          'app',
          'redirect_uris',
          'http://localhost:9000/callback'
        ),
        reason: 'a loopback URI',
      },
      { path: '/policies/posture/maxEnvironmentLaxity', reason: 'the ceiling' },
    ];
    const plan = planImport(state, file, { source: promotion(), withheld });
    expect(plan.changes).toHaveLength(1);
    expect(plan.changes[0]).toMatchObject({
      key: 'app',
      path: 'redirect_uris',
      before: [
        'http://localhost:9000/callback',
        'https://app.example.com/callback',
      ],
      after: [
        'http://localhost:9000/callback',
        'https://app.example.com/callback',
        'https://app.example.com/new',
      ],
      // It adds no URI of an environment.
      environmentBound: false,
      selected: false,
    });
  });

  it("keeps the live realm's value of a withheld field and leaves a withheld new client out", () => {
    const file = sandboxFile([
      { ...APP, environment: 'staging', name: 'The App' },
      DEV_CLIENT,
    ]);
    const plan = planImport(liveState(), file, {
      source: promotion(),
      withheld: [
        {
          path: '/policies/posture/maxEnvironmentLaxity',
          reason: 'the ceiling',
        },
        { path: '/clients/app/environment', reason: 'the environment' },
        { path: '/clients/dev-tool', reason: 'a development client' },
      ],
    });
    expect(plan.changes.map(({ key, path, op }) => [key, path, op])).toEqual([
      ['app', 'name', 'update'],
    ]);
  });

  it("withholds the mail transport, so the secrets to set are the live realm's own", () => {
    const state = liveState({
      policies: policiesOf((document) => {
        defined(document['posture'])['maxEnvironmentLaxity'] = 'production';
      }),
    });
    const file = sandboxFile([APP, NATIVE], (document) => {
      defined(document['mail'])['provider'] = 'smtp';
      defined(document['mail'])['smtp'] = {
        ...(defined(document['mail'])['smtp'] as object),
        host: 'mail.test',
      };
    });
    const bound = environmentBoundPaths(state, file);
    const mail = bound.filter((entry) =>
      entry.path.startsWith('/policies/mail/')
    );
    expect(mail.length).toBeGreaterThan(0);

    // Withheld: no change, and no secret the sandbox's choice would need.
    const withheld = planImport(state, file, {
      source: promotion(),
      withheld: bound,
    });
    expect(withheld.changes).toEqual([]);
    expect(withheld.secretsToSet).toEqual([]);

    // Selected: the live realm lacks the password its new transport needs.
    const select = mail.map((entry) => entry.path);
    const selected = planImport(state, file, {
      source: promotion(select),
      withheld: bound.filter((entry) => !select.includes(entry.path)),
    });
    expect(selected.secretsToSet).toContain('mail.smtp.password');
    expect(selected.changes.every((change) => change.selected)).toBe(true);
    expect(JSON.stringify(selected)).not.toMatch(/password"?\s*:\s*"[^"]/);
  });
});

describe('the selected mark (#555)', () => {
  it('marks the change that carries a selected path, and only that one', () => {
    const file = sandboxFile([
      {
        ...APP,
        name: 'The App',
        redirect_uris: [...APP.redirect_uris, 'http://localhost:3000/callback'],
      },
    ]);
    const state = liveState();
    const uri = promotionPath(
      'clients',
      'app',
      'redirect_uris',
      'http://localhost:3000/callback'
    );
    const selection = promotionSelection(state, file, [uri], { prune: false });
    expect(selection.select).toEqual([uri]);
    expect(selection.withheld.map((entry) => entry.path)).toEqual([
      '/policies/posture/maxEnvironmentLaxity',
    ]);
    const plan = planImport(state, file, {
      source: promotion(selection.select),
      withheld: selection.withheld,
    });
    expect(plan.source).toEqual({
      type: 'sandbox',
      realmId: SANDBOX,
      select: [uri],
    });
    expect(
      plan.changes.map(({ path, environmentBound, selected }) => [
        path,
        environmentBound,
        selected,
      ])
    ).toEqual([
      ['name', false, false],
      ['redirect_uris', true, true],
    ]);
  });

  it('marks nothing, withholds nothing and names the file as the source of an import of a file', () => {
    const file = sandboxFile([{ ...APP, environment: 'development' }]);
    const plan = planImport(liveState(), file);
    expect(plan.source).toEqual({ type: 'file', realmId: null, select: [] });
    expect(plan.withheld).toEqual([]);
    expect(plan.changes.some((change) => change.selected)).toBe(false);
    expect(plan.changes.some((change) => change.environmentBound)).toBe(true);
  });

  it('covers every member of a plan change in the digest, the mark included', () => {
    const file = sandboxFile([{ ...APP, environment: 'staging' }]);
    const state = liveState();
    const bound = environmentBoundPaths(state, file);
    const withheld = bound.filter(
      (entry) => entry.path !== '/clients/app/environment'
    );
    const selected = planImport(state, file, {
      source: promotion(['/clients/app/environment']),
      withheld,
    });
    const unselected = planImport(state, file, {
      source: promotion([]),
      withheld,
    });
    expect(selected.changes).toEqual(
      unselected.changes.map((change) => ({ ...change, selected: true }))
    );
    expect(selected.digest).not.toBe(unselected.digest);
  });
});

describe('the selection of a promotion (#555)', () => {
  it('refuses a path that is no environment-bound value of this promotion, pointing at it', () => {
    const file = sandboxFile([APP, NATIVE]);
    let refused: unknown;
    try {
      promotionSelection(
        liveState(),
        file,
        [
          '/policies/posture/maxEnvironmentLaxity',
          '/policies/password/minScore',
          '/clients/app/environment',
        ],
        {
          prune: false,
        }
      );
    } catch (error) {
      refused = error;
    }
    expect(refused).toBeInstanceOf(UnprocessableContentError);
    expect(
      (refused as UnprocessableContentError).fields.map(
        (field) => field.pointer
      )
    ).toEqual(['/source/select/1', '/source/select/2']);
  });

  it('leaves a path it no longer offers to the digest when applying, not refusing it', () => {
    const file = sandboxFile([APP, NATIVE]);
    const stale = '/clients/app/environment';
    const selection = promotionSelection(liveState(), file, [stale], {
      prune: false,
      applying: true,
    });
    expect(selection.select).toEqual([]);
    expect(selection.withheld.map((entry) => entry.path)).toEqual([
      '/policies/posture/maxEnvironmentLaxity',
    ]);
  });

  it('withholds everything when nothing is selected', () => {
    const file = sandboxFile([APP, NATIVE, DEV_CLIENT]);
    const selection = promotionSelection(liveState(), file, [], {
      prune: false,
    });
    expect(selection.select).toEqual([]);
    expect(selection.withheld.map((entry) => entry.path)).toEqual([
      '/policies/posture/maxEnvironmentLaxity',
      '/clients/dev-tool',
    ]);
  });
});

describe('promotion paths (#555)', () => {
  it('names a client by its client_id and a URI by itself, escaped as a JSON Pointer', () => {
    const path = promotionPath(
      'clients',
      'a/b~c',
      'redirect_uris',
      'http://x/~y'
    );
    expect(path).toBe('/clients/a~1b~0c/redirect_uris/http:~1~1x~1~0y');
    expect(promotionPathSegments(path)).toEqual([
      'clients',
      'a/b~c',
      'redirect_uris',
      'http://x/~y',
    ]);
    expect(promotionPathSegments('clients/app')).toBeUndefined();
    expect(promotionPathSegments('/clients/a~2b')).toBeUndefined();
    expect(
      changePath({
        section: 'policies',
        key: null,
        path: 'posture.maxEnvironmentLaxity',
      })
    ).toBe('/policies/posture/maxEnvironmentLaxity');
    expect(changePath({ section: 'clients', key: 'app', path: '' })).toBe(
      '/clients/app'
    );
  });

  it("masks a URL's credentials in a path the audit row records, and keeps the plan's selection as given", () => {
    // A URI the live realm stored before the realm file's rule (#515): the
    // path of its removal names its user name and password.
    const stored = promotionPath(
      'clients',
      'app',
      'redirect_uris',
      'http://user:pw@localhost/old'
    );
    expect(maskPathCredentials(stored)).toBe(
      '/clients/app/redirect_uris/http:~1~1***@localhost~1old'
    );
    // A form only a URL parser reads as user information is masked whole.
    expect(
      maskPathCredentials(
        promotionPath('clients', 'app', 'redirect_uris', 'https:/u@h/x')
      )
    ).toBe('/clients/app/redirect_uris/***');
    const plain = '/clients/app/redirect_uris/http:~1~1localhost~1cb';
    expect(maskPathCredentials(plain)).toBe(plain);

    const plan = planImport(liveState(), sandboxFile([APP, NATIVE]), {
      source: promotion([stored, plain]),
      withheld: [],
    });
    expect(plan.source.select).toEqual([stored, plain]);
    const record = importRecordOf(plan, []);
    expect(record.source.select).toEqual([maskPathCredentials(stored), plain]);
    expect(JSON.stringify(record)).not.toContain('user:pw');
  });

  it("points a refusal of the sandbox's export under /source, a client by its client_id", () => {
    const clients = [
      { client_id: 'app' },
      { client_id: 'a/b' },
      { client_id: 'https://u:p@x' },
    ];
    expect(sandboxPointer('/clients/1/jwks_uri', clients)).toBe(
      '/source/clients/a~1b/jwks_uri'
    );
    expect(sandboxPointer('/clients/0', clients)).toBe('/source/clients/app');
    // A client_id that holds a credential is named by its place, never quoted.
    expect(sandboxPointer('/clients/2/name', clients)).toBe(
      '/source/clients/2/name'
    );
    expect(sandboxPointer('/clients/9/name', clients)).toBe(
      '/source/clients/9/name'
    );
    expect(sandboxPointer('/policies/mail/smtp/host', clients)).toBe(
      '/source/policies/mail/smtp/host'
    );
  });

  it('points a refusal of the planned file under /source, a client by its client_id and a resource by its indicator', () => {
    const planned = parseRealmFile({ realm: 'acme', clients: [APP, NATIVE] });
    expect(promotionPointer('/file/clients/1/redirect_uris/0', planned)).toBe(
      '/source/clients/native/redirect_uris/0'
    );
    expect(promotionPointer('/file/policies/mail/provider', planned)).toBe(
      '/source/policies/mail/provider'
    );
    // A withheld resource is not in the planned file, so an index would name
    // another resource of the sandbox.
    const withResource = parseRealmFile({
      realm: 'acme',
      resources: [
        {
          resource: 'https://notes.example.com/mcp',
          scopes: [{ scope: 'notes:read', text: { en: 'Read' } }],
          clients: 'any_client',
        },
      ],
    });
    expect(
      promotionPointer(
        '/file/resources/0/access_token_signing_alg',
        withResource
      )
    ).toBe(
      '/source/resources/https:~1~1notes.example.com~1mcp/access_token_signing_alg'
    );
    expect(promotionPointer('/file', planned)).toBe('/source');
    expect(promotionPointer('/source/select/0', planned)).toBe(
      '/source/select/0'
    );
    const mapped = promotionRefusal(
      new UnprocessableContentError(
        [{ pointer: '/file/clients/0/name', message: 'no' }],
        'refused'
      ),
      planned
    ) as UnprocessableContentError;
    expect(mapped.fields).toEqual([
      { pointer: '/source/clients/app/name', message: 'no' },
    ]);
    expect(mapped.message).toBe('refused');
  });
});
