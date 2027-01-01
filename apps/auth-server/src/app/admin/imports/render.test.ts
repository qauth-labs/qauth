import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { defaultsFromEnv } from '@qauth-labs/fastify-plugin-realm-policy';
import { parseRealmFile, realmFileClientSchema } from '@qauth-labs/realm-file';
import { defined } from '@qauth-labs/shared-testing/defined';
import { describe, expect, it } from 'vitest';

import { type ImportPlan, planImport } from './plan';
import { LOOSENING_MARK, renderPlan } from './render';
import type { ImportState } from './section';

/**
 * The text of an import plan (#518): grouped by section, every loosening
 * change marked, and no secret anywhere in it.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const CREDENTIAL = 'pa55-in-a-url';

type Document = Record<string, Record<string, unknown>>;

function policiesOf(
  edit: (document: Document) => void = () => undefined
): Document {
  const document = structuredClone(defaultsFromEnv({})) as unknown as Document;
  edit(document);
  return document;
}

const APP = {
  client_id: 'app',
  name: 'App',
  grant_types: ['authorization_code'],
  redirect_uris: ['https://app.example.com/callback'],
  token_endpoint_auth_method: 'private_key_jwt',
  jwks_uri: 'https://app.example.com/jwks.json',
};

/** A realm whose smtp password is set, and whose client's key set URL carries a credential. */
const state = (): ImportState => ({
  realmId: REALM,
  realmName: 'acme',
  policiesVersion: 3,
  policies: policiesOf((document) => {
    defined(document['mail'])['provider'] = 'smtp';
    defined(document['mail'])['fromAddress'] = 'no-reply@example.com';
    defined(document['mail'])['smtp'] = {
      ...(defined(document['mail'])['smtp'] as object),
      host: 'smtp.example.com',
      port: 587,
      user: 'mailer',
    };
  }),
  setSecrets: ['mail.smtp.password'],
  clients: [
    {
      ...realmFileClientSchema.parse(APP),
      jwks_uri: `https://ops:${CREDENTIAL}@app.example.com/jwks.json`,
    },
    realmFileClientSchema.parse({
      client_id: 'old',
      name: 'Old',
      grant_types: ['client_credentials'],
    }),
  ],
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
});

/** A file that loosens a policy, tightens one, moves the smtp server, changes and creates clients. */
const file = () =>
  parseRealmFile({
    realm: 'acme',
    policies: policiesOf((document) => {
      defined(document['mail'])['provider'] = 'smtp';
      defined(document['mail'])['fromAddress'] = 'no-reply@example.com';
      defined(document['mail'])['smtp'] = {
        ...(defined(document['mail'])['smtp'] as object),
        host: 'smtp.other.example.com',
        port: 587,
        user: 'mailer',
      };
      defined(document['password'])['minScore'] = 1;
      defined(document['tokens'])['accessTokenLifespanSeconds'] = 300;
    }),
    clients: [
      { ...APP, name: 'The App' },
      { client_id: 'new', name: 'New', grant_types: ['client_credentials'] },
    ],
  });

describe('renderPlan (#518)', () => {
  const plan = planImport(state(), file(), { prune: true });
  const text = renderPlan(plan);
  const lines = text.split('\n');

  it('groups the changes by section, in the plan’s order', () => {
    const headings = lines.filter((line) => /^[a-z_]+ \(\d+\)$/.test(line));
    expect(headings).toEqual([
      `policies (${plan.changes.filter((change) => change.section === 'policies').length})`,
      `clients (${plan.changes.filter((change) => change.section === 'clients').length})`,
    ]);
    expect(lines.indexOf(defined(headings[0]))).toBeLessThan(
      lines.indexOf(defined(headings[1]))
    );
  });

  it('marks every loosening change, and only those', () => {
    const changeLines = lines.filter((line) => /^[! ] [+~-] /.test(line));
    expect(changeLines).toHaveLength(plan.changes.length);
    plan.changes.forEach((change, index) => {
      expect(changeLines[index]?.startsWith(LOOSENING_MARK)).toBe(
        change.direction === 'loosening'
      );
    });
    const loosened = changeLines.filter((line) =>
      line.startsWith(LOOSENING_MARK)
    );
    expect(
      loosened.some((line) => line.includes('password.minScore: 2 → 1'))
    ).toBe(true);
    expect(loosened.some((line) => line.includes('app jwks_uri:'))).toBe(true);
    expect(loosened.some((line) => line.startsWith('! + new'))).toBe(true);
    const tightened = changeLines.find((line) =>
      line.includes('tokens.accessTokenLifespanSeconds')
    );
    expect(tightened?.startsWith(' ')).toBe(true);
    expect(
      changeLines.find((line) => line.includes('- old'))?.startsWith(' ')
    ).toBe(true);
  });

  it('says what the plan needs, its digest and the secrets to set', () => {
    expect(text).toContain(`Digest: ${plan.digest}`);
    expect(text).toContain('Base: policies version 3; prune: yes');
    expect(text).toContain(
      'Needs: security, with an approval; scopes qauth:admin:write, qauth:admin:security'
    );
    expect(text).toContain(
      'Secrets to set on the realm itself: mail.smtp.password'
    );
    expect(text).toContain('needs a secret');
  });

  it('holds no secret: a URL’s credential is masked, a secret field shows only whether it is set', () => {
    expect(text).not.toContain(CREDENTIAL);
    expect(text).toContain('https://***@app.example.com/jwks.json');
    expect(text).not.toMatch(/"password"\s*:/);
  });

  it('says there is nothing to do for a file that matches the realm', () => {
    const current = state();
    const same = parseRealmFile({
      realm: 'acme',
      policies: current.policies,
      clients: [...current.clients].map((entry) =>
        entry.client_id === 'app' ? { ...entry, jwks_uri: APP.jwks_uri } : entry
      ),
    });
    const empty = planImport({ ...current, clients: same.clients ?? [] }, same);
    expect(empty.changes).toEqual([]);
    expect(renderPlan(empty)).toContain(
      'No change: the file matches the realm.'
    );
    expect(renderPlan(empty)).toContain('Needs: nothing');
  });

  it('names what only the realm has under a heading of its own, and no longer says that the file matches', () => {
    const extra = onlyInRealmPlan();
    expect(extra.changes).toEqual([]);
    expect(renderPlan(extra).split('\n').slice(3)).toEqual([
      'Needs: nothing; applying it changes nothing.',
      '',
      'No change, but the realm has items that the file leaves out.',
      '',
      'Only in the realm: the file leaves these out, and they stay (2)',
      '  clients: old',
      '  roles: admin\\u{000A}No change: the file matches the realm.',
      '',
    ]);
  });

  it('names them after the changes of a plan that has some, and none when the import prunes', () => {
    const lines = renderPlan(planImport(state(), file())).split('\n');
    const heading = lines.indexOf(
      'Only in the realm: the file leaves these out, and they stay (1)'
    );
    expect(heading).toBeGreaterThan(
      lines.findIndex((line) => line.startsWith('clients ('))
    );
    expect(lines[heading + 1]).toBe('  clients: old');
    expect(lines.filter((line) => line.startsWith('No change'))).toEqual([]);
    expect(text).not.toContain('Only in the realm');
  });

  it('escapes a line break or a mark that reorders text, so a file cannot forge a line', () => {
    const forged = 'evil\n\nNo change: the file matches the realm.\n\u202e';
    const text = renderPlan(
      planImport(
        state(),
        parseRealmFile({
          realm: 'acme\u2066',
          clients: [
            {
              client_id: forged,
              name: 'Evil',
              grant_types: ['client_credentials'],
            },
          ],
        })
      )
    );
    expect(text).not.toContain('\nNo change');
    expect(text).not.toMatch(/[\u202e\u2066]/u);
    expect(text).toContain(
      'evil\\u{000A}\\u{000A}No change: the file matches the realm.\\u{000A}\\u{202E}'
    );
    expect(text).toContain('acme\\u{2066}');
  });

  it('shows a secret field as set or not set', () => {
    const secretPlan = {
      ...plan,
      changes: [
        {
          ...defined(plan.changes[0]),
          path: 'mail.smtp.password',
          before: true,
          after: false,
          secret: true,
        },
      ],
    };
    expect(renderPlan(secretPlan)).toContain(
      'mail.smtp.password: set → not set'
    );
  });
});

/**
 * `qauth realm diff` and `qauth realm import` (#532) print a plan with the
 * CLI's own copy of this text (`apps/cli/src/commands/realm/plan-text.ts`),
 * since an application imports no other: the operator must read the lines an
 * approver of the import is shown. The CLI's module is loaded by its path, as
 * the integration suites load the developer portal's client, and has to
 * print every plan here exactly as {@link renderPlan} does.
 */
describe("the CLI's text of a plan (#532)", () => {
  const REPO_ROOT = join(__dirname, '..', '..', '..', '..', '..', '..');

  async function cliRenderPlan(): Promise<(plan: ImportPlan) => string> {
    const path = join(
      REPO_ROOT,
      'apps',
      'cli',
      'src',
      'commands',
      'realm',
      'plan-text.ts'
    );
    const module = (await import(
      /* @vite-ignore */ pathToFileURL(path).href
    )) as {
      renderPlan: (plan: ImportPlan) => string;
    };
    return module.renderPlan;
  }

  it('is the server’s text, line for line, for every plan this file renders', async () => {
    const cli = await cliRenderPlan();
    const current = state();
    const same = parseRealmFile({
      realm: 'acme',
      policies: current.policies,
      clients: [...current.clients].map((entry) =>
        entry.client_id === 'app' ? { ...entry, jwks_uri: APP.jwks_uri } : entry
      ),
    });
    const full = planImport(state(), file(), { prune: true });
    const plans: ImportPlan[] = [
      full,
      planImport(state(), file()),
      planImport({ ...current, clients: same.clients ?? [] }, same),
      planImport(
        state(),
        parseRealmFile({
          realm: 'acme\u2066',
          clients: [
            {
              client_id:
                'evil\n\nNo change: the file matches the realm.\n\u202e\u001b[2J',
              name: 'Evil',
              grant_types: ['client_credentials'],
            },
          ],
        })
      ),
      {
        ...full,
        changes: [
          {
            ...defined(full.changes[0]),
            path: 'mail.smtp.password',
            before: true,
            after: false,
            secret: true,
          },
        ],
      },
    ];
    plans.push(promotionPlan(), onlyInRealmPlan());
    for (const plan of plans) expect(cli(plan)).toBe(renderPlan(plan));
  });
});

/**
 * A plan with no change of a realm that has items the file leaves out
 * (#1839), one of which tries to forge a line.
 */
function onlyInRealmPlan(): ImportPlan {
  const current = state();
  const app = realmFileClientSchema.parse(APP);
  return planImport(
    {
      ...current,
      clients: [
        app,
        ...current.clients.filter((entry) => entry.client_id === 'old'),
      ],
      roles: [{ role: 'admin\nNo change: the file matches the realm.' }],
    },
    parseRealmFile({ realm: 'acme', clients: [app], roles: [] })
  );
}

/**
 * A promotion's plan (#555): one value selected, four withheld, one with a
 * forged line in its path and one with a URL's credentials.
 */
function promotionPlan(): ImportPlan {
  const current = state();
  const sandbox = parseRealmFile({
    realm: 'acme-sandbox',
    policies: policiesOf((document) => {
      defined(document['posture'])['maxEnvironmentLaxity'] = 'staging';
      defined(document['mail'])['fromName'] = 'Acme sandbox';
    }),
    clients: [
      ...current.clients.map((entry) =>
        entry.client_id === 'app'
          ? {
              ...entry,
              jwks_uri: APP.jwks_uri,
              redirect_uris: [
                ...(entry.redirect_uris ?? []),
                'http://localhost/cb',
              ],
            }
          : entry
      ),
    ],
  });
  return planImport(current, sandbox, {
    source: {
      type: 'sandbox',
      realmId: '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e70',
      select: ['/policies/mail/fromName'],
    },
    withheld: [
      {
        path: '/policies/posture/maxEnvironmentLaxity',
        reason: 'describes the environment',
      },
      {
        path: '/clients/app/redirect_uris/http:~1~1localhost~1cb',
        reason: 'adds a redirect URI that uses http or a loopback host',
      },
      // A client_id is the file's text: it cannot forge a line.
      {
        path: '/clients/evil\n\nNo change\u202e',
        reason: 'its environment is development',
      },
      // A URI the live realm stored before the realm file's rule (#515).
      {
        path: '/clients/app/redirect_uris/http:~1~1user:pw@localhost~1old',
        reason: 'removes a redirect URI that uses http or a loopback host',
      },
    ],
  });
}

describe("the text of a promotion's plan (#555)", () => {
  it('names the source, marks the selected change and lists what it withheld, each line printable', () => {
    const text = renderPlan(promotionPlan());
    const lines = text.split('\n');
    expect(lines[1]).toBe(
      'Source: the paired sandbox realm 018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e70; 1 environment-bound value selected, 4 withheld'
    );
    expect(text).toMatch(
      /mail\.fromName: "QAuth" → "Acme sandbox" {2}\[.*selected for promotion/u
    );
    expect(lines).toContain(
      'Withheld: environment-bound values not promoted (4)'
    );
    expect(lines).toContain(
      '  /policies/posture/maxEnvironmentLaxity  (describes the environment)'
    );
    expect(text).not.toContain('\u202e');
    expect(lines.filter((line) => line.startsWith('No change'))).toEqual([]);
    expect(lines.filter((line) => line.includes('evil'))).toHaveLength(1);
    expect(text).not.toContain('user:pw');
    expect(lines).toContain(
      '  /clients/app/redirect_uris/http:~1~1***@localhost~1old  (removes a redirect URI that uses http or a loopback host)'
    );
  });

  it('says nothing of a source or withheld values for a file', () => {
    const text = renderPlan(planImport(state(), file()));
    expect(text).not.toContain('Source:');
    expect(text).not.toContain('Withheld:');
    expect(text).not.toContain('selected for promotion');
  });
});
