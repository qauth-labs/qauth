import { readdirSync, readFileSync } from 'node:fs';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { assert, describe, expect, it } from 'vitest';

import { runCli } from '../../cli';
import { EXIT } from '../../exit-codes';
import {
  CLIENT_ID,
  fakeServer,
  type Handler,
  json,
  problem,
  REALM_ID,
  realmFileOnDisk,
  type ReceivedRequest,
  serviceAccountKeyFile,
  testRuntime,
} from '../../testing/fake-server';
import { APPROVAL_POLL_INTERVAL_MS } from './import';
import type { ImportChange, ImportPlan } from './plan-text';

/**
 * `qauth realm export`, `diff` and `import` against a fake admin API (#532):
 * what each sends, what it prints and how it exits. The integration suite
 * runs them against the real server.
 */

const REALM = `/admin/v1-rc.0/realms/${REALM_ID}`;
const APPROVAL_ID = '0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b';
const DIGEST = 'Bv0n5Yb3m1q3h2c0X9n8Q0r7wFh8m2Lr1kX6l3e8y4A';
const SECRET = '9f'.repeat(32);

const key = serviceAccountKeyFile();
const credentials = { QAUTH_KEY_FILE: key.path, QAUTH_CLIENT_ID: CLIENT_ID };
const realmFile = {
  realm: 'acme',
  clients: [{ client_id: 'portal', name: 'Portal' }],
};

const change = (overrides: Partial<ImportChange> = {}): ImportChange => ({
  section: 'clients',
  key: 'portal',
  path: 'name',
  op: 'update',
  before: 'Old portal',
  after: 'Portal',
  direction: 'neutral',
  class: 'write',
  effects: [],
  permissions: ['clients.write'],
  scopes: ['qauth:admin:write'],
  secret: false,
  environmentBound: false,
  needsSecret: false,
  ...overrides,
});

const planWith = (changes: ImportChange[]): ImportPlan => {
  const security = changes.some((entry) => entry.class === 'security');
  return {
    realmId: REALM_ID,
    baseVersion: 3,
    prune: false,
    digest: DIGEST,
    class: security ? 'security' : 'write',
    effects: security ? ['redirect'] : [],
    permissions: changes.length === 0 ? [] : ['clients.write'],
    scopes: changes.length === 0 ? [] : ['qauth:admin:write'],
    approvalRequired: security,
    secretsToSet: [],
    warnings: [],
    changes,
    onlyInRealm: [],
  };
};

const widened = change({
  path: 'redirect_uris',
  before: ['https://portal.example.com/cb'],
  after: ['https://portal.example.com/cb', 'https://portal.example.com/other'],
  direction: 'loosening',
  class: 'security',
  effects: ['redirect'],
});

const approval = (status: string) => ({
  id: APPROVAL_ID,
  realmId: REALM_ID,
  status,
  approvalUrl: `https://auth.example.test/approvals/${REALM_ID}/${APPROVAL_ID}`,
  expiresAt: '2026-12-04T10:05:00Z',
  approvalsRequired: 1,
});

async function cli(
  argv: string[],
  routes: Record<string, Handler>,
  options: { terminal?: boolean } = {}
) {
  const server = fakeServer(routes);
  const io = testRuntime(server.fetch, credentials, options);
  const code = await runCli(argv, io.runtime);
  const admin = (suffix: string) =>
    server.received.filter((request) =>
      request.url.endsWith(`${REALM}${suffix}`)
    );
  return { code, ...io, received: server.received, admin };
}

const bodyOf = (request: ReceivedRequest | undefined) =>
  JSON.parse(request?.body ?? 'null') as Record<string, unknown>;

describe('qauth realm export', () => {
  const text =
    '{\n  "format": "urn:qauth:realm-file:v1-rc.0",\n  "realm": "acme"\n}\n';
  const routes = {
    [`GET ${REALM}/realm-file`]: () =>
      new Response(text, {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  };

  it('prints the realm file as the admin API answers it', async () => {
    const result = await cli(['realm', 'export', '--realm', REALM_ID], routes);
    expect(result.code).toBe(EXIT.ok);
    expect(result.stdout()).toBe(text);
  });

  it('writes it to --out, byte for byte', async () => {
    const out = join(
      mkdtempSync(join(tmpdir(), 'qauth-cli-')),
      'acme.realm.json'
    );
    const result = await cli(
      ['realm', 'export', '--realm', REALM_ID, '--out', out],
      routes
    );
    expect(result.code).toBe(EXIT.ok);
    expect(readFileSync(out, 'utf8')).toBe(text);
    expect(result.stdout()).toBe('');
    expect(result.stderr()).toContain(`to ${out}`);
  });

  it('exits 1 with the problem the admin API answered', async () => {
    const result = await cli(['realm', 'export', '--realm', REALM_ID], {
      [`GET ${REALM}/realm-file`]: () =>
        problem(403, 'forbidden', 'Missing realms.export.'),
    });
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr()).toBe(
      'qauth: The export was refused: Missing realms.export. (HTTP 403, forbidden, trace req-test)\n'
    );
  });
});

describe('qauth realm diff', () => {
  const file = realmFileOnDisk(realmFile);
  const routesFor = (plan: ImportPlan) => ({
    [`POST ${REALM}/imports`]: () => json(200, plan),
  });

  it('sends the file to the dry run and prints the plan; exits 0 on an empty plan with --exit-code', async () => {
    const result = await cli(
      ['realm', 'diff', '--realm', REALM_ID, '--file', file, '--exit-code'],
      routesFor(planWith([]))
    );
    expect(result.code).toBe(EXIT.ok);
    expect(bodyOf(result.admin('/imports')[0])).toEqual({
      mode: 'dry-run',
      prune: false,
      file: realmFile,
    });
    expect(result.stdout()).toContain('No change: the file matches the realm.');
  });

  it('exits 4 with --exit-code when the plan is not empty, 0 without it', async () => {
    const plan = planWith([change(), widened]);
    const pending = await cli(
      [
        'realm',
        'diff',
        '--realm',
        REALM_ID,
        '--file',
        file,
        '--exit-code',
        '--prune',
      ],
      routesFor(plan)
    );
    expect(pending.code).toBe(EXIT.changesPending);
    expect(bodyOf(pending.admin('/imports')[0])['prune']).toBe(true);
    expect(pending.stdout()).toContain(
      '2 changes: 1 loosening (marked !), 0 tightening, 1 neutral'
    );
    expect(pending.stdout()).toContain(
      '  ~ portal name: "Old portal" → "Portal"  [neutral; write]'
    );
    expect(pending.stdout()).toContain('! ~ portal redirect_uris: ');
    expect(pending.stdout()).toContain('[loosening; security: redirect]');

    const plain = await cli(
      ['realm', 'diff', '--realm', REALM_ID, '--file', file],
      routesFor(plan)
    );
    expect(plain.code).toBe(EXIT.ok);
  });

  /** A plan of `changes` for a realm that also has the client `added` and a role. */
  const planBeside = (changes: ImportChange[]): ImportPlan => ({
    ...planWith(changes),
    onlyInRealm: [
      { section: 'clients', key: 'added' },
      { section: 'roles', key: 'added/editor' },
    ],
  });
  const diffArgs = (...flags: string[]) => [
    'realm',
    'diff',
    '--realm',
    REALM_ID,
    '--file',
    file,
    ...flags,
  ];

  it('exits 4 with --exit-code when only the realm has an item, and names it (#1839)', async () => {
    const drifted = await cli(
      diffArgs('--exit-code'),
      routesFor(planBeside([]))
    );
    expect(drifted.code).toBe(EXIT.changesPending);
    expect(drifted.stdout()).toContain(
      [
        'No change, but the realm has items that the file leaves out.',
        '',
        'Only in the realm: the file leaves these out, and they stay (2)',
        '  clients: added',
        '  roles: added/editor',
        '',
      ].join('\n')
    );
    expect(drifted.stdout()).not.toContain('the file matches the realm');
    expect(drifted.stderr()).toBe('');

    const plain = await cli(diffArgs(), routesFor(planBeside([])));
    expect(plain.code).toBe(EXIT.ok);
    expect(plain.stdout()).toBe(drifted.stdout());
  });

  it('prints such an item and does not count it with --partial, and still counts a change (#1839)', async () => {
    const part = await cli(
      diffArgs('--exit-code', '--partial'),
      routesFor(planBeside([]))
    );
    expect(part.code).toBe(EXIT.ok);
    expect(part.stdout()).toContain('  clients: added\n');

    const changed = await cli(
      diffArgs('--exit-code', '--partial'),
      routesFor(planBeside([change()]))
    );
    expect(changed.code).toBe(EXIT.changesPending);
  });

  it('says on standard error that a server does not report such items, and counts the changes alone (#1839)', async () => {
    const notice =
      'This server does not report the items that only the realm has, such as a client added by hand: --exit-code counts the changes alone.\n';
    const { onlyInRealm: _, ...earlier } = planWith([]);
    const same = await cli(diffArgs('--exit-code'), routesFor(earlier));
    expect(same.code).toBe(EXIT.ok);
    expect(same.stderr()).toBe(notice);

    const json = await cli(
      diffArgs('--exit-code', '--json'),
      routesFor({ ...earlier, changes: [change()] })
    );
    expect(json.code).toBe(EXIT.changesPending);
    expect(json.stderr()).toBe(notice);
    expect(JSON.parse(json.stdout())).not.toHaveProperty('onlyInRealm');

    // Without --exit-code nothing is counted; a plan that prunes holds a
    // deletion for each such item.
    const plain = await cli(diffArgs(), routesFor(earlier));
    expect(plain.stderr()).toBe('');
    const pruned = await cli(
      diffArgs('--exit-code', '--prune'),
      routesFor({ ...earlier, prune: true })
    );
    expect(pruned.code).toBe(EXIT.ok);
    expect(pruned.stderr()).toBe('');
  });

  it('exits 1 for an answer whose onlyInRealm is no list', async () => {
    const result = await cli(
      diffArgs('--exit-code'),
      routesFor({ ...planWith([]), onlyInRealm: {} } as unknown as ImportPlan)
    );
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr()).toContain('answered no import plan');
  });

  it('prints the plan exactly as the API answers it with --json', async () => {
    const plan = planBeside([change()]);
    const result = await cli(
      ['realm', 'diff', '--realm', REALM_ID, '--file', file, '--json'],
      routesFor(plan)
    );
    expect(result.stdout()).toBe(`${JSON.stringify(plan)}\n`);
  });

  it('applies nothing: it sends no apply', async () => {
    const result = await cli(
      ['realm', 'diff', '--realm', REALM_ID, '--file', file],
      routesFor(planWith([widened]))
    );
    expect(result.admin('/imports/apply')).toEqual([]);
    expect(result.admin('/approvals')).toEqual([]);
  });

  it('exits 1 for a file that is not JSON, and sends nothing', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'qauth-cli-'));
    const broken = join(dir, 'broken.json');
    const { writeFileSync } = await import('node:fs');
    writeFileSync(broken, '{"realm": ');
    const result = await cli(
      ['realm', 'diff', '--realm', REALM_ID, '--file', broken],
      {}
    );
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr()).toContain('is not JSON');
    expect(result.received).toEqual([]);
  });

  it('lists the members a 422 names', async () => {
    const result = await cli(
      ['realm', 'diff', '--realm', REALM_ID, '--file', file],
      {
        [`POST ${REALM}/imports`]: () =>
          new Response(
            JSON.stringify({
              status: 422,
              code: 'unprocessable_content',
              detail: 'The realm file is refused.',
              errors: [
                {
                  pointer: '/file/clients/0/grant_types',
                  message: 'is required',
                },
              ],
            }),
            { status: 422 }
          ),
      }
    );
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr()).toContain(
      '  /file/clients/0/grant_types: is required'
    );
  });
});

describe('qauth realm import', () => {
  const file = realmFileOnDisk(realmFile);
  const argv = ['realm', 'import', '--realm', REALM_ID, '--file', file];

  it('applies a plan with no security change at once, naming its digest', async () => {
    const plan = planWith([change()]);
    const result = await cli(argv, {
      [`POST ${REALM}/imports`]: () => json(200, plan),
      [`POST ${REALM}/imports/apply`]: () =>
        json(200, { ...plan, createdClientSecrets: [] }),
    });
    expect(result.code).toBe(EXIT.ok);
    const [apply] = result.admin('/imports/apply');
    assert.isDefined(apply);
    expect(bodyOf(apply)).toEqual({
      mode: 'apply',
      prune: false,
      planDigest: DIGEST,
      file: realmFile,
    });
    expect(apply.headers['if-match']).toBe(`"${DIGEST}"`);
    expect(apply.headers).not.toHaveProperty('qauth-approval');
    expect(result.stdout()).toContain(
      `Applied plan ${DIGEST}: 1 change to realm ${REALM_ID}.`
    );
    expect(result.stdout()).not.toContain('CLIENT SECRETS');
    expect(result.admin('/approvals')).toEqual([]);
  });

  it('applies nothing for an empty plan', async () => {
    const result = await cli(argv, {
      [`POST ${REALM}/imports`]: () => json(200, planWith([])),
    });
    expect(result.code).toBe(EXIT.ok);
    expect(result.admin('/imports/apply')).toEqual([]);
  });

  it('names what only the realm has, and applies nothing for it (#1839)', async () => {
    const result = await cli(argv, {
      [`POST ${REALM}/imports`]: () =>
        json(200, {
          ...planWith([]),
          onlyInRealm: [{ section: 'clients', key: 'added' }],
        }),
    });
    expect(result.code).toBe(EXIT.ok);
    expect(result.stdout()).toContain('  clients: added\n');
    expect(result.admin('/imports/apply')).toEqual([]);
  });

  it('files the approval of exactly the refused request, prints its URL and exits 3', async () => {
    const plan = planWith([widened]);
    const result = await cli([...argv, '--reason', 'Ticket OPS-532'], {
      [`POST ${REALM}/imports`]: () => json(200, plan),
      [`POST ${REALM}/imports/apply`]: () =>
        problem(403, 'approval_required', 'This operation needs an approval.'),
      [`POST ${REALM}/approvals`]: () => json(201, approval('pending')),
    });
    expect(result.code).toBe(EXIT.approvalRequired);
    const [apply] = result.admin('/imports/apply');
    expect(bodyOf(result.admin('/approvals')[0])).toEqual({
      operation: 'realms.imports.apply',
      body: bodyOf(apply),
      reason: 'Ticket OPS-532',
    });
    expect(result.stdout()).toContain(
      `Approve it at: ${approval('pending').approvalUrl}`
    );
    expect(result.stdout()).toContain(
      `run the import again with --approval ${APPROVAL_ID}; add --wait to wait for it there.`
    );
  });

  it('applies with --approval once the approval is given', async () => {
    const plan = planWith([widened]);
    const result = await cli([...argv, '--approval', APPROVAL_ID], {
      [`POST ${REALM}/imports`]: () => json(200, plan),
      [`POST ${REALM}/imports/apply`]: (request) =>
        request.headers['qauth-approval'] === APPROVAL_ID
          ? json(200, { ...plan, createdClientSecrets: [] })
          : problem(403, 'approval_required', 'needs an approval'),
    });
    expect(result.code).toBe(EXIT.ok);
    expect(result.admin('/approvals')).toEqual([]);
  });

  it('with --wait, reads the approval until it is approved, then applies with QAuth-Approval', async () => {
    const plan = planWith([widened]);
    const statuses = ['pending', 'pending', 'approved'];
    const result = await cli([...argv, '--wait'], {
      [`POST ${REALM}/imports`]: () => json(200, plan),
      [`POST ${REALM}/imports/apply`]: (request) =>
        request.headers['qauth-approval'] === APPROVAL_ID
          ? json(200, { ...plan, createdClientSecrets: [] })
          : problem(403, 'approval_required', 'needs an approval'),
      [`POST ${REALM}/approvals`]: () => json(201, approval('pending')),
      [`GET ${REALM}/approvals/${APPROVAL_ID}`]: () =>
        json(200, approval(statuses.shift() ?? 'approved')),
    });
    expect(result.code).toBe(EXIT.ok);
    expect(result.admin(`/approvals/${APPROVAL_ID}`)).toHaveLength(3);
    const applies = result.admin('/imports/apply');
    expect(applies).toHaveLength(2);
    expect(applies[1]?.headers['qauth-approval']).toBe(APPROVAL_ID);
    expect(bodyOf(applies[1])).toEqual(bodyOf(applies[0]));
    expect(result.stderr()).toContain(
      `Waiting for the approval ${APPROVAL_ID}`
    );
    expect(APPROVAL_POLL_INTERVAL_MS).toBe(5000);
  });

  it.each([
    ['denied', 'was declined'],
    ['cancelled', 'was withdrawn'],
    ['expired', 'expired before it was approved'],
  ])(
    'with --wait, exits 1 when the approval is %s, and applies nothing more',
    async (status, words) => {
      const plan = planWith([widened]);
      const result = await cli([...argv, '--wait'], {
        [`POST ${REALM}/imports`]: () => json(200, plan),
        [`POST ${REALM}/imports/apply`]: () =>
          problem(403, 'approval_required', 'needs one'),
        [`POST ${REALM}/approvals`]: () => json(201, approval('pending')),
        [`GET ${REALM}/approvals/${APPROVAL_ID}`]: () =>
          json(200, approval(status)),
      });
      expect(result.code).toBe(EXIT.error);
      expect(result.stderr()).toContain(
        `The approval ${APPROVAL_ID} ${words}: nothing was applied.`
      );
      expect(result.admin('/imports/apply')).toHaveLength(1);
    }
  );

  it('with --wait, gives up once the approval is past its expiry', async () => {
    const plan = planWith([widened]);
    const result = await cli([...argv, '--wait'], {
      [`POST ${REALM}/imports`]: () => json(200, plan),
      [`POST ${REALM}/imports/apply`]: () =>
        problem(403, 'approval_required', 'needs one'),
      [`POST ${REALM}/approvals`]: () => json(201, approval('pending')),
      [`GET ${REALM}/approvals/${APPROVAL_ID}`]: () =>
        json(200, approval('pending')),
    });
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr()).toContain('expired before it was approved');
    // Five minutes, read every five seconds.
    expect(
      result.admin(`/approvals/${APPROVAL_ID}`).length
    ).toBeLessThanOrEqual(61);
  });

  it('exits 1 when an approved approval is refused for this import', async () => {
    const plan = planWith([widened]);
    const result = await cli([...argv, '--approval', APPROVAL_ID], {
      [`POST ${REALM}/imports`]: () => json(200, plan),
      [`POST ${REALM}/imports/apply`]: () =>
        problem(403, 'approval_required', 'needs one'),
      [`GET ${REALM}/approvals/${APPROVAL_ID}`]: () =>
        json(200, approval('approved')),
    });
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr()).toContain('is approved, but not for this import');
    expect(result.admin('/imports/apply')).toHaveLength(1);
  });

  it('exits 1 and says to plan again when the realm moved since the dry run', async () => {
    const plan = planWith([change()]);
    const result = await cli(argv, {
      [`POST ${REALM}/imports`]: () => json(200, plan),
      [`POST ${REALM}/imports/apply`]: () =>
        problem(409, 'plan_changed', 'The plan changed.'),
    });
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr()).toContain('plan_changed');
    expect(result.stderr()).toContain('run the import again');
  });

  /** A plan that creates `billing`, which gets a secret, and the server that applies it once approved. */
  const billingPlan = planWith([
    change({
      key: 'billing',
      path: '',
      op: 'create',
      class: 'security',
      needsSecret: true,
    }),
  ]);
  const billingRoutes = (plan: ImportPlan): Record<string, Handler> => ({
    [`POST ${REALM}/imports`]: () => json(200, plan),
    [`POST ${REALM}/imports/apply`]: (request) =>
      request.headers['qauth-approval'] === APPROVAL_ID
        ? json(200, {
            ...plan,
            createdClientSecrets: [
              {
                id: '0193a1b2-0000-7000-8000-000000000001',
                client_id: 'billing',
                clientSecret: SECRET,
              },
            ],
          })
        : problem(403, 'approval_required', 'needs one'),
    [`POST ${REALM}/approvals`]: () => json(201, approval('pending')),
    [`GET ${REALM}/approvals/${APPROVAL_ID}`]: () =>
      json(200, approval('approved')),
  });

  it('refuses a plan that creates a client with a secret when standard output is not a terminal, and applies nothing', async () => {
    const path = realmFileOnDisk(realmFile);
    const result = await cli(
      ['realm', 'import', '--realm', REALM_ID, '--file', path, '--wait'],
      billingRoutes(billingPlan),
      { terminal: false }
    );
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr()).toContain(
      'creates a client that authenticates with a secret (billing)'
    );
    expect(result.stderr()).toContain('--print-secrets');
    expect(result.admin('/imports/apply')).toEqual([]);
    expect(result.admin('/approvals')).toEqual([]);
    expect(result.stdout()).not.toContain(SECRET);
  });

  it('prints the secret where standard output is not a terminal with --print-secrets', async () => {
    const path = realmFileOnDisk(realmFile);
    const result = await cli(
      [
        'realm',
        'import',
        '--realm',
        REALM_ID,
        '--file',
        path,
        '--wait',
        '--print-secrets',
      ],
      billingRoutes(billingPlan),
      { terminal: false }
    );
    expect(result.code).toBe(EXIT.ok);
    expect(result.stdout().split(SECRET)).toHaveLength(2);
    expect(result.stdout()).toContain('Standard output is not a terminal');
  });

  it("prints a created client's secret once, in a labeled block on stdout, and writes no file", async () => {
    const dir = mkdtempSync(join(tmpdir(), 'qauth-cli-'));
    const path = realmFileOnDisk(realmFile, dir);
    const plan = billingPlan;
    const result = await cli(
      ['realm', 'import', '--realm', REALM_ID, '--file', path, '--wait'],
      {
        [`POST ${REALM}/imports`]: () => json(200, plan),
        [`POST ${REALM}/imports/apply`]: (request) =>
          request.headers['qauth-approval'] === APPROVAL_ID
            ? json(200, {
                ...plan,
                createdClientSecrets: [
                  {
                    id: '0193a1b2-0000-7000-8000-000000000001',
                    client_id: 'billing',
                    clientSecret: SECRET,
                  },
                ],
              })
            : problem(403, 'approval_required', 'needs one'),
        [`POST ${REALM}/approvals`]: () => json(201, approval('pending')),
        [`GET ${REALM}/approvals/${APPROVAL_ID}`]: () =>
          json(200, approval('approved')),
      }
    );
    expect(result.code).toBe(EXIT.ok);
    const stdout = result.stdout();
    expect(stdout.split(SECRET)).toHaveLength(2);
    expect(stdout).not.toContain('Standard output is not a terminal');
    expect(stdout).toMatch(
      new RegExp(
        `----- BEGIN QAUTH CLIENT SECRETS -----\nclient_id: billing\nid: 0193a1b2-0000-7000-8000-000000000001\nclient_secret: ${SECRET}\n----- END QAUTH CLIENT SECRETS -----\n$`
      )
    );
    expect(result.stderr()).not.toContain(SECRET);
    expect(readdirSync(dir)).toEqual(['realm.json']);
    expect(readFileSync(path, 'utf8')).not.toContain(SECRET);
  });
});
