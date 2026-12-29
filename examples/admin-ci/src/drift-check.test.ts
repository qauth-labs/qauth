import type { AdminClient, AdminSchemas } from '@qauth-labs/admin';
import { describe, expect, it } from 'vitest';

import { checkRealmDrift, describeChange } from './drift-check.js';

const change = (
  overrides: Partial<AdminSchemas.AdminImportChange>
): AdminSchemas.AdminImportChange =>
  ({
    section: 'clients',
    key: 'web',
    path: 'redirect_uris',
    op: 'update',
    before: ['https://old.example.com/callback'],
    after: ['https://new.example.com/callback'],
    direction: 'neutral',
    class: 'security',
    effects: ['credential-path'],
    ...overrides,
  }) as AdminSchemas.AdminImportChange;

/** A stand-in for the admin client: answers one plan and records the request. */
function planning(
  changes: AdminSchemas.AdminImportChange[],
  warnings: string[] = []
) {
  const requests: unknown[] = [];
  const client = {
    realms: {
      imports: {
        plan: async (request: unknown) => {
          requests.push(request);
          return {
            kind: 'done',
            status: 200,
            etag: undefined,
            data: { digest: 'sha-digest', changes, warnings },
          };
        },
      },
    },
  } as unknown as AdminClient;
  return { client, requests };
}

describe('describeChange', () => {
  it('names the operation, the item and the field, and no value', () => {
    const line = describeChange(change({}));
    expect(line).toBe('update clients/web redirect_uris');
    expect(line).not.toContain('example.com');
  });

  it('names a policy by its path, and a whole item without one', () => {
    expect(
      describeChange(
        change({ section: 'policies', key: null, path: 'password.minScore' })
      )
    ).toBe('update policies password.minScore');
    expect(describeChange(change({ op: 'delete', key: 'old', path: '' }))).toBe(
      'delete clients/old'
    );
  });
});

describe('checkRealmDrift', () => {
  it('plans a pruning dry run of the file, which changes nothing', async () => {
    const { client, requests } = planning([]);
    const file = { format: 'urn:qauth:realm-file:v1-rc.0', realm: 'master' };
    const report = await checkRealmDrift({ client, realmId: 'realm-1', file });
    expect(requests).toEqual([
      {
        path: { realmId: 'realm-1' },
        body: { mode: 'dry-run', file, prune: true },
      },
    ]);
    expect(report).toEqual({
      inSync: true,
      digest: 'sha-digest',
      differences: [],
      warnings: [],
    });
  });

  it('reports each difference of a plan that has changes', async () => {
    const { client } = planning(
      [change({}), change({ op: 'create', key: 'new', path: '' })],
      ['a warning']
    );
    const report = await checkRealmDrift({
      client,
      realmId: 'realm-1',
      file: {},
    });
    expect(report.inSync).toBe(false);
    expect(report.differences).toEqual([
      'update clients/web redirect_uris',
      'create clients/new',
    ]);
    expect(report.warnings).toEqual(['a warning']);
  });
});
