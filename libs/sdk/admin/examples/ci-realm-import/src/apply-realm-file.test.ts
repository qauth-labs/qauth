/**
 * The example against the stand-in: `npm test` runs this with Node's own test
 * runner (`node --test`).
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { ApprovalError, createAdminClient } from '@qauth-labs/admin';

import { applyRealmFile } from './apply-realm-file.js';
import {
  ADMIN_URL,
  CLIENT_SECRET,
  createFakeAdmin,
  ISSUER,
  REALM_ID,
  WORKLOAD_TOKEN,
} from './fake-admin.js';

const FILE = {
  format: 'urn:qauth:realm-file:v1-rc.0',
  clients: [{ clientId: 'ci-deployer' }],
};

function setup({ secretClient = false } = {}) {
  const fake = createFakeAdmin({ secretClient });
  const client = createAdminClient({
    baseUrl: ADMIN_URL,
    auth: {
      method: 'workload_token',
      issuer: ISSUER,
      workloadToken: () => WORKLOAD_TOKEN,
      scopes: ['qauth:admin:read', 'qauth:admin:write', 'qauth:admin:security'],
    },
    fetch: fake.fetch,
  });
  return { fake, client };
}

test('applies the plan once a human approved it', async () => {
  const { fake, client } = setup();
  fake.approveAfter(2);
  const lines: string[] = [];
  const result = await applyRealmFile({
    client,
    realmId: REALM_ID,
    file: FILE,
    reason: 'CI applies realms/acme.json',
    approvalIntervalMs: 5,
    report: (line) => lines.push(line),
  });
  assert.deepEqual(result, {
    applied: true,
    digest: 'sha256:2f1c0a7e',
    changes: 1,
    secrets: 0,
  });
  assert.equal(fake.applied(), 1);
  assert.ok(lines.some((line) => line.includes(`/approvals/${REALM_ID}/`)));
  // Nothing the job reports holds the admin token.
  assert.ok(lines.every((line) => !line.includes('admin-token')));
});

test('fails with a typed error, and applies nothing, when nobody approves in time', async () => {
  const { fake, client } = setup();
  await assert.rejects(
    applyRealmFile({
      client,
      realmId: REALM_ID,
      file: FILE,
      reason: 'CI applies realms/acme.json',
      approvalTimeoutMs: 40,
      approvalIntervalMs: 5,
    }),
    (error: unknown) =>
      error instanceof ApprovalError && error.reason === 'timeout'
  );
  assert.equal(fake.applied(), 0);
});

test('refuses, before applying, a plan that creates a client with a secret and no place to keep it', async () => {
  const { fake, client } = setup({ secretClient: true });
  await assert.rejects(
    applyRealmFile({
      client,
      realmId: REALM_ID,
      file: FILE,
      reason: 'CI applies realms/acme.json',
    }),
    /nothing was applied/
  );
  assert.equal(fake.applied(), 0);
  assert.ok(
    fake.requests.every((request) => !request.endsWith('/imports/apply'))
  );
});

test('hands the secrets of the clients it creates to keepSecrets, never to its report', async () => {
  const { fake, client } = setup({ secretClient: true });
  fake.approveAfter(1);
  const lines: string[] = [];
  const kept: unknown[] = [];
  const result = await applyRealmFile({
    client,
    realmId: REALM_ID,
    file: FILE,
    reason: 'CI applies realms/acme.json',
    approvalIntervalMs: 5,
    report: (line) => lines.push(line),
    keepSecrets: async (secrets) => {
      kept.push(...secrets);
    },
  });
  assert.equal(result.secrets, 1);
  assert.deepEqual(kept, [
    { id: 'client-1', client_id: 'ci-deployer', clientSecret: CLIENT_SECRET },
  ]);
  assert.ok(lines.every((line) => !line.includes(CLIENT_SECRET)));
});
