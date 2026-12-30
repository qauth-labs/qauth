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
  type ReceivedRequest,
  serviceAccountKeyFile,
  testRuntime,
} from '../../testing/fake-server';

/**
 * `qauth realm split` against a fake admin API (ADR-019 Decision 1): what it
 * sends, what it prints and how it exits.
 */

const REALM = `/admin/v1-rc.0/realms/${REALM_ID}`;
const APPROVAL_ID = '0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b';
const NEW_REALM_ID = '0193a1b2-0000-7000-8000-0000000000aa';
const ENROLMENT_URL = `https://ops.example.test/ui/enrol#token=${'7c'.repeat(32)}`;

const key = serviceAccountKeyFile();
const credentials = { QAUTH_KEY_FILE: key.path, QAUTH_CLIENT_ID: CLIENT_ID };

const argv = [
  'realm',
  'split',
  '--realm',
  REALM_ID,
  '--name',
  'operator',
  '--new-issuer',
  'https://ops.example.test',
];

const approval = (status: string) => ({
  id: APPROVAL_ID,
  realmId: REALM_ID,
  status,
  approvalUrl: `https://auth.example.test/approvals/${REALM_ID}/${APPROVAL_ID}`,
  expiresAt: '2026-12-04T10:05:00Z',
  approvalsRequired: 1,
});

const splitAnswer = {
  id: NEW_REALM_ID,
  name: 'operator',
  enabled: true,
  operator: true,
  issuer: 'https://ops.example.test',
  hosts: [{ host: 'ops.example.test', kind: 'primary' }],
  sandboxOf: null,
  formerOperatorRealm: { id: REALM_ID, name: 'default' },
  enrolment: {
    accountId: '0193a1b2-0000-7000-8000-0000000000b1',
    grantId: '0193a1b2-0000-7000-8000-0000000000b2',
    role: 'security-admin',
    url: ENROLMENT_URL,
    expiresAt: '2026-12-04T11:00:00Z',
    approvesFrom: '2026-12-04T10:00:00Z',
  },
  revokedGrants: [
    '0193a1b2-0000-7000-8000-0000000000c1',
    '0193a1b2-0000-7000-8000-0000000000c2',
  ],
  stoppedServiceAccounts: [
    { id: '0193a1b2-0000-7000-8000-0000000000d1', name: 'ci-realm-import' },
  ],
  notices: ['Point ADMIN_ISSUER at https://ops.example.test.'],
};

/** A server that splits once the approval is carried. */
const approvedSplit = (): Record<string, Handler> => ({
  [`POST ${REALM}/split`]: (request) =>
    request.headers['qauth-approval'] === APPROVAL_ID
      ? json(201, splitAnswer)
      : problem(403, 'approval_required', 'This operation needs an approval.'),
  [`POST ${REALM}/approvals`]: () => json(201, approval('pending')),
  [`GET ${REALM}/approvals/${APPROVAL_ID}`]: () =>
    json(200, approval('approved')),
});

async function cli(
  args: string[],
  routes: Record<string, Handler>,
  options: { terminal?: boolean } = {}
) {
  const server = fakeServer(routes);
  const io = testRuntime(server.fetch, credentials, options);
  const code = await runCli(args, io.runtime);
  const admin = (suffix: string) =>
    server.received.filter((request) =>
      request.url.endsWith(`${REALM}${suffix}`)
    );
  return { code, ...io, received: server.received, admin };
}

const bodyOf = (request: ReceivedRequest | undefined) =>
  JSON.parse(request?.body ?? 'null') as Record<string, unknown>;

describe('qauth realm split', () => {
  it.each([
    [
      'no name',
      argv.slice(0, 4).concat(['--new-issuer', 'https://ops.example.test']),
      /--name/,
    ],
    ['no issuer', argv.slice(0, 6), /--new-issuer/],
    [
      'a realm that is no UUID',
      ['realm', 'split', '--realm', 'master', ...argv.slice(4)],
      /UUID/,
    ],
    ['--expires-in 0', [...argv, '--expires-in', '0'], /--expires-in/],
    ['--expires-in 1441', [...argv, '--expires-in', '1441'], /--expires-in/],
    ['--expires-in 1.5', [...argv, '--expires-in', '1.5'], /--expires-in/],
    [
      '--approval that is no UUID',
      [...argv, '--approval', '42'],
      /--approval must be a UUID/,
    ],
    [
      'a reason too long',
      [...argv, '--reason', 'x'.repeat(501)],
      /at most 500/,
    ],
  ])('exits 2 and sends nothing for %s', async (_, args, message) => {
    const result = await cli(args, approvedSplit());
    expect(result.code).toBe(EXIT.usage);
    expect(result.stderr()).toMatch(message);
    expect(result.received).toEqual([]);
  });

  it('refuses when standard output is not a terminal, and sends nothing', async () => {
    const result = await cli([...argv, '--wait'], approvedSplit(), {
      terminal: false,
    });
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr()).toContain('Nothing was sent');
    expect(result.stderr()).toContain('--print-secrets');
    expect(result.received).toEqual([]);
  });

  it('files the approval of exactly the refused split, prints its URL and exits 3', async () => {
    const result = await cli(
      [...argv, '--expires-in', '30', '--reason', 'OPS-694'],
      approvedSplit()
    );
    expect(result.code).toBe(EXIT.approvalRequired);
    const [split] = result.admin('/split');
    assert.isDefined(split);
    expect(bodyOf(split)).toEqual({
      name: 'operator',
      issuer: 'https://ops.example.test',
      enrolmentExpiresInMinutes: 30,
    });
    expect(split.headers).not.toHaveProperty('qauth-approval');
    expect(bodyOf(result.admin('/approvals')[0])).toEqual({
      operation: 'realms.operator.split',
      body: bodyOf(split),
      reason: 'OPS-694',
    });
    expect(result.stdout()).toContain(
      'The split is a security operation, so it needs an approval.'
    );
    expect(result.stdout()).toContain(
      `Approve it at: ${approval('pending').approvalUrl}`
    );
    expect(result.stdout()).toContain(
      `run the split again with --approval ${APPROVAL_ID}; add --wait to wait for it there.`
    );
    expect(result.stdout()).not.toContain(ENROLMENT_URL);
  });

  it('sends no enrolmentExpiresInMinutes without --expires-in', async () => {
    const result = await cli(argv, approvedSplit());
    expect(bodyOf(result.admin('/split')[0])).toEqual({
      name: 'operator',
      issuer: 'https://ops.example.test',
    });
  });

  it('splits with --approval, carrying QAuth-Approval, and prints what it did', async () => {
    const result = await cli(
      [...argv, '--approval', APPROVAL_ID],
      approvedSplit()
    );
    expect(result.code).toBe(EXIT.ok);
    expect(result.admin('/approvals')).toEqual([]);
    const [split] = result.admin('/split');
    assert.isDefined(split);
    expect(split.headers['qauth-approval']).toBe(APPROVAL_ID);
    const stdout = result.stdout();
    expect(stdout).toContain(
      `Split the operator realm: realm operator (${NEW_REALM_ID}) is the operator realm now.`
    );
    expect(stdout).toContain('  host: ops.example.test (primary)');
    expect(stdout).toContain(
      `The former operator realm, default (${REALM_ID}), keeps its host`
    );
    expect(stdout).toContain('Revoked 2 admin grants.');
    expect(stdout).toContain(
      '  ci-realm-import (0193a1b2-0000-7000-8000-0000000000d1)'
    );
    expect(stdout).toContain('service-accounts create');
    expect(stdout).toContain(
      'The service account that ran this split lived in the former'
    );
    expect(stdout).toContain(
      '\nPoint ADMIN_ISSUER at https://ops.example.test.\n'
    );
    expect(stdout.split(ENROLMENT_URL)).toHaveLength(2);
    expect(stdout).not.toContain('Standard output is not a terminal');
    // The block ends standard output, exactly.
    const block =
      '----- BEGIN QAUTH ADMIN ENROLMENT -----\n' +
      'account_id: 0193a1b2-0000-7000-8000-0000000000b1\n' +
      'grant_id: 0193a1b2-0000-7000-8000-0000000000b2\n' +
      'role: security-admin\n' +
      'expires_at: 2026-12-04T11:00:00Z\n' +
      'approves_from: 2026-12-04T10:00:00Z\n' +
      `url: ${ENROLMENT_URL}\n` +
      '----- END QAUTH ADMIN ENROLMENT -----\n';
    expect(stdout.slice(-block.length)).toBe(block);
    expect(result.stderr()).not.toContain(ENROLMENT_URL);
  });

  it('with --wait, reads the approval until it is approved, then splits', async () => {
    const statuses = ['pending', 'approved'];
    const result = await cli([...argv, '--wait'], {
      ...approvedSplit(),
      [`GET ${REALM}/approvals/${APPROVAL_ID}`]: () =>
        json(200, approval(statuses.shift() ?? 'approved')),
    });
    expect(result.code).toBe(EXIT.ok);
    expect(result.admin(`/approvals/${APPROVAL_ID}`)).toHaveLength(2);
    const splits = result.admin('/split');
    expect(splits).toHaveLength(2);
    expect(splits[1]?.headers['qauth-approval']).toBe(APPROVAL_ID);
    expect(bodyOf(splits[1])).toEqual(bodyOf(splits[0]));
    expect(result.stderr()).toContain(
      `Waiting for the approval ${APPROVAL_ID}`
    );
    expect(result.stdout()).toContain('BEGIN QAUTH ADMIN ENROLMENT');
  });

  it('with --wait, exits 1 when the approval is declined', async () => {
    const result = await cli([...argv, '--wait'], {
      ...approvedSplit(),
      [`GET ${REALM}/approvals/${APPROVAL_ID}`]: () =>
        json(200, approval('denied')),
    });
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr()).toContain(
      `The approval ${APPROVAL_ID} was declined: nothing was applied. Run the split again to file a new one.`
    );
    expect(result.admin('/split')).toHaveLength(1);
  });

  it('prints the URL where standard output is not a terminal with --print-secrets, and warns', async () => {
    const result = await cli(
      [...argv, '--approval', APPROVAL_ID, '--print-secrets'],
      approvedSplit(),
      {
        terminal: false,
      }
    );
    expect(result.code).toBe(EXIT.ok);
    expect(result.stdout().split(ENROLMENT_URL)).toHaveLength(2);
    expect(result.stdout()).toContain('Standard output is not a terminal');
  });

  it('exits 1 with the problem of a 409', async () => {
    const result = await cli(argv, {
      [`POST ${REALM}/split`]: () =>
        problem(409, 'conflict', 'The operator realm is split already.'),
    });
    expect(result.code).toBe(EXIT.error);
    expect(result.stderr()).toBe(
      'qauth: The split was refused: The operator realm is split already. (HTTP 409, conflict, trace req-test)\n'
    );
    expect(result.admin('/approvals')).toEqual([]);
  });
});
