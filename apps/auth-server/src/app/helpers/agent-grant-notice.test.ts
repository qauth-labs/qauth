import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

const { env } = vi.hoisted(() => ({
  env: {
    DYNAMIC_CLIENT_BADGE_DAYS: 30,
    DEVICE_LOCATION_DB_PATH: undefined as string | undefined,
    DEVICE_NETWORK_DB_PATH: undefined as string | undefined,
  },
}));
vi.mock('../../config/env', () => ({ env }));

import { buildMmdb } from '../../testing/mmdb-writer';
import { tellOfAgentGrant } from './agent-grant-notice';
import type { ClientDisplaySource } from './client-display';

const REALM = {
  id: '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e01',
  issuer: 'https://auth.example.com',
};
const USER = '0190d7a2-1111-7000-8000-000000000001';
const ADDRESS = 'owner@example.com';
const FIREFOX_ON_LINUX =
  'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0 <b>evil</b>';

const AGENT: ClientDisplaySource = {
  clientId: 'agent-app',
  name: 'Example Agent',
  metadata: null,
  dynamicRegisteredAt: null,
  createdAt: 1_790_000_000_000,
  provisionedByOperator: true,
  verifiedDomain: 'agent.example.com',
};

function harness() {
  const ownContactAddress = vi.fn(async (): Promise<string | null> => ADDRESS);
  const securityNotices = { inc: vi.fn() };
  const mailer = { sendUncounted: vi.fn() };
  const error = vi.fn();
  const fastify = {
    repositories: { users: { ownContactAddress } },
    metrics: { securityNotices },
    log: { error },
  } as never;
  const tell = (
    client: ClientDisplaySource = AGENT,
    from: { ip?: string; userAgent?: string } = {}
  ) =>
    tellOfAgentGrant(
      fastify,
      {
        realm: REALM,
        ip: from.ip ?? '192.0.2.10',
        headers:
          from.userAgent === undefined ? {} : { 'user-agent': from.userAgent },
        log: { error, warn: vi.fn() },
      } as never,
      mailer,
      { userId: USER, client, remembered: true }
    );
  return { ownContactAddress, securityNotices, mailer, error, tell };
}

describe('the notice of a new agent grant (#1688)', () => {
  let dir: string;

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'agent-grant-notice-'));
    env.DEVICE_LOCATION_DB_PATH = join(dir, 'city.mmdb');
    await writeFile(
      env.DEVICE_LOCATION_DB_PATH,
      buildMmdb({
        ipVersion: 6,
        entries: [
          {
            network: '192.0.2.0/24',
            data: {
              country: { iso_code: 'DE', names: { en: 'Germany' } },
              subdivisions: [{ iso_code: 'BE', names: { en: 'Berlin' } }],
            },
          },
        ],
      })
    );
  });

  afterAll(() => rm(dir, { recursive: true, force: true }));

  it('mails the contact address who the agent is, when, and the browser and place it was approved from', async () => {
    const h = harness();
    const before = Date.now();

    await h.tell(AGENT, { userAgent: FIREFOX_ON_LINUX });

    expect(h.ownContactAddress).toHaveBeenCalledExactlyOnceWith(REALM.id, USER);
    expect(h.mailer.sendUncounted).toHaveBeenCalledExactlyOnceWith(
      REALM,
      ADDRESS,
      {
        template: 'new_agent_grant',
        agent: { host: 'agent.example.com', name: 'Example Agent' },
        approvedAt: expect.any(String),
        remembered: true,
        device: 'Firefox on Linux',
        location: { country: 'DE', region: 'Berlin' },
      }
    );
    const mail = h.mailer.sendUncounted.mock.calls[0]?.[2] as {
      approvedAt: string;
    };
    expect(Date.parse(mail.approvedAt)).toBeGreaterThanOrEqual(before);
    // The address is in no part of it.
    expect(JSON.stringify(mail)).not.toContain('192.0.2.10');
  });

  it('names an agent nobody verified by its cleaned name alone, and leaves out a device and a place it does not know', async () => {
    const h = harness();

    await h.tell(
      {
        ...AGENT,
        name: '<b>Example</b>\nAgent\u202E',
        provisionedByOperator: false,
      },
      { ip: '198.51.100.7', userAgent: 'agent-browser/1' }
    );
    await h.tell(
      { ...AGENT, name: '\u200B', verifiedDomain: null },
      { ip: '198.51.100.7' }
    );

    expect(h.mailer.sendUncounted.mock.calls.map(([, , mail]) => mail)).toEqual(
      [
        {
          template: 'new_agent_grant',
          agent: { name: 'bExample/b Agent' },
          approvedAt: expect.any(String),
          remembered: true,
        },
        {
          template: 'new_agent_grant',
          agent: {},
          approvedAt: expect.any(String),
          remembered: true,
        },
      ]
    );
  });

  it('mails nobody for an account with no contact address, and counts it', async () => {
    const h = harness();
    h.ownContactAddress.mockResolvedValueOnce(null);

    await h.tell();

    expect(h.mailer.sendUncounted).not.toHaveBeenCalled();
    expect(h.securityNotices.inc).toHaveBeenCalledExactlyOnceWith({
      notice: 'new_agent_grant',
      result: 'no_address',
    });
  });

  it('never rejects: an approval stands when its notice fails', async () => {
    const h = harness();
    h.ownContactAddress.mockRejectedValueOnce(
      new Error('the database is gone')
    );
    await expect(h.tell()).resolves.toBeUndefined();

    h.mailer.sendUncounted.mockImplementationOnce(() => {
      throw new Error('no mail service');
    });
    await expect(h.tell()).resolves.toBeUndefined();

    expect(h.error).toHaveBeenCalledTimes(2);
    expect(h.securityNotices.inc.mock.calls).toEqual([
      [{ notice: 'new_agent_grant', result: 'failed' }],
      [{ notice: 'new_agent_grant', result: 'failed' }],
    ]);
  });
});
