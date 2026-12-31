import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { egressPlugin } from '@qauth-labs/fastify-plugin-egress';
import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-egress/src/testing/egress-fixtures';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  createMockStatusList,
  MOCK_STATUS,
  type MockStatusList,
  serveMockStatusLists,
} from '../../testing/mock-status-list';

/**
 * The status checker a deployment wires up, over its egress client (#1860): what
 * one realm may fetch or fails to fetch never answers for another.
 *
 * The checker, the egress client and the deployment's allowlist file are the
 * production ones; the DNS table and the dialler of the fixture network stand in
 * for the network. `wallet-federation-status.integration.test.ts` drives the same
 * through a whole sign-in.
 */

const { envMock, network } = vi.hoisted(() => ({
  network: { current: undefined as EgressTransport | undefined },
  envMock: {
    WALLET_FEDERATION_ENABLED: true,
    JWT_ISSUER: 'https://auth.example.com',
    OID4VP_VERIFIER_PROFILE: 'oid4vp-1.0-base',
    OID4VP_VERIFIER_SIGNING_KEY: undefined,
    OID4VP_VERIFIER_SIGNING_KEY_PATH: undefined,
    OID4VP_VERIFIER_CERTIFICATE_CHAIN: [],
    OID4VP_VERIFIER_CERTIFICATE_CHAIN_PATH: [],
    OID4VP_VERIFIER_TRUST_ANCHORS: [],
    OID4VP_VERIFIER_TRUST_ANCHORS_PATH: [],
    OID4VP_REQUESTED_VCT: ['urn:example:pid'],
    OID4VP_WALLET_INVOCATION_ENDPOINT: 'openid4vp://',
    OID4VP_SUBJECT_RESOLUTION: undefined,
    OID4VP_SUBJECT_BINDING_CLAIMS: ['given_name'],
    OID4VP_SUBJECT_CLAIM: undefined,
    OID4VP_SUBJECT_CLAIM_ISSUERS: undefined,
    OID4VP_TRUSTED_ISSUERS: {},
    OID4VP_ISSUER_JWKS: {},
    OID4VP_STATUS_LIST_TRUST_ANCHORS: [] as readonly string[],
    OID4VP_STATUS_LIST_TRUST_ANCHORS_PATH: [],
    OID4VP_STATUS_LIST_URI_ALLOWLIST: [] as readonly string[],
    OID4VP_STATUS_LIST_SIGNERS: undefined,
    OID4VP_STATUS_LIST_MAX_AGE: 172_800,
  },
}));

vi.mock('../../config/env', () => ({ env: envMock }));

vi.mock(
  '../../../../../libs/server/egress/src/lib/transport',
  async (importOriginal) => ({
    ...(await importOriginal<Record<string, unknown>>()),
    NODE_TRANSPORT: {
      resolveHost: (...args: Parameters<EgressTransport['resolveHost']>) =>
        (network.current as EgressTransport).resolveHost(...args),
      exchange: (...args: Parameters<EgressTransport['exchange']>) =>
        (network.current as EgressTransport).exchange(...args),
    },
  })
);

import { resolveWalletVerificationSetup } from './wallet-verification';

const PRIVATE_ADDRESS = '10.0.0.7';
const LIVE = 0;
const REVOKED = 1;

let net: FixtureNetwork;
let dir: string;
let statusList: MockStatusList;
let host: FixtureServer;
let app: FastifyInstance;
/** Realm ids of this test: a checker lives as long as the process does. */
let master: string;
let other: string;
let run = 0;

/** A server whose egress allowlist opens the list's host for `master` alone. */
async function server(): Promise<FastifyInstance> {
  const fastify = Fastify();
  fastify.decorate('repositories', {
    realms: {
      findById: async (id: string) => ({
        id,
        name: id === master ? 'master' : 'other',
      }),
    },
  } as unknown as FastifyInstance['repositories']);
  const allowlistPath = join(dir, 'egress-allowlist.json');
  writeFileSync(
    allowlistPath,
    JSON.stringify({
      entries: [{ host: new URL(statusList.uri).hostname, realms: ['master'] }],
    })
  );
  chmodSync(allowlistPath, 0o600);
  await fastify.register(egressPlugin, { allowlistPath });
  await fastify.ready();
  return fastify;
}

/** What `realmId`'s checker says of the credential at `idx` of the list. */
async function decide(realmId: string, idx = LIVE): Promise<unknown> {
  const checker = resolveWalletVerificationSetup(
    app,
    realmId
  )?.credentialStatus;
  if (checker === undefined) throw new Error('no status checker was built');
  return checker.resolveCredentialStatus(statusList.statusClaimFor(idx));
}

const VALID = { decision: 'valid' };
const UNAVAILABLE = { decision: 'rejected', reason: 'endpoint-unavailable' };

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'qauth-status-checker-'));
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

beforeEach(async () => {
  run += 1;
  master = `realm-master-${run}`;
  other = `realm-other-${run}`;
  statusList = createMockStatusList();
  statusList.setStatus(REVOKED, MOCK_STATUS.INVALID);
  envMock.OID4VP_STATUS_LIST_TRUST_ANCHORS = [statusList.anchorPem];
  envMock.OID4VP_STATUS_LIST_URI_ALLOWLIST = [statusList.uriAllowlistPrefix];
  net = await createFixtureNetwork();
  network.current = net.transport;
  app = await server();
});

afterEach(async () => {
  await app.close();
  await net.close();
});

describe('a list on a public address', () => {
  it.each(['ok', 'gzip'] as const)(
    'is read through the egress client (%s)',
    async (kind) => {
      await serveMockStatusLists(net, [statusList]);
      statusList.setBehaviour({ kind });

      expect(await decide(other, LIVE)).toEqual(VALID);
      expect(await decide(other, REVOKED)).toEqual({
        decision: 'rejected',
        reason: 'revoked',
      });
      // The realm's one checker: the second answer came from its cache.
      expect(statusList.requestCount).toBe(1);
    }
  );
});

describe('a list on a private address, opened for one realm', () => {
  beforeEach(async () => {
    host = await serveMockStatusLists(net, [statusList], PRIVATE_ADDRESS);
  });

  it('is fetched for that realm, and no connection is made for another', async () => {
    expect(await decide(other)).toEqual(UNAVAILABLE);
    expect(host.connections).toBe(0);

    expect(await decide(master)).toEqual(VALID);
    expect(host.connections).toBe(1);
  });

  it('does not answer for the other realm from the first one’s cache', async () => {
    expect(await decide(master)).toEqual(VALID);
    expect(await decide(other)).toEqual(UNAVAILABLE);
    expect(host.connections).toBe(1);
  });

  it('does not share a fetch that is still running', async () => {
    expect(await Promise.all([decide(master), decide(other)])).toEqual([
      VALID,
      UNAVAILABLE,
    ]);
    expect(await decide(master)).toEqual(VALID);
    expect(host.connections).toBe(1);
  });

  it('is not held back for that realm by the other one’s refusals', async () => {
    // Five failures in a row open the circuit, for the realm that met them.
    for (let attempt = 0; attempt < 5; attempt += 1) {
      expect(await decide(other)).toEqual(UNAVAILABLE);
    }
    expect(await decide(other)).toEqual({
      decision: 'rejected',
      reason: 'circuit-open',
    });
    expect(await decide(master)).toEqual(VALID);
  });
});

describe('a server that replaced another', () => {
  it('is the one the next list is fetched through', async () => {
    await serveMockStatusLists(net, [statusList]);
    const first = app;
    const throughFirst = vi.spyOn(first.egress, 'request');
    resolveWalletVerificationSetup(first, other);
    app = await server();

    expect(await decide(other)).toEqual(VALID);
    expect(throughFirst).not.toHaveBeenCalled();
    await first.close();
  });
});
