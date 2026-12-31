import { X509Certificate } from 'node:crypto';
import { getCACertificates, setDefaultCACertificates } from 'node:tls';

import {
  createTestEgressClient,
  EgressError,
} from '@qauth-labs/fastify-plugin-egress';
import { InvalidClientError } from '@qauth-labs/shared-errors';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

const { ENV } = vi.hoisted(() => ({
  ENV: {
    CIMD_CACHE_DEFAULT_TTL: 300,
    CIMD_CACHE_MAX_TTL: 3600,
    CIMD_MAX_DOCUMENT_BYTES: 65536,
    CIMD_FETCH_TIMEOUT_MS: 5000,
    REDIRECT_URI_CUSTOM_SCHEMES: [] as string[],
  },
}));
vi.mock('../config/env', () => ({ env: ENV }));

import {
  CimdClientIdMismatchError,
  CimdTransientFailure,
  fetchAndValidateCimdDocument,
} from '../app/helpers/cimd';
import type { CimdPolicy } from '../app/helpers/cimd-policy';
import {
  CIMD_DOCUMENT_KINDS,
  CIMD_DOCUMENT_REDIRECT_URI,
  CIMD_DOCUMENT_WEB_REDIRECT_URI,
  type CimdDocumentKind,
  type CimdDocumentServer,
  createCimdDocumentCertificates,
  startCimdDocumentServer,
} from './cimd-document-server';

/**
 * The document server the replay of `graphs/flows/core/registration-cimd`
 * drives, fetched here as the auth server fetches a document: through the
 * egress client, over a verified certificate. Each address must be refused for
 * the cause its scenario names, since every refusal answers the client alike.
 */

const POLICY: CimdPolicy = {
  enabled: true,
  trustPolicy: 'accept-any-https',
  trustedDomains: [],
  deniedDomains: [],
};

/** Why a document was refused: the detail of the error, which neither the answer nor the event says. */
async function reasonOf(
  document: Promise<unknown>
): Promise<string | undefined> {
  const error: unknown = await document.then(
    () => undefined,
    (e: unknown) => e
  );
  if (error instanceof CimdTransientFailure)
    return `transient: ${error.detail}`;
  if (error instanceof CimdClientIdMismatchError)
    return `mismatch: ${error.errorDescription}`;
  return error instanceof InvalidClientError
    ? error.errorDescription
    : undefined;
}

/** The reason each kind that is no valid document is refused with. */
const REFUSALS = {
  'not-found': 'CIMD document fetch returned 404',
  unavailable: 'transient: CIMD document fetch returned 503',
  moved:
    'CIMD fetch blocked: egress to localhost refused: redirect limit of 0 reached',
  'too-large': 'CIMD document fetch failed: size',
  'not-json': 'CIMD document is not valid JSON',
  'other-client-id': 'mismatch: CIMD client_id does not match the document URL',
  'missing-fields': 'CIMD document is missing required fields',
  'broken-rule':
    'CIMD document refused: invalid_redirect_uri: http:// redirect_uri is only permitted for loopback addresses',
} as const satisfies Partial<Record<CimdDocumentKind, string>>;

describe('the CIMD document server', () => {
  const trustedBefore = getCACertificates('default');
  const certificates = createCimdDocumentCertificates('localhost');
  let server: CimdDocumentServer;
  let store: Map<string, string>;

  beforeAll(async () => {
    server = await startCimdDocumentServer({
      address: '127.0.0.1',
      port: 0,
      certificates,
    });
    setDefaultCACertificates([...trustedBefore, certificates.ca]);
  });
  afterAll(async () => {
    setDefaultCACertificates(trustedBefore);
    await server.close();
  });
  beforeEach(() => {
    store = new Map();
  });

  /** Read the document at `path` as the auth server does, with a cache that lasts for the test. */
  function read(path: string) {
    const fastify = {
      egress: createTestEgressClient(),
      redis: {
        get: async (key: string) => store.get(key) ?? null,
        set: async (key: string, value: string) => store.set(key, value),
        del: async (...keys: string[]) =>
          keys.filter((key) => store.delete(key)).length,
      },
      log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    };
    const clientId = `https://localhost:${server.port}${path}`;
    return {
      clientId,
      document: fetchAndValidateCimdDocument(
        fastify as never,
        clientId,
        POLICY
      ),
    };
  }

  it('names each refused kind in the table below', () => {
    expect(
      [...Object.keys(REFUSALS), 'valid', 'uncached', 'web'].sort()
    ).toEqual([...CIMD_DOCUMENT_KINDS].sort());
  });

  it.each(['valid', 'uncached', 'web'] as const)(
    'serves a document that passes: %s',
    async (kind) => {
      const { clientId, document } = read(`/${kind}/a.json`);

      await expect(document).resolves.toMatchObject({
        client_id: clientId,
        redirect_uris: [
          kind === 'web'
            ? CIMD_DOCUMENT_WEB_REDIRECT_URI
            : CIMD_DOCUMENT_REDIRECT_URI,
        ],
      });
      // The fresh copy and the last valid one, or neither.
      expect(store.size).toBe(kind === 'valid' ? 2 : 0);
    }
  );

  it.each(Object.entries(REFUSALS))(
    'is refused for its own cause: %s',
    async (kind, reason) => {
      await expect(reasonOf(read(`/${kind}/a.json`).document)).resolves.toBe(
        reason
      );
    }
  );

  it('changes a /then/ document after its first request', async () => {
    await expect(
      read('/then/not-found/a.json').document
    ).resolves.toBeDefined();
    store.clear();
    await expect(
      reasonOf(read('/then/not-found/a.json').document)
    ).resolves.toBe(REFUSALS['not-found']);
    // Another name is another client, with a first request of its own.
    await expect(
      read('/then/not-found/b.json').document
    ).resolves.toBeDefined();
  });

  it('answers an address of no kind with a status no scenario asks for', async () => {
    await expect(reasonOf(read('/no-such-kind/a.json').document)).resolves.toBe(
      'CIMD document fetch returned 400'
    );
  });

  it('certifies an IPv4 address, for a server that has no name', () => {
    const { ca, certificate } = createCimdDocumentCertificates('192.31.196.10');
    const leaf = new X509Certificate(certificate);

    expect(leaf.checkIP('192.31.196.10')).toBe('192.31.196.10');
    expect(leaf.checkIP('192.31.196.11')).toBeUndefined();
    expect(leaf.verify(new X509Certificate(ca).publicKey)).toBe(true);
  });

  it('is reached only over a certificate that verifies', async () => {
    setDefaultCACertificates(trustedBefore);
    try {
      const error = await createTestEgressClient()
        .request({
          method: 'GET',
          url: `https://localhost:${server.port}/valid/a.json`,
          purpose: 'cimd',
          source: 'client',
        })
        .catch((e: unknown) => e);
      expect(error).toBeInstanceOf(EgressError);
    } finally {
      setDefaultCACertificates([...trustedBefore, certificates.ca]);
    }
  });

  it('closes on POST /stop', async () => {
    const other = await startCimdDocumentServer({
      address: '127.0.0.1',
      port: 0,
      certificates,
    });

    const answer = await createTestEgressClient().request({
      method: 'POST',
      url: `https://localhost:${other.port}/stop`,
      purpose: 'cimd',
      source: 'client',
    });

    expect(answer.status).toBe(204);
    await expect(other.closed).resolves.toBeUndefined();
  });
});
