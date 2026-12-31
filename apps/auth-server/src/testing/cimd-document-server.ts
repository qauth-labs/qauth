import type { ServerResponse } from 'node:http';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { isIPv4 } from 'node:net';

import { createTestCertificate, toPkcs8Pem } from './x509-der';

/**
 * TEST SUPPORT — an HTTPS server that holds Client ID Metadata Documents (#611),
 * for the replay of `graphs/flows/core/registration-cimd` and for the test
 * beside this file. The address a client names chooses the answer:
 *
 * - `/<kind>/<name>.json` answers as the kind says ({@link CIMD_DOCUMENT_KINDS});
 * - `/then/<kind>/<name>.json` answers its first request with the valid
 *   document, fresh for one second, and each later one as the kind says: a
 *   document that changed, or whose host went away.
 *
 * A valid document names the address it was asked for as its `client_id`, so
 * each `<name>` is a client of its own. `POST /stop` closes the server.
 *
 * It opens nothing in the server under test, which fetches a document from a
 * public address over a verified certificate and in no other way (ADR-019
 * Decision 8). A test reaches this server on loopback through
 * `createTestEgressClient`. A replay runs the shipped server, so it gives the
 * machine a public address nobody else answers at, and trusts the CA of
 * {@link createCimdDocumentCertificates} with `NODE_EXTRA_CA_CERTS`; the
 * binding of the graph says how.
 */

/** The redirect URI every valid document but a `web` one registers. */
export const CIMD_DOCUMENT_REDIRECT_URI = 'http://127.0.0.1/callback';

/**
 * The redirect URI of a `web` document. A code for a loopback address always
 * needs the consent screen (draft-ietf-oauth-v2-1@17 §7.3.1), so only a client
 * with one like this can be let through by a stored consent.
 */
export const CIMD_DOCUMENT_WEB_REDIRECT_URI =
  'https://cimd-client.example.com/callback';

/** Bytes of the document that is too large: twice the default `CIMD_MAX_DOCUMENT_BYTES`. */
const TOO_LARGE_BYTES = 2 * 65_536;

/** What the server answers with: a status, headers, and a body made for the address asked for. */
interface DocumentAnswer {
  readonly status: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: (clientId: string) => string;
}

/** The members of a valid document of `clientId`. */
function documentOf(clientId: string): Record<string, unknown> {
  return {
    client_id: clientId,
    client_name: 'CIMD replay client',
    redirect_uris: [CIMD_DOCUMENT_REDIRECT_URI],
  };
}

function validDocument(
  cacheControl: string,
  redirectUri = CIMD_DOCUMENT_REDIRECT_URI
): DocumentAnswer {
  return {
    status: 200,
    headers: { 'cache-control': cacheControl },
    body: (clientId) =>
      JSON.stringify({ ...documentOf(clientId), redirect_uris: [redirectUri] }),
  };
}

/** The first answer of a `/then/` address. */
const FIRST_ANSWER = validDocument('max-age=1');

/** The answers, by the kind the address names. */
const ANSWERS = {
  /** A valid document, kept in the cache for five minutes. */
  valid: validDocument('max-age=300'),
  /** A valid document that is never kept, so every request for it is a fetch. */
  uncached: validDocument('no-store'),
  /** The same, of a client whose code goes to a web host. */
  web: validDocument('no-store', CIMD_DOCUMENT_WEB_REDIRECT_URI),
  /** No document: a refusal that lasts. */
  'not-found': { status: 404 },
  /** A failure that may pass. */
  unavailable: { status: 503 },
  /** A redirect to a valid document, which the server under test does not follow. */
  moved: { status: 302, headers: { location: '/valid/moved.json' } },
  /** A valid document that is longer than one may be. */
  'too-large': {
    status: 200,
    body: (clientId) =>
      JSON.stringify({
        ...documentOf(clientId),
        padding: 'a'.repeat(TOO_LARGE_BYTES),
      }),
  },
  'not-json': { status: 200, body: () => '<html>not a document</html>' },
  /** A document of another address than its own. */
  'other-client-id': {
    status: 200,
    body: (clientId) =>
      JSON.stringify(documentOf(new URL('/valid/other.json', clientId).href)),
  },
  /** A document with no `redirect_uris`. */
  'missing-fields': {
    status: 200,
    body: (clientId) =>
      JSON.stringify({ ...documentOf(clientId), redirect_uris: undefined }),
  },
  /** A document with a redirect URI no client may register. */
  'broken-rule': {
    status: 200,
    body: (clientId) =>
      JSON.stringify({
        ...documentOf(clientId),
        redirect_uris: ['http://not-loopback.example/callback'],
      }),
  },
} satisfies Record<string, DocumentAnswer>;

/** What a document address may ask for. */
export type CimdDocumentKind = keyof typeof ANSWERS;

/** Every {@link CimdDocumentKind}. */
export const CIMD_DOCUMENT_KINDS = Object.keys(
  ANSWERS
) as readonly CimdDocumentKind[];

const DOCUMENT_PATH = /^\/(then\/)?([a-z-]+)\/[A-Za-z0-9-]+\.json$/;

function answerWith(
  res: ServerResponse,
  answer: DocumentAnswer,
  clientId: string
): void {
  const body = answer.body?.(clientId) ?? '';
  res.writeHead(answer.status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
    ...answer.headers,
  });
  res.end(body);
}

/** The certificate of a document server and the CA that signed it, as PEM. */
export interface CimdDocumentCertificates {
  /** What the server under test must trust. Its key is not kept: it signs this one certificate. */
  readonly ca: string;
  readonly certificate: string;
  readonly privateKey: string;
}

/** A CA made for this one use, and the certificate of `host`, a DNS name or an IPv4 address. */
export function createCimdDocumentCertificates(
  host: string
): CimdDocumentCertificates {
  const ca = createTestCertificate({
    subject: 'QAuth CIMD document fixture CA',
    ca: true,
    keyUsage: ['keyCertSign'],
  });
  const leaf = createTestCertificate({
    subject: host,
    issuer: ca,
    keyUsage: ['digitalSignature'],
    ...(isIPv4(host) ? { ipAddresses: [host] } : { dnsNames: [host] }),
  });
  return {
    ca: ca.pem,
    certificate: leaf.pem,
    privateKey: toPkcs8Pem(leaf.privateKey),
  };
}

export interface CimdDocumentServer {
  readonly port: number;
  /** Resolves once the server is closed, by {@link close} or by `POST /stop`. */
  readonly closed: Promise<void>;
  close(): Promise<void>;
}

/** Serve the documents on one address, over TLS. */
export async function startCimdDocumentServer(options: {
  readonly address: string;
  /** 0 for a free one. */
  readonly port: number;
  readonly certificates: Pick<
    CimdDocumentCertificates,
    'certificate' | 'privateKey'
  >;
}): Promise<CimdDocumentServer> {
  /** The `/then/` addresses that have had their first request. */
  const asked = new Set<string>();

  const server = createServer(
    {
      cert: options.certificates.certificate,
      key: options.certificates.privateKey,
    },
    (req, res) => {
      const path = req.url ?? '';
      if (req.method === 'POST' && path === '/stop') {
        res.writeHead(204, { connection: 'close' });
        res.end(() => void close());
        return;
      }

      const [, changes, kind] = DOCUMENT_PATH.exec(path) ?? [];
      if (
        req.method !== 'GET' ||
        kind === undefined ||
        !Object.hasOwn(ANSWERS, kind)
      ) {
        // Not a 404, which is an answer a walk may ask for: this is a wrong address in the test.
        answerWith(
          res,
          { status: 400, body: () => 'no such document kind' },
          path
        );
        return;
      }
      const first = changes !== undefined && !asked.has(path);
      if (first) asked.add(path);
      const answer = first ? FIRST_ANSWER : ANSWERS[kind as CimdDocumentKind];
      answerWith(res, answer, `https://${req.headers.host ?? ''}${path}`);
    }
  );
  const closed = new Promise<void>((resolve) => server.once('close', resolve));
  const close = (): Promise<void> => {
    server.close();
    server.closeAllConnections();
    return closed;
  };

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port, options.address, resolve);
  });
  return { port: (server.address() as AddressInfo).port, closed, close };
}
