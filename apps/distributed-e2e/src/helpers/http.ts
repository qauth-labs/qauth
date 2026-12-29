import { type IncomingHttpHeaders, request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import type { PeerCertificate } from 'node:tls';

/**
 * Requests to one node of the deployment, or to the proxy.
 *
 * Every node serves the realm `auth.example.com`, and each is reached on a
 * port Docker published on 127.0.0.1. `fetch` cannot send that Host header
 * (it drops it), so requests go through `node:http` and `node:https`, with
 * the Host header and the TLS server name set apart from the address
 * connected to. No connection is reused: a node may be stopped between two
 * requests.
 */

/** TLS settings of an https endpoint. */
export interface EndpointTls {
  /** The CA the server's certificate must chain to. */
  readonly ca: Buffer;
  /** A client certificate, for the internal listener's mutual TLS. */
  readonly cert?: Buffer;
  readonly key?: Buffer;
  /** The name sent as SNI, and checked against the certificate unless `uriSan` is set. */
  readonly servername: string;
  /**
   * The URI SAN the server's certificate must hold, in place of the name
   * check: a role's certificate names its SPIFFE ID and no DNS name.
   */
  readonly uriSan?: string;
  /**
   * Accept any certificate the CA issued, whatever names it holds: for a
   * request naming a host the certificate does not, to see how the server
   * answers it.
   */
  readonly anyName?: boolean;
  /** TLS 1.3 and the internal listener's key exchange, for the internal listener. */
  readonly internal?: boolean;
}

/** Where a request goes. */
export interface Endpoint {
  /** What the test calls it in a message: `web-1`, `the proxy`. */
  readonly name: string;
  /** The origin connected to, such as `http://127.0.0.1:49153`. */
  readonly origin: string;
  /** The Host header; the origin's host when unset. */
  readonly host?: string;
  /** Required for an https origin. */
  readonly tls?: EndpointTls;
}

/** An answer, read whole. */
export interface Reply {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly body: Buffer;
  readonly text: string;
}

export interface RequestOptions {
  readonly method?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string | Buffer;
  /** 30 s by default. */
  readonly timeoutMs?: number;
}

/** The key exchange the internal listener accepts (`internalTlsGroups()`). */
const INTERNAL_TLS_GROUPS = 'X25519MLKEM768';

/** A server identity check that wants `san` among the certificate's URI SANs. */
function uriSanCheck(san: string) {
  return (_host: string, certificate: PeerCertificate): Error | undefined => {
    const names = (certificate.subjectaltname ?? '').split(', ');
    return names.includes(`URI:${san}`)
      ? undefined
      : new Error(
          `The server's certificate does not name ${san}: ${certificate.subjectaltname}`
        );
  };
}

/**
 * Send one request and read the whole answer.
 *
 * @param path - the path and query, such as `/oauth/authorize?…`, sent as it
 *   is written: a dot segment, a double slash or a backslash in it reaches the
 *   server
 */
export function call(
  endpoint: Endpoint,
  path: string,
  options: RequestOptions = {}
): Promise<Reply> {
  const url = new URL(endpoint.origin);
  const method = options.method ?? 'GET';
  const secure = url.protocol === 'https:';
  if (secure && endpoint.tls === undefined) {
    throw new Error(
      `${endpoint.name} is an https endpoint with no TLS settings`
    );
  }
  const headers: Record<string, string> = {
    host: endpoint.host ?? url.host,
    ...options.headers,
  };
  if (options.body !== undefined) {
    headers['content-length'] = String(Buffer.byteLength(options.body));
  }
  const label = `${method} ${path.split('?')[0]} at ${endpoint.name}`;
  const tls = endpoint.tls;
  const send = secure ? httpsRequest : httpRequest;

  return new Promise<Reply>((resolve, reject) => {
    const request = send(
      {
        hostname: url.hostname,
        port: url.port,
        path,
        method,
        headers,
        agent: false,
        ...(secure && tls
          ? {
              ca: tls.ca,
              cert: tls.cert,
              key: tls.key,
              servername: tls.servername,
              ...(tls.uriSan === undefined
                ? {}
                : { checkServerIdentity: uriSanCheck(tls.uriSan) }),
              ...(tls.anyName ? { checkServerIdentity: () => undefined } : {}),
              ...(tls.internal
                ? {
                    minVersion: 'TLSv1.3' as const,
                    maxVersion: 'TLSv1.3' as const,
                    ecdhCurve: INTERNAL_TLS_GROUPS,
                  }
                : {}),
            }
          : {}),
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => chunks.push(chunk));
        response.on('error', reject);
        response.on('end', () => {
          const body = Buffer.concat(chunks);
          resolve({
            status: response.statusCode ?? 0,
            headers: response.headers,
            body,
            text: body.toString('utf8'),
          });
        });
      }
    );
    request.setTimeout(options.timeoutMs ?? 30_000, () => {
      request.destroy(new Error(`${label} timed out`));
    });
    request.on('error', (error) =>
      reject(new Error(`${label} failed: ${error.message}`))
    );
    request.end(options.body);
  });
}

/** The first part of a body, for a failure message: bodies can be whole HTML pages. */
export function excerpt(text: string): string {
  return text.length > 600 ? `${text.slice(0, 600)}…` : text;
}

/** A JSON object body, or a failure naming the request. */
export function jsonObject(
  label: string,
  reply: Reply
): Record<string, unknown> {
  let body: unknown;
  try {
    body = JSON.parse(reply.text);
  } catch {
    throw new Error(
      `${label} answered ${reply.status} with a body that is not JSON: ${excerpt(reply.text)}`
    );
  }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw new Error(
      `${label} answered ${reply.status} with JSON that is not an object: ${excerpt(reply.text)}`
    );
  }
  return body as Record<string, unknown>;
}

/** The value of a response header, its first when repeated. */
export function header(reply: Reply, name: string): string | undefined {
  const value = reply.headers[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : value;
}
