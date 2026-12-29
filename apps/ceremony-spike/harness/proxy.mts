/**
 * The spike's reverse proxy, a small stand-in for the reference configuration
 * of #575: it routes `/ui/*` to the ceremony app and everything else to the
 * auth server (here the stub), strips QAuth's cookies from `/ui/*` requests,
 * and sets the static header policy on every `/ui/*` response, replacing what
 * the app sent (ADR-019 Decision 5). It keeps the CSP violation reports the
 * browser sends it, for the checks. Path normalisation is #575's, not
 * repeated here.
 */
import {
  createServer,
  type IncomingMessage,
  request as httpRequest,
  type Server,
} from 'node:http';

import {
  isUiPath,
  stripQauthCookies,
  uiResponseHeaders,
} from './proxy-policy.mts';

export interface ProxyOptions {
  readonly port: number;
  readonly appPort: number;
  readonly authServerPort: number;
  readonly policy: string;
}

export interface SpikeProxy {
  readonly server: Server;
  readonly reports: unknown[];
}

const REPORT_PATH = '/__spike/csp-report';
const REPORTS_PATH = '/__spike/csp-reports';

async function readAll(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

export function startProxy(options: ProxyOptions): Promise<SpikeProxy> {
  const reports: unknown[] = [];
  const server = createServer((request, response) => {
    const path = new URL(request.url ?? '/', 'http://proxy.invalid').pathname;

    if (path === REPORT_PATH && request.method === 'POST') {
      readAll(request)
        .then((body) => {
          reports.push(JSON.parse(body));
          response.writeHead(204).end();
        })
        .catch(() => response.writeHead(400).end());
      return;
    }
    if (path === REPORTS_PATH) {
      if (request.method === 'DELETE') reports.length = 0;
      response.writeHead(200, {
        'content-type': 'application/json',
        'cache-control': 'no-store',
      });
      response.end(JSON.stringify(reports));
      return;
    }

    const ui = isUiPath(path);
    const headers = { ...request.headers };
    if (ui) {
      const cookie = stripQauthCookies(request.headers.cookie);
      if (cookie === undefined) delete headers.cookie;
      else headers.cookie = cookie;
    }
    const upstream = httpRequest(
      {
        host: '127.0.0.1',
        port: ui ? options.appPort : options.authServerPort,
        method: request.method,
        path: request.url,
        headers,
      },
      (upstreamResponse) => {
        const out: Record<string, string | string[]> = {};
        for (const [name, value] of Object.entries(upstreamResponse.headers)) {
          if (value !== undefined) out[name] = value;
        }
        if (ui) {
          Object.assign(
            out,
            uiResponseHeaders(
              {
                method: request.method ?? 'GET',
                path,
                status: upstreamResponse.statusCode ?? 502,
                setsCookie:
                  upstreamResponse.headers['set-cookie'] !== undefined,
              },
              options.policy
            )
          );
        }
        response.writeHead(upstreamResponse.statusCode ?? 502, out);
        upstreamResponse.pipe(response);
      }
    );
    upstream.on('error', () => {
      if (!response.headersSent) response.writeHead(502);
      response.end();
    });
    request.pipe(upstream);
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port, '127.0.0.1', () =>
      resolve({ server, reports })
    );
  });
}
