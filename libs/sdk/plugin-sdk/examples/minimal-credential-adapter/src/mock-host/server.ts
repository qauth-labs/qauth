/**
 * The Example Host on a socket: its API, `git` and the control path, over https
 * with a certificate of its own.
 */
import { spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buffer } from 'node:stream/consumers';

import { answerApi, type HostAnswer, type HostRequest, json } from './api.ts';
import { answerControl, type ReceivedRequest } from './control.ts';
import { gitOf, isGitPath } from './git.ts';
import { ExampleHost, HostError } from './host.ts';

/** A host that listens. */
export interface RunningHost {
  /** `https://<address>:<port>`. */
  readonly origin: string;
  /** The certificate a client has to trust, as PEM. Its key is nowhere but here. */
  readonly certificate: string;
  readonly close: () => Promise<void>;
}

/** Start a host with nothing on it, at an IP address of this machine. */
export async function startMockHost({
  address,
  port,
}: {
  readonly address: string;
  readonly port: number;
}): Promise<RunningHost> {
  const { key, certificate } = certificateFor(address);
  const directory = await mkdtemp(join(tmpdir(), 'example-host-'));
  const host = new ExampleHost();
  const git = gitOf(host, directory);
  const received: ReceivedRequest[] = [];

  const answer = async (
    request: HostRequest
  ): Promise<HostAnswer | undefined> => {
    if (request.path.startsWith('/control/'))
      return answerControl(host, received, request);
    received.push({ ...request, body: request.body.toString('utf8') });
    return isGitPath(request.path) ? git(request) : answerApi(host, request);
  };

  const server = createServer(
    { key, cert: certificate },
    (incoming, outgoing) => void respond(incoming, outgoing, answer)
  );
  server.listen(port, address);
  await once(server, 'listening');
  const at = server.address() as AddressInfo;
  return {
    origin: `https://${at.family === 'IPv6' ? `[${at.address}]` : at.address}:${at.port}`,
    certificate,
    async close() {
      const closed = once(server, 'close');
      server.close();
      // Those of a silent host too, which wait for an answer.
      server.closeAllConnections();
      await closed;
      await rm(directory, { recursive: true, force: true });
    },
  };
}

async function respond(
  incoming: IncomingMessage,
  outgoing: ServerResponse,
  answer: (request: HostRequest) => Promise<HostAnswer | undefined>
): Promise<void> {
  let given: HostAnswer | undefined;
  try {
    given = await answer({
      method: incoming.method ?? '',
      path: incoming.url ?? '',
      // Node joins what came twice, but for the one header no client here sends.
      headers: incoming.headers as Record<string, string | undefined>,
      body: await buffer(incoming),
    });
  } catch (error) {
    if (!(error instanceof HostError)) console.error(error);
    given = json(error instanceof HostError ? error.status : 500, {
      message: String(error),
    });
  }
  // A silent host: the client waits until it gives up.
  if (given === undefined) return;
  outgoing.writeHead(given.status, given.headers);
  outgoing.end(given.body);
}

/**
 * A certificate for `address` that signs itself, for a day, and its key. Node
 * makes no certificate, so `openssl` does, and writes both to the pipe alone.
 */
function certificateFor(address: string): { key: string; certificate: string } {
  const made = spawnSync(
    'openssl',
    [
      // `-nodes`, not the newer `-noenc`, which the openssl of macOS lacks.
      ...['req', '-x509', '-days', '1', '-nodes', '-keyout', '-'],
      ...['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256'],
      ...['-subj', '/CN=Example Host'],
      ...['-addext', `subjectAltName=IP:${address}`],
    ],
    { encoding: 'utf8' }
  );
  const [key, certificate] =
    made.stdout?.match(/^-----BEGIN [^]*?^-----END .*$/gm) ?? [];
  if (key === undefined || certificate === undefined) {
    throw new Error(
      `openssl made no certificate for ${address}: ${made.stderr}`,
      { cause: made.error }
    );
  }
  return { key, certificate: `${certificate}\n` };
}
