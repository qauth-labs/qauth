import { spawn } from 'node:child_process';
import { once } from 'node:events';
// oxlint-disable-next-line qauth/no-direct-network -- a test's call to a local server
import { request as httpsRequest } from 'node:https';
import { createInterface } from 'node:readline';
import { buffer } from 'node:stream/consumers';
import { fileURLToPath } from 'node:url';

import type { ExampleHostConfig } from '../examples/minimal-credential-adapter/src/index';
import {
  createAppKey,
  signAssertion,
} from '../examples/minimal-credential-adapter/src/scenario';
import type {
  CredentialAdapterContext,
  CredentialAdapterEgressRequest,
  CredentialAdapterEgressResponse,
} from '../src/credential-adapter/index';

/**
 * What the tests of the example credential adapter stand on (#1668): the context
 * QAuth would hand the adapter, and the mock host as the program it is.
 */

const PROGRAM = fileURLToPath(
  new URL(
    '../examples/minimal-credential-adapter/src/mock-host/main.ts',
    import.meta.url
  )
);

/** How long a call waits for the host, in milliseconds. */
const DEADLINE_MS = 10_000;

const appKey = createAppKey();

/** The key every app of these tests has, as the host takes it. */
export const APP_PUBLIC_KEY = appKey.publicKey
  .export({ type: 'spki', format: 'pem' })
  .toString();

/** The context of a call, for the app `appId`. */
export function contextFor(
  appId: string,
  config: ExampleHostConfig,
  egress: (
    request: CredentialAdapterEgressRequest
  ) => Promise<CredentialAdapterEgressResponse>,
  privateKey = appKey.privateKey
): CredentialAdapterContext<ExampleHostConfig> {
  const log = () => undefined;
  return {
    config,
    egress: { request: egress },
    signAppAssertion: async ({ lifetimeSeconds }) => {
      const iat = Math.floor(Date.now() / 1000);
      return signAssertion(privateKey, {
        iss: appId,
        iat,
        exp: iat + lifetimeSeconds,
      });
    },
    log: { debug: log, info: log, warn: log, error: log },
  };
}

/** The host's JSON, each number as its text. */
export function readJson(body: Uint8Array): unknown {
  return JSON.parse(
    Buffer.from(body).toString('utf8'),
    (_key, value: unknown, from?: { source?: string }) =>
      typeof value === 'number' ? from?.source : value
  );
}

/** The mock host, started as `node main.ts` and reached over https. */
export interface HostProgram {
  readonly origin: string;
  readonly certificate: string;
  ask(
    request: CredentialAdapterEgressRequest,
    deadlineMs?: number
  ): Promise<CredentialAdapterEgressResponse>;
  /** Call an action of the control path, which has to take it. */
  control(
    action: string,
    body: Readonly<Record<string, unknown>>
  ): Promise<Record<string, string>>;
  stop(): Promise<number | null>;
}

export async function startHostProgram(): Promise<HostProgram> {
  const child = spawn(process.execPath, [PROGRAM], {
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  const exited = once(child, 'exit') as Promise<[number | null]>;
  const [line] = (await Promise.race([
    once(createInterface(child.stdout), 'line'),
    exited.then(([code]) => {
      throw new Error(`the mock host ended with ${code} before it listened`);
    }),
  ])) as [string];
  const { origin, certificate } = JSON.parse(line) as {
    origin: string;
    certificate: string;
  };

  const ask: HostProgram['ask'] = async (
    { method, url, headers = {}, body },
    deadlineMs = DEADLINE_MS
  ) => {
    const sent = httpsRequest(url, {
      method,
      headers,
      ca: certificate,
      agent: false,
      signal: AbortSignal.timeout(deadlineMs),
    });
    sent.end(body);
    const [answer] = await once(sent, 'response');
    return {
      status: answer.statusCode,
      headers: answer.headers,
      body: await buffer(answer),
    };
  };
  return {
    origin,
    certificate,
    ask,
    async control(action, body) {
      const answer = await ask({
        method: 'POST',
        url: `${origin}/control/${action}`,
        body: JSON.stringify(body),
      });
      const text = Buffer.from(answer.body).toString('utf8');
      if (answer.status !== 200)
        throw new Error(`${action} answered ${answer.status}: ${text}`);
      return readJson(answer.body) as Record<string, string>;
    },
    async stop() {
      child.kill('SIGTERM');
      const [code] = await exited;
      return code;
    },
  };
}
