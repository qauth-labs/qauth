import type { FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  NATIVE_BACKEND_CLIENTS_NAMED,
  NATIVE_BACKEND_WARNING_WAIT_MS,
} from './native-backend-boot-warning';
import {
  logPkceWaivingClients,
  pkceWaiverWarning,
} from './pkce-waiver-warning';

type PkceWaivingClient = Awaited<
  ReturnType<
    FastifyInstance['repositories']['oauthClients']['findPkceWaivingClients']
  >
>[number];

/** A `native_backend` client of `realmName` whose operator set `pkce_required: false`. */
function waiving(clientId: string, realmName = 'master'): PkceWaivingClient {
  return {
    realmName,
    clientId,
    firstPartyProfile: 'native_backend',
    firstPartyPolicy: {
      flows: ['login'],
      email_code_after_password: false,
      pkce_required: false,
    },
    tokenEndpointAuthMethod: 'private_key_jwt',
    grantTypes: ['authorization_code', 'refresh_token'],
    developerId: null,
    isAgent: false,
    dynamicRegisteredAt: null,
    metadata: null,
  };
}

function run(result: PkceWaivingClient[] | Error | Promise<never>) {
  const warn = vi.fn();
  const findPkceWaivingClients = vi.fn(async () => {
    if (result instanceof Error) throw result;
    return result;
  });
  const done = logPkceWaivingClients({
    clients: { findPkceWaivingClients },
    log: { warn },
  });
  return { done, warn, findPkceWaivingClients };
}

afterEach(() => {
  vi.useRealTimers();
});

describe('logPkceWaivingClients (ADR-017 Decision 2, #664)', () => {
  it('names each client whose operator set pkce_required false, realm and client', async () => {
    const { done, warn, findPkceWaivingClients } = run([
      waiving('notes-backend'),
      waiving('mail-backend', 'acme'),
    ]);
    await done;

    // One more than it names, to know whether there are more.
    expect(findPkceWaivingClients).toHaveBeenCalledWith(
      NATIVE_BACKEND_CLIENTS_NAMED + 1
    );
    expect(warn.mock.calls).toEqual([
      [
        { realm: 'master', clientId: 'notes-backend' },
        pkceWaiverWarning('master', 'notes-backend'),
      ],
      [
        { realm: 'acme', clientId: 'mail-backend' },
        pkceWaiverWarning('acme', 'mail-backend'),
      ],
    ]);
    expect(pkceWaiverWarning('master', 'notes-backend')).toBe(
      'the client "notes-backend" of the realm "master" has pkce_required false: its codes from the authorization challenge endpoint are bound to the client alone, without PKCE (ADR-017 Decision 2, a knowing deviation); the operator sets pkce_required true to end it'
    );
  });

  it('says nothing when no client waives PKCE', async () => {
    const { done, warn } = run([]);
    await done;
    expect(warn).not.toHaveBeenCalled();
  });

  it('names no client whose profile does not resolve: it keeps PKCE', async () => {
    const { done, warn } = run([
      {
        ...waiving('secret-app'),
        tokenEndpointAuthMethod: 'client_secret_post',
      },
      { ...waiving('no-code'), grantTypes: ['refresh_token'] },
      {
        ...waiving('odd-policy'),
        firstPartyPolicy: { pkce_required: false, extra: true },
      },
      waiving('notes-backend'),
    ]);
    await done;
    expect(warn.mock.calls.map(([fields]) => fields)).toEqual([
      { realm: 'master', clientId: 'notes-backend' },
    ]);
  });

  it('quotes a client id and a realm name as JSON strings, control characters escaped', () => {
    expect(pkceWaiverWarning('r\u001b', 'c\n')).toContain(
      'the client "c\\n" of the realm "r\\u001b"'
    );
  });

  it('says there are more when the read found more than it names', async () => {
    const clients = Array.from(
      { length: NATIVE_BACKEND_CLIENTS_NAMED + 1 },
      (_, index) => waiving(`client-${String(index).padStart(3, '0')}`)
    );
    const { done, warn } = run(clients);
    await done;
    expect(warn).toHaveBeenCalledTimes(NATIVE_BACKEND_CLIENTS_NAMED + 1);
    expect(warn.mock.calls.at(-1)).toEqual([
      { named: NATIVE_BACKEND_CLIENTS_NAMED },
      `more clients have pkce_required false than the ${NATIVE_BACKEND_CLIENTS_NAMED} the boot read and named`,
    ]);
  });

  it('lets the boot go on when the read answers no list', async () => {
    const warn = vi.fn();
    const findPkceWaivingClients = vi.fn(
      async () => undefined as unknown as PkceWaivingClient[]
    );
    await expect(
      logPkceWaivingClients({
        clients: { findPkceWaivingClients },
        log: { warn },
      })
    ).resolves.toBeUndefined();
    expect(warn).not.toHaveBeenCalled();
  });

  it('logs a failed read and lets the boot go on', async () => {
    const { done, warn } = run(new Error('connection refused'));
    await expect(done).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { error: 'Error' },
      'could not check at boot which clients have pkce_required false'
    );
  });

  it('logs a repository that throws at once, and lets the boot go on', async () => {
    const warn = vi.fn();
    const findPkceWaivingClients = vi.fn(() => {
      throw new TypeError('not a function');
    });
    await expect(
      logPkceWaivingClients({
        clients: { findPkceWaivingClients },
        log: { warn },
      })
    ).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { error: 'TypeError' },
      'could not check at boot which clients have pkce_required false'
    );
  });

  it('stops waiting for a read that hangs, such as on a migration’s lock, and lets the boot go on', async () => {
    vi.useFakeTimers();
    const { done, warn } = run(new Promise<never>(() => undefined));
    await vi.advanceTimersByTimeAsync(NATIVE_BACKEND_WARNING_WAIT_MS);
    await expect(done).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { waitedMs: NATIVE_BACKEND_WARNING_WAIT_MS },
      `the boot's check of which clients have pkce_required false did not finish within ${NATIVE_BACKEND_WARNING_WAIT_MS} ms`
    );
  });
});
