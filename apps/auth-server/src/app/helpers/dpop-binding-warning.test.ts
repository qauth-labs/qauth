import { describe, expect, it, vi } from 'vitest';

import {
  dpopBindingWarning,
  logBearerNativeBackendClients,
} from './dpop-binding-warning';
import {
  NATIVE_BACKEND_CLIENTS_NAMED,
  type NativeBackendClient,
} from './native-backend-boot-warning';

/** The boot's warning about `native_backend` clients left on Bearer tokens (#716). */

function backend(
  clientId: string,
  overrides: Partial<NativeBackendClient> = {}
) {
  return {
    realmName: 'master',
    clientId,
    firstPartyProfile: 'native_backend',
    firstPartyPolicy: {
      flows: ['login'],
      email_code_after_password: false,
      pkce_required: true,
    },
    tokenEndpointAuthMethod: 'private_key_jwt',
    grantTypes: ['authorization_code', 'refresh_token'],
    developerId: null,
    isAgent: false,
    dynamicRegisteredAt: null,
    metadata: null,
    ...overrides,
  } satisfies NativeBackendClient;
}

async function run(found: NativeBackendClient[] | Error, dpopEnabled: boolean) {
  const warn = vi.fn();
  const findBearerNativeBackendClients = vi.fn(async () => {
    if (found instanceof Error) throw found;
    return found;
  });
  await logBearerNativeBackendClients({
    clients: { findBearerNativeBackendClients },
    dpopEnabled,
    log: { warn },
  });
  return { warn, findBearerNativeBackendClients };
}

describe('logBearerNativeBackendClients (ADR-017 Decision 10, #716)', () => {
  it('names each client whose operator switched DPoP off, realm and client', async () => {
    const { warn, findBearerNativeBackendClients } = await run(
      [
        backend('notes-backend'),
        backend('mail-backend', { realmName: 'acme' }),
      ],
      true
    );

    expect(findBearerNativeBackendClients).toHaveBeenCalledWith({
      dpopEnabled: true,
      limit: NATIVE_BACKEND_CLIENTS_NAMED + 1,
    });
    expect(warn.mock.calls).toEqual([
      [
        { realm: 'master', clientId: 'notes-backend' },
        dpopBindingWarning('master', 'notes-backend', true),
      ],
      [
        { realm: 'acme', clientId: 'mail-backend' },
        dpopBindingWarning('acme', 'mail-backend', true),
      ],
    ]);
    expect(dpopBindingWarning('master', 'notes-backend', true)).toBe(
      'the native_backend client "notes-backend" of the realm "master" is not DPoP-bound: its access tokens are Bearer tokens, which whoever steals one can use (FiPA §9.5, ADR-017 Decision 10, a knowing deviation); the operator sets dpop_bound_access_tokens true to end it'
    );
  });

  it('asks for every native_backend client while DPOP_ENABLED is off, and says why', async () => {
    const { warn, findBearerNativeBackendClients } = await run(
      [backend('notes-backend')],
      false
    );

    expect(findBearerNativeBackendClients).toHaveBeenCalledWith({
      dpopEnabled: false,
      limit: NATIVE_BACKEND_CLIENTS_NAMED + 1,
    });
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { realm: 'master', clientId: 'notes-backend' },
      expect.stringContaining('DPOP_ENABLED is off, so no client is')
    );
  });

  it('names no client whose profile does not resolve: it cannot use the endpoint', async () => {
    const { warn } = await run(
      [
        backend('secret-app', {
          tokenEndpointAuthMethod: 'client_secret_post',
        }),
        backend('agent', { isAgent: true }),
      ],
      false
    );
    expect(warn).not.toHaveBeenCalled();
  });

  it('quotes a client id and a realm name as JSON strings, control characters escaped', () => {
    expect(dpopBindingWarning('r\u001b', 'c\n', true)).toContain(
      'client "c\\n" of the realm "r\\u001b"'
    );
  });

  it('logs a failed read and lets the boot go on', async () => {
    const { warn } = await run(new Error('connection refused'), true);
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { error: 'Error' },
      'could not check at boot which clients of the native_backend profile are not DPoP-bound'
    );
  });
});
