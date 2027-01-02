import {
  CredentialAdapterError,
  type VendedCredential,
} from '@qauth-labs/plugin-sdk/credential-adapter';
import {
  AGENT_TASK_TYPE,
  type AgentTaskDetail,
} from '@qauth-labs/shared-validation';
import { describe, expect, it, vi } from 'vitest';

import {
  fakeAdapter,
  grantOf,
  HOUR_MS,
  NOW,
  ORIGIN,
  placeOf,
} from '../testing/fake-platform';
import {
  type CredentialDecision,
  type CredentialRequest,
  vendCredential,
} from './vend';

/** The rules of one request for a credential (#1716), over a platform of a few values. */

const ONE = `${ORIGIN}/acme/one`;
const TWO = `${ORIGIN}/acme/two`;

const detail = (locations: string[], actions: string[]): AgentTaskDetail => ({
  type: AGENT_TASK_TYPE,
  locations,
  actions,
});

type Adapter = ReturnType<typeof fakeAdapter>;

/** Ask for a credential; what was answered, recorded and logged. */
async function ask(
  request: Partial<CredentialRequest> = {},
  {
    record = async () => undefined,
    holderNow,
    isCallerGone = () => false,
    findIdentity = vi.fn(async () => ({
      upstreamId: '4711',
      config: {},
      signAppAssertion: async () => 'assertion',
    })),
  }: {
    readonly record?: (decision: CredentialDecision) => Promise<void>;
    readonly holderNow?: Parameters<typeof vendCredential>[1]['holderNow'];
    readonly isCallerGone?: () => boolean;
    readonly findIdentity?: Parameters<
      typeof vendCredential
    >[1]['findIdentity'];
  } = {}
) {
  const adapter = (request.adapter ?? fakeAdapter()) as Adapter;
  const recorded: CredentialDecision[] = [];
  const log = {
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  };
  const whole: CredentialRequest = {
    realm: { id: 'realm', name: 'main' },
    agentId: null,
    resources: [ONE],
    permissions: ['contents:read'],
    ceiling: [detail([ONE, TWO], ['contents:read', 'issues:write'])],
    registeredRights: {
      'fake-host': { actions: ['contents:read', 'issues:write'] },
    },
    ...request,
    adapter,
  };
  const answer = await vendCredential(whole, {
    egress: { request: vi.fn() },
    log,
    findIdentity,
    holderNow: holderNow ?? (async () => whole),
    isCallerGone,
    record: async (decision) => {
      await record(decision);
      recorded.push(decision);
    },
    now: () => NOW,
  }).catch((error: unknown) => ({ threw: error }));
  return { answer, recorded, log, adapter, findIdentity };
}

/** Hold a request to a refusal the platform heard nothing of. */
function expectUnasked(
  { answer, recorded, adapter }: Awaited<ReturnType<typeof ask>>,
  reason: string
) {
  expect(answer).toEqual({ decision: 'refused', reason });
  expect(recorded).toEqual([{ decision: 'refused', reason }]);
  expect(adapter.resolveResource).not.toHaveBeenCalled();
  expect(adapter.vend).not.toHaveBeenCalled();
}

describe('a request within the token', () => {
  it('gets a credential for exactly what it named, once the grant is recorded', async () => {
    const { answer, recorded, adapter } = await ask({
      resources: [ONE, TWO, ONE],
      permissions: ['issues:write', 'issues:write'],
    });

    expect(adapter.vend).toHaveBeenCalledExactlyOnceWith(
      {
        resources: [placeOf(ONE), placeOf(TWO)],
        permissions: ['issues:write'],
        identity: { upstreamId: '4711' },
      },
      expect.objectContaining({ config: { origin: ORIGIN } })
    );
    expect(answer).toMatchObject({
      decision: 'granted',
      credential: { credential: 'cred-1' },
      granted: { upstreamGrantId: '77', expiresAt: NOW + HOUR_MS },
    });
    expect(recorded).toEqual([
      {
        decision: 'granted',
        credentialId: expect.stringMatching(/^[0-9a-f-]{36}$/),
        upstreamGrantId: '77',
        expiresAt: NOW + HOUR_MS,
      },
    ]);
    expect(JSON.stringify(recorded)).not.toContain('cred-1');
    expect(adapter.deleteCredential).not.toHaveBeenCalled();
  });

  it('asks for a place once that it names in two spellings', async () => {
    const adapter = fakeAdapter();
    adapter.resolveResource.mockImplementation(async () => placeOf(ONE));
    await ask({ adapter, resources: [ONE, TWO] });
    expect(adapter.vend.mock.calls[0]?.[0]).toMatchObject({
      resources: [placeOf(ONE)],
    });
  });
});

describe('a request beyond the token', () => {
  it.each<[string, Partial<CredentialRequest>, string]>([
    ['no resource', { resources: [] }, 'empty_list'],
    ['no permission', { permissions: [] }, 'empty_list'],
    [
      'a resource the token does not reach',
      { resources: [ONE, `${ORIGIN}/acme/three`] },
      'resource_outside_ceiling',
    ],
    [
      'a resource in other letters',
      { resources: [ONE.toUpperCase()] },
      'resource_outside_ceiling',
    ],
    [
      'a permission the token does not hold',
      { permissions: ['contents:write'] },
      'permission_outside_ceiling',
    ],
    [
      'a permission the platform implies, which the token does not hold',
      { permissions: ['metadata:read'] },
      'permission_outside_ceiling',
    ],
    [
      'the places of one object and the permissions of another',
      {
        ceiling: [
          detail([ONE], ['issues:write']),
          detail([TWO], ['contents:read']),
        ],
      },
      'permission_outside_ceiling',
    ],
    [
      'the places of two objects together',
      {
        resources: [ONE, TWO],
        ceiling: [
          detail([ONE], ['contents:read']),
          detail([TWO], ['contents:read']),
        ],
      },
      'resource_outside_ceiling',
    ],
    [
      'anything, with a token that names nothing',
      { ceiling: [] },
      'resource_outside_ceiling',
    ],
    [
      'anything, with an object that names a task alone',
      { ceiling: [{ type: AGENT_TASK_TYPE, task: 'review' }] },
      'resource_outside_ceiling',
    ],
    [
      'a right its type lost',
      { registeredRights: { 'fake-host': { actions: ['issues:write'] } } },
      'outside_registered_rights',
    ],
    [
      'a place its type lost',
      {
        registeredRights: {
          'fake-host': { actions: ['contents:read'], locations: [TWO] },
        },
      },
      'outside_registered_rights',
    ],
    [
      'a right its type has at another adapter',
      { registeredRights: { 'other-host': { actions: ['contents:read'] } } },
      'outside_registered_rights',
    ],
    [
      'anything, with a type that has no rights',
      { registeredRights: {} },
      'outside_registered_rights',
    ],
  ])(
    'is refused for %s, and the platform hears nothing',
    async (_, request, reason) => {
      const asked = await ask(request);
      expectUnasked(asked, reason);
      expect(asked.findIdentity).not.toHaveBeenCalled();
    }
  );

  it('is refused where there is no identity on the platform', async () => {
    expectUnasked(
      await ask({}, { findIdentity: async () => undefined }),
      'no_identity'
    );
  });

  it('is refused for a tree that names an agent, which never gets the identity of an organisation', async () => {
    const asked = await ask({ agentId: 'an-agent' });
    expectUnasked(asked, 'no_identity');
    expect(asked.findIdentity).not.toHaveBeenCalled();
  });
});

describe('a platform that does not give what was asked for', () => {
  it.each(['not_found', 'rate_limited', 'unavailable', 'refused'] as const)(
    'gives no credential when a read of it fails with %s',
    async (code) => {
      const adapter = fakeAdapter({
        resolveResource: async () => {
          throw new CredentialAdapterError(code, 'the host answered so');
        },
      });
      const { answer, recorded, log } = await ask({ adapter });

      expect(answer).toEqual({
        decision: 'refused',
        reason: 'upstream_unavailable',
      });
      expect(recorded).toHaveLength(1);
      expect(adapter.vend).not.toHaveBeenCalled();
      expect(log.warn).toHaveBeenCalledExactlyOnceWith(
        { adapter: 'fake-host', code, error: 'the host answered so' },
        'the platform gave no credential'
      );
    }
  );

  it('logs no words of an error outside the contract, which may quote a credential', async () => {
    const { answer, log } = await ask({
      adapter: fakeAdapter({
        vend: async () => {
          throw new SyntaxError('Unexpected token in {"token":"cred-1"}');
        },
      }),
    });
    expect(answer).toMatchObject({ reason: 'upstream_unavailable' });
    expect(log.warn.mock.calls[0]?.[0]).toEqual({
      adapter: 'fake-host',
      code: 'unknown',
      error: 'SyntaxError',
    });
  });

  it('asks for no credential across two installations', async () => {
    const adapter = fakeAdapter({
      resolveResource: async (location) => ({
        ...placeOf(location),
        installationId: location,
      }),
    });
    const { answer } = await ask({ adapter, resources: [ONE, TWO] });
    expect(answer).toMatchObject({ reason: 'several_installations' });
    expect(adapter.vend).not.toHaveBeenCalled();
  });

  it('asks for no credential when the answer to a read breaks the contract', async () => {
    const adapter = fakeAdapter({
      resolveResource: async () => ({ id: 7 }) as never,
    });
    const { answer } = await ask({ adapter });
    expect(answer).toMatchObject({ reason: 'upstream_unavailable' });
    expect(adapter.vend).not.toHaveBeenCalled();
  });

  it('asks about 32 resources two at a time, as the egress client refuses a crowd', async () => {
    let running = 0;
    let most = 0;
    const adapter = fakeAdapter({
      resolveResource: async (location) => {
        most = Math.max(most, ++running);
        await new Promise((done) => setImmediate(done));
        running -= 1;
        return placeOf(location);
      },
    });
    const resources = Array.from(
      { length: 32 },
      (_, n) => `${ORIGIN}/acme/r${n}`
    );
    const { answer } = await ask({
      adapter,
      resources,
      ceiling: [detail(resources, ['contents:read'])],
    });
    expect(answer).toMatchObject({
      decision: 'granted',
      credential: { resourceIds: resources.map((one) => placeOf(one).id) },
    });
    expect(most).toBe(2);
  });

  it('is on record, and quotes nothing, when the adapter throws before it is asked', async () => {
    const { answer, recorded, log } = await ask({
      adapter: fakeAdapter({
        origins: () => {
          throw new TypeError('no origin in {"origin":"secret-of-the-config"}');
        },
      }),
    });
    expect(answer).toEqual({
      decision: 'refused',
      reason: 'upstream_unavailable',
    });
    expect(recorded).toEqual([answer]);
    expect(log.error.mock.calls).toEqual([
      [{ adapter: 'fake-host', problem: 'TypeError' }, expect.any(String)],
    ]);
  });

  it('gives none while its config is not one the adapter takes', async () => {
    const { answer, log, adapter } = await ask(
      {},
      {
        findIdentity: async () => ({
          upstreamId: '4711',
          config: { origin: 7 },
          signAppAssertion: async () => 'assertion',
        }),
      }
    );
    expect(answer).toMatchObject({ reason: 'upstream_unavailable' });
    expect(adapter.resolveResource).not.toHaveBeenCalled();
    expect(log.error).toHaveBeenCalledExactlyOnceWith(
      {
        adapter: 'fake-host',
        problem:
          'the config of the identity is not one the adapter fake-host takes: origin',
      },
      'the credential adapter cannot work with the identity of the realm'
    );
  });

  it.each<[string, Partial<VendedCredential>]>([
    ['reaches another place', { resourceIds: ['id-of-one', 'id-of-two'] }],
    ['says that it reaches everything', { resourceIds: 'all' }],
    ['may do more', { permissions: ['contents:read', 'contents:write'] }],
    ['says that it may do everything', { permissions: 'all' }],
    ['has expired', { expiresAt: NOW }],
    [
      'names no way to delete it, where the adapter says there is one',
      { usage: { gitUsername: null, deletion: null } },
    ],
    [
      'is deleted at an origin the adapter does not name',
      {
        usage: {
          gitUsername: null,
          deletion: { method: 'DELETE', url: 'https://other.example/token' },
        },
      },
    ],
  ])(
    'deletes a credential that %s, and records that it did',
    async (_, otherwise) => {
      const adapter = fakeAdapter({
        vend: async (asked) => grantOf(asked, otherwise),
      });
      const { answer, recorded, log } = await ask({ adapter });

      expect(answer).toEqual({
        decision: 'refused',
        reason: 'upstream_unavailable',
      });
      expect(adapter.deleteCredential).toHaveBeenCalledExactlyOnceWith(
        'cred-1',
        expect.anything()
      );
      expect(recorded).toEqual([
        {
          decision: 'refused',
          reason: 'upstream_unavailable',
          withheld: {
            credentialId: expect.any(String),
            upstreamGrantId: '77',
            expiresAt: otherwise.expiresAt ?? NOW + HOUR_MS,
            deletedAt: NOW,
          },
        },
      ]);
      expect(log.error).toHaveBeenCalledOnce();
      expect(JSON.stringify([recorded, log.error.mock.calls])).not.toContain(
        'cred-1'
      );
    }
  );

  it('hands out one that can do less than was asked for', async () => {
    const { answer } = await ask({
      adapter: fakeAdapter({
        vend: async (asked) => grantOf(asked, { permissions: [] }),
      }),
    });
    expect(answer).toMatchObject({ decision: 'granted' });
  });

  it('deletes what it finds in an answer it cannot read', async () => {
    const adapter = fakeAdapter({
      vend: async (asked) =>
        ({ ...grantOf(asked), expiresAt: 'tomorrow' }) as never,
    });
    const { answer, recorded, log } = await ask({ adapter });
    expect(answer).toMatchObject({ reason: 'upstream_unavailable' });
    expect(adapter.deleteCredential).toHaveBeenCalledExactlyOnceWith(
      'cred-1',
      expect.anything()
    );
    expect(recorded).toEqual([
      {
        decision: 'refused',
        reason: 'upstream_unavailable',
        withheld: {
          credentialId: expect.any(String),
          upstreamGrantId: '77',
          expiresAt: null,
          deletedAt: NOW,
        },
      },
    ]);
    expect(JSON.stringify([recorded, log.error.mock.calls])).not.toContain(
      'cred-1'
    );
  });
});

describe('a credential that may not be handed out after all', () => {
  it('is deleted when the grant cannot be recorded, and the failure is the answer', async () => {
    const down = new Error('the database is down');
    const { answer, adapter } = await ask(
      {},
      {
        record: async () => {
          throw down;
        },
      }
    );
    expect(answer).toEqual({ threw: down });
    expect(adapter.deleteCredential).toHaveBeenCalledExactlyOnceWith(
      'cred-1',
      expect.anything()
    );
  });

  it('is deleted when the node ended while the platform answered', async () => {
    const { answer, recorded, adapter } = await ask(
      {},
      { holderNow: async () => ({ refused: 'token_revoked' }) }
    );
    expect(answer).toEqual({ decision: 'refused', reason: 'token_revoked' });
    expect(adapter.deleteCredential).toHaveBeenCalledOnce();
    expect(recorded).toMatchObject([
      { reason: 'token_revoked', withheld: { deletedAt: NOW } },
    ]);
  });

  it('is deleted when its type lost the right to it while the platform answered', async () => {
    const { answer, recorded, adapter } = await ask(
      {},
      {
        holderNow: async () => ({
          ceiling: [detail([ONE], ['contents:read'])],
          registeredRights: { 'fake-host': { actions: ['issues:write'] } },
        }),
      }
    );
    expect(answer).toEqual({
      decision: 'refused',
      reason: 'outside_registered_rights',
    });
    expect(adapter.deleteCredential).toHaveBeenCalledOnce();
    expect(recorded).toMatchObject([
      { reason: 'outside_registered_rights', withheld: { deletedAt: NOW } },
    ]);
  });

  it('is deleted when whoever asked hung up while the platform answered', async () => {
    const adapter = fakeAdapter();
    const { answer, recorded } = await ask(
      { adapter },
      { isCallerGone: () => adapter.vend.mock.calls.length > 0 }
    );
    expect(answer).toEqual({ decision: 'refused', reason: 'caller_gone' });
    expect(adapter.deleteCredential).toHaveBeenCalledOnce();
    expect(recorded).toMatchObject([
      { reason: 'caller_gone', withheld: { deletedAt: NOW } },
    ]);
  });

  it('is not made when whoever asked hung up while the request waited', async () => {
    expectUnasked(await ask({}, { isCallerGone: () => true }), 'caller_gone');
  });

  it('is deleted when nobody can say whether the node ended', async () => {
    const down = new Error('the database is down');
    const { answer, recorded, adapter } = await ask(
      {},
      {
        holderNow: async () => {
          throw down;
        },
      }
    );
    expect(answer).toEqual({ threw: down });
    expect(recorded).toEqual([]);
    expect(adapter.deleteCredential).toHaveBeenCalledOnce();
  });

  it('is on record as not deleted when the platform does not delete it', async () => {
    const adapter = fakeAdapter({
      deleteCredential: async () => {
        throw new CredentialAdapterError(
          'unavailable',
          'the host answered 503'
        );
      },
    });
    const { recorded, log } = await ask(
      { adapter },
      { holderNow: async () => ({ refused: 'token_revoked' }) }
    );
    expect(recorded).toMatchObject([{ withheld: { deletedAt: null } }]);
    expect(log.error).toHaveBeenCalledExactlyOnceWith(
      {
        adapter: 'fake-host',
        code: 'unavailable',
        error: 'the host answered 503',
        credentialId: expect.any(String),
        upstreamGrantId: '77',
        expiresAt: NOW + HOUR_MS,
      },
      'a credential that was not handed out could not be deleted: it works until it expires'
    );
  });

  it('is in no log line of its deletion, whatever the adapter says of it', async () => {
    const adapter = fakeAdapter({
      deleteCredential: async (credential, { log }) => {
        log.warn({ of: credential }, `deleting ${credential}`);
        throw new CredentialAdapterError('refused', `no ${credential} here`);
      },
    });
    const { log } = await ask(
      { adapter },
      { holderNow: async () => ({ refused: 'token_revoked' }) }
    );
    expect(log.warn).toHaveBeenCalledOnce();
    expect(log.error).toHaveBeenCalledOnce();
    expect(
      JSON.stringify([log.warn.mock.calls, log.error.mock.calls])
    ).not.toContain('cred-1');
  });

  it('is never sent to a deletion the adapter says there is none of', async () => {
    const adapter = fakeAdapter({
      deletable: false,
      vend: async (asked) =>
        grantOf(asked, { usage: { gitUsername: null, deletion: null } }),
    });
    const { recorded, log } = await ask(
      { adapter },
      { holderNow: async () => ({ refused: 'token_revoked' }) }
    );
    expect(adapter.deleteCredential).not.toHaveBeenCalled();
    expect(recorded).toMatchObject([{ withheld: { deletedAt: null } }]);
    expect(log.warn).toHaveBeenCalledOnce();
  });
});
