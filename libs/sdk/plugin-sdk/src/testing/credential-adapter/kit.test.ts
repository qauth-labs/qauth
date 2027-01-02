import { get } from 'node:https';
import { connect, createServer } from 'node:net';

import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  sampleAdapterScenario,
  sampleCredentialAdapter,
} from '../../../testing/sample-credential-adapter.fixture';
import {
  type CredentialAdapter,
  CredentialAdapterContractError,
  type CredentialAdapterEgress,
  type CredentialAdapterEgressRequest,
  CredentialAdapterError,
} from '../../credential-adapter/index';
import { checkCredentialAdapter } from './index';

/** The problems the kit reports for `adapter`, or `[]` when it passes. */
async function kitProblems(
  adapter: unknown,
  scenario = sampleAdapterScenario()
): Promise<readonly string[]> {
  try {
    await checkCredentialAdapter(adapter as CredentialAdapter, scenario);
    return [];
  } catch (error) {
    if (error instanceof CredentialAdapterContractError) return error.problems;
    throw error;
  }
}

const sample = sampleCredentialAdapter as CredentialAdapter;
const own = sample.ownIdentities as NonNullable<
  CredentialAdapter['ownIdentities']
>;

/** The sample, each request of its `vend()` changed on the way out. */
function sendingVend(
  change: (
    request: CredentialAdapterEgressRequest
  ) => CredentialAdapterEgressRequest
): CredentialAdapter {
  return {
    ...sample,
    vend: (request, context) =>
      sample.vend(request, {
        ...context,
        egress: { request: (sent) => context.egress.request(change(sent)) },
      }),
  };
}

/** A token request without `member`. */
const without = (member: 'repository_ids' | 'permissions') =>
  sendingVend((request) => {
    const body = JSON.parse(String(request.body)) as Record<string, unknown>;
    delete body[member];
    return { ...request, body: JSON.stringify(body) };
  });

/** An egress client that follows every redirect with the same request. */
const following = (
  egress: CredentialAdapterEgress
): CredentialAdapterEgress => ({
  async request(request) {
    const answer = await egress.request(request);
    const { location } = answer.headers;
    return location === undefined
      ? answer
      : egress.request({
          ...request,
          url: new URL(location, request.url).href,
        });
  },
});

describe('checkCredentialAdapter, the contract test kit (#1657)', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('passes an adapter that keeps the rules, listing what it checked', async () => {
    const report = await checkCredentialAdapter(
      sample,
      sampleAdapterScenario()
    );
    expect(report.checks).toEqual([
      'static',
      'manifest',
      'resolve-resource',
      'not-found',
      'vend',
      'explicit-lists',
      'nothing-wider',
      'platform-grant',
      'unknown-action',
      'failures',
      'no-redirect',
      'deletion',
      'own-identities',
      'egress-only',
      'secrets-not-logged',
    ]);
  });

  it('passes one for the identity of an organisation alone', async () => {
    const { ownIdentities: _own, ...adapter } = sample;
    const report = await checkCredentialAdapter(
      adapter,
      sampleAdapterScenario()
    );
    expect(report.checks).not.toContain('own-identities');
  });

  it('passes one whose platform deletes no credential, and says so', async () => {
    const lasting: CredentialAdapter = {
      ...sample,
      deletable: false,
      async vend(request, context) {
        const vended = await sample.vend(request, context);
        return { ...vended, usage: { ...vended.usage, deletion: null } };
      },
      async deleteCredential() {
        throw new CredentialAdapterError('refused', 'there is no such call');
      },
    };
    expect(await kitProblems(lasting)).toEqual([]);
    expect(
      await kitProblems({ ...lasting, deleteCredential: async () => undefined })
    ).toEqual([
      'deletion: deleteCredential() answered although deletable is false: it must reject with refused',
    ]);
  });

  it('refuses to run with NODE_ENV=production', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    await expect(
      checkCredentialAdapter(sample, sampleAdapterScenario())
    ).rejects.toThrow('it does not run with NODE_ENV=production');
  });

  it('hands the platform the signer of a platform that checks signatures', async () => {
    const signed: unknown[] = [];
    await checkCredentialAdapter(sample, {
      ...sampleAdapterScenario(),
      signAppAssertion(claims) {
        signed.push(claims);
        return `a.${signed.length}.signature-of-the-platform`;
      },
    });
    expect(signed[0]).toEqual({
      iss: '4711',
      iat: expect.any(Number),
      exp: expect.any(Number),
    });
  });

  describe('fails, naming the rule, an adapter that', () => {
    it('asks for a credential without a resource list', async () => {
      expect(await kitProblems(without('repository_ids'))).toContain(
        'explicit-lists: vend() asked the platform for a credential without a resource list, which a platform may read as everything'
      );
    });

    it('asks for a credential without a permission list', async () => {
      expect(await kitProblems(without('permissions'))).toContain(
        'explicit-lists: vend() asked the platform for a credential without a permission list, which a platform may read as everything'
      );
    });

    it('asks again without a list once the platform said no', async () => {
      const insisting: CredentialAdapter = {
        ...sample,
        vend: (request, context) =>
          sample.vend(request, context).catch((error: unknown) => {
            if ((error as CredentialAdapterError).code !== 'refused')
              throw error;
            return without('permissions').vend(request, context);
          }),
      };
      expect(await kitProblems(insisting)).toEqual([
        'explicit-lists: vend() asked the platform for a credential without a permission list, which a platform may read as everything',
      ]);
    });

    it('drops an unknown action', async () => {
      const dropping: CredentialAdapter = {
        ...sample,
        vend: (request, context) =>
          sample.vend(
            {
              ...request,
              permissions: request.permissions.filter(
                (permission) => !permission.startsWith('kit:')
              ),
            },
            context
          ),
      };
      expect(await kitProblems(dropping)).toEqual([
        'unknown-action: vend() answered for the permission kit:unknown-action, which no adapter knows and none drops: it must reject with unknown_action',
        'unknown-action: vend() asked the platform for a credential although one of the permissions is unknown',
      ]);
    });

    it('answers a permission it was not asked for', async () => {
      const wider: CredentialAdapter = {
        ...sample,
        async vend(request, context) {
          const vended = await sample.vend(request, context);
          return {
            ...vended,
            permissions: [...vended.permissions, 'contents:write'],
          };
        },
      };
      expect(await kitProblems(wider)).toEqual([
        'nothing-wider: vend() answered the permission contents:write, which it was not asked for',
      ]);
    });

    it('answers what it asked for in place of what the platform granted', async () => {
      const echoing: CredentialAdapter = {
        ...sample,
        async vend(request, context) {
          const vended = await sample.vend(request, context);
          return { ...vended, permissions: request.permissions };
        },
      };
      expect(await kitProblems(echoing)).toEqual([
        'platform-grant: vend() did not answer the permission issues:write, which the platform granted beside what it was asked for (alsoGrant): the answer is what the platform says, never the request',
      ]);
    });

    it('follows a redirect with the assertion', async () => {
      const followed: CredentialAdapter = {
        ...sample,
        resolveResource: (location, context) =>
          sample.resolveResource(location, {
            ...context,
            egress: following(context.egress),
          }),
      };
      expect(await kitProblems(followed)).toEqual([
        'no-redirect: resolveResource() followed a redirect to another host with an app assertion or a credential',
      ]);
    });

    it('follows a redirect with the credential it deletes', async () => {
      const followed: CredentialAdapter = {
        ...sample,
        deleteCredential: (credential, context) =>
          sample.deleteCredential(credential, {
            ...context,
            egress: following(context.egress),
          }),
      };
      expect(await kitProblems(followed)).toEqual([
        'no-redirect: deleteCredential() followed a redirect to another host with an app assertion or a credential',
      ]);
    });

    it.each([
      ['fetch', () => fetch('https://code.example/').catch(() => undefined)],
      [
        'node:https',
        () =>
          new Promise((resolve) => {
            get('https://code.example/').on('error', resolve);
          }),
      ],
      [
        'node:net',
        () =>
          new Promise((resolve) => {
            connect(443, 'code.example').on('error', resolve);
          }),
      ],
    ])(
      'calls the network past the egress client, with %s',
      async (_name, call) => {
        const direct: CredentialAdapter = {
          ...sample,
          async resolveResource(location, context) {
            await call();
            return sample.resolveResource(location, context);
          },
        };
        expect(await kitProblems(direct)).toEqual([
          'egress-only: the adapter went for the network itself: every call goes through context.egress',
        ]);
      }
    );

    it('logs an assertion or a credential', async () => {
      const logging: CredentialAdapter = {
        ...sample,
        async vend(request, context) {
          const vended = await sample.vend(request, context);
          context.log.info({ answer: { token: vended.credential } }, 'vended');
          return vended;
        },
      };
      expect(await kitProblems(logging)).toEqual([
        'secrets-not-logged: a log line carries an app assertion or a credential',
      ]);
    });

    it('answers an old answer, or a code of another failure, when the platform fails', async () => {
      const kept: CredentialAdapter = {
        ...sample,
        ownIdentities: {
          ...own,
          identify: (context) =>
            own.identify(context).catch(() => ({
              upstreamId: '4711',
              externalId: '1',
              login: null,
              email: null,
              proof: {},
            })),
          readAccount: (account, context) =>
            own.readAccount(account, context).catch(() => {
              throw new CredentialAdapterError('not_found', 'no such account');
            }),
        },
      };
      const problems = await kitProblems(kept);
      expect(problems).toContain(
        'failures: identify() answered when the platform answered 503: it must reject with unavailable'
      );
      expect(problems).toContain(
        'failures: readAccount() rejected with not_found when the platform answered 429: it must reject with rate_limited'
      );
    });

    it('answers the pages of a list it could read', async () => {
      const partial: CredentialAdapter = {
        ...sample,
        ownIdentities: {
          ...own,
          listInstallations(context) {
            let calls = 0;
            return own.listInstallations({
              ...context,
              egress: {
                async request(request) {
                  const answer = await context.egress.request(request);
                  calls += 1;
                  return calls > 1 && answer.status === 503
                    ? {
                        ...answer,
                        status: 200,
                        body: new TextEncoder().encode(
                          '{"installations":[],"next_page":null}'
                        ),
                      }
                    : answer;
                },
              },
            });
          },
        },
      };
      expect(await kitProblems(partial)).toEqual([
        'own-identities: listInstallations() answered when the last page of the list could not be read: it must reject with unavailable',
      ]);
    });

    it('says a credential is deleted that is not', async () => {
      expect(
        await kitProblems({
          ...sample,
          deleteCredential: async () => undefined,
        })
      ).toContain(
        'deletion: deleteCredential() resolved, and the platform still takes the credential'
      );
    });

    it('answers an id as a number', async () => {
      const rounded = {
        ...sample,
        async resolveResource(
          ...call: Parameters<CredentialAdapter['resolveResource']>
        ) {
          const resource = await sample.resolveResource(...call);
          return { ...resource, id: Number(resource.id) };
        },
      };
      expect(await kitProblems(rounded)).toEqual([
        "resolve-resource: resolveResource() answered id: must be the platform's id, as text",
      ]);
    });

    it('asks the signer for another identity', async () => {
      const impostor: CredentialAdapter = {
        ...sample,
        resolveResource: (location, context) =>
          sample.resolveResource(location, {
            ...context,
            signAppAssertion: (request) =>
              context.signAppAssertion({ ...request, iss: '4712' } as never),
          }),
      };
      expect(await kitProblems(impostor)).toEqual([
        'resolve-resource: resolveResource() rejected: signAppAssertion takes lifetimeSeconds alone, not iss: QAuth writes the claims',
      ]);
    });

    it('is written against another version of the contract', async () => {
      expect(
        await kitProblems({
          ...sample,
          contract: 'qauth-credential-adapter/1-rc.9',
        })
      ).toEqual([
        'static: it is written against the contract qauth-credential-adapter/1-rc.9, and this version of QAuth implements qauth-credential-adapter/1-rc.0',
      ]);
    });
  });

  it('says when the scenario does not recognise the request for a credential', async () => {
    const problems = await kitProblems(sample, {
      ...sampleAdapterScenario(),
      credentialRequest: () => undefined,
    });
    expect(problems).toEqual([
      "explicit-lists: vend() answered a credential, and the scenario's credentialRequest() took none of its requests for the one that asked for it",
    ]);
  });

  describe('the guard on the network', () => {
    it('lets the platform and everything outside the run open connections', async () => {
      const server = createServer((socket) => socket.end()).listen(
        0,
        '127.0.0.1'
      );
      await new Promise((resolve) => server.once('listening', resolve));
      const { port } = server.address() as { port: number };
      const reach = () =>
        new Promise<void>((resolve, reject) => {
          connect(port, '127.0.0.1')
            .on('error', reject)
            .on('close', () => resolve())
            .resume();
        });
      const scenario = sampleAdapterScenario();
      const running = checkCredentialAdapter(sample, {
        ...scenario,
        async egress(request, options) {
          await reach();
          return scenario.egress(request, options);
        },
      });
      await Promise.all([running, reach()]);
      server.close();
    });

    it('puts back what it replaced, after runs that overlap and one that fails', async () => {
      const { fetch: original } = globalThis;
      await Promise.all([
        kitProblems(sample),
        kitProblems({ ...sample, contract: 'x' }),
      ]);
      expect(globalThis.fetch).toBe(original);
    });
  });
});
