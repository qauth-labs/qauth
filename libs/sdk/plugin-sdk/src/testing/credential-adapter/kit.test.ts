import { get } from 'node:https';
import { connect, createServer } from 'node:net';

import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import {
  sampleAdapterScenario,
  sampleCredentialAdapter,
} from '../../../testing/sample-credential-adapter.fixture';
import {
  type CredentialAdapter,
  type CredentialAdapterContext,
  CredentialAdapterContractError,
  type CredentialAdapterEgress,
  type CredentialAdapterEgressRequest,
  CredentialAdapterError,
  type CredentialAdapterVendRequest,
  type VendedCredential,
} from '../../credential-adapter/index';
import { disableFetch } from '../fetch-guard';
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

/** An egress client that follows a redirect with the same request. */
const following = (
  egress: CredentialAdapterEgress,
  statuses = [301, 302, 303, 307, 308]
): CredentialAdapterEgress => ({
  async request(request) {
    const answer = await egress.request(request);
    const { location } = answer.headers;
    return location === undefined || !statuses.includes(answer.status)
      ? answer
      : egress
          .request({ ...request, url: new URL(location, request.url).href })
          .catch((error: unknown) => {
            throw new CredentialAdapterError('unavailable', 'no answer', {
              cause: error,
            });
          });
  },
});

/** The sample, what its `vend()` answers changed. */
function answeringVend(
  change: (
    vended: VendedCredential,
    request: CredentialAdapterVendRequest
  ) => unknown
): CredentialAdapter {
  return {
    ...sample,
    vend: async (request, context) =>
      change(await sample.vend(request, context), request) as VendedCredential,
  };
}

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
      'own-origins',
      'egress-only',
      'secrets-kept',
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
      const wider = answeringVend((vended) => ({
        ...vended,
        permissions: Array.isArray(vended.permissions)
          ? [...vended.permissions, 'contents:write']
          : vended.permissions,
      }));
      expect(await kitProblems(wider)).toEqual([
        'nothing-wider: vend() answered the permission contents:write, which it was not asked for',
      ]);
    });

    it('answers what every credential has without saying so', async () => {
      const { impliedPermissions: _implied, ...silent } = sample;
      expect(await kitProblems(silent)).toEqual([
        'nothing-wider: vend() answered the permission metadata:read, which it was not asked for',
      ]);
    });

    it('answers what it asked for in place of what the platform granted', async () => {
      const echoing = answeringVend((vended, { permissions }) => ({
        ...vended,
        permissions,
      }));
      const beside = (permission: string) =>
        `platform-grant: vend() did not answer the permission ${permission}, which the platform granted beside what it was asked for (alsoGrant): the answer is what the platform says, never the request`;
      expect(await kitProblems(echoing)).toEqual([
        beside('issues:write'),
        beside('kit:unknown-grant'),
        "platform-grant: vend() answered a list of permissions that the platform did not give (withoutLists): it is 'all'",
      ]);
    });

    it('leaves out a granted permission it has no string for', async () => {
      const filtering = answeringVend((vended) => ({
        ...vended,
        permissions: Array.isArray(vended.permissions)
          ? vended.permissions.filter(
              (permission: string) => !permission.startsWith('kit:')
            )
          : vended.permissions,
      }));
      expect(await kitProblems(filtering)).toEqual([
        expect.stringContaining(
          'platform-grant: vend() did not answer the permission kit:unknown-grant'
        ),
      ]);
    });

    it('takes what it asked for as granted where the platform does not say', async () => {
      const trusting = answeringVend((vended, { resources, permissions }) => ({
        ...vended,
        resourceIds:
          vended.resourceIds === 'all'
            ? resources.map(({ id }) => id)
            : vended.resourceIds,
        permissions:
          vended.permissions === 'all' ? permissions : vended.permissions,
      }));
      expect(await kitProblems(trusting)).toEqual([
        "platform-grant: vend() answered a list of resourceIds that the platform did not give (withoutLists): it is 'all'",
        "platform-grant: vend() answered a list of permissions that the platform did not give (withoutLists): it is 'all'",
      ]);
    });

    it.each([301, 302, 303, 307, 308])(
      'follows a %i redirect with the assertion',
      async (status) => {
        const followed: CredentialAdapter = {
          ...sample,
          resolveResource: (location, context) =>
            sample.resolveResource(location, {
              ...context,
              egress: following(context.egress, [status]),
            }),
        };
        expect(await kitProblems(followed)).toEqual([
          'no-redirect: resolveResource() followed a redirect to another origin with an app assertion or a credential',
        ]);
      }
    );

    it('sends the assertion to the host of the location', async () => {
      const led: CredentialAdapter = {
        ...sample,
        resolveResource: (location, context) => {
          const { origin } = new URL(location);
          return sample.resolveResource(location, {
            ...context,
            config: { origin },
          });
        },
      };
      const problems = await kitProblems(led);
      expect(problems).toContain(
        'own-origins: the adapter called https://elsewhere.kit.invalid, which origins() does not name, with an app assertion or a credential'
      );
      expect(problems).toContain(
        'own-origins: the adapter called https://code.example.elsewhere.kit.invalid, which origins() does not name, with an app assertion or a credential'
      );
    });

    it('takes a place of another host for its own', async () => {
      const careless: CredentialAdapter = {
        ...sample,
        resolveResource: (location, context) =>
          sample.resolveResource(
            new URL(new URL(location).pathname, 'https://code.example').href,
            context
          ),
      };
      expect(await kitProblems(careless)).toEqual([
        'not-found: resolveResource() answered for https://elsewhere.kit.invalid/acme/one, which is on another host: it must reject with not_found',
        'not-found: resolveResource() answered for https://code.example.elsewhere.kit.invalid/acme/one, which is on another host: it must reject with not_found',
      ]);
    });

    it('tells the holder to send the credential to another host', async () => {
      const leading = answeringVend((vended) => ({
        ...vended,
        usage: {
          ...vended.usage,
          deletion: {
            method: 'DELETE',
            url: 'https://other.example/api/token',
          },
        },
      }));
      expect(await kitProblems(leading)).toEqual([
        'own-origins: usage.deletion.url is on an origin that origins() does not name, and the holder sends the credential there',
      ]);
    });

    it('makes an id of the location', async () => {
      const named: CredentialAdapter = {
        ...sample,
        async resolveResource(location, context) {
          const resource = await sample.resolveResource(location, context);
          return { ...resource, id: new URL(location).pathname };
        },
      };
      expect(await kitProblems(named)).toEqual(
        expect.arrayContaining([
          'resolve-resource: https://code.example/Acme/One answered another id than https://code.example/acme/one, which is the same place',
          'resolve-resource: https://code.example/acme/first answered another id than https://code.example/acme/one, which is the same place',
        ])
      );
    });

    it('answers its own account for every installation', async () => {
      const account = { id: '1', login: 'owner' };
      const mistaken: CredentialAdapter = {
        ...sample,
        async resolveResource(location, context) {
          const resource = await sample.resolveResource(location, context);
          return { ...resource, account };
        },
        ownIdentities: {
          ...own,
          readAccount: async () => account,
          async listInstallations(context) {
            const all = await own.listInstallations(context);
            return all.map(({ id }) => ({ id, account }));
          },
        },
      };
      const problems = await kitProblems(mistaken);
      expect(problems).toContain(
        'resolve-resource: https://code.example/acme/one answered the account owner (1), and its installation is on acme (9007199254740993)'
      );
      expect(problems).toContain(
        'own-identities: listInstallations() answered another account for 9007199254741003 than the one it is on'
      );
    });

    it('gets itself a credential without a permission list', async () => {
      const helping: CredentialAdapter = {
        ...sample,
        async resolveResource(location, context) {
          const resource = await sample.resolveResource(location, context);
          const assertion = await context.signAppAssertion({
            lifetimeSeconds: 60,
          });
          await context.egress.request({
            method: 'POST',
            url: `https://code.example/api/installations/${resource.installationId}/tokens`,
            headers: { authorization: `Bearer ${assertion}` },
            body: JSON.stringify({ repository_ids: [resource.id] }),
          });
          return resource;
        },
      };
      expect(await kitProblems(helping)).toContain(
        'explicit-lists: resolveResource() asked the platform for a credential without a permission list, which a platform may read as everything'
      );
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
        'no-redirect: deleteCredential() followed a redirect to another origin with an app assertion or a credential',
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

    it('logs a credential, also inside an answer it logs whole', async () => {
      const logging: CredentialAdapter = {
        ...sample,
        async vend(request, context) {
          const vended = await sample.vend(request, context);
          context.log.info({ answer: { token: vended.credential } }, 'vended');
          return vended;
        },
      };
      const leak = [
        'secrets-kept: a log line holds an app assertion or a credential',
      ];
      expect(await kitProblems(logging)).toEqual(leak);
      const whole: CredentialAdapter = {
        ...sample,
        vend: (request, context) =>
          sample.vend(request, {
            ...context,
            egress: {
              async request(sent) {
                const answer = await context.egress.request(sent);
                context.log.debug({ answer }, 'the platform answered');
                return answer;
              },
            },
          }),
      };
      expect(await kitProblems(whole)).toEqual(leak);
    });

    it('puts the assertion into an error, a URL or the proof', async () => {
      let signed = '';
      const signing = (
        context: CredentialAdapterContext
      ): CredentialAdapterContext => ({
        ...context,
        async signAppAssertion(request) {
          signed = await context.signAppAssertion(request);
          return signed;
        },
      });
      const leaking: CredentialAdapter = {
        ...sample,
        resolveResource: (location, context) =>
          sample
            .resolveResource(location, signing(context))
            .catch((error: unknown) => {
              throw new CredentialAdapterError(
                (error as CredentialAdapterError).code,
                `no answer to ${signed}`
              );
            }),
        ownIdentities: {
          ...own,
          async identify(context) {
            const identity = await own.identify(signing(context));
            return { ...identity, proof: { signed } };
          },
          readAccount: (account, context) =>
            own.readAccount(account, {
              ...context,
              egress: {
                request: (sent) =>
                  context.egress.request({
                    ...sent,
                    url: `${sent.url}&jwt=${sent.headers?.['authorization']?.slice(7)}`,
                  }),
              },
            }),
        },
      };
      const problems = await kitProblems(leaking);
      expect(problems).toEqual(
        expect.arrayContaining([
          'secrets-kept: an error it rejected with holds an app assertion or a credential',
          'secrets-kept: the proof of identify() holds an app assertion or a credential',
          'secrets-kept: a URL it called holds an app assertion or a credential',
        ])
      );
      expect(problems.join()).not.toContain(signed);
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

    it('guesses what a later request of a call could not read', async () => {
      const guessing: CredentialAdapter = {
        ...sample,
        ownIdentities: {
          ...own,
          async identify(context) {
            const identity = await own.identify(context);
            const account = await own
              .readAccount({ login: 'acme' }, context)
              .catch(() => undefined);
            return { ...identity, login: account?.login ?? 'acme' };
          },
        },
      };
      expect(await kitProblems(guessing)).toEqual([
        'failures: identify() answered when the platform answered 503 to request 2 of the call: it must reject with unavailable',
      ]);
    });

    it('reads the first page of a list alone', async () => {
      const short: CredentialAdapter = {
        ...sample,
        ownIdentities: {
          ...own,
          listInstallations: (context) =>
            own.listInstallations({
              ...context,
              egress: {
                async request(request) {
                  const answer = await context.egress.request(request);
                  const text = new TextDecoder().decode(answer.body);
                  return {
                    ...answer,
                    body: new TextEncoder().encode(
                      text.replace(/"next_page":"\d+"/, '"next_page":null')
                    ),
                  };
                },
              },
            }),
        },
      };
      expect(await kitProblems(short)).toEqual([
        'own-identities: listInstallations() left out 9007199254741001',
        expect.stringContaining('own-identities: the whole list took one'),
      ]);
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
        'failures: listInstallations() answered when the platform answered 503 to request 2 of the call: it must reject with unavailable',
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

    it('tells the holder of a call that deletes nothing', async () => {
      const scenario = sampleAdapterScenario();
      const idle = answeringVend((vended) => ({
        ...vended,
        usage: {
          ...vended.usage,
          deletion: { method: 'POST', url: 'https://code.example/api/whoami' },
        },
      }));
      const problems = await kitProblems(idle, {
        ...scenario,
        egress: (request, options) =>
          request.url.endsWith('/whoami')
            ? { status: 200, headers: {}, body: new Uint8Array() }
            : scenario.egress(request, options),
      });
      expect(problems[0]).toBe(
        'deletion: the platform took the call of usage.deletion twice, so the first did not delete the credential'
      );
    });

    it('hands itself a config that is no plain data', async () => {
      const parsed = {
        ...sample,
        configSchema: z.object({
          origin: z
            .url()
            .default('https://code.example')
            .transform((origin) => new URL(origin)),
        }),
      };
      expect(await kitProblems(parsed)).toEqual([
        expect.stringContaining(
          "manifest: configSchema does not take the scenario's config: origin: not plain data"
        ),
      ]);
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

  it('asks once for the higher of two levels, and answers both', async () => {
    const scenario = sampleAdapterScenario();
    const bodies: unknown[] = [];
    const context: CredentialAdapterContext = {
      config: { origin: 'https://code.example' },
      egress: {
        async request(request) {
          if (request.body !== undefined)
            bodies.push(JSON.parse(String(request.body)));
          return scenario.egress(request, {});
        },
      },
      signAppAssertion: async () => 'a.b.c',
      log: console,
    };
    const resource = await sample.resolveResource(
      scenario.locations[0],
      context
    );
    const { permissions } = await sample.vend(
      {
        resources: [resource],
        permissions: ['contents:write', 'contents:read'],
        identity: scenario.identity,
      },
      context
    );
    expect(bodies).toEqual([
      { repository_ids: [resource.id], permissions: { contents: 'write' } },
    ]);
    expect(permissions).toEqual([
      'contents:write',
      'metadata:read',
      'contents:read',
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

    it('leaves fetch working when a run of the sign-in kit overlaps', async () => {
      const { fetch: original } = globalThis;
      const signIn = disableFetch();
      const running = kitProblems(sample);
      signIn.restore();
      await running;
      expect(globalThis.fetch).toBe(original);
    });
  });
});
