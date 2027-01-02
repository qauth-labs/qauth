import { assert, describe, expect, it } from 'vitest';

import * as plugin from '../examples/minimal-credential-adapter/src/index';
import { ExampleHost } from '../examples/minimal-credential-adapter/src/mock-host/host';
import {
  askInProcess,
  createScenario,
} from '../examples/minimal-credential-adapter/src/scenario';
import { APP_PUBLIC_KEY, contextFor } from '../testing/example-host.fixture';
import {
  CREDENTIAL_ADAPTER_EXPORT,
  type CredentialAdapterEgressResponse,
  credentialAdapterManifest,
} from './credential-adapter/index';
import { checkCredentialAdapter } from './testing/credential-adapter/index';

/**
 * The minimal credential adapter (`examples/minimal-credential-adapter`) is what
 * the docs point an adapter's author at, so it must keep passing the kit (#1668).
 * Its own test runs with Node's runner, built against the packed SDK by the npm
 * release's smoke test (scripts/sdk-release/smoke.mjs). This runs the same check
 * against the sources, on the mock host in this process.
 * `example-code-host.test.ts` runs the adapter against the host as a program.
 */
const { credentialAdapter } = plugin;
const CONFIG = { origin: 'https://code.example' };

/** An app on `acme`, which has the repository `one`, at a time that stands still. */
function createHost() {
  const clock = { now: Date.now() };
  const host = new ExampleHost(() => clock.now);
  const app = host.addApp('example', APP_PUBLIC_KEY);
  const account = host.addAccount('acme');
  host.addRepository(account.id, 'one');
  host.install(app.id, account.id);
  return { host, app, clock };
}

describe('the minimal example credential adapter', () => {
  it('exports its adapter as credentialAdapter, with a manifest', () => {
    expect(CREDENTIAL_ADAPTER_EXPORT).toBe('credentialAdapter');
    // What `src/build-manifest.ts` of the example writes.
    expect(credentialAdapterManifest(plugin)).toMatchObject({
      name: 'example-host',
      deletable: true,
    });
  });

  it('meets the credential adapter contract', async () => {
    const { checks } = await checkCredentialAdapter(
      credentialAdapter,
      createScenario()
    );

    expect(checks).toEqual(
      expect.arrayContaining([
        'resolve-resource',
        'explicit-lists',
        'platform-grant',
        'failures',
        'deletion',
        'own-identities',
        'secrets-kept',
      ])
    );
  });

  // The kit cannot see this one: no answer tells it of the token.
  it('deletes a token whose answer it cannot read', async () => {
    const { host, app } = createHost();
    const tokens: string[] = [];
    const context = contextFor(app.id, CONFIG, async (request) => {
      const answer = askInProcess(host, request);
      if (!request.url.endsWith('/tokens')) return answer;
      const { token, ...rest } = JSON.parse(
        Buffer.from(answer.body).toString('utf8')
      ) as { token: string };
      tokens.push(token);
      return withBody(answer, { token, ...rest, expires_at: 'soon' });
    });
    const resource = await credentialAdapter.resolveResource(
      `${CONFIG.origin}/acme/one`,
      context
    );

    await expect(
      credentialAdapter.vend(
        {
          resources: [resource],
          permissions: ['sources:read'],
          identity: { upstreamId: app.id },
        },
        context
      )
    ).rejects.toMatchObject({ code: 'unavailable' });

    const [token] = tokens;
    assert.isDefined(token);
    expect(host.findToken(token)).toBeUndefined();
  });

  it('lists every installation that is there when one is removed meanwhile', async () => {
    const { host, app } = createHost();
    const others = ['globex', 'initech'].map(
      (login) => host.install(app.id, host.addAccount(login).id).id
    );
    const [first] = host.installations.keys();
    assert.isDefined(first);
    const context = contextFor(app.id, CONFIG, async (request) => {
      const answer = askInProcess(host, request);
      // Once the page it is on has been answered.
      host.installations.delete(first);
      return answer;
    });

    const listed =
      await credentialAdapter.ownIdentities?.listInstallations(context);

    expect(listed?.map(({ id }) => id)).toEqual([first, ...others]);
  });

  it('rejects with an error of the contract for a redirect it cannot read', async () => {
    const { app } = createHost();
    const context = contextFor(app.id, CONFIG, async () => ({
      status: 301,
      headers: { location: 'https://' },
      body: new Uint8Array(),
    }));

    await expect(
      credentialAdapter.resolveResource(`${CONFIG.origin}/acme/one`, context)
    ).rejects.toMatchObject({ code: 'refused' });
  });

  it('names a location that only looks like one of the host no repository', async () => {
    const { host, app } = createHost();
    const asked: string[] = [];
    const context = contextFor(app.id, CONFIG, async (request) => {
      asked.push(request.url);
      return askInProcess(host, request);
    });

    for (const location of [
      'acme/one',
      'http://code.example/acme/one',
      'https://somebody@code.example/acme/one',
      'https://code.example/acme/one?ref=main',
      'https://code.example/acme/one/tasks',
    ]) {
      await expect(
        credentialAdapter.resolveResource(location, context)
      ).rejects.toMatchObject({ code: 'not_found' });
    }
    expect(asked).toEqual([]);
  });
});

describe('a token of the example host', () => {
  it('stops working when it expires, and with its installation', () => {
    const { host, clock } = createHost();
    const [installation] = host.installations.values();
    assert.isDefined(installation);
    host.tokenLifetimeSeconds = 60;
    const first = host.makeToken(installation, {});

    clock.now += 59_999;
    expect(host.findToken(first.value)).toBe(first);
    clock.now += 1;
    expect(host.findToken(first.value)).toBeUndefined();

    const second = host.makeToken(installation, {});
    host.installations.delete(installation.id);
    expect(host.findToken(second.value)).toBeUndefined();
  });
});

function withBody(
  answer: CredentialAdapterEgressResponse,
  body: unknown
): CredentialAdapterEgressResponse {
  return { ...answer, body: new TextEncoder().encode(JSON.stringify(body)) };
}
