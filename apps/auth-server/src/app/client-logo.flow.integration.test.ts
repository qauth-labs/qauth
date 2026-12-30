import { createHash } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { failOnce } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import { rgbaPng } from '../testing/png-fixtures';

/**
 * The realm's own address of a client's logo in `admin.client-logo` (graphs/flows/admin/client-logo), against
 * real containers. The section of the console's page and the console's address of the picture are walked in
 * apps/admin-console; what the admin API stores is admin-client-logo.integration.test.ts.
 */

const { id: flowId, walk } = flowWalks('admin/client-logo');

const digestOf = (image: Buffer) =>
  createHash('sha256').update(image).digest('hex');

// outside replay: no page of a flow loads the picture from the realm's origin
describe(`${flowId}, the realm’s address of a logo`, () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let realm = { id: '', host: '' };
  let client = '';

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      baseEnvironment(infra, await generateJwtPem())
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  const app = () => defined(booted).app;

  beforeEach(async (context) => {
    if (booted === undefined) return context.skip();
    await resetE2eState(app());
    const found = defined(
      await app().repositories.realms.findByName(E2E_REALM_NAME)
    );
    realm = { id: found.id, host: new URL(found.issuer ?? '').host };
    client = (
      await app().repositories.oauthClients.create({
        realmId: realm.id,
        clientId: 'invoices-web',
        clientSecretHash: 'unused-public-client',
        tokenEndpointAuthMethod: 'none',
        name: 'Invoices web',
        redirectUris: ['https://client.example.com/callback'],
        grantTypes: ['authorization_code'],
        enabled: true,
      })
    ).id;
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** Stores a logo of `width` pixels for the client, in place of the one it holds. */
  async function stored(width: number) {
    const image = rgbaPng(width, 8);
    await app().repositories.oauthClientLogos.put(realm.id, client, {
      image,
      width,
      height: 8,
      sha256: digestOf(image),
    });
    return image;
  }
  const load = (digest: string, of = client) =>
    app().inject({
      method: 'GET',
      url: `/interaction/v1-rc.0/client/${of}/logo/${digest}`,
      headers: { host: realm.host },
    });

  it('serves the logo the client holds', () =>
    walk(
      {
        given: { stored: 'some', site: 'other', address: 'current' },
        events: ['LOAD_SERVED', 'DONE'],
        ends: 'served_logo.found',
      },
      async () => {
        const image = await stored(16);
        const answer = await load(digestOf(image));
        expect(answer.rawPayload.equals(image)).toBe(true);
        return httpAnswer(answer);
      }
    ));

  it.each([
    [
      'that an upload replaced',
      async () => {
        const before = await stored(16);
        await stored(24);
        return load(digestOf(before));
      },
    ],
    [
      'that was removed',
      async () => {
        const image = await stored(16);
        await app().repositories.oauthClientLogos.delete(realm.id, client);
        return load(digestOf(image));
      },
    ],
    [
      'of no client of the realm',
      async () =>
        load(
          digestOf(await stored(16)),
          'c1000000-0000-4000-8000-000000000001'
        ),
    ],
  ])('does not find a logo %s', (_what, answered) =>
    walk(
      {
        given: { stored: 'some', site: 'other', address: 'replaced' },
        events: ['LOAD_SERVED', 'DONE'],
        ends: 'served_logo.not_found',
      },
      async () => httpAnswer(await answered())
    )
  );

  it.each([
    ['whose digest is no SHA-256', 'A'.repeat(64), undefined],
    ['whose client is no UUID', 'a'.repeat(64), 'invoices-web'],
  ])('refuses an address %s, with nothing read', (_what, digest, of) =>
    walk(
      {
        given: { stored: 'some', site: 'other', address: 'malformed' },
        events: ['LOAD_SERVED'],
        ends: 'served_logo.malformed',
      },
      async () => {
        await stored(16);
        const read = vi.spyOn(app().repositories.oauthClientLogos, 'findImage');
        const answer = await load(digest, of);
        expect(read).not.toHaveBeenCalled();
        return httpAnswer(answer);
      }
    )
  );

  it('answers an error when the logo cannot be read', () =>
    walk(
      {
        given: { stored: 'some', site: 'other', address: 'current' },
        events: ['LOAD_SERVED', 'FAIL.server'],
        ends: 'server_error.logo_read',
      },
      async () => {
        const image = await stored(16);
        const { failed } = failOnce(
          app().repositories.oauthClientLogos,
          'findImage'
        );
        const answer = await load(digestOf(image));
        expect(failed()).toBe(true);
        return httpAnswer(answer);
      }
    ));
});
