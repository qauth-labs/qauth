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
 * The realm's own address of its logos in `admin.brand-logo` (graphs/flows/admin/brand-logo), against real
 * containers. The section of the brand page and the console's address of the picture are walked in
 * apps/admin-console.
 */

const { id: flowId, walk } = flowWalks('admin/brand-logo');

const digestOf = (image: Buffer) =>
  createHash('sha256').update(image).digest('hex');

// outside replay: no page of a flow loads the picture from the realm's origin
describe(`${flowId}, the realm’s address of a logo`, () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let realm = { id: '', host: '' };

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
    for (const scheme of ['light', 'dark'] as const)
      await app().repositories.realmBrandLogos.delete(realm.id, scheme);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** Stores a logo of `width` pixels for `scheme`, in place of the one it had. */
  async function stored(
    width: number,
    scheme: 'light' | 'dark' = 'light',
    realmId = realm.id
  ) {
    const image = rgbaPng(width, 8);
    await app().repositories.realmBrandLogos.put({
      realmId,
      scheme,
      mediaType: 'image/png',
      width,
      height: 8,
      image,
      sha256: digestOf(image),
    });
    return image;
  }
  const load = (digest: string) =>
    app().inject({
      method: 'GET',
      url: `/interaction/v1-rc.0/brand/logo/${digest}`,
      headers: { host: realm.host },
    });

  it.each(['light', 'dark'] as const)('serves the realm’s %s logo', (scheme) =>
    walk(
      {
        given: { stored: 'some', site: 'other', address: 'current' },
        events: ['LOAD_SERVED', 'DONE'],
        ends: 'served_logo.found',
      },
      async () => {
        const image = await stored(16, scheme);
        const answer = await load(digestOf(image));
        expect(answer.rawPayload.equals(image)).toBe(true);
        return httpAnswer(answer);
      }
    )
  );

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
        await app().repositories.realmBrandLogos.delete(realm.id, 'light');
        return load(digestOf(image));
      },
    ],
    [
      'of another realm',
      async () => {
        await stored(16);
        const other = await app().repositories.realms.create({
          name: 'other-brand',
        });
        return load(digestOf(await stored(24, 'light', other.id)));
      },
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

  it('refuses an address whose digest is no SHA-256, with nothing read', () =>
    walk(
      {
        given: { stored: 'some', site: 'other', address: 'malformed' },
        events: ['LOAD_SERVED'],
        ends: 'served_logo.malformed',
      },
      async () => {
        await stored(16);
        const read = vi.spyOn(app().repositories.realmBrandLogos, 'findImage');
        const answer = await load('A'.repeat(64));
        expect(read).not.toHaveBeenCalled();
        return httpAnswer(answer);
      }
    ));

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
          app().repositories.realmBrandLogos,
          'findImage'
        );
        const answer = await load(digestOf(image));
        expect(failed()).toBe(true);
        return httpAnswer(answer);
      }
    ));
});
