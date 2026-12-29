import { randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { expectProblem } from '../../helpers/error-shape';

/**
 * A logo of the realm's brand (#1599), an image named by its SHA-256, as any
 * caller meets it. A default deployment stores none, so this checks the
 * refusal: a problem document that sets no cookie and is not cached as the
 * image would be, since the realm may get that logo later. The auth server's
 * integration tests upload one and read it here.
 */

const { baseUrl } = wireConfig();

const logo = (digest: string): Promise<Response> =>
  fetch(serverPath(baseUrl, `/interaction/v1-rc.0/brand/logo/${digest}`), {
    redirect: 'manual',
  });

describe('[GET /interaction/v1-rc.0/brand/logo/{digest}] ADR-019 Decision 5 — a logo of the realm’s brand', () => {
  it('answers a logo the realm does not have with a problem that is not kept as the image would be', async () => {
    const response = await logo(randomBytes(32).toString('hex'));
    expect(response.headers.get('cache-control') ?? '').not.toMatch(
      /public|immutable/
    );
    expect(
      response.headers.get('set-cookie'),
      'the logo sets no cookie'
    ).toBeNull();
    await expectProblem(response, { status: 404 });
  });

  it('refuses a digest that is not the hex of a SHA-256', async () => {
    await expectProblem(await logo('not-a-digest'), { status: 400 });
  });
});
