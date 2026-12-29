import { randomBytes, randomUUID } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { expectProblem } from '../../helpers/error-shape';

/**
 * The logo an admin gave a client (#1511), an image named by its SHA-256, as
 * any caller meets it. A default deployment stores none, so this checks the
 * refusal: a problem document that sets no cookie and is not cached as the
 * image would be, since the client may get that logo later. The auth server's
 * integration tests upload one and read it here.
 */

const { baseUrl } = wireConfig();

const logo = (clientId: string, digest: string): Promise<Response> =>
  fetch(
    serverPath(
      baseUrl,
      `/interaction/v1-rc.0/client/${clientId}/logo/${digest}`
    ),
    {
      redirect: 'manual',
    }
  );

describe('[GET /interaction/v1-rc.0/client/{clientId}/logo/{digest}] ADR-019 Decision 6 — the logo an admin gave a client', () => {
  it('answers a logo no client has with a problem that is not kept as the image would be', async () => {
    const response = await logo(randomUUID(), randomBytes(32).toString('hex'));
    expect(response.headers.get('cache-control') ?? '').not.toMatch(
      /public|immutable/
    );
    expect(
      response.headers.get('set-cookie'),
      'the logo sets no cookie'
    ).toBeNull();
    await expectProblem(response, { status: 404 });
  });

  it('refuses a digest that is not the hex of a SHA-256, and a client that is no id', async () => {
    await expectProblem(await logo(randomUUID(), 'not-a-digest'), {
      status: 400,
    });
    await expectProblem(
      await logo('not-an-id', randomBytes(32).toString('hex')),
      { status: 400 }
    );
  });
});
