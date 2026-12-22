import { randomBytes } from 'node:crypto';

import { describe, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { expectProblem } from '../../helpers/error-shape';

/**
 * The auth server answers nothing under `/ui/` (ADR-019 Decision 5): those
 * paths are the ceremony app's, and a proxy routes them there. This holds
 * against the auth server itself, the target the suite runs against; a target
 * with a proxy and a ceremony app before it answers the ceremony page.
 */

const { baseUrl } = wireConfig();

describe('ADR-019 Decision 5 — nothing under /ui/ is the auth server’s', () => {
  it.each([
    ['GET', '/ui/'],
    ['GET', '/ui/login'],
    ['POST', '/ui/login'],
    ['GET', '/ui/consent'],
    ['POST', '/ui/consent'],
  ])('answers %s %s with a 404 not_found problem', async (method, path) => {
    const response = await fetch(serverPath(baseUrl, path), {
      method,
      redirect: 'manual',
      ...(method === 'POST'
        ? {
            headers: { 'content-type': 'application/x-www-form-urlencoded' },
            body: 'email=a%40example.com&password=x',
          }
        : {}),
    });
    await expectProblem(response, { status: 404, code: 'not_found' });
  });

  it('answers a ceremony page’s path the same way', async () => {
    const id = randomBytes(32).toString('base64url');
    const response = await fetch(serverPath(baseUrl, `/ui/interaction/${id}`), {
      redirect: 'manual',
    });
    await expectProblem(response, { status: 404, code: 'not_found' });
  });
});
