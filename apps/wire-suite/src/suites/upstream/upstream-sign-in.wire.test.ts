import { randomBytes } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { serverPath, wireConfig } from '../../config';
import { SEEDED_REDIRECT_URI } from '../../fixtures/authorization';
import { expectProblem } from '../../helpers/error-shape';

/**
 * The routed start of an upstream identity provider (ADR-020 §3, #639), as a
 * browser that names a provider the realm does not have sees it. A default
 * deployment configures no upstream provider, so this checks what every caller
 * can reach: the refusal is the one HTML error page with the request's trace
 * id, never stored, and sends nothing to the client: no redirect, and not its
 * redirect URI. The auth server's integration tests start a provider.
 *
 * So does the icon of a provider's button (#714), an image named by its
 * SHA-256: one no provider has is a problem document, and is not cached as the
 * image would be, since the provider may get it later.
 */

const { baseUrl } = wireConfig();

/** A GET of `path` on the server under test, following no redirect. */
function get(path: string, query: Record<string, string>): Promise<Response> {
  return fetch(
    `${serverPath(baseUrl, path)}?${new URLSearchParams(query).toString()}`,
    {
      redirect: 'manual',
    }
  );
}

/** A provider type of the right shape (`oidc_` and an alias) that no realm of the run has. */
const ABSENT_TYPE = 'oidc_wireabsent';

/** The one error page: 400, HTML, never stored, its trace id, and nothing for the client. */
async function expectErrorPage(response: Response): Promise<void> {
  expect(response.status).toBe(400);
  expect(
    response.headers.get('location'),
    'a refusal sends the browser nowhere'
  ).toBeNull();
  expect(response.headers.get('content-type')).toMatch(/^text\/html\b/i);
  expect(response.headers.get('cache-control')).toBe('no-store');
  const body = await response.text();
  expect(body, 'the page names the trace id').toMatch(/<code>[^<\s]+<\/code>/);
  expect(body, 'nothing of the client reaches the page').not.toContain(
    SEEDED_REDIRECT_URI
  );
}

describe('[GET /interaction/v1-rc.0/upstream/{type}/start] ADR-020 §3 — the start of a provider a request routes to', () => {
  it('answers a provider the realm does not have with the error page, starting nothing', async () => {
    await expectErrorPage(
      await get(`/interaction/v1-rc.0/upstream/${ABSENT_TYPE}/start`, {
        interaction: randomBytes(32).toString('base64url'),
      })
    );
  });
});

describe('[GET /interaction/v1-rc.0/upstream/{type}/icon/{digest}] ADR-020 §3 — the icon of a provider’s button', () => {
  const icon = (digest: string) =>
    get(`/interaction/v1-rc.0/upstream/${ABSENT_TYPE}/icon/${digest}`, {});

  it('answers an icon no provider has with a problem that is not kept as the image would be', async () => {
    const response = await icon(randomBytes(32).toString('hex'));
    expect(response.headers.get('cache-control') ?? '').not.toMatch(
      /public|immutable/
    );
    expect(
      response.headers.get('set-cookie'),
      'the icon sets no cookie'
    ).toBeNull();
    await expectProblem(response, { status: 404 });
  });

  it('refuses a digest that is not the hex of a SHA-256', async () => {
    await expectProblem(await icon('not-a-digest'), { status: 400 });
  });
});
