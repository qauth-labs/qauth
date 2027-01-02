import { randomBytes, randomUUID } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { authorityTreeConfig, serverPath } from '../../config';
import {
  askPerson,
  rights,
  type RootRequest,
  rootRequest,
} from '../../fixtures/authority-tree';
import { LEAD, WIDGETS } from '../../fixtures/authority-tree-clients';
import { newBrowser } from '../../fixtures/authorization';
import { expectProblem } from '../../helpers/error-shape';

/**
 * The agent a root names in `agent_id` (ADR-014 §13), as its client meets it: an
 * agent the person can give no access to is refused once they signed in, with an
 * answer that does not say why, and a request in a wrong form before that. The
 * person of a run owns no agent, so the auth server's integration tests root a
 * tree in one.
 */

/** What the client is sent for `named`, and the pages the person met before it. */
async function refusalOf(named: RootRequest) {
  const request = rootRequest(LEAD, named);
  const { params, pages } = await askPerson(await newBrowser(), request);
  expect(params.get('state')).toBe(request.state);
  expect(params.has('code')).toBe(false);
  return {
    error: params.get('error'),
    description: params.get('error_description'),
    pages,
  };
}

describe('[GET /oauth/authorize] ADR-014 §13 — the agent a root names', () => {
  it('answers a handle and an id that no agent has alike, with invalid_request after the sign-in and before the consent', async () => {
    const byHandle = await refusalOf({ agentId: 'nobody-bot' });
    const byId = await refusalOf({ agentId: randomUUID() });

    expect(byHandle).toMatchObject({
      error: 'invalid_request',
      pages: ['sign-in'],
    });
    expect(byId).toEqual(byHandle);
  });

  it('refuses a value in neither form with invalid_request, before anybody is asked to sign in', async () => {
    expect(await refusalOf({ agentId: 'Release bot' })).toMatchObject({
      error: 'invalid_request',
      pages: [],
    });
  });

  it('takes authorization_details beside it: the agent is refused after the sign-in as it is without them, and a right the agent type may not ask for before that', async () => {
    expect(
      await refusalOf({
        agentId: 'nobody-bot',
        details: [rights([WIDGETS], ['read'])],
      })
    ).toEqual(await refusalOf({ agentId: 'nobody-bot' }));
    expect(
      await refusalOf({
        agentId: 'nobody-bot',
        details: [rights([WIDGETS], ['delete'])],
      })
    ).toMatchObject({ error: 'invalid_authorization_details', pages: [] });
  });
});

describe('[GET /interaction/v1-rc.0/agent/{agentId}/avatar/{digest}] ADR-014 §11 — the picture of an agent', () => {
  const avatar = (agentId: string, digest: string): Promise<Response> =>
    fetch(
      serverPath(
        authorityTreeConfig().baseUrl,
        `/interaction/v1-rc.0/agent/${agentId}/avatar/${digest}`
      ),
      { redirect: 'manual' }
    );

  it('answers a picture no agent has with a problem that is not kept as the image would be', async () => {
    const response = await avatar(
      randomUUID(),
      randomBytes(32).toString('hex')
    );
    expect(response.headers.get('cache-control') ?? '').not.toMatch(
      /immutable/
    );
    expect(response.headers.get('set-cookie'), 'it sets no cookie').toBeNull();
    await expectProblem(response, { status: 404 });
  });

  it('refuses a digest that is not the hex of a SHA-256, and an agent that is no id', async () => {
    await expectProblem(await avatar(randomUUID(), 'not-a-digest'), {
      status: 400,
    });
    await expectProblem(
      await avatar('release-bot', randomBytes(32).toString('hex')),
      { status: 400 }
    );
  });
});
