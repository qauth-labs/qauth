import { randomUUID } from 'node:crypto';

import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { signInInBrowser } from '../testing/browser-sign-in';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { httpAnswer } from '../testing/http-answer';
import { leavePageTarget } from '../testing/leave-page';
import {
  SESSION_COOKIE,
  sessionCookieParts,
} from '../testing/session-cookie-value';

/**
 * The walks of `core.select-account` (graphs/flows/core/select-account, #657) on the real server, with
 * Postgres and Redis: what it answers a browser that is asked to choose an account. The screens the
 * ceremony app draws from those answers are replayed in a browser (binding.yaml), where a stub stands
 * for the server; account-chooser.integration.test.ts checks what the answers hold.
 */

const ORIGIN = 'https://auth.example.com';
const CLIENT_ID = 'chooser-walks-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const SELECT_ACCOUNT = stepUrn('select_account');
const IDENTIFIER = stepUrn('identifier');
const FROM_THE_PAGE = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
/** An address whose reads of the list are over their limit. */
const BUSY = '203.0.113.77';
const NOBODY = 'A'.repeat(43);

const { id: flowId, walk } = flowWalks('core/select-account');

/** A browser at the chooser: its cookies, its accounts, and the interaction. */
interface AtChooser {
  readonly jar: CookieJar;
  readonly id: string;
  readonly started: LightMyRequestResponse;
}

// outside replay: delurio replays a flow with screens in a browser alone, and these are the server's own answers
describe(`${flowId}, the server's answers to a browser that chooses an account`, () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let realmId: string;
  let clientRowId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    server = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      // Every browser here has one address. One test goes past this limit, from another.
      AUTHORIZE_RATE_LIMIT: '400',
      LOGIN_RATE_LIMIT: '400',
    });
    app = server.app;
    realmId = defined(
      await app.repositories.realms.findByName(E2E_REALM_NAME)
    ).id;
    const client = await app.repositories.oauthClients.create({
      realmId,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Chooser walks app',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid', 'email'],
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    clientRowId = client.id;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
  });

  beforeEach((context) => {
    if (server === undefined) context.skip();
  });

  /** A browser signed in to `accounts` new accounts opens the chooser. */
  async function atChooser(accounts: number): Promise<AtChooser> {
    const jar = new CookieJar();
    for (let n = 0; n < accounts; n += 1) {
      const email = `chooser-walk-${randomUUID()}@example.test`;
      const userId = await registerPasswordAccount(app, email);
      const scopes = ['openid', 'email'];
      await app.repositories.oauthConsents.upsertGrant(
        realmId,
        userId,
        clientRowId,
        scopes
      );
      await signInInBrowser(app, jar, email);
    }
    const query = new URLSearchParams({
      response_type: 'code',
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      scope: 'openid email',
      code_challenge: pkcePair().challenge,
      code_challenge_method: 'S256',
      state: 'chooser-walk',
      prompt: 'select_account',
    });
    const cookie = jar.header();
    const started = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?${query.toString()}`,
      headers: cookie === undefined ? {} : { cookie },
    });
    jar.absorb(started.headers['set-cookie']);
    return { jar, id: interactionIdOf(started), started };
  }

  function interactionIdOf(response: LightMyRequestResponse): string {
    expect([302, 303], response.body).toContain(response.statusCode);
    const { pathname } = new URL(String(response.headers['location']), ORIGIN);
    expect(pathname.startsWith(CEREMONY_PAGE_PREFIX), pathname).toBe(true);
    return pathname.slice(CEREMONY_PAGE_PREFIX.length);
  }

  /** The step, as the ceremony app's server reads it. */
  const readStep = (id: string) =>
    app.inject({ method: 'GET', url: `${INTERACTION_API_PREFIX}/${id}` });

  /** The step has to be the chooser, with this error or none. */
  async function expectChooser(id: string, error?: string): Promise<void> {
    const step = (await readStep(id)).json<{ step: string; error?: string }>();
    expect(step.step).toBe(SELECT_ACCOUNT);
    expect(step.error).toBe(error);
  }

  async function expectSignIn(id: string): Promise<void> {
    expect((await readStep(id)).json()).toMatchObject({ step: IDENTIFIER });
  }

  /** The list, as the page's script reads it. */
  const readList = (
    id: string,
    cookie: string | undefined,
    remoteAddress = '127.0.0.1'
  ) =>
    app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}/personal`,
      remoteAddress,
      headers: {
        ...FROM_THE_PAGE,
        ...(cookie === undefined ? {} : { cookie }),
      },
    });

  /** The references the list gives, the account the browser acts as first. */
  async function listed({ jar, id }: AtChooser): Promise<string[]> {
    const list = await readList(id, jar.header());
    expect(list.statusCode, list.body).toBe(200);
    const { data } = list.json<{
      data: Record<string, { accounts: { account: string }[] }>;
    }>();
    return defined(data[SELECT_ACCOUNT]).accounts.map(({ account }) => account);
  }

  /** Reads of the list from one address until it has made too many. */
  async function readTooOften({
    jar,
    id,
  }: AtChooser): Promise<LightMyRequestResponse> {
    for (let n = 0; n < 1_000; n += 1) {
      const list = await readList(id, jar.header(), BUSY);
      if (list.statusCode === 429) return list;
    }
    throw new Error('no read of the list was refused');
  }

  /** An answer the page posts: a form, as its buttons send it. */
  async function send(
    { jar, id }: AtChooser,
    fields: Readonly<Record<string, string>>,
    type = SELECT_ACCOUNT
  ): Promise<LightMyRequestResponse> {
    const { csrf } = (await readStep(id)).json<{ csrf: string }>();
    const response = await app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/answer`,
      headers: {
        ...FROM_THE_PAGE,
        'content-type': 'application/x-www-form-urlencoded',
        cookie: jar.header() ?? '',
      },
      payload: new URLSearchParams({ type, csrf, ...fields }).toString(),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** "Use another account": the request's sign-in starts in a new interaction. */
  async function useAnother(at: AtChooser): Promise<LightMyRequestResponse> {
    const response = await send(at, {}, IDENTIFIER);
    const next = interactionIdOf(response);
    expect(next).not.toBe(at.id);
    await expectSignIn(next);
    return response;
  }

  const sessionsOf = (jar: CookieJar): readonly string[] =>
    sessionCookieParts(defined(jar.get(SESSION_COOKIE))).sessionIds;

  /** These sessions end elsewhere, while the chooser is open. */
  async function endSessions(sids: readonly string[]): Promise<void> {
    for (const sid of sids) {
      const { rows } = await app.dbPool.query<{ user_id: string }>(
        'SELECT user_id FROM sessions WHERE id = $1',
        [sid]
      );
      const userId = defined(rows[0]).user_id;
      const actor = { type: 'user', id: userId } as const;
      const ended = await app.sessionService.revoke({
        realmId,
        sid,
        userId,
        reason: 'sign_out',
        actor,
      });
      expect(ended.outcome).toBe('ended');
    }
  }

  const TO_LIST = ['AUTHORIZE', 'READ', 'READ_PERSONAL'];

  it('starts at the sign-in for a browser with no account', async () => {
    await walk(
      {
        given: { accounts: 'none' },
        events: ['AUTHORIZE'],
        ends: 'sign_in_started.no_account',
      },
      async () => {
        const at = await atChooser(0);
        await expectSignIn(at.id);
        return httpAnswer(at.started);
      }
    );
  });

  it('sends a signed-in browser to the chooser, whose step names no account', async () => {
    const at = await atChooser(2);
    await walk({ events: ['AUTHORIZE'], ends: 'atChooser' }, () =>
      httpAnswer(at.started)
    );
    await walk(
      { events: ['AUTHORIZE', 'READ'], ends: 'showingStep' },
      async () => {
        await expectChooser(at.id);
        const answer = httpAnswer(await readStep(at.id));
        // The graph's `error` is there only after a choice that could not be used.
        return { ...answer, body: { error: 'none', ...answer.body } };
      }
    );
  });

  it('gives the list, and finishes for the account chosen', async () => {
    const at = await atChooser(2);
    await walk({ events: TO_LIST, ends: 'showingPersonal' }, async () =>
      httpAnswer(await readList(at.id, at.jar.header()))
    );
    await walk(
      { events: [...TO_LIST, 'READ', 'ANSWER'], ends: 'account_chosen' },
      async () => {
        const [, other] = await listed(at);
        const chosen = await send(at, { account: defined(other) });
        expect(
          new URL(leavePageTarget(chosen)).searchParams.get('code')
        ).toMatch(/.+/);
        return httpAnswer(chosen);
      }
    );
  });

  it('gives the list to no browser without the flow cookie', async () => {
    await walk(
      {
        given: { flowCookie: 'missing' },
        events: TO_LIST,
        ends: 'interaction_expired.no_flow_cookie',
      },
      async () => {
        const { id, jar } = await atChooser(1);
        const session = `${SESSION_COOKIE}=${jar.get(SESSION_COOKIE)}`;
        return httpAnswer(await readList(id, session));
      }
    );
  });

  it('refuses reads of the list past their limit, and the person can go on', async () => {
    const given = { listRead: 'fails' };
    const at = await atChooser(1);
    await walk({ given, events: TO_LIST, ends: 'listUnavailable' }, async () =>
      httpAnswer(await readTooOften(at))
    );
    await walk(
      {
        given,
        events: [...TO_LIST, 'READ', 'READ_PERSONAL'],
        ends: 'showingPersonal',
      },
      async () => {
        await readTooOften(at);
        await expectChooser(at.id);
        return httpAnswer(await readList(at.id, at.jar.header()));
      }
    );
    await walk(
      {
        given,
        events: [...TO_LIST, 'SWITCH'],
        ends: 'sign_in_started.another_account',
      },
      async () => {
        await readTooOften(at);
        return httpAnswer(await useAnother(at));
      }
    );
  });

  it('gives no list once every account was signed out, and the sign-in is what is left', async () => {
    const given = { goneSince: true };
    const at = await atChooser(1);
    await endSessions(sessionsOf(at.jar));
    await walk({ given, events: TO_LIST, ends: 'noAccountLeft' }, async () =>
      httpAnswer(await readList(at.id, at.jar.header()))
    );
    await walk(
      {
        given,
        events: [...TO_LIST, 'SWITCH'],
        ends: 'sign_in_started.another_account',
      },
      async () => httpAnswer(await useAnother(at))
    );
  });

  it('starts another sign-in from the step or from the list, and ends no session', async () => {
    for (const events of [TO_LIST.slice(0, 2), TO_LIST]) {
      await walk(
        {
          events: [...events, 'SWITCH'],
          ends: 'sign_in_started.another_account',
        },
        async () => {
          const at = await atChooser(1);
          const before = sessionsOf(at.jar);
          if (events === TO_LIST) await listed(at);
          const switched = await useAnother(at);
          expect(sessionsOf(at.jar)).toEqual(before);
          return httpAnswer(switched);
        }
      );
    }
  });

  it('refuses an answer the step does not know, and stays at the step', async () => {
    await walk(
      {
        given: { answer: 'malformed' },
        events: ['AUTHORIZE', 'READ', 'ANSWER'],
        ends: 'invalid_answer.grammar',
      },
      async () => {
        const at = await atChooser(1);
        const refused = await send(at, { account: NOBODY, decision: 'forget' });
        await expectChooser(at.id);
        return httpAnswer(refused);
      }
    );
  });

  it('shows the chooser again for an account that is not there', async () => {
    const given = { answer: 'endedSince', othersLeft: true };
    const again = async () => {
      const at = await atChooser(2);
      const [, other] = await listed(at);
      // The account the browser acts as is listed first in the cookie too.
      await endSessions(sessionsOf(at.jar).slice(1));
      const refused = await send(at, { account: defined(other) });
      expect(interactionIdOf(refused)).toBe(at.id);
      return { at, refused };
    };
    await walk(
      { given, events: [...TO_LIST, 'ANSWER'], ends: 'chooserAgain' },
      async () => httpAnswer((await again()).refused)
    );
    await walk(
      { given, events: [...TO_LIST, 'ANSWER', 'READ'], ends: 'showingStep' },
      async () => {
        const { at } = await again();
        await expectChooser(at.id, 'account_unavailable');
        return httpAnswer(await readStep(at.id));
      }
    );
  });

  it('goes on to the sign-in when the account named was the last one', async () => {
    await walk(
      {
        given: { answer: 'endedSince', othersLeft: false },
        events: [...TO_LIST, 'ANSWER'],
        ends: 'sign_in_started.no_account_left',
      },
      async () => {
        const at = await atChooser(1);
        const [only] = await listed(at);
        await endSessions(sessionsOf(at.jar));
        const refused = await send(at, { account: defined(only) });
        expect(interactionIdOf(refused)).toBe(at.id);
        await expectSignIn(at.id);
        return httpAnswer(refused);
      }
    );
  });

  it('signs out of the account named, and shows the ones left', async () => {
    const given = { decision: 'signOut', othersLeft: true };
    const signedOut = async () => {
      const at = await atChooser(2);
      const [first, other] = await listed(at);
      const answer = await send(at, {
        account: defined(first),
        decision: 'sign_out',
      });
      expect(interactionIdOf(answer)).toBe(at.id);
      expect(await listed(at)).toEqual([other]);
      return { at, answer };
    };
    await walk(
      { given, events: [...TO_LIST, 'ANSWER'], ends: 'accountSignedOut' },
      async () => httpAnswer((await signedOut()).answer)
    );
    await walk(
      { given, events: [...TO_LIST, 'ANSWER', 'READ'], ends: 'showingStep' },
      async () => {
        const { at } = await signedOut();
        await expectChooser(at.id);
        const answer = httpAnswer(await readStep(at.id));
        return { ...answer, body: { error: 'none', ...answer.body } };
      }
    );
  });

  it('goes on to the sign-in after signing out of the last account', async () => {
    await walk(
      {
        given: { decision: 'signOut', othersLeft: false },
        events: [...TO_LIST, 'ANSWER'],
        ends: 'sign_in_started.no_account_left',
      },
      async () => {
        const at = await atChooser(1);
        const [only] = await listed(at);
        const answer = await send(at, {
          account: defined(only),
          decision: 'sign_out',
        });
        await expectSignIn(at.id);
        return httpAnswer(answer);
      }
    );
  });
});
