import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { expect } from 'vitest';

import { CookieJar } from './e2e-harness';
import { httpAnswer } from './http-answer';

/**
 * TEST SUPPORT — the person's side of a flow test: a browser that holds its cookies, opens an address
 * and answers the step of an interaction as the ceremony pages do, on the real server.
 */

/** The error page a realm names in {@link FlowBrowser.withErrorPage}. */
export const ERROR_PAGE = '/ui/error';

/** A browser at a ceremony page. */
export interface AtPage {
  readonly jar: CookieJar;
  readonly id: string;
  readonly response: LightMyRequestResponse;
}

/** A step as the ceremony page reads it. */
export interface ShownStep {
  readonly step: string;
  readonly csrf: string;
  readonly error?: string;
  readonly params?: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
}

/** What an answer holds. A form says a yes as the word `true`, JSON as the value. */
type AnswerFields = Readonly<Record<string, string | true>>;

interface AnswerOptions {
  /** Happens once the page has read the step, and before the server reads the answer. */
  readonly meanwhile?: () => unknown;
  /** Posts JSON, as the page's script does, and not a form. */
  readonly json?: boolean;
}

export type FlowBrowser = ReturnType<typeof flowBrowser>;

export function flowBrowser(app: FastifyInstance, origin: string) {
  const cookieOf = (jar: CookieJar) => {
    const cookie = jar.header();
    return cookie === undefined ? {} : { cookie };
  };

  async function get(
    jar: CookieJar,
    url: string
  ): Promise<LightMyRequestResponse> {
    const response = await app.inject({
      method: 'GET',
      url,
      headers: cookieOf(jar),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** The ceremony page a response sends the browser to. */
  function pageOf(jar: CookieJar, response: LightMyRequestResponse): AtPage {
    const { pathname } = new URL(String(response.headers['location']), origin);
    expect(
      pathname.startsWith(CEREMONY_PAGE_PREFIX),
      response.body || pathname
    ).toBe(true);
    return { jar, id: pathname.slice(CEREMONY_PAGE_PREFIX.length), response };
  }

  /** The step read, as the ceremony app's server makes it: the id alone, no cookie. */
  const read = ({ id }: AtPage) =>
    app.inject({ method: 'GET', url: `${INTERACTION_API_PREFIX}/${id}` });
  const stepOf = async (at: AtPage) => (await read(at)).json<ShownStep>();

  async function post(
    { jar, id }: AtPage,
    to: 'answer' | 'cancel',
    fields: AnswerFields,
    json = false
  ): Promise<LightMyRequestResponse> {
    const response = await app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/${to}`,
      headers: {
        'content-type': json
          ? 'application/json'
          : 'application/x-www-form-urlencoded',
        origin,
        'sec-fetch-site': 'same-origin',
        ...cookieOf(jar),
      },
      payload: json
        ? JSON.stringify(fields)
        : new URLSearchParams(
            Object.entries(fields).map(([name, value]) => [name, String(value)])
          ).toString(),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  return {
    get,
    pageOf,
    stepOf,
    post,

    /** The same browser, for one walk: the cookies it is given are its own. */
    copyOf(jar: CookieJar): CookieJar {
      const copy = new CookieJar();
      for (const pair of (jar.header() ?? '').split('; '))
        if (pair !== '') copy.absorb(pair);
      return copy;
    },

    /** Expects a response to send the browser to a page at `step`. */
    async expectAt(
      jar: CookieJar,
      response: LightMyRequestResponse,
      step: string
    ) {
      const at = pageOf(jar, response);
      expect((await stepOf(at)).step).toBe(stepUrn(step as 'consent'));
      return at;
    },

    personalOf: ({ jar, id }: AtPage) =>
      get(jar, `${INTERACTION_API_PREFIX}/${id}/personal`),

    /** The step as a graph writes one. Its `error` is there only after a refused answer. */
    async stepAnswer(at: AtPage) {
      const shown = httpAnswer(await read(at));
      return { ...shown, body: { error: 'none', ...shown.body } };
    },

    async answer(
      at: AtPage,
      fields: AnswerFields,
      { meanwhile, json }: AnswerOptions = {}
    ): Promise<LightMyRequestResponse> {
      const { step, csrf } = await stepOf(at);
      await meanwhile?.();
      return post(at, 'answer', { type: step, csrf, ...fields }, json);
    },

    /** Answers with a step the page offers beside its own, such as a provider's button. */
    async answerAs(
      at: AtPage,
      type: string,
      fields: AnswerFields,
      { meanwhile, json }: AnswerOptions = {}
    ): Promise<LightMyRequestResponse> {
      const { csrf } = await stepOf(at);
      await meanwhile?.();
      return post(at, 'answer', { type, csrf, ...fields }, json);
    },

    async cancel(
      at: AtPage,
      meanwhile?: () => unknown
    ): Promise<LightMyRequestResponse> {
      const { csrf } = await stepOf(at);
      await meanwhile?.();
      return post(at, 'cancel', { csrf });
    },

    /** Runs `run` while the realm names the ceremony app's error page. */
    async withErrorPage<T>(realmId: string, run: () => Promise<T>): Promise<T> {
      const name = async (errorPage: string | null) => {
        const { version } = defined(await app.policyStore.get(realmId));
        await app.policyStore.update(
          realmId,
          { ceremonyApp: { errorPage } },
          { expectedVersion: version }
        );
        app.realmHostCache.clear();
      };
      await name(ERROR_PAGE);
      try {
        return await run();
      } finally {
        await name(null);
      }
    },

    /** Expects a response to send the browser to the realm's error page, saying `says`. */
    expectErrorPage(
      response: LightMyRequestResponse,
      says: Readonly<Record<string, string>>
    ) {
      const { pathname, searchParams } = new URL(
        String(response.headers['location']),
        origin
      );
      expect(pathname, response.body).toBe(ERROR_PAGE);
      expect(Object.fromEntries(searchParams)).toMatchObject(says);
    },
  };
}
