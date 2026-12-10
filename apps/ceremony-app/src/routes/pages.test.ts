import { afterEach, describe, expect, it, vi } from 'vitest';

import { ERROR_TEXTS } from '../components/ceremony-error';
import {
  API_ORIGIN,
  type ApiAnswer,
  createTestApp,
  INTERACTION_ID,
  json,
  TRACE_ID,
} from '../testing/render';

const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;

const STEP = {
  step: 'urn:qauth:ia:password:v1-rc.0',
  alternatives: [],
  params: {},
  csrf: 'csrf-value',
  brand: {},
  expiresAt: '2030-01-01T00:00:00Z',
};

const problem = (status: number, code: string, traceId = 'api-trace-1') =>
  json(status, { type: 'x', title: 't', status, code, trace_id: traceId });

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('the start page', () => {
  it('renders the current step under /ui/', async () => {
    const app = createTestApp(() => json(200, STEP));
    const response = await app.fetch(START_PAGE);

    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html.startsWith('<!DOCTYPE html><html lang="en">')).toBe(true);
    expect(html).toContain('<title>Sign in</title>');
    expect(html).toContain('data-step="password"');
    expect(html).toContain('<h1');
  });

  it('ignores return_to, redirect_uri, client_id and every other parameter', async () => {
    const app = createTestApp(() => json(200, STEP));
    const plain = await (await app.fetch(START_PAGE)).text();
    const response = await app.fetch(
      `${START_PAGE}?return_to=https%3A%2F%2Fattacker.example%2F&redirect_uri=https%3A%2F%2Fattacker.example%2Fcb&client_id=attacker-client&interactionId=${'b'.repeat(43)}&step=consent#frag`
    );

    expect(response.status).toBe(200);
    expect(response.headers.get('location')).toBeNull();
    const html = await response.text();
    // The same page, byte for byte, as without the query.
    expect(html).toBe(plain);
    expect(html).not.toContain('attacker');
    // The step was read with the id of the path alone, both times.
    expect(app.apiCalls.map((request) => request.url)).toEqual([
      `${API_ORIGIN}/interaction/v1-rc.0/${INTERACTION_ID}`,
      `${API_ORIGIN}/interaction/v1-rc.0/${INTERACTION_ID}`,
    ]);
  });

  it('sends the step read no cookie, credential or header of the browser', async () => {
    const app = createTestApp(() => json(200, STEP));
    await app.fetch(START_PAGE, {
      headers: { cookie: 'theme=dark', authorization: 'Bearer x', 'x-forwarded-for': '1.2.3.4' },
    });
    const [request] = app.apiCalls;
    expect(request?.method).toBe('GET');
    expect(request?.headers.get('cookie')).toBeNull();
    expect(request?.headers.get('authorization')).toBeNull();
    expect(request?.headers.get('x-forwarded-for')).toBeNull();
  });

  it('does not ask the API for an id that is not an interaction id', async () => {
    const app = createTestApp(() => json(200, STEP));
    for (const id of ['short', 'a'.repeat(44), `${'a'.repeat(42)}%2B`, `${'a'.repeat(42)}.`]) {
      const response = await app.fetch(`/ui/interaction/${id}`);
      expect(response.status, id).toBe(410);
      expect(await response.text()).toContain(ERROR_TEXTS.ended.title);
    }
    expect(app.apiCalls).toHaveLength(0);
  });

  const errorCases: ReadonlyArray<{
    readonly name: string;
    readonly answer: ApiAnswer;
    readonly status: number;
    readonly title: string;
    readonly logged: boolean;
  }> = [
    {
      name: 'an ended interaction (410)',
      answer: () => problem(410, 'interaction_expired'),
      status: 410,
      title: ERROR_TEXTS.ended.title,
      logged: false,
    },
    {
      name: 'a rate limit (429)',
      answer: () => problem(429, 'rate_limited'),
      status: 429,
      title: ERROR_TEXTS['rate-limited'].title,
      logged: false,
    },
    {
      name: 'a misdirected read (421)',
      answer: () => problem(421, 'misdirected_request'),
      status: 503,
      title: ERROR_TEXTS.unavailable.title,
      logged: true,
    },
    {
      name: 'an API failure (500)',
      answer: () => problem(500, 'server_error'),
      status: 503,
      title: ERROR_TEXTS.unavailable.title,
      logged: true,
    },
    {
      name: 'an undeclared status (404)',
      answer: () => json(404, {}),
      status: 502,
      title: ERROR_TEXTS.unavailable.title,
      logged: true,
    },
    {
      name: 'a redirect',
      answer: () => new Response(null, { status: 302, headers: { location: '/x' } }),
      status: 502,
      title: ERROR_TEXTS.unavailable.title,
      logged: true,
    },
    {
      name: 'a 200 without a step',
      answer: () => json(200, { nope: true }),
      status: 502,
      title: ERROR_TEXTS.unavailable.title,
      logged: true,
    },
    {
      name: 'no connection',
      answer: () => Promise.reject(new TypeError('fetch failed')),
      status: 502,
      title: ERROR_TEXTS.unavailable.title,
      logged: true,
    },
  ];

  for (const { name, answer, status, title, logged } of errorCases) {
    it(`shows an error page with the trace id for ${name}`, async () => {
      const app = createTestApp(answer);
      const response = await app.fetch(START_PAGE);
      expect(response.status).toBe(status);
      expect(response.headers.get('cache-control')).toBe('no-store');
      const html = await response.text();
      expect(html).toContain(`<title>${title}</title>`);
      expect(html).toContain(TRACE_ID);
      expect(html).not.toContain('data-step');
      expect(app.logged.length > 0).toBe(logged);
      for (const line of app.logged) {
        expect(line.fields['traceId']).toBe(TRACE_ID);
        expect(JSON.stringify(line)).not.toContain(INTERACTION_ID);
      }
    });
  }

  it('logs the trace id of the API’s problem beside its own', async () => {
    const app = createTestApp(() => problem(503, 'temporarily_unavailable', 'api-trace-7'));
    await app.fetch(START_PAGE);
    expect(app.logged[0]?.fields).toMatchObject({
      traceId: TRACE_ID,
      status: 503,
      code: 'temporarily_unavailable',
      apiTraceId: 'api-trace-7',
    });
  });
});

describe('the error page', () => {
  it('shows the trace id the auth server sent, as text', async () => {
    const app = createTestApp();
    const sent = '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b';
    const response = await app.fetch(`/ui/error?code=interaction_expired&trace_id=${sent}`);
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html).toContain(ERROR_TEXTS['nothing-to-continue'].title);
    expect(html).toContain(sent);
    expect(html).not.toContain(TRACE_ID);
    expect(app.apiCalls).toHaveLength(0);
  });

  it('shows its own trace id when the one sent is not a trace id', async () => {
    const app = createTestApp();
    for (const sent of ['%3Cscript%3E', 'a%20b', 'x'.repeat(129), '']) {
      const html = await (await app.fetch(`/ui/error?trace_id=${sent}`)).text();
      expect(html, sent).toContain(TRACE_ID);
      expect(html).not.toContain('<script');
    }
  });

  it('builds no link and no redirect from its query', async () => {
    const app = createTestApp();
    const response = await app.fetch(
      '/ui/error?code=logout_finished&host=attacker.example&return_to=https%3A%2F%2Fattacker.example&redirect_uri=https%3A%2F%2Fattacker.example&result=x'
    );
    expect(response.status).toBe(200);
    expect(response.headers.get('location')).toBeNull();
    expect(await response.text()).not.toContain('attacker');
  });
});

describe('a path no route matches', () => {
  it('gets a 404 page with the trace id', async () => {
    const app = createTestApp();
    const response = await app.fetch('/ui/somewhere/else');
    expect(response.status).toBe(404);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html).toContain(`<title>${ERROR_TEXTS['not-found'].title}</title>`);
    expect(html).toContain(TRACE_ID);
  });
});
