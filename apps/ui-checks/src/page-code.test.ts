import { describe, expect, it } from 'vitest';

import { loadFormContract } from './ceremony.js';
import {
  foreignRequests,
  type FormFacts,
  formProblems,
  leakProblems,
} from './page-code.js';

const ORIGIN = 'http://127.0.0.1:4430';
/** What the Interaction API's published contract asks of a form. */
const CSRF = loadFormContract();
const VALUE = 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0';
const ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
const ANSWER = `/interaction/v1-rc.0/${ID}/answer`;

const form = (overrides: Partial<FormFacts> = {}): FormFacts => ({
  action: ANSWER,
  resolvedAction: `${ORIGIN}${ANSWER}`,
  method: 'post',
  enctype: null,
  csrfInputs: [{ type: 'hidden', value: VALUE, disabled: false }],
  submitters: [],
  ...overrides,
});

describe('the form check', () => {
  it('passes a form that posts an answer or a cancel with one hidden CSRF input', () => {
    const cancel = `/interaction/v1-rc.0/${ID}/cancel`;
    expect(
      formProblems(
        [
          form(),
          form({ method: 'POST', enctype: FORM }),
          form({ action: cancel, resolvedAction: `${ORIGIN}${cancel}` }),
        ],
        ORIGIN,
        CSRF
      )
    ).toEqual([]);
  });

  it('fails a form that posts anywhere else on the origin', () => {
    for (const path of [
      '/ui/collect',
      `/interaction/v1-rc.0/${ID}`,
      '/interaction/v1-rc.0/x/answer',
      `${ANSWER}?then=/ui/x`,
      `/interaction/v1-rc.0/${ID}/answer/x`,
    ]) {
      expect(
        formProblems(
          [form({ action: path, resolvedAction: `${ORIGIN}${path}` })],
          ORIGIN,
          CSRF
        ),
        path
      ).toEqual([
        `form 1 (action "${path}") posts to ${path}, which is no operation of the Interaction ` +
          'API a form answers (/interaction/v1-rc.0/{interactionId}/answer, ' +
          '/interaction/v1-rc.0/{interactionId}/cancel, /interaction/v1-rc.0/{interactionId}/locale)',
      ]);
    }
  });

  it('fails a form without an action, or one that leaves the origin', () => {
    expect(
      formProblems(
        [form({ action: null, resolvedAction: `${ORIGIN}/ui/x` })],
        ORIGIN,
        CSRF
      )
    ).toEqual([
      'form 1 has no action: without JavaScript it posts to the page itself',
    ]);
    expect(formProblems([form({ action: ' ' })], ORIGIN, CSRF)[0]).toContain(
      'has no action'
    );
    expect(
      formProblems(
        [
          form({
            action: 'https://evil.test/a',
            resolvedAction: 'https://evil.test/a',
          }),
        ],
        ORIGIN,
        CSRF
      )
    ).toEqual([
      `form 1 (action "https://evil.test/a") posts to https://evil.test/a, off ${ORIGIN}`,
    ]);
  });

  it('fails a form without a method, with GET, or with an encoding the API does not take', () => {
    expect(formProblems([form({ method: null })], ORIGIN, CSRF)[0]).toContain(
      'has no method'
    );
    expect(formProblems([form({ method: 'get' })], ORIGIN, CSRF)[0]).toContain(
      'has method "get": an answer is a POST'
    );
    expect(
      formProblems([form({ method: 'dialog' })], ORIGIN, CSRF)
    ).toHaveLength(1);
    // A keyword is matched whole: the browser sends " post " as a GET.
    expect(
      formProblems([form({ method: ' post ' })], ORIGIN, CSRF)[0]
    ).toContain('has method " post "');
    expect(
      formProblems([form({ enctype: 'multipart/form-data' })], ORIGIN, CSRF)[0]
    ).toContain('has enctype "multipart/form-data"');
  });

  it('fails a form without the CSRF input, with two, or with one it would not send', () => {
    expect(formProblems([form({ csrfInputs: [] })], ORIGIN, CSRF)[0]).toContain(
      'carries no "csrf" input'
    );
    const input = { type: 'hidden', value: VALUE, disabled: false };
    expect(
      formProblems([form({ csrfInputs: [input, input] })], ORIGIN, CSRF)[0]
    ).toContain('carries 2 "csrf" inputs');
    expect(
      formProblems(
        [form({ csrfInputs: [{ ...input, disabled: true }] })],
        ORIGIN,
        CSRF
      )
    ).toEqual([
      `form 1 (action "${ANSWER}"): its "csrf" input is disabled, so the form does not send it`,
      `form 1 (action "${ANSWER}") carries no "csrf" input: the step's CSRF value, under the name the Interaction API gives it`,
    ]);
  });

  it('fails a CSRF input that is not hidden, or whose value is not a CSRF value', () => {
    const input = { type: 'hidden', value: VALUE, disabled: false };
    expect(
      formProblems(
        [form({ csrfInputs: [{ ...input, type: 'text' }] })],
        ORIGIN,
        CSRF
      )[0]
    ).toContain('is of type "text", not hidden');
    expect(
      formProblems(
        [form({ csrfInputs: [{ ...input, value: '' }] })],
        ORIGIN,
        CSRF
      )[0]
    ).toContain('is not a CSRF value of the contract (^[A-Za-z0-9_-]{43}$)');
  });

  it('judges a submit button that overrides the action, the method or the encoding', () => {
    const submitter = {
      label: '<button> "Sign in"',
      formaction: 'https://evil.test/a',
      resolvedFormaction: 'https://evil.test/a',
      formmethod: 'get',
      formenctype: 'text/plain',
    };
    const problems = formProblems(
      [form({ submitters: [submitter] })],
      ORIGIN,
      CSRF
    );
    expect(problems).toHaveLength(3);
    expect(problems[0]).toContain(
      'button <button> "Sign in", posts to https://evil.test/a (formaction), off'
    );
    const button = (formaction: string) =>
      form({
        submitters: [
          {
            ...submitter,
            formaction,
            resolvedFormaction: `${ORIGIN}${formaction}`,
            formmethod: 'POST',
            formenctype: null,
          },
        ],
      });
    expect(
      formProblems([button(`/interaction/v1-rc.0/${ID}/cancel`)], ORIGIN, CSRF)
    ).toEqual([]);
    const padded = form({
      submitters: [
        {
          ...submitter,
          formaction: null,
          formmethod: 'post ',
          formenctype: null,
        },
      ],
    });
    expect(formProblems([padded], ORIGIN, CSRF)).toEqual([
      `form 1 (action "${ANSWER}"), button <button> "Sign in", has formmethod "post ": an answer is a POST`,
    ]);
    expect(formProblems([button('/a')], ORIGIN, CSRF)[0]).toContain(
      'button <button> "Sign in", posts to /a (formaction), which is no operation'
    );
  });

  it('numbers the forms of a page', () => {
    expect(
      formProblems([form(), form({ action: null })], ORIGIN, CSRF)[0]
    ).toMatch(/^form 2 /);
  });
});

const FORM = 'application/x-www-form-urlencoded';

describe('a start’s form (#622)', () => {
  const START = '/auth/admin-enrolment';
  const token = { name: 'token', type: 'hidden', disabled: false };
  const start = (overrides: Partial<FormFacts> = {}): FormFacts =>
    form({
      action: START,
      resolvedAction: `${ORIGIN}${START}`,
      enctype: FORM,
      csrfInputs: [],
      members: [token],
      ...overrides,
    });

  it('passes the admin enrolment’s start: its one hidden token, no CSRF value', () => {
    expect(formProblems([start()], ORIGIN, CSRF)).toEqual([]);
  });

  it('fails a start that sends more than its token, or the token in sight', () => {
    const more = `form 1 (action "${START}") posts to ${START}, the admin_enrolment step's start, which takes one hidden member "token" and nothing else; it sends `;
    expect(
      formProblems(
        [
          start({
            members: [token, { name: 'next', type: 'hidden', disabled: false }],
          }),
        ],
        ORIGIN,
        CSRF
      )
    ).toEqual([`${more}"token" (hidden), "next" (hidden)`]);
    expect(
      formProblems(
        [start({ members: [{ ...token, type: 'text' }] })],
        ORIGIN,
        CSRF
      )
    ).toEqual([`${more}"token" (text)`]);
    expect(formProblems([start({ members: [] })], ORIGIN, CSRF)).toEqual([
      `${more}nothing`,
    ]);
  });

  it('judges a start with a query, or on another origin, as any other form', () => {
    expect(
      formProblems(
        [
          start({
            action: `${START}?x=1`,
            resolvedAction: `${ORIGIN}${START}?x=1`,
          }),
        ],
        ORIGIN,
        CSRF
      )[0]
    ).toContain('which is no operation of the Interaction API a form answers');
    expect(
      formProblems(
        [start({ resolvedAction: `https://attacker.example${START}` })],
        ORIGIN,
        CSRF
      )[0]
    ).toContain('off http://127.0.0.1:4430');
  });

  it('still asks a start for a post, URL-encoded', () => {
    expect(formProblems([start({ method: 'get' })], ORIGIN, CSRF)[0]).toContain(
      'has method "get"'
    );
    expect(
      formProblems([start({ enctype: 'multipart/form-data' })], ORIGIN, CSRF)[0]
    ).toContain('has enctype "multipart/form-data"');
  });
});

describe('the origin check', () => {
  const requests = [
    { url: `${ORIGIN}/ui/interaction/${ID}`, pageNavigation: true },
    { url: 'https://client.test/callback?code=x', pageNavigation: true },
    { url: `${ORIGIN}/ui/assets/app.css`, pageNavigation: false },
    { url: 'https://fonts.test/a.woff2', pageNavigation: false },
    { url: 'https://fonts.test/a.woff2', pageNavigation: false },
    { url: 'http://127.0.0.1:4431/frame', pageNavigation: false },
  ];

  it('fails what a page loads from another origin, once per URL, and where it sends the browser', () => {
    expect(foreignRequests(requests, ORIGIN)).toEqual([
      `sends the browser to https://client.test/callback?code=x, off ${ORIGIN}: a ceremony page leaves only on an answer`,
      `requests https://fonts.test/a.woff2, off ${ORIGIN}`,
      `requests http://127.0.0.1:4431/frame, off ${ORIGIN}`,
    ]);
  });

  it('lets an answer take the browser to the client', () => {
    expect(foreignRequests(requests, ORIGIN, true)).toEqual([
      `requests https://fonts.test/a.woff2, off ${ORIGIN}`,
      `requests http://127.0.0.1:4431/frame, off ${ORIGIN}`,
    ]);
  });
});

describe('the content check (#708)', () => {
  it('passes what the ceremony pages show', () => {
    expect(
      leakProblems(
        [
          'Sign out of this account?',
          'notes.example.com asked to sign you out.',
          'Select the account you want to use from the list.',
          'This sign-in request is not valid',
          'After your choice you continue to https://notes.example.com/callback:443',
          'Trace ID: 7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
          'Error page',
        ].join('\n')
      )
    ).toEqual([]);
  });

  it('fails each thing an attacker could use, with what matched', () => {
    const problems = leakProblems(
      [
        "TypeError: Cannot read properties of undefined (reading 'id')",
        '    at resolveClient (/app/dist/main.js:1203:17)',
        "SELECT * FROM oauth_clients WHERE client_id = 'x'",
        'duplicate key value violates unique constraint "users_email_key"',
        'client_secret=s3cr3t',
        '-----BEGIN PRIVATE KEY-----',
        'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl',
      ].join('\n')
    );
    expect(problems).toEqual([
      'shows a stack frame: "at resolveClient (/app/dist/main.js:1203:17)"',
      'shows an error\'s raw message: "TypeError: C"',
      'shows SQL: "SELECT * FROM"',
      'shows a database error: "duplicate key value"',
      'shows a client secret: "client_secret"',
      'shows a private key: "-----BEGIN PRIVATE KEY-----"',
      'shows a token (a JWT): "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl"',
    ]);
  });

  it.each([
    [
      '    at resolveClient (/app/dist/main.js:1203:17)',
      'at resolveClient (/app/dist/main.js:1203:17)',
    ],
    [
      '    at async resolveClient (/app/dist/main.js:1203:17)',
      'at async resolveClient (/app/dist/main.js:1203:17)',
    ],
    [
      '    at async /app/dist/main.js:1203:17',
      'at async /app/dist/main.js:1203:17',
    ],
  ])('fails a stack frame alone, an async one too: %s', (text, frame) => {
    expect(leakProblems(text)).toEqual([`shows a stack frame: "${frame}"`]);
  });
});
