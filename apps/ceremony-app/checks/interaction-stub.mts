/**
 * A stand-in for the Interaction API, for the checks that run the built
 * ceremony app: the browser checks (`serve.mts`) and CI's `ceremony-smoke`
 * job, which runs this file in a container of its own.
 *
 * Its interactions are each of a realm with a full brand block (its name and
 * footer, a logo of the realm origin, brand colours, footer links):
 *
 * - the contract's example interaction (`EXAMPLE_INTERACTION_ID`), at its
 *   identifier step, in a realm with dark mode on;
 * - `DARK_MODE_OFF_ID`, the same step in a realm that turned dark mode off;
 * - `UNKNOWN_STEP_ID`, at a step no ceremony app has a screen for;
 * - `PASSWORD_ID`, at the password step, with "Not you?" (the identifier
 *   step) beside it, and `PASSWORD_REFUSED_ID`, the same step after a wrong
 *   password (`invalid_credentials`);
 * - `AGAIN_ID`, at the identifier step of a sign-in the app asked for again
 *   over a browser that is signed in (`add_account` beside it);
 * - `PATHS_ID`, at the identifier step with the paths the screen may show
 *   beside it: "Forgot password?" and "Create account". "Try another way"
 *   lists no method there yet: the password is never beside the identifier
 *   step, and the methods that may be (a passkey, a recovery code) have no
 *   screen until #652 and #650.
 * - The consent step (#630), each with "Not you?" and "Use another account"
 *   beside it: `CONSENT_ID`, a client of a Client ID Metadata Document with a
 *   sensitive and a dangerous scope and a resource the request named;
 *   `CONSENT_UNVERIFIED_ID`, an unverified, newly registered client whose
 *   code goes to the host it names, asking for no scope, whose declared name
 *   holds markup and a bidirectional override (which the auth server strips:
 *   the screen must show it as plain text all the same); `CONSENT_SHARED_ID`,
 *   a homograph host under a shared-hosting suffix, with a native app's
 *   redirect, the operator's audience and the remember box unchecked;
 *   `CONSENT_AGENT_ID`, an AI agent an admin registered, whose code goes to
 *   this device, with a lifespan; and `CONSENT_FEDERATION_ID`, a federation
 *   client with a trust mark.
 *
 * Any other id has ended (`410`), as the API answers it.
 *
 * It answers what the sign-in screens post, as a stateless stand-in: a form
 * post gets a `303`, and a JSON answer the `redirect` result to the same
 * page, since the stub keeps no interaction's step from one request to the
 * next. A form post whose answer leaves the realm origin (the client) gets
 * the page that leads on to it instead, as the auth server answers one
 * (`leave-page.ts`): a `303` there is refused by the page's
 * `form-action 'self'` in Chromium and WebKit. An answer is checked as the API checks one: the step's CSRF value,
 * and a `type` that is the step or an alternative the read offers.
 *
 * - The identifier: `throttled@example.com` is throttled (`429`, with
 *   `Retry-After: 30`), `unavailable@example.com` finds the service down
 *   (`503`), and any other address goes on to the password step.
 * - The password: `correct horse battery staple` signs in, which sends the
 *   browser to the client (`CLIENT_CALLBACK`); any other is refused.
 * - "Not you?" and "Use another account" start the sign-in again, at the
 *   example interaction; the other paths lead to a step with no screen.
 * - The consent: Allow sends the browser to the client with a code
 *   (`CLIENT_CALLBACK`), Deny with `access_denied` (`CLIENT_DENIED`); any
 *   other decision, or a `remember` other than `true`, is refused (`400`).
 *
 * Its personal read (`/personal`) answers the password and consent steps with
 * the account `alice@example.com`, and the sign-in asked for again with the
 * same account as the identifier step's `login_hint`.
 *
 * Node built-ins only, run with Node's type stripping. Run as a program, it
 * listens on `PORT` (default 4431) and `HOST` (default 127.0.0.1).
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';

/** The contract's example interaction id (`EXAMPLE_INTERACTION_ID`). */
export const INTERACTION_ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';

/** An interaction of a realm with dark mode off. */
export const DARK_MODE_OFF_ID = 'ZGFyay1tb2RlLW9mZi1yZWFsbS1pbnRlcmFjdGlvbi0';

/** An interaction at a step the ceremony app has no screen for. */
export const UNKNOWN_STEP_ID = 'dW5rbm93bi1zdGVwLWludGVyYWN0aW9uLWlkLW9mLTM';

/** An interaction at the password step. */
export const PASSWORD_ID = 'cGFzc3dvcmQtc3RlcC1pbnRlcmFjdGlvbi1vZi0zMmI';

/** An interaction at the password step after a wrong password. */
export const PASSWORD_REFUSED_ID = 'cGFzc3dvcmQtcmVmdXNlZC1pbnRlcmFjdGlvbi0zMmI';

/** An interaction at the identifier step of a sign-in asked for again. */
export const AGAIN_ID = 'c2lnbi1pbi1hZ2Fpbi1pbnRlcmFjdGlvbi1vZi0zMmI';

/** An interaction at the identifier step with every path beside it. */
export const PATHS_ID = 'c2lnbi1pbi1wYXRocy1pbnRlcmFjdGlvbi1vZi0zMmI';

/** An interaction at the consent step of a verified client. */
export const CONSENT_ID = 'Y29uc2VudC12ZXJpZmllZC1pbnRlcmFjdGlvbi0zMmI';

/** An interaction at the consent step of an unverified client. */
export const CONSENT_UNVERIFIED_ID = 'Y29uc2VudC11bnZlcmlmaWVkLWludGVyYWN0aW9uLTM';

/** An interaction at the consent step of a homograph host on a shared-hosting suffix. */
export const CONSENT_SHARED_ID = 'Y29uc2VudC1zaGFyZWQtaG9zdC1pbnRlcmFjdGlvbi0';

/** An interaction at the consent step of an AI agent client. */
export const CONSENT_AGENT_ID = 'Y29uc2VudC1hZ2VudC1pbnRlcmFjdGlvbi1vZi0zMmI';

/** An interaction at the consent step of a federation client. */
export const CONSENT_FEDERATION_ID = 'Y29uc2VudC1mZWRlcmF0aW9uLWludGVyYWN0aW9uLTM';

/** Where the realm origin serves the stub's logos (`serve.mts`). */
export const LOGO_PATH = '/brand/logo.svg';
export const DARK_LOGO_PATH = '/brand/logo-dark.svg';

/** Where a right password sends the browser: the client, on an origin of its own (`serve.mts`). */
export const CLIENT_CALLBACK = 'http://127.0.0.1:4433/callback?code=stub-authorization-code';

/** Where a denied consent sends the browser: the client, with `access_denied`. */
export const CLIENT_DENIED = 'http://127.0.0.1:4433/callback?error=access_denied';

/** The account the stub's personal reads name. */
export const ACCOUNT = 'alice@example.com';

/** The password that signs in. */
export const PASSWORD = 'correct horse battery staple';

const step = (name: string) => `urn:qauth:ia:${name}:v1-rc.0`;
const IDENTIFIER = step('identifier');
const PASSWORD_STEP = step('password');
const CONSENT = step('consent');

/** The CSRF value of every step view the stub serves. */
const CSRF = 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0';

/** A realm's brand block, as the contract shapes it (`Brand`). */
function brand(darkMode: 'enabled' | 'disabled') {
  return {
    logo: {
      light: { url: LOGO_PATH, width: 160, height: 40 },
      dark: { url: DARK_LOGO_PATH, width: 160, height: 40 },
    },
    // Blue in place of the app's primary: the pages load the brand stylesheet.
    colors: { light: { primary: '#1d4ed8' }, dark: { primary: '#2563eb' } },
    font: 'system',
    links: {
      terms: 'https://example.com/terms',
      privacy: 'https://example.com/privacy',
      help: 'https://example.com/help',
    },
    strings: { en: { name: 'Example realm', footer: 'Example realm is run by Example Ltd.' } },
    darkMode,
  };
}

interface StepRead {
  readonly step: string;
  readonly alternatives: readonly string[];
  readonly [member: string]: unknown;
}

/** A step read at `name`, with `alternatives` and any other members. */
function stepRead(
  name: string,
  darkMode: 'enabled' | 'disabled',
  alternatives: readonly string[] = [],
  extra: Record<string, unknown> = {}
): StepRead {
  return {
    step: step(name),
    alternatives: alternatives.map(step),
    params: {},
    csrf: CSRF,
    brand: brand(darkMode),
    expiresAt: '2099-01-01T00:00:00Z',
    ...extra,
  };
}

/** A consent step read: its client (`ClientDisplay`) and its params, with the account switches beside it. */
function consentRead(client: Record<string, unknown>, params: Record<string, unknown>): StepRead {
  return stepRead('consent', 'enabled', ['identifier', 'add_account'], {
    params: { [CONSENT]: { scopes: [], resources: [], remember_default: true, ...params } },
    client,
  });
}

const CONSENT_READS: readonly (readonly [string, StepRead])[] = [
  [
    CONSENT_ID,
    consentRead(
      {
        kind: 'cimd',
        verifiedDomain: {
          host: 'notes.example.com',
          registrableDomain: 'example.com',
          sharedHosting: false,
        },
        redirect: { target: 'host', host: 'notes.example.com' },
        declaredName: 'Example Notes',
        newClient: false,
      },
      {
        scopes: [
          { scope: 'openid', text: 'Verify your identity', sensitive: false, dangerous: false },
          { scope: 'notes:read', text: 'Read your notes', sensitive: true, dangerous: false },
          {
            scope: 'write:notes',
            text: 'Change and delete your notes',
            sensitive: false,
            dangerous: true,
          },
        ],
        resources: ['https://api.notes.example.com/'],
      }
    ),
  ],
  [
    CONSENT_UNVERIFIED_ID,
    consentRead(
      {
        kind: 'unverified',
        redirect: { target: 'host', host: 'notes-helper.example.net' },
        // What the auth server never sends (it strips both): the screen shows it as plain text.
        declaredName: '<b>Notes Helper</b>\u202Eexe.txt',
        newClient: true,
      },
      {}
    ),
  ],
  [
    CONSENT_SHARED_ID,
    consentRead(
      {
        kind: 'cimd',
        verifiedDomain: {
          host: 'notes.xn--pple-43d.pages.dev',
          registrableDomain: 'xn--pple-43d.pages.dev',
          sharedHosting: true,
        },
        redirect: { target: 'app', scheme: 'com.example.notes' },
        declaredName: 'Apple Notes',
        newClient: false,
      },
      {
        scopes: [
          { scope: 'email', text: 'View your email address', sensitive: false, dangerous: false },
          { scope: 'notes:sync', sensitive: false, dangerous: false },
        ],
        audience: ['https://api.example.com'],
        remember_default: false,
      }
    ),
  ],
  [
    CONSENT_AGENT_ID,
    consentRead(
      {
        kind: 'admin_registered',
        verifiedDomain: {
          host: 'agent.example.com',
          registrableDomain: 'example.com',
          sharedHosting: false,
        },
        redirect: { target: 'this_device' },
        declaredName: 'Example Agent',
        newClient: false,
      },
      {
        scopes: [
          { scope: 'openid', text: 'Verify your identity', sensitive: false, dangerous: false },
          { scope: 'agent:exec', text: 'Run tasks for you', sensitive: false, dangerous: true },
        ],
        agent: { max_lifespan: 2_592_000 },
      }
    ),
  ],
  [
    CONSENT_FEDERATION_ID,
    consentRead(
      {
        kind: 'federation',
        federation: {
          entityId: 'https://rp.example.org',
          trustMarks: [
            {
              id: 'https://trust.example.org/marks/certified',
              issuer: 'https://trust.example.org',
            },
          ],
        },
        redirect: { target: 'host', host: 'rp.example.org' },
        declaredName: 'Example Research Portal',
        newClient: false,
      },
      {
        scopes: [
          { scope: 'openid', text: 'Verify your identity', sensitive: false, dangerous: false },
          {
            scope: 'profile',
            text: 'View your basic profile information',
            sensitive: false,
            dangerous: false,
          },
        ],
      }
    ),
  ],
];

const INTERACTIONS: ReadonlyMap<string, StepRead> = new Map([
  [INTERACTION_ID, stepRead('identifier', 'enabled')],
  [DARK_MODE_OFF_ID, stepRead('identifier', 'disabled')],
  [UNKNOWN_STEP_ID, stepRead('not_a_step', 'enabled')],
  [PASSWORD_ID, stepRead('password', 'enabled', ['identifier'])],
  [
    PASSWORD_REFUSED_ID,
    stepRead('password', 'enabled', ['identifier'], {
      error: 'invalid_credentials',
      trace_id: '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
    }),
  ],
  [AGAIN_ID, stepRead('identifier', 'enabled', ['add_account'])],
  [PATHS_ID, stepRead('identifier', 'enabled', ['password_reset', 'register'])],
  ...CONSENT_READS,
]);

/** The personal data of each interaction's step, by id; an empty object for the rest. */
const PERSONAL: ReadonlyMap<string, Record<string, string>> = new Map<
  string,
  Record<string, string>
>([
  [PASSWORD_ID, { identifier: ACCOUNT }],
  [PASSWORD_REFUSED_ID, { identifier: ACCOUNT }],
  [AGAIN_ID, { login_hint: ACCOUNT }],
  ...CONSENT_READS.map(([id]) => [id, { identifier: ACCOUNT }] as const),
]);

const PREFIX = '/interaction/v1-rc.0/';

const page = (id: string) => `/ui/interaction/${id}`;

/** What an answer leads to: a page or the client, or a problem the API would answer. */
type Outcome =
  | { readonly kind: 'go'; readonly location: string }
  | { readonly kind: 'problem'; readonly status: number; readonly retryAfter?: number };

/** What the stub does with `answer` to an interaction at `read`. */
function outcomeOf(read: StepRead, answer: Record<string, unknown>): Outcome {
  const type = answer['type'];
  if (answer['csrf'] !== CSRF) return { kind: 'problem', status: 403 };
  if (typeof type !== 'string' || (type !== read.step && !read.alternatives.includes(type))) {
    return { kind: 'problem', status: 400 };
  }
  if (type === IDENTIFIER && read.step === IDENTIFIER) {
    const hint = answer['login_hint'];
    if (hint === 'throttled@example.com') return { kind: 'problem', status: 429, retryAfter: 30 };
    if (hint === 'unavailable@example.com') return { kind: 'problem', status: 503 };
    return { kind: 'go', location: page(PASSWORD_ID) };
  }
  if (type === CONSENT && read.step === CONSENT) {
    const remember = answer['remember'];
    if (remember !== undefined && remember !== 'true' && typeof remember !== 'boolean') {
      return { kind: 'problem', status: 400 };
    }
    if (answer['decision'] === 'allow') return { kind: 'go', location: CLIENT_CALLBACK };
    if (answer['decision'] === 'deny') return { kind: 'go', location: CLIENT_DENIED };
    return { kind: 'problem', status: 400 };
  }
  if (type === PASSWORD_STEP) {
    return answer['password'] === PASSWORD
      ? { kind: 'go', location: CLIENT_CALLBACK }
      : { kind: 'go', location: page(PASSWORD_REFUSED_ID) };
  }
  // "Not you?" and "Use another account": a new interaction, at its first step.
  if (type === IDENTIFIER || type === step('add_account')) {
    return { kind: 'go', location: page(INTERACTION_ID) };
  }
  return { kind: 'go', location: page(UNKNOWN_STEP_ID) };
}

/** The problem document the API answers with `status`. */
function problem(response: ServerResponse, status: number, code: string, retryAfter?: number) {
  response.writeHead(status, {
    'content-type': 'application/problem+json',
    ...(retryAfter === undefined ? {} : { 'retry-after': String(retryAfter) }),
  });
  response.end(
    JSON.stringify({
      type: `https://docs.qauth.dev/reference/problem-types/#${code}`,
      title: code,
      status,
      code,
      trace_id: 'stub-api-trace',
    })
  );
}

const PROBLEM_CODES: Readonly<Record<number, string>> = {
  400: 'invalid_answer',
  403: 'forbidden',
  429: 'too_many_requests',
  503: 'temporarily_unavailable',
};

async function bodyOf(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

/** Answer `POST …/{id}/answer`, as a form post or as JSON. */
async function answer(
  request: IncomingMessage,
  response: ServerResponse,
  read: StepRead
): Promise<void> {
  const text = await bodyOf(request);
  const json = (request.headers['content-type'] ?? '').startsWith('application/json');
  let fields: Record<string, unknown>;
  try {
    fields = json
      ? (JSON.parse(text) as Record<string, unknown>)
      : Object.fromEntries(new URLSearchParams(text));
  } catch {
    return problem(response, 400, 'invalid_answer');
  }
  const outcome = outcomeOf(read, fields ?? {});
  if (outcome.kind === 'problem') {
    return problem(
      response,
      outcome.status,
      PROBLEM_CODES[outcome.status] ?? 'error',
      outcome.retryAfter
    );
  }
  if (json) {
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end(JSON.stringify({ result: 'redirect', location: outcome.location }));
    return;
  }
  if (/^https?:\/\//.test(outcome.location)) {
    response.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
    });
    response.end(leavePage(outcome.location));
    return;
  }
  response.writeHead(303, { location: outcome.location });
  response.end();
}

/** The page that leads on to `href`, another origin's: a refresh and a link, no script. */
function leavePage(href: string): string {
  const url = href.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
  return (
    '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    `<meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0; url=${url}">` +
    `<title>Continue</title></head><body><main><p><a href="${url}" rel="noreferrer">Continue</a></p></main></body></html>`
  );
}

/** The stub's server, not yet listening. */
export function createInteractionStub(): Server {
  return createServer((request, response) => {
    const url = request.url ?? '';
    const [id = '', operation] = url.startsWith(PREFIX) ? url.slice(PREFIX.length).split('/') : [];
    const interaction = INTERACTIONS.get(id);
    if (interaction !== undefined) {
      if (request.method === 'GET' && operation === undefined) {
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end(JSON.stringify(interaction));
        return;
      }
      if (request.method === 'GET' && operation === 'personal') {
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end(
          JSON.stringify({
            step: interaction.step,
            data: { [interaction.step]: PERSONAL.get(id) ?? {} },
          })
        );
        return;
      }
      if (request.method === 'POST' && operation === 'answer') {
        answer(request, response, interaction).catch(() => {
          response.destroy();
        });
        return;
      }
    }
    response.writeHead(410, { 'content-type': 'application/problem+json' });
    response.end(
      JSON.stringify({
        type: 'https://docs.qauth.dev/reference/problem-types/#interaction-expired',
        title: 'Gone',
        status: 410,
        code: 'interaction_expired',
        trace_id: 'stub-api-trace',
      })
    );
  });
}

if (import.meta.main) {
  const server = createInteractionStub();
  server.listen(Number(process.env['PORT'] ?? 4431), process.env['HOST'] ?? '127.0.0.1');
  const stop = () => {
    server.close();
    server.closeAllConnections();
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}
