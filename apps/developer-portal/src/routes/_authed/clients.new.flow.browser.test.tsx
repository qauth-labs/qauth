import {
  flowWalks,
  type WalkEvent,
  type WalkPath,
} from '@qauth-labs/shared-testing/flow-walk-browser';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

/**
 * EVERY WAY THROUGH THE ADD-APP WIZARD (graphs/flows/developer/add-app), on the portal's own page in
 * Chromium. The developer API's answer is the test's; what the API makes of the call is tested on the auth
 * server. After each step of the graph the page has to show the state the graph names.
 */

const { createClientFn, navigate, normalizeCreateInput } = vi.hoisted(() => ({
  createClientFn: vi.fn(),
  normalizeCreateInput: vi.fn(),
  navigate: vi.fn(),
}));

vi.mock('../../server/actions/clients', () => ({
  createClientFn,
  normalizeCreateInput,
}));
vi.mock('../../server/actions/portal-issuer', () => ({
  portalIssuerFn: vi.fn(),
}));
vi.mock('@tanstack/react-router', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@tanstack/react-router')>()),
  useRouter: () => ({ navigate }),
  Link: ({ to, children }: { to: string; children: React.ReactNode }) => (
    <a href={to}>{children}</a>
  ),
}));

import { Route } from './clients.new';

const NewClientPage = Route.options.component as NonNullable<
  typeof Route.options.component
>;

const NAME = 'Billing dashboard';
const SECRET = 'shown-once-3f9a';
const MAY_EXIST = 'The client may already exist';

const heading = (name: string) => page.getByRole('heading', { name });
const button = (name: string) => page.getByRole('button', { name });
const radio = (name: RegExp) => page.getByRole('radio', { name });
const link = (name: string) => page.getByRole('link', { name });
const textbox = (name: string) => page.getByRole('textbox', { name });
const refusedFields = () => document.querySelectorAll('[aria-invalid="true"]');

/** Where the last link that was followed leads. The page of a test stays where it is. */
let followed: string | null = null;
const follow = (event: MouseEvent) => {
  const anchor = (event.target as Element).closest('a');
  if (anchor === null) return;
  event.preventDefault();
  followed = anchor.getAttribute('href');
};

/** Answers the create that runs. */
let answerCreate: {
  readonly resolve: (answer: unknown) => void;
  readonly reject: (error: Error) => void;
};

beforeEach(() => {
  followed = null;
  navigate.mockReset();
  normalizeCreateInput.mockReset().mockImplementation((input) => input);
  createClientFn.mockReset().mockImplementation(
    () =>
      new Promise((resolve, reject) => {
        answerCreate = { resolve, reject };
      })
  );
  document.addEventListener('click', follow, true);
});

afterEach(() => {
  document.removeEventListener('click', follow, true);
});

/** The fields of the details step, filled in as the answer they belong to needs them. */
async function enterValid() {
  await userEvent.fill(textbox('Name'), NAME);
  const native = page.getByText('A mobile or desktop app').query() !== null;
  if (textbox('Redirect URIs').query() !== null) {
    await userEvent.fill(
      textbox('Redirect URIs'),
      native ? 'com.example.app:/callback' : 'https://app.example.com/callback'
    );
  } else {
    await userEvent.fill(textbox('Scopes'), 'reports:read');
  }
}

const refuse = (code: string, message: string, status = 400) =>
  answerCreate.resolve({ ok: false, error: { code, message, status } });

/** A create that got no answer: the portal's server says so, or the call to it fails. */
const NO_ANSWER = {
  'the portal says the network failed': () =>
    refuse('NETWORK_ERROR', 'fetch failed', 0),
  'a gateway gave up on it': () => refuse('UNKNOWN', 'HTTP 504', 504),
  'the call to the portal fails': () =>
    answerCreate.reject(new TypeError('Failed to fetch')),
} as const;
let unanswered: () => void;

/** What each event of the graph is on the page. */
const EVENTS: Readonly<Record<string, (given: WalkPath['given']) => unknown>> =
  {
    PICK_WEB: () => userEvent.click(radio(/^A web app with a backend/)),
    PICK_SPA: () => userEvent.click(radio(/^A single-page app/)),
    PICK_NATIVE: () => userEvent.click(radio(/^A mobile or desktop app/)),
    PICK_MCP_SERVER: () => userEvent.click(radio(/^An MCP server/)),
    PICK_AGENT: () => userEvent.click(radio(/^An agent/)),
    PICK_MACHINE: () => userEvent.click(radio(/^A machine client/)),
    CONTINUE: () => userEvent.click(button('Continue')),
    CANCEL: () => userEvent.click(link('Cancel')),
    USE_FULL_FORM: () => userEvent.click(link('Use the full form')),
    REGISTER: () => userEvent.click(link('Register a resource server')),
    BACK: () => userEvent.click(button('Back')),
    ENTER_VALID: enterValid,
    ENTER_INVALID: () => userEvent.fill(textbox('Name'), ''),
    METHOD_BASIC: () => userEvent.click(radio(/client_secret_basic/)),
    METHOD_POST: () => userEvent.click(radio(/client_secret_post/)),
    METHOD_KEY: () => userEvent.click(radio(/private_key_jwt/)),
    CHOOSE_BACKEND: () =>
      userEvent.click(button('Set it up as a web app with a backend instead')),
    CREATE: () => userEvent.click(button('Create client')),
    DONE: ({ secret }) => {
      const [{ data }] = createClientFn.mock.lastCall as [{ data: object }];
      answerCreate.resolve({
        ok: true,
        data: {
          ...data,
          id: 'c-1',
          clientId: 'app-1',
          ...(secret === 'returned' ? { clientSecret: SECRET } : {}),
        },
      });
    },
    'FAIL.unauthenticated': () => refuse('UNAUTHENTICATED', 'signed out'),
    'FAIL.refused': () =>
      refuse('VALIDATION_ERROR', 'That scope is not allowed.'),
    'FAIL.unanswered': () => unanswered(),
  };

/** Nothing was created on a way out before the review. */
const leftFor = async (href: string) => {
  await expect.poll(() => followed).toBe(href);
  expect(createClientFn).not.toHaveBeenCalled();
};

/** What the page shows in each state, before anything else happens. */
const STATES: Readonly<Record<string, () => Promise<void>>> = {
  choosingType: async () => {
    await expect.element(heading('What are you building?')).toBeVisible();
    await expect.element(page.getByRole('alert')).not.toBeInTheDocument();
  },
  typeMissing: () =>
    expect
      .element(page.getByRole('alert'))
      .toHaveTextContent('Pick what you are building to continue.'),
  resourceServer: () =>
    expect
      .element(heading('Register your MCP server as a resource server'))
      .toBeVisible(),
  askingDetails: async () => {
    await expect.element(heading('Tell us about your app')).toBeVisible();
    expect(refusedFields()).toHaveLength(0);
  },
  detailsRefused: async () => {
    await expect.element(heading('Tell us about your app')).toBeVisible();
    await expect.poll(() => refusedFields().length).toBeGreaterThan(0);
  },
  reviewing: async () => {
    await expect.element(heading('Review your client')).toBeVisible();
    await expect.element(button('Create client')).toBeEnabled();
    await expect.element(page.getByRole('alert')).not.toBeInTheDocument();
  },
  creating: async () => {
    await expect.element(button('Creating the client…')).toBeDisabled();
    await expect.element(button('Back')).toBeDisabled();
  },
  createRefused: async () => {
    await expect
      .element(page.getByRole('alert').getByText('The client was not created'))
      .toBeVisible();
    await expect.element(button('Create client')).toBeEnabled();
  },
  clientMayExist: async () => {
    const alert = page.getByRole('alert');
    await expect.element(alert.getByText(MAY_EXIST)).toBeVisible();
    await expect
      .element(alert)
      .toMatchTextContent('No answer came back, so the client may have been');
    await expect
      .element(page.getByText('The client was not created'))
      .not.toBeInTheDocument();
    await expect.element(button('Create client')).not.toBeInTheDocument();
    await expect.element(button('Back')).not.toBeInTheDocument();
    await expect
      .element(link('Go to the client list'))
      .toHaveAttribute('href', '/clients');
  },
  clientCreated: () =>
    expect.element(heading(`${NAME} is ready`)).toBeVisible(),
  signInRequired: () =>
    expect.poll(() => navigate.mock.lastCall).toEqual([{ to: '/login' }]),
  cancelled: () => leftFor('/clients'),
  advancedFormOpened: () => leftFor('/clients/new?form=advanced'),
  resourceServerRegistrationOpened: () => leftFor('/resource-servers/new'),
};

const { walk } = flowWalks('developer/add-app', commands);

interface Way {
  readonly what: string;
  readonly given?: { readonly answer?: string; readonly secret?: string };
  readonly events: readonly WalkEvent[];
  readonly ends: string;
  /** What only the last page of this walk shows. */
  readonly shows?: RegExp;
  /** How the create of this walk gets no answer. */
  readonly noAnswer?: () => void;
}

/** The details open from the first step, with what a new answer's own defaults leave open. */
const OPEN_DETAILS: WalkEvent = {
  event: 'CONTINUE',
  then: { details: 'invalid', chosenKey: false, wire: 'basic' },
};
/** They open again with what was typed. */
const REOPEN_DETAILS: WalkEvent = {
  event: 'CONTINUE',
  then: { details: 'valid', chosenKey: false, wire: 'basic' },
};
const TO_REVIEW = ['ENTER_VALID', 'CONTINUE'] as const;
const PICKS = [
  'PICK_SPA',
  'PICK_NATIVE',
  'PICK_AGENT',
  'PICK_MACHINE',
  'PICK_MCP_SERVER',
  'PICK_WEB',
] as const;

const WAYS: readonly Way[] = [
  {
    what: 'a web app, from every other answer, with its secret shown once',
    events: [...PICKS, OPEN_DETAILS, ...TO_REVIEW, 'CREATE', 'DONE'],
    ends: 'clientCreated',
    shows: new RegExp(SECRET),
  },
  ...PICKS.map((pick) => ({
    what: `${pick} after Continue with nothing picked, then Cancel`,
    events: ['CONTINUE', 'CONTINUE', pick, 'CANCEL'],
    ends: 'cancelled',
  })),
  {
    what: 'Cancel with nothing picked',
    events: ['CONTINUE', 'CANCEL'],
    ends: 'cancelled',
  },
  {
    what: 'the full form, from the first step',
    events: ['USE_FULL_FORM'],
    ends: 'advancedFormOpened',
  },
  {
    what: 'the full form, once an answer was missed',
    events: ['CONTINUE', 'USE_FULL_FORM'],
    ends: 'advancedFormOpened',
  },
  {
    what: 'an MCP server, back at its answer and on to its registration',
    events: ['PICK_MCP_SERVER', 'CONTINUE', 'BACK', 'CONTINUE', 'REGISTER'],
    ends: 'resourceServerRegistrationOpened',
  },
  {
    what: 'an MCP server, from a link that names it',
    given: { answer: 'mcpServer' },
    events: ['REGISTER'],
    ends: 'resourceServerRegistrationOpened',
  },
  {
    what: 'a web app from a link, through each method, back from the review',
    given: { answer: 'web', secret: 'absent' },
    events: [
      'METHOD_KEY',
      'METHOD_BASIC',
      'METHOD_POST',
      'ENTER_VALID',
      'ENTER_INVALID',
      ...TO_REVIEW,
      'BACK',
      'CONTINUE',
      'CREATE',
      'DONE',
    ],
    ends: 'clientCreated',
    shows: /No secret was shown here/,
  },
  {
    what: 'details refused, changed in every way, and corrected',
    given: { answer: 'web' },
    events: [
      'CONTINUE',
      'CONTINUE',
      'METHOD_POST',
      'METHOD_BASIC',
      'METHOD_KEY',
      'ENTER_VALID',
      'ENTER_INVALID',
      ...TO_REVIEW,
      'CREATE',
      'DONE',
    ],
    ends: 'clientCreated',
    shows: /This client authenticates with a signed key/,
  },
  {
    what: 'a machine client, back at its answer with its details kept',
    given: { answer: 'machine' },
    events: [
      'ENTER_VALID',
      'BACK',
      REOPEN_DETAILS,
      'CONTINUE',
      'CREATE',
      'DONE',
    ],
    ends: 'clientCreated',
    shows: new RegExp(SECRET),
  },
  {
    what: 'refused details, left by Back',
    given: { answer: 'native' },
    events: ['CONTINUE', 'BACK', 'CANCEL'],
    ends: 'cancelled',
  },
  {
    what: 'a single-page app switched to a backend',
    given: { answer: 'spa' },
    events: ['CHOOSE_BACKEND', ...TO_REVIEW, 'CREATE', 'DONE'],
    ends: 'clientCreated',
    shows: new RegExp(SECRET),
  },
  {
    what: 'a single-page app switched to a backend once its details were refused',
    given: { answer: 'spa' },
    events: ['CONTINUE', 'CHOOSE_BACKEND', ...TO_REVIEW, 'CREATE', 'DONE'],
    ends: 'clientCreated',
    shows: new RegExp(SECRET),
  },
  {
    what: 'a create the API refuses twice, then one that it answers',
    given: { answer: 'spa' },
    events: [
      ...TO_REVIEW,
      'CREATE',
      'FAIL.refused',
      'CREATE',
      'FAIL.refused',
      'BACK',
      'CONTINUE',
      'CREATE',
      'DONE',
    ],
    ends: 'clientCreated',
    shows: /A public client holds no secret/,
  },
  ...Object.entries(NO_ANSWER).map(([how, noAnswer]) => ({
    what: `a create that got no answer: ${how}`,
    given: { answer: 'spa' },
    events: [...TO_REVIEW, 'CREATE', 'FAIL.unanswered'],
    ends: 'clientMayExist',
    noAnswer,
  })),
  {
    what: 'a create after the session ended',
    given: { answer: 'agent' },
    events: [...TO_REVIEW, 'CREATE', 'FAIL.unauthenticated'],
    ends: 'signInRequired',
  },
];

/** The query that opens the wizard at an answer. */
const typeOf = (answer: unknown) =>
  answer === 'none'
    ? undefined
    : answer === 'mcpServer'
      ? 'mcp-server'
      : answer;

// outside replay: a replay takes the shortest way to each end, and the wizard has many more
describe('the add-app wizard, step by step', () => {
  it.each(WAYS)('$what', ({ given, events, ends, shows, noAnswer }) =>
    walk({ given, events, ends }, async (path) => {
      if (noAnswer !== undefined) unanswered = noAnswer;
      vi.spyOn(Route, 'useSearch').mockReturnValue({
        type: typeOf(path.given['answer']),
      } as never);
      vi.spyOn(Route, 'useLoaderData').mockReturnValue({
        issuer: 'https://auth.example.com',
      } as never);
      await render(<NewClientPage />);

      for (const [i, transition] of path.transitions.entries()) {
        const [, event = ''] = transition.split('|');
        if (event !== 'always') await EVENTS[event]?.(path.given);
        await STATES[path.states[i + 1] ?? '']?.();
      }
      if (shows !== undefined)
        await expect.element(page.getByText(shows)).toBeVisible();
      return { body: { outcome: ends } };
    })
  );
});

describe('the full form', () => {
  /** The full form, filled in and sent. */
  async function sendFullForm() {
    vi.spyOn(Route, 'useSearch').mockReturnValue({ form: 'advanced' } as never);
    await render(<NewClientPage />);
    await userEvent.fill(textbox('Name'), NAME);
    await userEvent.fill(
      textbox('Redirect URIs'),
      'https://app.example.com/callback'
    );
    await userEvent.click(button('Create client'));
  }

  it.each(Object.entries(NO_ANSWER))(
    'says that the client may exist, and leads to the client list alone: %s',
    async (_how, noAnswer) => {
      await sendFullForm();
      await expect.poll(() => createClientFn.mock.calls.length).toBe(1);
      noAnswer();
      const alert = page.getByRole('alert');
      await expect.element(alert.getByText(MAY_EXIST)).toBeVisible();
      await expect.element(alert).toHaveFocus();
      await expect.element(button('Create client')).not.toBeInTheDocument();
      await expect
        .element(alert.getByRole('link', { name: 'Go to the client list' }))
        .toHaveAttribute('href', '/clients');
    }
  );

  it('says why the API refused the client, and takes it again', async () => {
    await sendFullForm();
    await expect.poll(() => createClientFn.mock.calls.length).toBe(1);
    refuse('VALIDATION_ERROR', 'That scope is not allowed.');
    await expect
      .element(page.getByRole('alert'))
      .toHaveTextContent('That scope is not allowed.');
    await expect.element(button('Create client')).toBeEnabled();
  });

  it('says what the portal takes no client with, sends nothing and keeps the form', async () => {
    normalizeCreateInput.mockImplementation(() => {
      throw new Error('Name must be at most 255 characters.');
    });
    await sendFullForm();
    await expect
      .element(page.getByRole('alert'))
      .toHaveTextContent('Name must be at most 255 characters.');
    await expect.element(textbox('Name')).toHaveValue(NAME);
    await expect.element(button('Create client')).toBeEnabled();
    expect(createClientFn).not.toHaveBeenCalled();
  });
});
