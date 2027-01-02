import type { AdminSchemas } from '@qauth-labs/admin';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';

import {
  CLIENT,
  type OpenClientPage,
  openClientPage,
  reviewSteps,
} from '../testing/client-page';
import { pressOn } from '../testing/review-focus';
import { button, heading, press, says, saysNot } from '../testing/review-page';
import { walkPage, type Way } from '../testing/walk-page';

/**
 * EVERY WAY THROUGH A CLIENT'S FORMS (graphs/flows/admin/client-settings), on the client's own page in Chromium.
 * What the step-up function answers, the admin API's preview included, is the test's.
 */

vi.mock('../server/csrf', () => ({ csrfValue: vi.fn(), isCsrfValue: vi.fn() }));
vi.mock('../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('@tanstack/react-start', () => ({
  createServerOnlyFn: (load: unknown) => load,
}));
vi.mock('@tanstack/react-router', async (importOriginal) => {
  const { CONSOLE_VIEW } = await import('../testing/console-view');
  return {
    ...(await importOriginal<typeof import('@tanstack/react-router')>()),
    getRouteApi: () => ({ useLoaderData: () => CONSOLE_VIEW }),
  };
});

const en = translatorFor('en');
const { walk } = flowWalks('admin/client-settings', commands);

const fill = (name: string, value: string) =>
  userEvent.fill(page.getByRole('textbox', { name, exact: true }), value);
const choose = (name: string, option: string) =>
  userEvent.selectOptions(
    page.getByRole('combobox', { name, exact: true }),
    option
  );

const tick = (name: string) =>
  userEvent.click(page.getByRole('checkbox', { name, exact: false }));

/** A form of the page: its heading, what a draft of it is, and what it says of one that does not pass. */
interface Form {
  readonly tab: 'settings' | 'access' | 'agent' | 'credentials';
  readonly heading: string;
  /** Changes the client. */
  readonly change: () => unknown;
  /** Back to what the client holds. */
  readonly restore?: () => unknown;
  readonly spoil?: () => unknown;
  /** Mends what `spoil` did, where that is not `change`. */
  readonly repair?: () => unknown;
  readonly problem?: string;
}

const NAME = en.t('admin.clients.field.name');
const LIFETIME = en.t('admin.clients.field.access-lifetime');
const METHOD = en.t('admin.clients.field.auth-method');
const FRESH = en.t('admin.clients.field.sign-in-fresh');

const FORMS: Readonly<Record<string, Form>> = {
  settings: {
    tab: 'settings',
    heading: en.t('admin.clients.settings.heading'),
    change: () => fill(NAME, 'Handbook'),
    restore: () => fill(NAME, CLIENT.name),
    spoil: () => fill(NAME, ''),
    problem: en.t('admin.clients.problem.required'),
  },
  lifetime: {
    tab: 'settings',
    heading: en.t('admin.clients.settings.heading'),
    change: () => fill(LIFETIME, '600'),
    spoil: () => fill(LIFETIME, '1000'),
    problem: en.t('admin.clients.problem.longer-than-realm', {
      seconds: '900',
    }),
  },
  signIn: {
    tab: 'settings',
    heading: en.t('admin.clients.sign-in.heading'),
    change: () => fill(FRESH, '90'),
    spoil: () => fill(FRESH, '300'),
    problem: en.t('admin.realm-settings.integer', { min: 60, max: 120 }),
  },
  access: {
    tab: 'access',
    heading: en.t('admin.clients.access.heading'),
    change: () =>
      fill(
        en.t('admin.clients.field.redirect-uris'),
        'https://docs.example.com/new'
      ),
  },
  agent: {
    tab: 'agent',
    heading: en.t('admin.clients.agent.heading'),
    change: async () => {
      await tick(en.t('admin.clients.agent.check'));
      await choose(
        en.t('admin.clients.field.agent-mode'),
        en.t('admin.clients.agent-mode.readonly')
      );
      await press(en.t('admin.clients.rights.add'));
      await fill(en.t('admin.clients.rights.name'), 'github');
    },
    spoil: async () => {
      await tick(en.t('admin.clients.agent.check'));
      await choose(
        en.t('admin.clients.field.agent-mode'),
        en.t('admin.clients.agent-mode.readonly')
      );
      await press(en.t('admin.clients.rights.add'));
      await fill(en.t('admin.clients.rights.name'), 'Git Hub');
    },
    repair: () => fill(en.t('admin.clients.rights.name'), 'github'),
    problem: en.t('admin.clients.problem.adapter-name'),
  },
  keys: {
    tab: 'credentials',
    heading: en.t('admin.clients.keys.heading'),
    change: () => choose(METHOD, en.t('admin.clients.auth.post')),
    spoil: async () => {
      await choose(METHOD, en.t('admin.clients.auth.private-key-jwt'));
      await fill(en.t('admin.clients.field.jwks'), 'no key set');
    },
    problem: en.t('admin.clients.problem.keys'),
  },
};

/** The admin API's preview of the draft, which read the client at `etag`. */
function previewOf(
  etag: string,
  saveClass: 'write' | 'security'
): AdminSchemas.AdminChangePreview {
  const security = saveClass === 'security';
  return {
    etag,
    class: saveClass,
    effects: [],
    permissions: ['clients.read'],
    scopes: [],
    approvalRequired: security,
    twoAdmin: security ? 'recommended' : null,
    eligibleApprovers: security ? 1 : null,
    changes: [
      {
        path: 'name',
        before: CLIENT.name,
        after: 'Handbook',
        class: saveClass,
        direction: security ? 'loosening' : 'tightening',
        effects: [],
        permissions: [],
        scopes: [],
        secret: false,
        environmentBound: false,
      },
    ],
  };
}

/** What a walk's form is, and what the test did to it so far. */
interface Drafted {
  readonly form: Form;
  readonly given: Readonly<Record<string, unknown>>;
  /** The draft passes the form's checks. */
  passes: boolean;
  /** The last Review the change found nothing to review. */
  unchanged: boolean;
}

let opened: OpenClientPage;
let drafted: Drafted;

const formOf = () =>
  page.getByRole('form', { name: drafted.form.heading, exact: true });
const reviewButton = () =>
  formOf().getByRole('button', { name: en.t('admin.clients.review') });
const UNCHANGED = en.t('admin.clients.unchanged');

function stepsOf(form: Form) {
  const shared = reviewSteps(() => opened, form.tab);
  return {
    events: {
      ...shared.events,
      REVIEW: async () => {
        drafted.unchanged =
          drafted.passes && drafted.given['edit'] === 'unchanged';
        await pressOn(reviewButton());
      },
      TYPE: async () => {
        drafted.passes = true;
        await (drafted.given['edit'] === 'unchanged'
          ? form.restore?.()
          : (form.repair ?? form.change)());
      },
      RELOAD: async () => {
        await shared.events.RELOAD();
        drafted.unchanged = false;
      },
      DONE: (from: string) => {
        if (from === 'previewing') {
          opened.answer({
            kind: 'preview',
            preview: previewOf(
              drafted.given['changedSince'] === true
                ? '"client-2"'
                : '"client-1"',
              drafted.given['saveClass'] === 'security' ? 'security' : 'write'
            ),
          });
          return;
        }
        opened.answer({ kind: 'done', status: 200, data: opened.held.client });
      },
      'FAIL.freshSignIn': () =>
        opened.answer({
          kind: 'signInAgain',
          url: '/auth/login?fresh&returnTo=%2Fclients',
        }),
    },
    states: {
      ...shared.states,
      openingClient: null,
      choosingSave: null,
      clientShown: async () => {
        await shared.noReview();
        await expect.element(heading(CLIENT.name)).toBeVisible();
        await expect.element(reviewButton()).toBeEnabled();
        if (form.problem !== undefined) await saysNot(form.problem);
        await (drafted.unchanged ? says(UNCHANGED) : saysNot(UNCHANGED));
      },
      formRefused: async () => {
        await expect
          .element(formOf().getByText(form.problem as string))
          .toBeVisible();
        expect(opened.posted).toEqual([]);
      },
      previewing: async () => {
        await expect.element(reviewButton()).toBeDisabled();
        expect(opened.posted.at(-1)).toMatchObject({
          action: 'preview',
          operation: 'clients.update',
        });
      },
      previewFailed: async () => {
        await says(shared.reason());
        await shared.noReview();
        await expect.element(reviewButton()).toBeEnabled();
      },
      reviewing: () => shared.reviews(en.t('admin.clients.update.review')),
      saving: async () => {
        await expect
          .poll(() => opened.posted.at(-1))
          .toMatchObject({
            action: 'start',
            operation: 'clients.update',
            request: { headers: { 'if-match': '"client-1"' } },
          });
        await expect
          .element(button(en.t('ui.diff-before-save.cancel')))
          .toBeDisabled();
        await expect.element(page.getByRole('dialog')).not.toBeInTheDocument();
      },
      clientMoved: async () => {
        await shared.moved();
        await expect.element(reviewButton()).toBeDisabled();
      },
      updated: async () => {
        await opened.load(
          `${opened.home}?${form.tab === 'settings' ? '' : `tab=${form.tab}&`}done=updated`
        );
        await says(en.t('admin.clients.done.updated'));
      },
      signInAgain: () =>
        expect.poll(opened.went).toBe('/auth/login?fresh&returnTo=%2Fclients'),
    },
  };
}

const GIVEN = {
  found: true,
  form: 'settings',
  cimd: false,
  version: 'held',
  changedSince: false,
  entry: 'valid',
  lifetime: 'within',
  policy: 'within',
  limits: 'read',
  edit: 'changed',
  saveClass: 'write',
};
const MOVED = ['REVIEW', 'DONE', 'SAVE', 'FAIL.moved'] as const;

const WAYS: readonly Way[] = [
  {
    what: 'a client reviewed as it is, and left',
    given: { edit: 'unchanged' },
    events: ['REVIEW', 'REVIEW', 'NAVIGATE'],
    ends: 'left',
  },
  {
    what: 'no name, twice, then the one the client has',
    given: { entry: 'invalid', edit: 'unchanged' },
    events: ['REVIEW', 'REVIEW', 'TYPE', 'REVIEW'],
    ends: 'clientShown',
  },
  {
    what: "a lifetime longer than the realm's, then a shorter one",
    given: { lifetime: 'longer' },
    events: ['REVIEW', 'TYPE', 'REVIEW', 'DONE', 'CANCEL'],
    ends: 'clientShown',
  },
  {
    what: "a sign-in policy looser than the realm's, then a stricter one",
    given: { form: 'signIn', policy: 'looser' },
    events: ['REVIEW', 'TYPE', 'REVIEW', 'DONE', 'CANCEL'],
    ends: 'clientShown',
  },
  {
    what: 'an adapter with no name the admin API takes, then a right one',
    given: { form: 'agent', entry: 'invalid', saveClass: 'security' },
    events: ['REVIEW', 'TYPE', 'REVIEW', 'DONE', 'CANCEL'],
    ends: 'clientShown',
  },
  {
    what: 'an agent type made and approved',
    given: { form: 'agent', saveClass: 'security' },
    events: ['REVIEW', 'DONE', 'SAVE', 'DONE'],
    ends: 'updated',
  },
  {
    what: 'a key set that is none, left',
    given: { form: 'keys', entry: 'invalid' },
    events: ['REVIEW', 'NAVIGATE'],
    ends: 'left',
  },
  {
    what: 'a preview refused, unanswered and signed out, then left',
    events: [
      ...['REVIEW', 'FAIL.refused', 'REVIEW', 'FAIL.unanswered'],
      ...['REVIEW', 'FAIL.session', 'NAVIGATE'],
    ],
    ends: 'left',
  },
  {
    what: 'a preview that asks for a fresh sign-in',
    events: ['REVIEW', 'FAIL.freshSignIn'],
    ends: 'signInAgain',
  },
  {
    what: 'a client another admin saved meanwhile, loaded again',
    given: { changedSince: true },
    events: ['REVIEW', 'DONE', 'RELOAD'],
    ends: 'clientShown',
  },
  {
    what: 'a write refused and unanswered, then left',
    events: [
      ...['REVIEW', 'DONE', 'SAVE', 'FAIL.refused', 'SAVE'],
      ...['FAIL.unanswered', 'CANCEL'],
    ],
    ends: 'clientShown',
  },
  {
    what: 'a write of a client that moved, loaded again from its review',
    events: [...MOVED, 'RELOAD'],
    ends: 'clientShown',
  },
  {
    what: 'a write of a client that moved, and the page left',
    events: [...MOVED, 'CANCEL', 'NAVIGATE'],
    ends: 'left',
  },
  {
    what: 'a security change declined, unanswered, then of a client that moved',
    given: { form: 'access', saveClass: 'security' },
    events: [
      ...['REVIEW', 'DONE', 'SAVE', 'FAIL.notRun', 'SAVE'],
      ...['FAIL.unanswered', 'SAVE'],
      ...['FAIL.moved', 'CANCEL', 'RELOAD'],
    ],
    ends: 'clientShown',
  },
  {
    what: 'a security change approved',
    given: { form: 'access', saveClass: 'security' },
    events: ['REVIEW', 'DONE', 'SAVE', 'DONE'],
    ends: 'updated',
  },
];

// outside replay: a replay takes the shortest way to each end, and a person has many more on the page
describe("a client's forms, step by step", () => {
  it.each(WAYS)('$what', ({ given, events, ends }) =>
    walk({ given: { ...GIVEN, ...given }, events, ends }, async (path) => {
      const { form: name, entry, lifetime, policy, edit } = path.given;
      const form = FORMS[lifetime === 'longer' ? 'lifetime' : String(name)];
      if (form === undefined) throw new Error(`no form ${String(name)}`);
      const spoilt =
        entry === 'invalid' || lifetime === 'longer' || policy === 'looser';
      drafted = {
        form,
        given: path.given,
        passes: !spoilt,
        unchanged: false,
      };
      opened = await openClientPage(form.tab);
      if (spoilt) await form.spoil?.();
      else if (edit === 'changed') await form.change();
      await walkPage(path, stepsOf(form));
      return { body: { outcome: ends } };
    })
  );
});
