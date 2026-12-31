import type { AdminSchemas } from '@qauth-labs/admin';
import type { WalkPath } from '@qauth-labs/shared-testing/flow-walk-browser';
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { holdNavigations } from '@qauth-labs/ui/testing';
import type { ReactNode } from 'react';
import { expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { StepUpResult } from '../server/step-up';
import { OPERATOR_VIEW } from './operator-view';
import { expectReviewFocused, pressOn } from './review-focus';

/**
 * TEST SUPPORT: a page of the identity providers, the real one in a browser, walked through its flow graph.
 * What the server answers is the test's: `src/identity-providers.test.ts` and the browser replay prove the
 * console's server. A page the console loads again is drawn again here, from what the test then holds.
 *
 * A test that opens one mocks what a browser lacks: `../server/csrf` and `../server/request-context`, which
 * read Node's crypto and its request, and `../routes/_signed-in`, whose view is the router's.
 */

const en = translatorFor('en');

/**
 * What each event of the graph is on the page, and what the page shows in each state. An event is told the
 * state it is taken in and which of its alternatives the graph takes.
 */
export interface PageSteps {
  readonly events: Readonly<
    Record<string, (from: string, alternative: number) => unknown>
  >;
  readonly states: Readonly<Record<string, () => unknown>>;
}

/** Makes a walk happen on the page, and holds every state on its way. One the test says nothing about fails it. */
export async function walkPage(
  path: WalkPath,
  { events, states }: PageSteps
): Promise<void> {
  const said = <Step,>(step: Step | undefined, name: string): Step => {
    if (step === undefined) throw new Error(`the test says nothing of ${name}`);
    return step;
  };
  for (const [index, transition] of path.transitions.entries()) {
    const [from = '', event = '', alternative] = transition.split('|');
    if (event !== 'always')
      await said(events[event], event)(from, Number(alternative));
    const state = path.states[index + 1] ?? '';
    await said(states[state], state)();
  }
}

export interface Posted {
  readonly route: string;
  readonly body: Readonly<Record<string, unknown>> & {
    readonly action?: string;
    readonly operation?: string;
    readonly request?: {
      readonly headers?: Readonly<Record<string, string>>;
      readonly body?: unknown;
    };
  };
}

export const button = (name: string | RegExp) =>
  page.getByRole('button', { name, exact: true });
export const link = (name: string) =>
  page.getByRole('link', { name, exact: true });
export const heading = (name: string) =>
  page.getByRole('heading', { name, exact: true });
/** The field labelled `name`. */
export const field = (name: string) =>
  page.getByLabelText(name, { exact: true });
export const press = (name: string) => pressOn(button(name));
export const follow = (name: string) => userEvent.click(link(name));
/** The page says `text`, wherever. */
export const says = (text: string) =>
  expect.poll(() => document.body.textContent).toContain(text);
export const saysNot = (text: string) =>
  expect.poll(() => document.body.textContent).not.toContain(text);

/** What a page's server function would answer: every operation of these pages is a security operation. */
export const securityOf = (operations: readonly string[]) =>
  Object.fromEntries(operations.map((id) => [id, true]));

/** Opens the page at `at`, which `draw` draws for the address it is loaded from. */
export async function openPage(at: string, draw: (url: URL) => ReactNode) {
  const navigations = holdNavigations();
  const posted: Posted[] = [];
  let waiting:
    | {
        readonly resolve: (response: Response) => void;
        readonly reject: (error: Error) => void;
      }
    | undefined;
  vi.stubGlobal(
    'fetch',
    vi.fn((route: string, init?: RequestInit) => {
      posted.push({ route, body: JSON.parse(String(init?.body)) });
      return new Promise<Response>((resolve, reject) => {
        waiting = { resolve, reject };
      });
    })
  );
  let loads = 0;
  const node = (address: string) => {
    loads += 1;
    return (
      // A page loaded again keeps nothing of the one before it.
      <I18nProvider locale="en" key={loads}>
        {draw(new URL(address, 'https://console.example'))}
      </I18nProvider>
    );
  };
  const screen = await render(node(at));
  const settle = () => {
    if (waiting === undefined) throw new Error('nothing was posted');
    const call = waiting;
    waiting = undefined;
    return call;
  };
  return {
    posted,
    /** Where the page last sent the browser. */
    went: () => navigations.at(-1)?.url,
    /** Answers the call that waits. */
    answer: (result: object, status = 200) =>
      settle().resolve(Response.json(result, { status })),
    /** The console stops answering the call that waits. */
    drop: () => settle().reject(new TypeError('Failed to fetch')),
    /** Draws the page the browser was sent to, as the console answers it now. */
    load: async (address: string) => {
      await expect.poll(() => navigations.at(-1)?.url).toBe(address);
      await screen.rerender(node(address));
    },
  };
}

export type OpenedPage = Awaited<ReturnType<typeof openPage>>;

/** What every change shares: its review, the step-up, and what the review says when it did not run. */
export function changeSteps(opened: () => OpenedPage) {
  const dialog = page.getByRole('dialog', {
    name: en.t('ui.step-up-dialog.title'),
  });
  // Its Cancel, or its Close once the answer is in: it covers the page behind it.
  const closeDialog = async () => {
    if (dialog.query() !== null)
      await userEvent.click(
        dialog.getByRole('button', {
          name: new RegExp(
            `^(${en.t('ui.step-up-dialog.cancel')}|${en.t('ui.step-up-dialog.close')})$`
          ),
        })
      );
    await expect.element(dialog).not.toBeInTheDocument();
  };
  const review = () => document.querySelector('[data-change]');
  let said = '';
  const answer = (result: StepUpResult) => {
    switch (result.kind) {
      case 'closed':
        said = en.t('admin.step-up.closed', { reason: result.reason });
        break;
      case 'refused':
        said = en.t('admin.step-up.refused', { errorCode: result.code });
        break;
      case 'signedOut':
        said = en.t('admin.step-up.signed-out');
        break;
      default:
        said = en.t('admin.step-up.sign-in-again');
    }
    opened().answer(result);
  };
  return {
    closeDialog,
    /** The step-up answers that the change did not run. */
    answer,
    refuse: (status: number, code: string) =>
      answer({ kind: 'refused', status, code } as StepUpResult),
    /** The console says the approval was given and the change ran. */
    done: () => opened().answer({ kind: 'done', status: 200, data: null }),
    save: async () => {
      await closeDialog();
      await press(en.t('ui.diff-before-save.save'));
    },
    cancel: async () => {
      await closeDialog();
      await press(en.t('ui.diff-before-save.cancel'));
    },
    /** The review of `name` is open, and nothing of the change was sent. */
    reviewing: async (name: string, operation: string) => {
      await expect.element(dialog).not.toBeInTheDocument();
      await expect.element(heading(name)).toBeVisible();
      expect(review()?.getAttribute('data-change')).toBe(operation);
      await expectReviewFocused();
      await expect
        .element(button(en.t('ui.diff-before-save.save')))
        .toBeEnabled();
    },
    /** The dialog asks for the step-up; its Continue sends the change, once. */
    steppingUp: async (operation: string) => {
      await expect.element(dialog).toBeVisible();
      const before = opened().posted.length;
      await userEvent.click(
        dialog.getByRole('button', { name: en.t('ui.step-up-dialog.start') })
      );
      await expect.poll(() => opened().posted.length).toBe(before + 1);
      expect(opened().posted.at(-1)).toMatchObject({
        route: '/actions/step-up',
        body: { csrf: OPERATOR_VIEW.csrf, action: 'start', operation },
      });
    },
    /** The review stays with its diff, and says why the change did not run. */
    notMade: async () => {
      await expect.poll(() => review()?.textContent).toContain(said);
      expect(review()?.querySelector('table')).not.toBeNull();
    },
    noReview: async () => {
      await expect.poll(review).toBeNull();
      await expect.element(dialog).not.toBeInTheDocument();
    },
  };
}

const TIMES = {
  createdAt: '2026-11-01T08:00:00.000Z',
  updatedAt: '2026-11-02T08:00:00.000Z',
};

/** An OpenID Connect provider named `name`, of the alias `alias`. */
export const oidcProvider = (
  alias: string,
  name: string,
  over: Partial<AdminSchemas.AdminUpstreamProviderDetail> = {}
): AdminSchemas.AdminUpstreamProviderDetail => ({
  provider: `oidc_${alias}`,
  kind: 'oidc',
  alias,
  plugin: null,
  displayName: name,
  icon: null,
  order: 0,
  hidden: false,
  enabled: true,
  marksVerified: false,
  oidc: {
    issuer: `https://${alias}.example`,
    client_id: `qauth-${alias}`,
    token_endpoint_auth_method: 'client_secret_basic',
    token_endpoint_auth_signing_alg: null,
    clientSecretSet: true,
    scopes: ['openid', 'email', 'profile'],
    endpoints: null,
    responseMode: 'query',
    idTokenSigningAlgorithms: ['RS256'],
    fetchUserinfo: false,
  },
  redirectUri: `https://operator.example/interaction/v1-rc.0/upstream/oidc_${alias}/callback`,
  version: 3,
  linkedCredentials: 0,
  ...TIMES,
  ...over,
});
