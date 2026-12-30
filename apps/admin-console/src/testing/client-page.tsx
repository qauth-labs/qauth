import type { AdminSchemas } from '@qauth-labs/admin';
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { holdNavigations } from '@qauth-labs/ui/testing';
import { expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { Route } from '../routes/_signed-in/clients_.$clientId';
import { securityOf } from '../server/administration';
import type { ClientLogoView } from '../server/client-logo';
import {
  CLIENTS_OPERATIONS,
  type ClientsDone,
  type ClientTab,
  type ClientTabData,
  type ClientView,
  type FamilyItem,
  type RealmClientLimits,
  type SecretItem,
  type ServiceAccountRoles,
  type SessionItem,
  takesSecret,
} from '../server/clients';
import type { PreviewResult, StepUpResult } from '../server/step-up';
import { CONSOLE_VIEW } from './console-view';

/**
 * TEST SUPPORT: a client's page, the real one in a browser, over a client the test holds. A page the
 * console loads again (a link to the client, or the script's own load after a change) is loaded again here,
 * from what the test's client then is, as `loadClient` reads it. What the step-up function answers is the
 * test's: `src/clients.test.ts` proves what the server answers.
 *
 * A test that opens it mocks what a browser lacks: `../server/csrf`, `../server/request-context`, and the
 * router's `getRouteApi`, which answers {@link CONSOLE_VIEW}.
 */

const en = translatorFor('en');

export const CLIENT: AdminSchemas.AdminClient = {
  id: 'c1000000-0000-4000-8000-000000000001',
  client_id: 'docs-app',
  name: 'Documentation',
  description: null,
  developerId: null,
  provisionedByOperator: true,
  dynamicallyRegistered: false,
  metadataDocument: null,
  enabled: true,
  suspended: false,
  suspendedAt: null,
  redirectUris: ['https://docs.example.com/callback'],
  postLogoutRedirectUris: [],
  backchannelLogoutUri: null,
  backchannelLogoutUriSource: null,
  backchannelLogoutSessionRequired: false,
  scopes: ['openid', 'profile'],
  clientCredentialsScopes: null,
  grantTypes: ['authorization_code', 'refresh_token'],
  responseTypes: ['code'],
  tokenEndpointAuthMethod: 'client_secret_basic',
  jwks: null,
  jwksUri: null,
  requirePkce: true,
  dpopBoundAccessTokens: false,
  environment: 'production',
  isAgent: false,
  maxAgentMode: null,
  verifiedDomain: null,
  firstPartyProfile: null,
  firstPartyPolicy: null,
  firstPartyReason: null,
  accessTokenLifespanSeconds: null,
  refreshTokenLifespanSeconds: null,
  introspectionRateLimit: null,
  idTokenSignedResponseAlg: null,
  signInPolicy: null,
  createdAt: '2026-11-05T08:00:00.000Z',
  updatedAt: '2026-11-05T08:00:00.000Z',
  lastUsedAt: null,
};

const LIMITS: RealmClientLimits = {
  ceiling: 'development',
  accessTokenLifespanSeconds: 900,
  developmentAccessTokenLifespanSeconds: 3_600,
  refreshTokenLifespanSeconds: 86_400,
  signIn: {
    methods: ['password', 'passkey', 'wallet', 'upstream'],
    mfa: 'off',
    passkeyFirst: true,
    stepUp: { freshSignInSeconds: 120 },
  },
};

export const role = (
  id: string,
  name: string,
  client_id: string | null = null
): AdminSchemas.AdminRealmRole => ({
  id: `f1000000-0000-4000-8000-0000000000${id}`,
  name,
  description: null,
  client_id,
  version: 1,
  createdAt: '2026-11-01T00:00:00.000Z',
  updatedAt: '2026-11-01T00:00:00.000Z',
});

/** The client of a test, and what the admin API answers about it. */
export interface HeldClient {
  client: AdminSchemas.AdminClient;
  etag: string | null;
  limits: RealmClientLimits | null;
  logo: ClientLogoView;
  secrets: SecretItem[];
  sessions: SessionItem[];
  families: FamilyItem[];
  roles: AdminSchemas.AdminRealmRole[];
  serviceAccount: ServiceAccountRoles;
}

const shown = <Item,>(items: readonly Item[]) =>
  ({ kind: 'shown', items, nextCursor: null }) as const;

function tabData(held: HeldClient, tab: ClientTab): ClientTabData {
  switch (tab) {
    case 'settings':
      return {
        tab,
        logo: held.client.metadataDocument === null ? held.logo : null,
      };
    case 'credentials':
      return {
        tab,
        secrets: takesSecret(held.client) ? shown(held.secrets) : null,
      };
    case 'sessions':
      return {
        tab,
        sessions: shown(held.sessions),
        families: shown(held.families),
        sessionsCursor: null,
        familiesCursor: null,
      };
    case 'roles':
      return {
        tab,
        roles: shown(held.roles),
        serviceAccount: held.serviceAccount,
      };
    case 'access':
    case 'danger':
      return { tab };
    case 'mappers':
      throw new Error('flows/admin/mappers has the Mappers tab');
  }
}

/** A body the page posted to one of the console's functions. */
export type Posted = Readonly<Record<string, unknown>> & {
  readonly action?: string;
  readonly operation?: string;
  readonly request?: {
    readonly path?: Readonly<Record<string, string>>;
    readonly headers?: Readonly<Record<string, string>>;
    readonly body?: unknown;
  };
};

export const button = (name: string) =>
  page.getByRole('button', { name, exact: true });
export const press = (name: string) => userEvent.click(button(name));
export const heading = (name: string) =>
  page.getByRole('heading', { name, exact: true });
/** What the whole page says. */
export const says = (text: string) =>
  expect.poll(() => document.body.textContent).toContain(text);
export const saysNot = (text: string) =>
  expect.poll(() => document.body.textContent).not.toContain(text);

/** Opens the page of `client` on `tab`. */
export async function openClientPage(
  tab: ClientTab,
  given: Partial<HeldClient> = {}
) {
  const held: HeldClient = {
    client: CLIENT,
    etag: '"client-1"',
    limits: LIMITS,
    logo: { kind: 'shown', logo: null },
    secrets: [],
    sessions: [],
    families: [],
    roles: [],
    serviceAccount: { held: { kind: 'shown', roles: [] }, offered: null },
    ...given,
  };
  const navigations = holdNavigations();
  const posted: Posted[] = [];
  let waiting:
    | {
        readonly answers: (response: Response) => void;
        readonly fails: (error: Error) => void;
      }
    | undefined;
  vi.stubGlobal(
    'fetch',
    vi.fn((_route: string, init?: RequestInit) => {
      posted.push(JSON.parse(String(init?.body)) as Posted);
      return new Promise<Response>((answers, fails) => {
        waiting = { answers, fails };
      });
    })
  );

  const Page = Route.options.component as NonNullable<
    typeof Route.options.component
  >;
  const data = vi.spyOn(Route, 'useLoaderData');
  let loads = 0;
  const node = (url: string) => {
    const query = new URL(url, 'https://console.example').searchParams;
    const at = (query.get('tab') ?? 'settings') as ClientTab;
    data.mockReturnValue({
      kind: 'shown',
      realm: CONSOLE_VIEW.selected,
      client: held.client,
      etag: held.etag,
      tab: at,
      data: tabData(held, at),
      limits: held.limits,
      grants: { deviceCode: true, idJag: false },
      done: query.get('done') as Exclude<ClientsDone, 'deleted'> | null,
      security: securityOf(CLIENTS_OPERATIONS),
    } satisfies ClientView as never);
    loads += 1;
    return (
      <I18nProvider locale="en">
        <Page key={loads} />
      </I18nProvider>
    );
  };
  const home = `/clients/${held.client.id}`;
  const screen = await render(
    node(tab === 'settings' ? home : `${home}?tab=${tab}`)
  );

  const settle = (response: Response) => {
    if (waiting === undefined) throw new Error('nothing was posted');
    waiting.answers(response);
    waiting = undefined;
  };
  return {
    held,
    posted,
    home,
    /** Where the page last sent the browser. */
    went: () => navigations.at(-1)?.url,
    /** Answers the call that waits. */
    answer: (result: StepUpResult | PreviewResult | object) =>
      settle(Response.json(result)),
    /** The console stops answering the call that waits. */
    drop: () => {
      if (waiting === undefined) throw new Error('nothing was posted');
      waiting.fails(new TypeError('Failed to fetch'));
      waiting = undefined;
    },
    /** Loads the page the browser was sent to, as the console answers it now. */
    async load(url: string) {
      await expect.poll(() => navigations.at(-1)?.url).toBe(url);
      await screen.rerender(node(url));
    },
  };
}

export type OpenClientPage = Awaited<ReturnType<typeof openClientPage>>;

/** What each change of the page shares: its review, the step-up, and how the client moved. */
export function reviewSteps(open: () => OpenClientPage, tab: ClientTab) {
  const dialog = page.getByRole('dialog', {
    name: en.t('ui.step-up-dialog.title'),
  });
  const closeDialog = async () => {
    if (dialog.query() !== null)
      await userEvent.click(
        dialog.getByRole('button', { name: en.t('ui.step-up-dialog.cancel') })
      );
  };
  const again = tab === 'settings' ? '' : `?tab=${tab}`;
  /** What the review says under its diff once the change did not run. */
  let reason = '';
  const refuse = (status: number, code: string) => {
    reason = en.t('admin.step-up.refused', { errorCode: code });
    open().answer({ kind: 'refused', status, code });
  };
  return {
    /** What the last refusal says. */
    reason: () => reason,
    events: {
      SAVE: async () => {
        await closeDialog();
        await press(en.t('ui.diff-before-save.save'));
      },
      CANCEL: async () => {
        await closeDialog();
        await press(en.t('ui.diff-before-save.cancel'));
      },
      'FAIL.notRun': () => {
        reason = en.t('admin.step-up.closed', { reason: 'denied' });
        open().answer({ kind: 'closed', reason: 'denied' });
      },
      'FAIL.refused': () => refuse(409, 'conflict'),
      'FAIL.moved': () => refuse(412, 'precondition_failed'),
      'FAIL.session': () => {
        reason = en.t('admin.step-up.signed-out');
        open().answer({ kind: 'signedOut' });
      },
      'FAIL.unanswered': () => {
        reason = en.t('admin.step-up.lost');
        open().drop();
      },
      // A dialog that is still open covers the page's link.
      RELOAD: async () => {
        await closeDialog();
        await userEvent.click(
          page.getByRole('link', { name: en.t('admin.users.moved-action') })
        );
        open().held.etag = '"client-2"';
        await open().load(`${open().home}${again}`);
      },
      NAVIGATE: () =>
        userEvent.click(
          page.getByRole('link', { name: en.t('admin.clients.back') })
        ),
    },
    states: {
      steppingUp: async () => {
        await expect.element(dialog).toBeVisible();
        const before = open().posted.length;
        await userEvent.click(
          dialog.getByRole('button', { name: en.t('ui.step-up-dialog.start') })
        );
        await expect.poll(() => open().posted.length).toBe(before + 1);
        expect(open().posted.at(-1)?.action).toBe('start');
        await expect
          .element(dialog.getByText(en.t('ui.step-up-dialog.pending')))
          .toBeVisible();
      },
      // The review stays with its diff, and says why the change did not run.
      notMade: async () => {
        await expect
          .poll(() => document.querySelector('[data-change]')?.textContent)
          .toContain(reason);
        expect(document.querySelector('[data-change] table')).not.toBeNull();
        if (reason.includes('precondition_failed'))
          await says(en.t('admin.clients.moved'));
      },
      left: () => expect.poll(open().went).toBe('/clients'),
    },
    /** A change's review is open, and nothing of the change was sent. */
    reviews: async (name: string) => {
      await expect.element(dialog).not.toBeInTheDocument();
      await expect.element(heading(name)).toBeVisible();
      await expect
        .element(button(en.t('ui.diff-before-save.save')))
        .toBeEnabled();
    },
    /** The client moved since the page loaded, and nothing is changed until it is loaded again. */
    moved: async () => {
      await says(en.t('admin.clients.moved'));
      await expect
        .poll(() => document.querySelector('[data-change]'))
        .toBeNull();
    },
    /** No review is open. */
    noReview: async () => {
      await expect
        .poll(() => document.querySelector('[data-change]'))
        .toBeNull();
      await expect.element(dialog).not.toBeInTheDocument();
    },
  };
}
