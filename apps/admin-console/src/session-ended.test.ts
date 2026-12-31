import { translatorFor } from '@qauth-labs/ui/i18n';
import { redirect } from '@tanstack/react-router';
import { describe, expect, it, vi } from 'vitest';

import { failureOf } from './server/administration';
import type { Logger } from './server/log';
import { runInRequest } from './server/request-context';
import { DOCS_APP_ID } from './testing/fake-clients';
import type { AdminFailureOptions } from './testing/fake-operator-realm';
import { RUNNING_SIGN_OUT_ID } from './testing/fake-realm-sessions';
import {
  SUPPORT_GROUP_ID,
  SUPPORT_RUNNING_JOB_ID,
} from './testing/fake-roles-groups';
import { INVOICES_SCOPE_ID } from './testing/fake-scopes';
import { WORKFORCE_PROVIDER } from './testing/fake-upstream-providers';
import { GRACE_USER_ID } from './testing/fake-users';
import { MONITORING_WEBHOOK_ID } from './testing/fake-webhooks';
import { NONCE, TRACE_ID } from './testing/render';
import { createSignedInApp } from './testing/signed-in';

/**
 * A SESSION THAT ENDS WHILE A PAGE LOADS (#1834): the read that learns it is often inside another
 * read of the page, whose own `catch` must send the admin to the signed-out page too, and not say
 * that the admin API could not answer. A nested read the admin API refuses or fails is still the
 * part's own to say, on a page that shows the rest.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

/** The admin API's trace id in the failures below. */
const UPSTREAM_TRACE_ID = '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b';

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

describe('failureOf', () => {
  it('throws a redirect it is given, unchanged, and logs nothing', () => {
    const given = redirect({ to: '/signed-out' });
    const log = vi.fn<Logger>();
    let thrown: unknown;
    try {
      runInRequest({ traceId: TRACE_ID, locale: 'en', nonce: NONCE, log }, () =>
        failureOf(given, 'the console could not read it')
      );
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBe(given);
    expect(log).not.toHaveBeenCalled();
  });
});

/** A read a page makes inside another of its reads. */
interface NestedRead {
  readonly page: string;
  readonly path: string;
  /** The admin API's call. */
  readonly route: string;
}

/** The nested reads that show their own refusal and failure, with what each says of a refusal. */
const PARTS: readonly (NestedRead & { readonly refused: string })[] = [
  {
    page: 'a webhook, its deliveries',
    path: `/webhooks/${MONITORING_WEBHOOK_ID}?tab=deliveries`,
    route: `GET webhooks/${MONITORING_WEBHOOK_ID}/deliveries`,
    refused: en.t('admin.webhooks.refused'),
  },
  {
    page: 'a client, its secrets',
    path: `/clients/${DOCS_APP_ID}?tab=credentials`,
    route: `GET clients/${DOCS_APP_ID}/secrets`,
    refused: en.t('admin.clients.secrets.refused'),
  },
  {
    page: 'a client, its token mappers',
    path: `/clients/${DOCS_APP_ID}?tab=mappers`,
    route: 'GET mappers',
    refused: en.t('admin.mappers.refused'),
  },
  {
    page: 'a scope, its token mappers',
    path: `/scopes/${INVOICES_SCOPE_ID}?tab=mappers`,
    route: 'GET mappers',
    refused: en.t('admin.mappers.refused'),
  },
  {
    page: 'an identity provider, its mappers',
    path: `/identity-providers/${WORKFORCE_PROVIDER}?tab=mappers`,
    route: `GET upstream-providers/${WORKFORCE_PROVIDER}/mappers`,
    refused: en.t('admin.providers.mappers.refused'),
  },
  {
    page: 'a user, their sessions',
    path: `/users/${GRACE_USER_ID}?tab=sessions`,
    route: `GET users/${GRACE_USER_ID}/sessions`,
    refused: en.t('admin.users.sessions.refused'),
  },
  {
    page: 'a user, their roles',
    path: `/users/${GRACE_USER_ID}?tab=roles`,
    route: `GET users/${GRACE_USER_ID}/roles`,
    refused: en.t('admin.users.roles.refused'),
  },
  {
    page: 'a group, its required-action job',
    path: `/groups/${SUPPORT_GROUP_ID}?job=${SUPPORT_RUNNING_JOB_ID}`,
    route: `GET groups/${SUPPORT_GROUP_ID}/required-action-jobs/${SUPPORT_RUNNING_JOB_ID}`,
    refused: en.t('admin.groups.job.refused'),
  },
  {
    page: 'the realm’s sessions, a sign-out of the realm',
    path: `/sessions?revocation=${RUNNING_SIGN_OUT_ID}`,
    route: `GET session-revocations/${RUNNING_SIGN_OUT_ID}`,
    refused: en.t('admin.realm-sessions.progress.refused'),
  },
];

/** The nested reads a page leaves out when the admin API refuses or fails them. */
const LEFT_OUT: readonly NestedRead[] = [
  {
    page: 'a webhook, the event types',
    path: `/webhooks/${MONITORING_WEBHOOK_ID}`,
    route: 'GET event-types',
  },
  {
    page: 'a scope, the clients it may be opened to',
    path: `/scopes/${INVOICES_SCOPE_ID}`,
    route: 'GET clients',
  },
  {
    page: 'a user, the roles to add',
    path: `/users/${GRACE_USER_ID}?tab=roles`,
    route: 'GET roles',
  },
  {
    page: 'the users, the roles to filter by',
    path: '/users',
    route: 'GET roles',
  },
  {
    page: 'a group, its members',
    path: `/groups/${SUPPORT_GROUP_ID}`,
    route: `GET groups/${SUPPORT_GROUP_ID}/members`,
  },
  {
    page: 'a group, the account of a member',
    path: `/groups/${SUPPORT_GROUP_ID}`,
    route: `GET users/${GRACE_USER_ID}`,
  },
];

/** The page at `path`, opened by a signed-in admin once the admin API answers its nested read with `fails`. */
async function opened(
  { path, route }: NestedRead,
  fails: Omit<AdminFailureOptions, 'route'>
) {
  const { app, browser, realm } = await createSignedInApp();
  await browser.signIn();
  realm.failAdminApi('the nested read', { route, ...fails });
  const response = await browser.fetch(path);
  return {
    response,
    html: await response.text(),
    errors: app.logged.filter(({ level }) => level === 'error'),
  };
}

describe('a page whose nested read learns that the session ended', () => {
  it.each([...PARTS, ...LEFT_OUT])(
    'sends the admin to the signed-out page: $page',
    async (read) => {
      const { response, errors } = await opened(read, {
        status: 401,
        code: 'invalid_token',
      });
      expect(response.status).toBe(307);
      expect(response.headers.get('location')).toBe('/signed-out');
      expect(errors).toEqual([]);
    }
  );
});

describe('a page whose nested read the admin API does not answer', () => {
  it.each(PARTS)(
    'says that it could not answer, with its trace id: $page',
    async ({ refused, ...read }) => {
      const { response, html, errors } = await opened(read, {
        status: 500,
        traceId: UPSTREAM_TRACE_ID,
      });
      expect(response.status).toBe(200);
      expect(html).toContain(escaped(en.t('admin.administration.failed')));
      expect(html).toContain(UPSTREAM_TRACE_ID);
      expect(html).not.toContain(escaped(refused));
      expect(errors).toMatchObject([
        { fields: { status: 500, upstreamTraceId: UPSTREAM_TRACE_ID } },
      ]);
    }
  );

  it.each(PARTS)(
    'says that the admin’s role does not allow it: $page',
    async ({ refused, ...read }) => {
      const { response, html } = await opened(read, {
        status: 403,
        code: 'forbidden',
      });
      expect(response.status).toBe(200);
      expect(html).toContain(escaped(refused));
      expect(html).not.toContain(escaped(en.t('admin.administration.failed')));
    }
  );
});
