import { describe, expect, it, vi } from 'vitest';

import { CLIENT_TABS } from './server/clients';
import { PROVIDER_TABS } from './server/identity-providers';
import { SCOPE_TABS } from './server/scopes';
import { USER_TABS } from './server/users';
import { WEBHOOK_TABS } from './server/webhook-path';
import { DOCS_APP_ID } from './testing/fake-clients';
import { INVOICES_SCOPE_ID } from './testing/fake-scopes';
import { WORKFORCE_PROVIDER } from './testing/fake-upstream-providers';
import { GRACE_USER_ID } from './testing/fake-users';
import { CRM_WEBHOOK_ID } from './testing/fake-webhooks';
import { createSignedInApp } from './testing/signed-in';

/**
 * THE TITLES OF THE PAGES WITH TABS (#1616), signed in to the fake operator
 * realm. Each tab of an account, a client, a scope, an identity provider and a
 * webhook loads the page again, so its title names it: two browser tabs or two
 * history entries of one page are told apart (WCAG 2.2, 2.4.2 Page Titled).
 * The titles are the ones of `graphs/nav/admin-console`.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

/** Each page: its address, its tabs in the page's order, the first its own address, and their titles. */
const PAGES: readonly {
  readonly page: string;
  readonly path: string;
  readonly tabs: readonly string[];
  readonly titles: readonly string[];
}[] = [
  {
    page: 'an account',
    path: `/users/${GRACE_USER_ID}`,
    tabs: USER_TABS,
    titles: [
      'Overview · Account',
      'Credentials · Account',
      'Required actions · Account',
      'Sessions · Account',
      'Consents · Account',
      'Linked accounts · Account',
      'Agents · Account',
      'Roles · Account',
      'Groups · Account',
    ],
  },
  {
    page: 'a client',
    path: `/clients/${DOCS_APP_ID}`,
    tabs: CLIENT_TABS,
    titles: [
      'Settings · Client',
      'Access · Client',
      'Credentials · Client',
      'Sessions · Client',
      'Roles · Client',
      'Mappers · Client',
      'Danger zone · Client',
    ],
  },
  {
    page: 'a scope',
    path: `/scopes/${INVOICES_SCOPE_ID}`,
    tabs: SCOPE_TABS,
    titles: ['Settings · Scope', 'Mappers · Scope'],
  },
  {
    page: 'an identity provider',
    path: `/identity-providers/${WORKFORCE_PROVIDER}`,
    tabs: PROVIDER_TABS,
    titles: ['Settings · Identity provider', 'Mappers · Identity provider'],
  },
  {
    page: 'a webhook',
    path: `/webhooks/${CRM_WEBHOOK_ID}`,
    tabs: WEBHOOK_TABS,
    titles: ['Settings · Webhook', 'Deliveries · Webhook'],
  },
];

async function signedIn() {
  const { browser } = await createSignedInApp();
  await browser.signIn();
  /** The title of the document at `path`. */
  return async (path: string) => {
    const html = await (await browser.fetch(path)).text();
    return /<title>([^<]*)<\/title>/.exec(html)?.[1];
  };
}

describe('the title of a tab', () => {
  it.each(PAGES)(
    'names the tab, then the page: $page',
    async ({ path, tabs, titles }) => {
      const titleOf = await signedIn();
      const shown: (string | undefined)[] = [];
      for (const [index, tab] of tabs.entries()) {
        shown.push(await titleOf(index === 0 ? path : `${path}?tab=${tab}`));
      }

      expect(shown).toEqual(titles.map((title) => `${title} · Admin console`));
      expect(new Set(shown).size).toBe(tabs.length);
    }
  );

  it('is the page’s alone where the page shows no tab', async () => {
    const titleOf = await signedIn();

    expect(
      await titleOf('/users/00000000-0000-4000-8000-000000000000?tab=roles')
    ).toBe('Account · Admin console');
  });
});
