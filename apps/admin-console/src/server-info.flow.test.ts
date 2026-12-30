import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { flowAnswer } from './testing/flow-answer';
import { createSignedInApp } from './testing/signed-in';

/**
 * THE SERVER INFO PAGE OF A CONSOLE THAT SIGNS ADMINS IN TO A TENANT REALM (graphs/flows/admin/server-info).
 * The page of the operator realm's console is replayed in a browser, by the flow's binding.yaml, and the
 * admin API's call is walked by apps/auth-server/src/app/admin-server-info.integration.test.ts.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

// outside replay: the console's realm is its deployment's, and the replay's console has the operator realm
describe('admin.server-info, of a tenant realm', () => {
  it('tells a realm-local admin so, and does not ask the admin API', () =>
    flowWalks('admin/server-info').walk(
      {
        given: {
          token: 'valid',
          caller: 'realmLocalAdmin',
          target: 'ownRealm',
          consoleRealm: 'tenant',
          realms: 'one',
          features: 'some',
        },
        events: ['OPEN_PAGE'],
        ends: 'server_info_page.operator_only',
      },
      async () => {
        const { browser, realm } = await createSignedInApp({ operator: false });
        await browser.signIn();
        const answer = await flowAnswer(await browser.fetch('/server-info'));
        expect(answer.body).toContain(en.t('admin.server-info.operator-only'));
        expect(answer.body).not.toContain('ADMIN_API_ENABLED');
        expect(
          realm.requests.filter(({ url }) => url.endsWith('/server-info'))
        ).toEqual([]);
        return answer;
      }
    ));
});
