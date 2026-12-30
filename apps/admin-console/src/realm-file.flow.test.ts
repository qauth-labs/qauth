import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it, vi } from 'vitest';

import {
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import { flowAnswer } from './testing/flow-answer';
import { createSignedInApp } from './testing/signed-in';

/**
 * THE DOWNLOAD OF A REALM FILE AS THE CONSOLE'S SERVER ANSWERS IT (graphs/flows/admin/realm-file), signed in to the
 * fake operator realm: the file, by the link of the Export screen or by its address, and each way it is refused. The
 * browser saves the answer and stays on its page, so no page shows it.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const DOWNLOAD = '/realm-file/download';
const GIVEN = {
  realm: 'unpaired',
  picked: 'readable',
  secrets: 'none',
  madeSecrets: false,
  issued: false,
} as const;

const { walk } = flowWalks('admin/realm-file');

async function signedIn() {
  const setup = await createSignedInApp();
  await setup.browser.signIn();
  /** Asks for `path` as a browser does from a page of `site`; `none` is an address typed. */
  const open = (path: string, site: string) =>
    setup.browser.fetch(path, { headers: { 'sec-fetch-site': site } });
  return { ...setup, open };
}

// outside replay: a download is on no page, and the replay reads pages
describe('admin.realm-file, the download', () => {
  it('answers the file of the realm on the page to the link of its Export screen', () =>
    walk(
      {
        given: { ...GIVEN, realm: 'liveOfPair' },
        events: ['OPEN_EXPORT', 'DOWNLOAD', 'DONE'],
        ends: 'downloaded',
      },
      async () => {
        const { realm, open } = await signedIn();
        const page = await open(`/realm-file?realm=${TENANT_REALM_ID}`, 'none');
        const link = /<a href="([^"]+)" download="Acme\.realm\.json"/.exec(
          await page.text()
        )?.[1];
        expect(link).toBe(`${DOWNLOAD}?realm=${TENANT_REALM_ID}`);

        const answer = await flowAnswer(
          await open(String(link), 'same-origin')
        );

        expect(answer.headers['Content-Disposition']).toBe(
          'attachment; filename="Acme.realm.json"'
        );
        expect(answer.body).toEqual(realm.realmFileOf(TENANT_REALM_ID));
        return answer;
      }
    ));

  it('answers the file to an address typed', () =>
    walk(
      { given: GIVEN, events: ['REQUEST_FILE', 'DONE'], ends: 'downloaded' },
      async () => {
        const { realm, open } = await signedIn();

        const answer = await flowAnswer(await open(DOWNLOAD, 'none'));

        expect(answer.headers['Content-Disposition']).toBe(
          'attachment; filename="Operator.realm.json"'
        );
        expect(answer.body).toEqual(realm.realmFileOf(OPERATOR_REALM_ID));
        return answer;
      }
    ));

  it.each([
    { what: 'another site', site: 'cross-site', status: 403 },
    {
      what: 'an admin who may not export the realm',
      fails: { status: 403, code: 'forbidden' },
      status: 404,
      shows: 'Page not found',
    },
    {
      what: 'a realm that is not there',
      fails: { status: 404, code: 'not_found' },
      status: 404,
      shows: 'Page not found',
    },
    {
      what: 'an admin API that fails',
      fails: { status: 500 },
      status: 502,
      shows: 'The admin console could not show this page.',
    },
    {
      what: 'a session that ended',
      fails: { status: 401, code: 'unauthorized' },
      status: 303,
      leadsTo: '/signed-out',
    },
  ])(
    'answers no file to $what',
    ({ site = 'same-origin', fails, status, shows = '', leadsTo }) =>
      walk(
        {
          given: GIVEN,
          events: ['REQUEST_FILE', 'FAIL.notRun'],
          ends: 'downloadRefused',
        },
        async () => {
          const { realm, open } = await signedIn();
          if (fails !== undefined)
            realm.failAdminApi('failed for a walk', {
              route: 'GET realm-file',
              ...fails,
            });

          const answer = await flowAnswer(await open(DOWNLOAD, site));

          expect(answer.status).toBe(status);
          expect(answer.headers['Content-Disposition']).toBeUndefined();
          expect(answer.headers['Location']).toBe(leadsTo);
          expect(answer.body).toContain(shows);
          expect(answer.body).not.toContain('urn:qauth:realm-file');
          return { body: { outcome: 'download refused' } };
        }
      )
  );
});
