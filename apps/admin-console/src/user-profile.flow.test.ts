import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it, vi } from 'vitest';

import { TENANT_REALM_ID } from './testing/fake-operator-realm';
import { flowAnswer } from './testing/flow-answer';
import { createSignedInApp } from './testing/signed-in';

/**
 * WHAT THE CONSOLE READS BEFORE THE USER PROFILE PAGE (graphs/flows/admin/user-profile): whether some account
 * holds a value of each field. A replay reads the policies and the accounts of a realm that answers.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const { walk } = flowWalks('admin/user-profile');

/** The page of a realm with three fields, whose accounts are listed with `status`. */
async function pageWhenAccountsAnswer(status: number, code: string) {
  const { browser, realm } = await createSignedInApp();
  await browser.signIn();
  realm.failAdminApi('failed for a walk', {
    route: 'GET users',
    status,
    code,
  });
  return flowAnswer(
    await browser.fetch(`/settings/user-profile?realm=${TENANT_REALM_ID}`)
  );
}

// outside replay: a replay cannot see what the page was given, which shows only when a field is removed
describe("the accounts that hold a profile field's values", () => {
  it.each([
    { event: 'FAIL.refused', status: 403, code: 'forbidden' },
    { event: 'FAIL.failed', status: 500, code: 'internal_error' },
  ])(
    'are unknown to the page when the list answers $status',
    ({ event, status, code }) =>
      walk(
        { events: ['OPEN_PAGE', 'DONE', event], ends: 'editing' },
        async () => {
          const answer = await pageWhenAccountsAnswer(status, code);
          expect(answer.status).toBe(200);
          expect(answer.body).toContain('data-profile-field="department"');
          // What the loader gave the page's script: not known, rather than none.
          expect(answer.body).toContain('stored:null');
          return {};
        }
      )
  );

  it('send a browser whose session ended to the signed-out page', () =>
    walk(
      {
        events: ['OPEN_PAGE', 'DONE', 'FAIL.signedOut'],
        ends: 'sign_in_required.session_ended',
      },
      () => pageWhenAccountsAnswer(401, 'unauthorized')
    ));
});
