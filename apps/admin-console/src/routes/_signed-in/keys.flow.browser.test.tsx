import { describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import {
  answerStepUp,
  button,
  closeStepUp,
  expectRunning,
  expectSentTo,
  follow,
  heading,
  link,
  loadPage,
  main,
  type Now,
  posts,
  press,
  saveThroughStepUp,
  VIEW,
  walkPages,
} from '../../testing/page-walk';
import { Route as KeysRoute } from './keys';
import { Route as KeyRoute } from './keys_.$kid';

/**
 * The ways through the keys pages that no replay takes (graphs/flows/admin/realm-keys): a key that takes no change,
 * the dialog and the review closed again, a change that does not run, and a key that moved meanwhile. The pages are
 * the real ones; what their loaders and the step-up function answer is the test's.
 */

// A page's loader runs on the server alone: the browser has neither it nor what Start keeps a request in.
vi.mock('@tanstack/react-start', () => ({ createServerOnlyFn: vi.fn() }));
vi.mock('../../server/realm-keys', () => ({
  loadKeys: vi.fn(),
  loadKey: vi.fn(),
}));
vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

const KID = 'es384-2026-10-k7Qm2ZrT9vYc';
const NEXT_KID = 'es384-2026-12-tB5nX7wMz2Ri';
const AT = '2026-10-20T08:00:00.000Z';
const REVOCATION_ID = 'c5000000-0000-4000-8000-000000000001';

const KEY = {
  kid: KID,
  algorithm: 'ES384',
  setId: null,
  owner: null,
  createdAt: AT,
  publishAt: AT,
  activateAt: AT,
  retireAt: null,
  unpublishAt: null,
  compromisedAt: null,
};

/** What each `key` of the graph is in the admin API's words. */
const KEYS: Readonly<Record<string, { purpose: string; status: string }>> = {
  activeToken: { purpose: 'token_signing', status: 'active' },
  otherToken: { purpose: 'token_signing', status: 'retired' },
  compromised: { purpose: 'token_signing', status: 'compromised' },
  scheduled: { purpose: 'cookie_hmac', status: 'active' },
  unscheduled: { purpose: 'webhook_signing', status: 'active' },
};

const plan = (waits: boolean) => ({
  activeKids: [KID],
  nextKids: waits ? [NEXT_KID] : [],
  publishAt: '2027-01-11T08:00:00.000Z',
  signsAt: '2027-01-18T08:00:00.000Z',
});

const openKeys = () =>
  loadPage(KeysRoute, {
    kind: 'shown',
    realm: VIEW.selected,
    keys: {
      purposes: [
        {
          purpose: 'token_signing',
          description: 'Signs access tokens.',
          published: true,
          automaticRotation: true,
          rotations: [plan(false)],
          keys: [{ ...KEY, status: 'active' }],
        },
      ],
      jwks: { keys: [{ kty: 'EC', kid: KID }] },
      hybridSigning: {
        enabled: true,
        algorithmMode: 'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f',
        tokenAlgorithms: ['ES384'],
      },
      rotationSettings: {
        periodDays: 90,
        prepublishDays: 7,
        retiredRetentionDays: 1,
      },
    },
  });

const openKey = (now: Now) => {
  const key = KEYS[String(now['key'])];
  if (key === undefined) return loadPage(KeyRoute, { kind: 'not-found' });
  const rotatable =
    key.status === 'active' && key.purpose !== 'webhook_signing';
  return loadPage(KeyRoute, {
    kind: 'shown',
    realm: VIEW.selected,
    key: {
      ...KEY,
      ...key,
      rotatable,
      rotation: rotatable ? plan(now['nextKey'] === 'waits') : null,
      retirement:
        key.purpose === 'token_signing' && key.status !== 'compromised'
          ? {
              kids: [KID],
              replaced: key.status === 'active',
              signedSince: now['signed'] === 'yes' ? AT : null,
              sessions: now['signed'] === 'yes' ? 4 : 0,
              refreshFamilies: now['signed'] === 'yes' ? 3 : 0,
            }
          : null,
    },
    etag: now['version'] === 'held' ? '"key-1"' : null,
    done: null,
    revocationId: null,
    security: { 'keys.rotate': true, 'keys.retire': true },
  });
};

const ROTATE = 'Rotate now';
const RETIRE = 'Retire this key';
const dialog = page.getByRole('alertdialog');
const phrase = dialog.getByRole('textbox', {
  name: 'Type Operator to confirm',
});
const refused = (status: number, code: string) => ({
  kind: 'refused',
  status,
  code,
});

// outside replay: the replay takes the shortest way to each exit, on a key that takes both changes
describe('admin.realm-keys, on the pages', () => {
  /** The change the admin asks: what the review and the request name. */
  let asked: 'rotate' | 'retire' = 'rotate';
  /** Where the way out that was taken leads. */
  let leftFor = '';

  const reviewed = async () => {
    await expect
      .element(
        heading(
          asked === 'rotate'
            ? 'Review the rotation'
            : 'Review the emergency retirement'
        )
      )
      .toBeVisible();
    await expect
      .element(page.getByRole('table', { name: 'The changes this save makes' }))
      .toBeVisible();
    await expect
      .element(button(asked === 'rotate' ? ROTATE : RETIRE))
      .toBeDisabled();
  };
  const triedAgain = async () => {
    await reviewed();
    await expect.element(button('Save changes')).toBeEnabled();
  };

  walkPages('admin/realm-keys', {
    open: openKeys,
    events: {
      OPEN_KEY: async (now) => {
        await follow(KID);
        await expectSentTo(`/keys/${KID}`);
        await openKey(now);
      },
      ROTATE: () => {
        asked = 'rotate';
        return press(ROTATE);
      },
      RETIRE: () => {
        asked = 'retire';
        return press(RETIRE);
      },
      TYPE: () => userEvent.fill(phrase, VIEW.selected.name),
      CONFIRM: () =>
        userEvent.click(dialog.getByRole('button', { name: 'Retire the key' })),
      CANCEL: async () => {
        if (dialog.query() === null) await press('Back to editing');
        else {
          await userEvent.keyboard('{Escape}');
          await expect.element(button(RETIRE)).toHaveFocus();
        }
      },
      SAVE: saveThroughStepUp,
      RELOAD: async (now) => {
        await follow('Load the page again');
        await expectSentTo(`/keys/${KID}`);
        await openKey(now);
      },
      NAVIGATE: async () => {
        const back = link('Back to the keys').query() !== null;
        leftFor = back ? '/keys' : '/users';
        await follow(back ? 'Back to the keys' : 'Users');
      },
      DONE: (now) =>
        answerStepUp({
          kind: 'done',
          status: 200,
          data:
            asked === 'retire' && now['signed'] === 'yes'
              ? { sessionRevocation: { id: REVOCATION_ID } }
              : { sessionRevocation: null },
        }),
      'FAIL.notRun': async () => {
        await answerStepUp({ kind: 'closed', reason: 'denied' });
        await closeStepUp();
      },
      'FAIL.moved': () => answerStepUp(refused(412, 'precondition_failed')),
      'FAIL.noSigner': async () => {
        await answerStepUp(refused(503, 'service_unavailable'));
        await closeStepUp();
      },
    },
    states: {
      keysShown: async () => {
        await expect.element(heading('token_signing')).toBeVisible();
        await expect.element(link(KID)).toBeVisible();
      },
      keyShown: async (now) => {
        await expect.element(heading(KID)).toBeVisible();
        await expect.element(page.getByRole('table')).not.toBeInTheDocument();
        const key = String(now['key']);
        const held = now['version'] === 'held';
        if (key === 'activeToken' || key === 'otherToken')
          await (held
            ? expect.element(button(RETIRE)).toBeEnabled()
            : expect.element(button(RETIRE)).toBeDisabled());
        else await expect.element(button(RETIRE)).not.toBeInTheDocument();
        if (
          (key === 'activeToken' || key === 'scheduled') &&
          now['nextKey'] === 'none'
        )
          await (held
            ? expect.element(button(ROTATE)).toBeEnabled()
            : expect.element(button(ROTATE)).toBeDisabled());
        else await expect.element(button(ROTATE)).not.toBeInTheDocument();
        if (!held)
          expect(main()).toContain('The admin API gave no version of this key');
      },
      keyNotFound: async () => {
        await expect.element(heading('No such key')).toBeVisible();
        await expect.element(button(RETIRE)).not.toBeInTheDocument();
      },
      confirming: async () => {
        await expect.element(dialog).toBeVisible();
        const confirm = dialog.getByRole('button', { name: 'Retire the key' });
        await ((phrase.element() as HTMLInputElement).value === ''
          ? expect.element(confirm).toBeDisabled()
          : expect.element(confirm).toBeEnabled());
      },
      reviewing: async () => {
        await expect.element(dialog).not.toBeInTheDocument();
        await triedAgain();
      },
      steppingUp: () => expectRunning(`keys.${asked}`),
      notMade: async () => {
        await expect.poll(main).toContain('The approval was declined');
        await triedAgain();
      },
      signerMissing: async () => {
        await expect.poll(main).toContain('does not run the signer');
        await triedAgain();
      },
      keyMoved: async () => {
        await expect
          .poll(main)
          .toContain('The key changed since this page loaded');
        await expect.element(page.getByRole('table')).not.toBeInTheDocument();
        await expect.element(button(RETIRE)).toBeDisabled();
        await expect.element(button(ROTATE)).toBeDisabled();
      },
      rotated: () => expectSentTo(`/keys/${KID}?done=rotated`),
      retired: (now) =>
        expectSentTo(
          now['signed'] === 'yes'
            ? `/keys/${KID}?done=retired&revocation=${REVOCATION_ID}`
            : `/keys/${KID}?done=retired`
        ),
      left: () => expectSentTo(leftFor),
    },
    taken: {
      'confirming|CANCEL|0': () => expect(posts()).toEqual([]),
      'reviewing|CANCEL|0': () => expect(posts()).toEqual([]),
    },
    ways: [
      {
        what: 'the dialog and each review closed again, then the key left',
        events: [
          'OPEN_KEY',
          'RETIRE',
          'CANCEL',
          'RETIRE',
          'TYPE',
          'CONFIRM',
          'CANCEL',
          'ROTATE',
          'CANCEL',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a rotation declined, met by a server without the signer, tried again and left',
        given: { key: 'scheduled' },
        events: [
          'OPEN_KEY',
          'ROTATE',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'ROTATE',
          'SAVE',
          'FAIL.noSigner',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.noSigner',
          'CANCEL',
          'ROTATE',
          'SAVE',
          'DONE',
        ],
        ends: 'rotated',
      },
      {
        what: 'a key that moved, read again as one that never signed, and retired',
        events: [
          'OPEN_KEY',
          'ROTATE',
          'SAVE',
          'FAIL.moved',
          {
            event: 'RELOAD',
            then: {
              key: 'otherToken',
              nextKey: 'waits',
              version: 'held',
              signed: 'no',
            },
          },
          'RETIRE',
          'TYPE',
          'CONFIRM',
          'SAVE',
          'DONE',
        ],
        ends: 'retired',
      },
      {
        what: 'a key that moved, and the page left',
        events: [
          'OPEN_KEY',
          'RETIRE',
          'TYPE',
          'CONFIRM',
          'SAVE',
          'FAIL.moved',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a retirement of a key that signed, with its sign-out',
        events: ['OPEN_KEY', 'RETIRE', 'TYPE', 'CONFIRM', 'SAVE', 'DONE'],
        ends: 'retired',
      },
      {
        what: 'a kid the realm does not hold',
        given: { key: 'unknown' },
        events: ['OPEN_KEY', 'NAVIGATE'],
        ends: 'left',
      },
      ...(
        [
          ['no version', { version: 'none' }],
          ['a next key that waits', { nextKey: 'waits' }],
          ['an emergency retirement behind it', { key: 'compromised' }],
          ['no schedule', { key: 'unscheduled' }],
        ] as const
      ).map(([what, given]) => ({
        what: `a key with ${what}`,
        given,
        events: ['OPEN_KEY', 'NAVIGATE'],
        ends: 'left',
      })),
      { what: 'the list left', events: ['NAVIGATE'], ends: 'left' },
    ],
  });
});
