import { describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import {
  answerStepUp,
  button,
  closeStepUp,
  expectRunning,
  expectSentTo,
  field,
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
import { pressOn } from '../../testing/review-focus';
import { Route as RealmRoute } from './realms_.$realmId';

/**
 * The ways through a realm's page that no replay takes (graphs/flows/admin/realm-lifecycle): each refusal and where it
 * is said, every way out of a review and of the deletion's dialog, and what the page offers for each kind of realm. The
 * page is the real one; what its loader and the step-up function answer is the test's.
 */

// A page's loader runs on the server alone: the browser has neither it nor what Start keeps a request in.
vi.mock('@tanstack/react-start', () => ({ createServerOnlyFn: vi.fn() }));
vi.mock('../../server/realms', () => ({ loadRealm: vi.fn() }));
vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

const ID = '7d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6';
const PAIR_ID = '2a3b4c5d-6e7f-4081-92a3-b4c5d6e7f809';
const HELD_HOST = 'auth.acme.internal';
const HOST = 'api.acme.internal';
const SANDBOX = {
  name: 'Acme staging',
  issuer: 'https://staging.acme.example',
};
const AT = '2026-11-01T00:00:00.000Z';

const open = (now: Now) => {
  if (now['admin'] === 'realmLocal')
    return loadPage(RealmRoute, { kind: 'operator-only' });
  if (now['found'] === false)
    return loadPage(RealmRoute, { kind: 'not-found' });
  const pair = { id: PAIR_ID, name: 'Acme pair', enabled: true };
  return loadPage(RealmRoute, {
    kind: 'shown',
    realm: {
      id: ID,
      name: 'Acme',
      enabled: now['enabled'],
      operator: now['kind'] === 'operatorRealm',
      createdAt: AT,
      updatedAt: AT,
      issuer: 'https://acme.example',
      hosts: [
        { host: 'acme.example', kind: 'primary' },
        ...(now['hasHost'] === true
          ? [{ host: HELD_HOST, kind: 'endpoint' }]
          : []),
      ],
    },
    etag: now['version'] === 'held' ? '"realm-1"' : null,
    live: now['kind'] === 'sandbox' ? pair : null,
    sandbox: now['kind'] === 'pairedLive' ? pair : null,
    done: null,
    security: {
      'realms.hosts.add': false,
      'realms.hosts.remove': false,
      'realms.disable': false,
      'realms.enable': false,
      'realms.sandbox.create': true,
      'realms.delete': true,
    },
  });
};

const refused = (status: number, code: string, issues?: object[]) => ({
  kind: 'refused',
  status,
  code,
  ...(issues === undefined ? {} : { issues }),
});

const REVIEW = 'Review the change';
const DELETE = 'Delete realm';
const HOST_FIELD = 'Endpoint host';
const API_REASON = 'Realm host is a wildcard; a realm owns exact hosts only';
const ISSUER_REASON = 'Realm host is not a bare host';
const dialog = page.getByRole('alertdialog');
const phrase = dialog.getByRole('textbox', { name: 'Type Acme to confirm' });
const changes = page.getByRole('table', {
  name: 'The changes this save makes',
});

/** A refused field: marked, described by the reason, and focused, with what was typed still in it. */
async function expectRefusedField(name: string, reason: string, holds: string) {
  await expect.element(field(name)).toHaveFocus();
  await expect.element(field(name)).toHaveAttribute('aria-invalid', 'true');
  await expect
    .element(field(name))
    .toHaveAccessibleDescription(expect.stringContaining(reason));
  await expect.element(field(name)).toHaveValue(holds);
}

// outside replay: the replay takes the shortest way to each exit, and its console signs in to the operator realm alone
describe('admin.realm-lifecycle, on the page', () => {
  /** The operation the review is of. */
  let asked = '';
  const needsApproval = () =>
    asked === 'realms.sandbox.create' || asked === 'realms.delete';

  /** Answers a change the review goes on showing: a security operation's dialog is still over it. */
  const refuse = async (answer: object) => {
    await answerStepUp(answer);
    if (needsApproval()) await closeStepUp();
  };

  walkPages('admin/realm-lifecycle', {
    open: (now) => {
      asked = '';
      return open(now);
    },
    events: {
      TYPE_HOST: async () => {
        await userEvent.fill(field(HOST_FIELD), '');
        await userEvent.fill(field(HOST_FIELD), HOST);
      },
      ADD_HOST: () => {
        asked = 'realms.hosts.add';
        return pressOn(button(REVIEW).first());
      },
      REMOVE_HOST: () => {
        asked = 'realms.hosts.remove';
        return press(`Remove ${HELD_HOST}`);
      },
      TYPE_ENTRY: async () => {
        await userEvent.fill(field('Name'), '');
        await userEvent.fill(field('Issuer'), '');
        await userEvent.fill(field('Name'), SANDBOX.name);
        await userEvent.fill(field('Issuer'), SANDBOX.issuer);
      },
      CREATE_SANDBOX: () => {
        asked = 'realms.sandbox.create';
        return pressOn(button(REVIEW).last());
      },
      SWITCH: (now) => {
        const on = now['enabled'] === true;
        asked = on ? 'realms.disable' : 'realms.enable';
        return press(on ? 'Disable realm' : 'Enable realm');
      },
      DELETE: () => {
        asked = 'realms.delete';
        return press(DELETE);
      },
      TYPE: () => userEvent.fill(phrase, 'Acme'),
      CONFIRM: () =>
        userEvent.click(
          dialog.getByRole('button', { name: 'Review the deletion' })
        ),
      CANCEL: async () => {
        if (dialog.query() === null) return press('Back to editing');
        await userEvent.keyboard('{Escape}');
        await expect.element(button(DELETE)).toHaveFocus();
        expect(posts()).toEqual([]);
      },
      SAVE: () =>
        needsApproval() ? saveThroughStepUp() : press('Save changes'),
      RELOAD: async (now) => {
        await follow('Load the page again');
        await expectSentTo(`/realms/${ID}`);
        await open(now);
      },
      OPEN_PAIR: (now) =>
        userEvent.click(
          link(
            now['kind'] === 'sandbox'
              ? 'Open the live realm Acme pair'
              : 'Open the sandbox Acme pair'
          ).first()
        ),
      OPEN_CONSOLE: () => follow('Open its overview to manage it'),
      NAVIGATE: () => follow('Back to the realms'),
      DONE: () =>
        answerStepUp({ kind: 'done', status: 200, data: { id: PAIR_ID } }),
      'FAIL.refusedHost': () =>
        answerStepUp(
          asked === 'realms.hosts.add'
            ? refused(422, 'unprocessable_content', [
                { pointer: '/host', message: API_REASON },
              ])
            : refused(400, 'bad_request')
        ),
      'FAIL.notRun': () => refuse(refused(403, 'forbidden')),
      'FAIL.refusedEntry': async () => {
        const answer = refused(422, 'unprocessable_content', [
          { pointer: '/issuer', message: ISSUER_REASON },
        ]);
        // The sandbox's review closes on it, and its dialog with it.
        await (asked === 'realms.delete'
          ? refuse(answer)
          : answerStepUp(answer));
      },
      'FAIL.conflict': () => answerStepUp(refused(409, 'conflict')),
      'FAIL.moved': async () => {
        const answer = refused(412, 'precondition_failed');
        await (asked === 'realms.delete'
          ? answerStepUp(answer)
          : refuse(answer));
      },
    },
    states: {
      realmShown: async (now) => {
        await expect.element(heading('Acme')).toBeVisible();
        await expect.element(changes).not.toBeInTheDocument();
        await expect.element(dialog).not.toBeInTheDocument();
        await expect.element(button(REVIEW).first()).toBeEnabled();
        const kind = now['kind'];
        const live = kind === 'live';
        await expect.poll(() => field('Issuer').query() !== null).toBe(live);
        await expect
          .poll(() => button(/^(Disable|Enable) realm$/).query() !== null)
          .toBe(kind !== 'operatorRealm');
        await expect
          .poll(() => button(DELETE).query() !== null)
          .toBe((live || kind === 'sandbox') && now['version'] === 'held');
      },
      confirmingDelete: async () => {
        await expect.element(dialog).toBeVisible();
        const confirm = dialog.getByRole('button', {
          name: 'Review the deletion',
        });
        await ((phrase.element() as HTMLInputElement).value === ''
          ? expect.element(confirm).toBeDisabled()
          : expect.element(confirm).toBeEnabled());
      },
      reviewing: async () => {
        await expect.element(changes).toBeVisible();
        await expect.element(button('Save changes')).toBeEnabled();
        await expect.element(button(REVIEW).first()).toBeDisabled();
        await expect.element(dialog).not.toBeInTheDocument();
      },
      saving: () => expectRunning(asked),
      steppingUp: () => expectRunning(asked),
      notMade: async () => {
        await expect.element(changes).toBeVisible();
        await expect.element(button('Save changes')).toBeEnabled();
        await expect
          .poll(main)
          .toContain('The admin API refused the operation');
      },
      hostAdded: () => expectSentTo(`/realms/${ID}?done=host-added`),
      hostRemoved: () => expectSentTo(`/realms/${ID}?done=host-removed`),
      disabled: () => expectSentTo(`/realms/${ID}?done=disabled`),
      enabled: () => expectSentTo(`/realms/${ID}?done=enabled`),
      sandboxCreated: () =>
        expectSentTo(`/realms/${PAIR_ID}?done=sandbox-created`),
      deleted: () => expectSentTo('/realms?done=deleted'),
      pairOpened: () => expectSentTo(`/realms/${PAIR_ID}`),
      consoleOpened: () => expectSentTo(`/?realm=${ID}`),
      realmNotFound: async () => {
        await expect.element(heading('No such realm')).toBeVisible();
        await expect.element(button(DELETE)).not.toBeInTheDocument();
      },
      operatorRealmOnly: async () => {
        await expect
          .poll(main)
          .toContain('Only an admin of the operator realm manages realms.');
        expect(main()).not.toContain('Acme');
      },
      left: () => expectSentTo('/realms'),
    },
    taken: {
      'realmShown|ADD_HOST|0': () =>
        expectRefusedField(HOST_FIELD, 'Enter a host.', ''),
      'saving|FAIL.refusedHost|0': () =>
        expectRefusedField(HOST_FIELD, API_REASON, HOST),
      'realmShown|TYPE_HOST|0': () =>
        expect
          .element(field(HOST_FIELD))
          .not.toHaveAttribute('aria-invalid', 'true'),
      'realmShown|CREATE_SANDBOX|0': async () => {
        await expectRefusedField('Name', 'Enter a name.', '');
        expect(main()).toContain('Enter an issuer.');
      },
      'realmShown|TYPE_ENTRY|0': async () => {
        await expect
          .element(field('Name'))
          .not.toHaveAttribute('aria-invalid', 'true');
        await expect
          .element(field('Issuer'))
          .not.toHaveAttribute('aria-invalid', 'true');
      },
      'steppingUp|FAIL.refusedEntry|0': () =>
        expectRefusedField('Issuer', ISSUER_REASON, SANDBOX.issuer),
      'steppingUp|FAIL.conflict|0': async () => {
        await expect.poll(main).toContain('The sandbox was not created');
        await expect.element(field('Issuer')).toHaveValue(SANDBOX.issuer);
      },
      'steppingUp|FAIL.conflict|1': async () => {
        await expect.poll(main).toContain('The realm was not deleted.');
        expect(main()).toContain('DEFAULT_REALM_NAME');
        await expect.element(button(DELETE)).toBeEnabled();
      },
      'steppingUp|FAIL.moved|0': async () => {
        await expect
          .poll(main)
          .toContain('The realm changed since this page loaded');
        await expect.element(button(DELETE)).toBeDisabled();
      },
      'realmShown|RELOAD|0': async () => {
        await expect.element(button(DELETE)).toBeEnabled();
        expect(main()).not.toContain('The realm changed since');
      },
    },
    ways: [
      {
        what: 'a host refused by the form and by the admin API, a removal that fails twice, and the page left',
        given: { hasHost: true },
        events: [
          'ADD_HOST',
          'TYPE_HOST',
          'ADD_HOST',
          'SAVE',
          'FAIL.refusedHost',
          'TYPE_HOST',
          'ADD_HOST',
          'CANCEL',
          'REMOVE_HOST',
          'SAVE',
          'FAIL.refusedHost',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a sandbox refused by the form, by the admin API on its field, for the realm’s state and for its version, then created',
        given: { entry: 'invalid' },
        events: [
          'CREATE_SANDBOX',
          'TYPE_ENTRY',
          'CREATE_SANDBOX',
          'SAVE',
          'FAIL.refusedEntry',
          'TYPE_ENTRY',
          'CREATE_SANDBOX',
          'SAVE',
          'FAIL.conflict',
          'CREATE_SANDBOX',
          'SAVE',
          'FAIL.moved',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'DONE',
        ],
        ends: 'sandboxCreated',
      },
      {
        what: 'a deletion put off, refused, refused for the realm’s state and for its version, then run',
        events: [
          'DELETE',
          'CANCEL',
          'DELETE',
          'TYPE',
          'CONFIRM',
          'SAVE',
          'FAIL.refusedEntry',
          'CANCEL',
          'DELETE',
          'TYPE',
          'CONFIRM',
          'SAVE',
          'FAIL.conflict',
          'DELETE',
          'TYPE',
          'CONFIRM',
          'SAVE',
          'FAIL.moved',
          'RELOAD',
          'DELETE',
          'TYPE',
          'CONFIRM',
          'SAVE',
          'DONE',
        ],
        ends: 'deleted',
      },
      ...(['OPEN_PAIR', 'OPEN_CONSOLE', 'NAVIGATE'] as const).flatMap(
        (event) => {
          const ends = {
            OPEN_PAIR: 'pairOpened',
            OPEN_CONSOLE: 'consoleOpened',
            NAVIGATE: 'left',
          }[event];
          return [
            {
              what: `${event} while a change is reviewed`,
              given: { kind: 'pairedLive', enabled: true },
              events: ['SWITCH', event],
              ends,
            },
            {
              what: `${event} once a change was refused`,
              given: { kind: 'sandbox', enabled: false },
              events: ['SWITCH', 'SAVE', 'FAIL.notRun', event],
              ends,
            },
          ];
        }
      ),
      {
        what: 'the operator realm, which has no sandbox, no switch and no deletion',
        given: { kind: 'operatorRealm' },
        events: ['NAVIGATE'],
        ends: 'left',
      },
      {
        what: 'a realm answered without its version, which the page does not delete',
        given: { version: 'none' },
        events: ['NAVIGATE'],
        ends: 'left',
      },
      {
        what: 'another realm’s admin',
        given: { admin: 'realmLocal' },
        events: [],
        ends: 'operatorRealmOnly',
      },
    ],
  });
});
