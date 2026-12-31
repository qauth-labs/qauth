import type { AdminSchemas } from '@qauth-labs/admin';
import type { WalkEvent } from '@qauth-labs/shared-testing/flow-walk-browser';
import type { ProfileField } from '@qauth-labs/shared-user-profile';
import { describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import type { ShownUserProfile } from '../../../components/user-profile-settings';
import { pressOn } from '../../../testing/review-focus';
import {
  ask,
  button,
  noReview,
  REVIEW_EVENTS,
  REVIEW_STATES,
  textbox,
  VIEW,
  walkWays,
} from '../../../testing/user-page-walk';

/**
 * THE WAYS THROUGH THE USER PROFILE PAGE that save nothing: a field edited, tried, moved and removed, a
 * preview that cannot be had, and a save that is refused. The replay walks a field that is added and
 * saved, and the pages that show no field (graphs/flows/admin/user-profile/binding.yaml);
 * `user-profile.flow.test.ts` walks what the console reads before the page.
 */

vi.mock('../../../server/user-profile', () => ({
  loadUserProfileSettings: vi.fn(),
}));
// The page's loader runs on the server alone: the browser loads no server runtime.
vi.mock('@tanstack/react-start', () => ({
  createServerOnlyFn: (fn: unknown) => fn,
}));
vi.mock('../../_signed-in', () => ({ useConsoleView: () => VIEW }));

import { Route } from './user-profile';

const ProfilePage = Route.options.component as NonNullable<
  typeof Route.options.component
>;

const field = (name: string, label: string): ProfileField => ({
  name,
  label,
  help: null,
  type: 'text',
  required: false,
  editor: 'admin',
  validators: [{ kind: 'length', min: 2, max: 32 }],
});
const FIELDS = [
  field('department', 'Department'),
  field('costCenter', 'Cost center'),
];

/** The realm's fields, one of which some account holds a value of. */
const PROFILE = {
  kind: 'shown',
  realm: VIEW.selected,
  policies: { userProfile: { fields: FIELDS } },
  stored: ['department'],
} as unknown as ShownUserProfile;

const FIELD_OF: Readonly<Record<string, string>> = {
  savedHeld: 'Department',
  savedEmpty: 'Cost center',
};

/** The admin API's preview of the posted list, over `before`. */
const previewOf = (
  body: unknown,
  before: unknown = FIELDS
): AdminSchemas.AdminChangePreview =>
  ({
    class: 'write',
    approvalRequired: false,
    twoAdmin: null,
    eligibleApprovers: null,
    etag: '"policies-1"',
    changes: [
      {
        path: 'userProfile.fields',
        before,
        after: (body as { userProfile: { fields: unknown } }).userProfile
          .fields,
        direction: 'neutral',
        class: 'write',
        secret: false,
      },
    ],
  }) as AdminSchemas.AdminChangePreview;

const alert = (text: string | RegExp) =>
  expect.element(page.getByRole('alert').getByText(text)).toBeVisible();
const dialog = () => page.getByRole('alertdialog');
const names = () =>
  [...document.querySelectorAll('[data-profile-field]')].map((row) =>
    row.getAttribute('data-profile-field')
  );
const listIs = (...expected: string[]) => expect.poll(names).toEqual(expected);

const CHANGED: WalkEvent = { event: 'MOVE', then: { edit: 'valid' } };
const HELD: WalkEvent = { event: 'REMOVE', then: { target: 'savedHeld' } };
const EMPTY: WalkEvent = { event: 'REMOVE', then: { target: 'savedEmpty' } };
const EDIT: WalkEvent = {
  event: 'EDIT_FIELD',
  then: { fieldType: 'text', draft: 'taken' },
};
const typed = (draft: 'refused' | 'taken'): WalkEvent => ({
  event: 'TYPE',
  then: { fieldType: 'text', draft },
});
const tried = (sample: 'refused' | 'accepted'): WalkEvent => ({
  event: 'TRY',
  then: { sample },
});

// outside replay: a replay takes the shortest way to each end, and none back
describe("a realm's profile fields", () => {
  walkWays({
    flow: 'user-profile',
    content: () => {
      vi.spyOn(Route, 'useLoaderData').mockReturnValue(PROFILE as never);
      return <ProfilePage />;
    },
    events: {
      ...REVIEW_EVENTS,
      ADD: () => userEvent.click(button('Add field')),
      EDIT_FIELD: () => userEvent.click(button('Edit the field Department')),
      MOVE: async () => {
        const before = names();
        await userEvent.click(
          page.getByRole('button', { name: /^Move up/, disabled: false })
        );
        await listIs(...before.toReversed().map(String));
      },
      REMOVE: async (_at, _given, { target }) => {
        await ask(`Remove the field ${FIELD_OF[String(target)] ?? ''}`)();
        await (target === 'savedHeld'
          ? expect.element(dialog()).toBeVisible()
          : listIs('department'));
      },
      TYPE: async (_at, _given, { draft }) => {
        if (dialog().query() !== null) {
          await userEvent.fill(
            textbox('Type department to confirm'),
            'department'
          );
          return;
        }
        await userEvent.fill(
          textbox('Label'),
          draft === 'refused' ? ' ' : 'Team'
        );
        const keep = expect.element(
          page.getByRole('button', {
            name: /^(Add to the list|Keep the change)$/,
          })
        );
        await (draft === 'refused' ? keep.toBeDisabled() : keep.toBeEnabled());
      },
      TRY: async (_at, _given, { sample }) => {
        await userEvent.fill(
          textbox('Try a value'),
          sample === 'refused' ? 'x' : 'Research'
        );
        await expect
          .element(
            page.getByText(
              sample === 'refused'
                ? 'The server would refuse this value: The value is too short.'
                : 'The server would accept this value.'
            )
          )
          .toBeVisible();
      },
      KEEP: () => userEvent.click(button('Keep the change')),
      CONFIRM: async () => {
        await userEvent.click(
          dialog().getByRole('button', { name: 'Remove field' })
        );
        await listIs('costCenter');
      },
      CANCEL: (at, given, then) => {
        const form = button('Cancel');
        return dialog().query() === null && form.query() !== null
          ? userEvent.click(form)
          : REVIEW_EVENTS['CANCEL']?.(at, given, then);
      },
      RESET: async () => {
        await userEvent.click(button('Undo my edits'));
        await listIs('department', 'costCenter');
        await expect.element(button('Undo my edits')).toBeDisabled();
      },
      REVIEW: () => pressOn(button('Review the change')),
      DONE: (at) =>
        at.answer({
          kind: 'preview',
          preview: previewOf(at.posts.at(-1)?.request.body),
        }),
      'FAIL.refused': async (at) => {
        at.answer({ kind: 'refused', status: 409, code: 'conflict' });
        await alert('The admin API refused the operation (conflict).');
      },
      'FAIL.session': async (at) => {
        at.answer({ kind: 'signedOut' });
        await alert(/^Your session ended\./);
      },
      'FAIL.moved': async (at) => {
        at.answer({
          kind: 'preview',
          preview: previewOf(at.posts.at(-1)?.request.body, []),
        });
        await alert(/^Another admin changed these settings/);
      },
    },
    states: {
      editing: async () => {
        await expect.element(button('Add field')).toBeEnabled();
        await expect.element(dialog()).not.toBeInTheDocument();
        await noReview();
      },
      fieldForm: async () => {
        await expect.element(textbox('Label')).toBeVisible();
        await expect.element(button('Add field')).not.toBeInTheDocument();
        await expect.element(button('Review the change')).toBeDisabled();
      },
      confirmingRemoval: async (at, given, then) => {
        await REVIEW_STATES['confirming']?.(at, given, then);
        await expect
          .element(
            dialog().getByRole('heading', {
              name: 'Remove the field department?',
            })
          )
          .toBeVisible();
      },
      previewing: async () => {
        await expect.element(button('Review the change')).toBeDisabled();
        await expect.element(button('Add field')).toBeDisabled();
        await noReview();
      },
      previewFailed: async () => {
        await expect.element(page.getByRole('alert')).toBeVisible();
        await expect.element(button('Review the change')).toBeEnabled();
        await noReview();
      },
      reviewing: async (at, given, then) => {
        await REVIEW_STATES['reviewing']?.(at, given, then);
        await expect.element(button('Add field')).toBeDisabled();
      },
    },
    ways: [
      {
        what: 'are edited, tried, moved and removed, and are as they were again',
        from: 'editing',
        events: [
          'ADD',
          'CANCEL',
          EDIT,
          typed('refused'),
          typed('taken'),
          tried('refused'),
          tried('accepted'),
          { event: 'KEEP', then: { edit: 'valid' } },
          'RESET',
          CHANGED,
          'RESET',
          HELD,
          'CANCEL',
          HELD,
          'TYPE',
          { event: 'CONFIRM', then: { edit: 'valid' } },
          'RESET',
        ],
        ends: 'editing',
      },
      {
        what: 'lose one that holds no value at once',
        from: 'editing',
        events: [EMPTY],
        ends: 'editing',
      },
      {
        what: 'have a preview that cannot be had, and every way on from there',
        from: 'editing',
        events: [
          CHANGED,
          'REVIEW',
          'FAIL.refused',
          'REVIEW',
          'FAIL.session',
          'ADD',
          'CANCEL',
          'REVIEW',
          'FAIL.unanswered',
          EDIT,
          'CANCEL',
          'REVIEW',
          'FAIL.moved',
          HELD,
          'CANCEL',
          'REVIEW',
          'FAIL.refused',
          'RESET',
          CHANGED,
          'REVIEW',
          'FAIL.refused',
          { event: 'MOVE', then: { edit: 'none' } },
        ],
        ends: 'editing',
      },
      {
        what: 'are reviewed, and not saved',
        from: 'editing',
        events: [
          CHANGED,
          'REVIEW',
          'DONE',
          'CANCEL',
          'REVIEW',
          'DONE',
          'SAVE',
          'FAIL.refused',
          'SAVE',
          // The review comes back without a word on it.
          'FAIL.unanswered',
          'SAVE',
          'FAIL.refused',
          'CANCEL',
        ],
        ends: 'editing',
      },
    ],
  });
});
