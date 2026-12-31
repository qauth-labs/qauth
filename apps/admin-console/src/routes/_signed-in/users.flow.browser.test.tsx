import { isSecurityOperation } from '@qauth-labs/admin';
import { describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import type { UsersView } from '../../server/users';
import { pressOn } from '../../testing/review-focus';
import {
  button,
  heading,
  REVIEW_EVENTS,
  textbox,
  VIEW,
  walkWays,
} from '../../testing/user-page-walk';

/**
 * THE WAYS THROUGH AN INVITATION that send none: cancelled, corrected, and refused by the admin API. The
 * replay walks the ones that invite a person (graphs/flows/admin/user-invite/binding.yaml).
 */

vi.mock('../../server/users', () => ({ loadUsers: vi.fn() }));
// The page's loader runs on the server alone: the browser loads no server runtime.
vi.mock('@tanstack/react-start', () => ({
  createServerOnlyFn: (fn: unknown) => fn,
}));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

import { Route } from './users';

const UsersPage = Route.options.component as NonNullable<
  typeof Route.options.component
>;

const NOBODY: UsersView = {
  kind: 'shown',
  realm: VIEW.selected,
  users: [],
  nextCursor: null,
  filters: {},
  firstPage: true,
  roles: [],
  done: null,
  security: { 'users.create': isSecurityOperation('users.create') },
};

const ADDRESSES: Readonly<Record<string, string>> = {
  given: 'mary@example.com',
  none: '',
  malformed: 'mary at example',
};
const REFUSAL = /^Enter an email address/;

// outside replay: a replay takes the shortest way to each end, and none back
describe('an invitation', () => {
  walkWays({
    flow: 'user-invite',
    content: () => {
      vi.spyOn(Route, 'useLoaderData').mockReturnValue(NOBODY as never);
      return <UsersPage />;
    },
    events: {
      ...REVIEW_EVENTS,
      INVITE: () => pressOn(button('Invite a user')),
      REVIEW: () => pressOn(button('Review the change')),
      TYPE: () =>
        userEvent.fill(
          textbox('Contact address (optional)'),
          ADDRESSES['given'] ?? ''
        ),
      CANCEL: async () => {
        const form = button('Cancel').query() !== null;
        await pressOn(button(form ? 'Cancel' : 'Back to editing'));
      },
    },
    states: {
      listShown: async () => {
        await expect.element(button('Invite a user')).toBeVisible();
        await expect.element(button('Cancel')).not.toBeInTheDocument();
      },
      inviting: async (_at, { address }) => {
        const field = textbox('Contact address (optional)');
        await expect.element(field).toBeVisible();
        await expect.element(button('Save changes')).not.toBeInTheDocument();
        if ((field.element() as HTMLInputElement).value === '')
          await userEvent.fill(field, ADDRESSES[String(address)] ?? '');
      },
      addressRefused: () =>
        expect.element(page.getByText(REFUSAL)).toBeVisible(),
      reviewing: async () => {
        await expect.element(heading('Review the invitation')).toBeVisible();
        await expect.element(button('Save changes')).toBeEnabled();
      },
    },
    ways: [
      {
        what: 'is cancelled, corrected, and refused twice',
        given: { address: 'malformed' },
        events: [
          'INVITE',
          'CANCEL',
          'INVITE',
          'REVIEW',
          'CANCEL',
          'INVITE',
          'REVIEW',
          'REVIEW',
          'TYPE',
          'REVIEW',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'CANCEL',
        ],
        ends: 'listShown',
      },
    ],
  });
});
