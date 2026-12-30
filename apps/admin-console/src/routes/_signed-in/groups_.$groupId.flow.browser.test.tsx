import type { WalkPath } from '@qauth-labs/shared-testing/flow-walk-browser';
import { describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import type { GroupView } from '../../server/roles-groups';
import {
  ask,
  heading,
  leavesBy,
  link,
  REVIEW_EVENTS,
  VIEW,
  walkWays,
} from '../../testing/user-page-walk';

/**
 * THE WAYS THROUGH A GROUP'S PAGE that end where they began: an action that is asked of no member after
 * all, and a job that is read again. The replay walks the one that starts a job
 * (graphs/flows/admin/user-required-actions/binding.yaml), and `users_.$userId.flow.browser.test.tsx`
 * the account's half of the flow.
 */

vi.mock('../../server/roles-groups', () => ({ loadGroup: vi.fn() }));
// The page's loader runs on the server alone: the browser loads no server runtime.
vi.mock('@tanstack/react-start', () => ({
  createServerOnlyFn: (fn: unknown) => fn,
}));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

import { Route } from './groups_.$groupId';

const GroupPage = Route.options.component as NonNullable<
  typeof Route.options.component
>;

const SUPPORT = 'f2000000-0000-4000-8000-000000000001';
const JOB = 'f3000000-0000-4000-8000-000000000001';
const AT = '2026-11-10T08:00:00.000Z';
const LEAVE = leavesBy('Back to the groups', '/groups');

const supportWith = (job: WalkPath['given'][string]): GroupView => ({
  kind: 'shown',
  realm: VIEW.selected,
  group: {
    id: SUPPORT,
    name: 'Support team',
    description: null,
    attributes: {},
    default: false,
    roles: [],
    version: 1,
    createdAt: AT,
    updatedAt: AT,
  },
  etag: '"group-1"',
  members: [],
  membersNext: null,
  membersFirstPage: true,
  roles: [],
  search: null,
  jobId: job === 'none' ? null : JOB,
  job:
    job === 'none'
      ? null
      : job === 'notFound'
        ? { kind: 'not-found' }
        : {
            kind: 'shown',
            job: {
              id: JOB,
              groupId: SUPPORT,
              action: 'update_password',
              state: 'running',
              total: 40,
              processed: 20,
              added: 18,
              alreadyPending: 1,
              skipped: 1,
              requestedBy: { type: 'client', client_id: 'provisioning' },
              createdAt: AT,
              updatedAt: AT,
              finishedAt: null,
            },
          },
  done: null,
  security: { 'groups.requiredActionJobs.create': false },
});

// outside replay: a replay takes the shortest way to each end, and none back
describe('an action to require of every member', () => {
  walkWays({
    flow: 'user-required-actions',
    content: ({ job }) => {
      vi.spyOn(Route, 'useLoaderData').mockReturnValue(
        supportWith(job ?? 'none') as never
      );
      return <GroupPage />;
    },
    events: {
      ...REVIEW_EVENTS,
      REQUIRE: ask(
        page
          .getByRole('region', { name: 'Require an action of every member' })
          .getByRole('button', { name: 'Review the change' })
      ),
      READ_AGAIN: async (at) => {
        await userEvent.click(link('Read the job again'));
        expect(at.wentTo()).toBe(`/groups/${SUPPORT}?job=${JOB}`);
        await at.reload();
      },
      NAVIGATE: LEAVE.NAVIGATE,
    },
    states: {
      groupShown: async (_at, { job }) => {
        await expect
          .element(heading('Require an action of every member'))
          .toBeVisible();
        await expect
          .element(link('Read the job again'))
          .toHaveLength(job === 'none' ? 0 : 1);
      },
      left: LEAVE.left,
    },
    ways: [
      {
        what: 'is asked of nobody: in the dialog, in the review, and once it was refused twice',
        given: { place: 'group', job: 'none' },
        events: [
          'REQUIRE',
          'CANCEL',
          'REQUIRE',
          'CONFIRM',
          'CANCEL',
          'REQUIRE',
          'CONFIRM',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'NAVIGATE',
        ],
      },
      ...['shown', 'notFound'].map((job) => ({
        what: `has a job (${job}) that is read again`,
        given: { place: 'group', job },
        events: ['READ_AGAIN', 'NAVIGATE'],
      })),
    ],
  });
});
