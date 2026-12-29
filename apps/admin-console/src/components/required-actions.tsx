import type { AdminSchemas } from '@qauth-labs/admin';
import { Button, Heading, KeyValueList, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { useState } from 'react';

import type { SecurityMap } from '../server/administration';
import type { RequiredActionJobView } from '../server/roles-groups';
import type { TabList } from '../server/users';
import {
  describedChange,
  type DescribedField,
  ListFailureNotice,
  type ProposedChange,
  useUtcTime,
} from './administration';
import { PickForm } from './roles-groups';
import { ConfirmRemoval, type UserReview } from './user-credentials';

/**
 * REQUIRED ACTIONS (#700): what an account's next sign-in asks of the person,
 * after every factor the sign-in needs: a new password, an authenticator app's
 * set-up, a passkey's registration or the profile details.
 *
 * - The Required actions tab of an account's page lists what the account owes
 *   (`users.requiredActions.list`), who asked for each and when; requires one
 *   more (`users.requiredActions.add`); and clears one an admin asked for
 *   (`users.requiredActions.delete`), behind a confirmation. One the person
 *   reported (a sign-in that was not theirs) only a new password clears: the
 *   tab says so in place of the button.
 * - A group's page requires an action of every member as a job
 *   (`groups.requiredActionJobs.create`), behind a confirmation, and shows the
 *   job's progress (`groups.requiredActionJobs.get`), which a link reads again.
 *
 * Each is a write of the admin API, which runs at once: a required action adds
 * a duty and takes no protection away. The console offers every action, and
 * says of profile completion (#1506) that it needs a field the person edits in
 * the realm's profile schema: the admin API refuses it while there is none.
 */

/** The actions an admin may require here: every one the admin API names. */
export type AskedAction = AdminSchemas.AdminRequiredActionName;

/** The actions an admin may require, in the order the form offers them. */
export const ASKED_ACTIONS: readonly AskedAction[] = [
  'update_password',
  'setup_mfa',
  'setup_passkey',
  'complete_profile',
];

/** An action's name. Each key is written out, so the catalog check reads it. */
export function useActionName(): (
  action: AdminSchemas.AdminRequiredActionName
) => string {
  const { t } = useTranslator();
  return (action) => {
    switch (action) {
      case 'update_password':
        return t('admin.users.required-actions.action.update-password');
      case 'setup_mfa':
        return t('admin.users.required-actions.action.setup-mfa');
      case 'setup_passkey':
        return t('admin.users.required-actions.action.setup-passkey');
      case 'complete_profile':
        return t('admin.users.required-actions.action.complete-profile');
    }
  };
}

/** What an action asks of the person at the next sign-in. */
export function useActionHelp(): (
  action: AdminSchemas.AdminRequiredActionName
) => string {
  const { t } = useTranslator();
  return (action) => {
    switch (action) {
      case 'update_password':
        return t('admin.users.required-actions.help.update-password');
      case 'setup_mfa':
        return t('admin.users.required-actions.help.setup-mfa');
      case 'setup_passkey':
        return t('admin.users.required-actions.help.setup-passkey');
      case 'complete_profile':
        return t('admin.users.required-actions.help.complete-profile');
    }
  };
}

/**
 * Who asked for an action, and when, in one line: the person's own report, the
 * signed-in admin, another admin's account, a service account's client, or an
 * admin a release before #700 did not record.
 */
export function useAskedBy(
  subject: string | null
): (
  source: AdminSchemas.AdminUserRequiredAction['source'],
  requestedBy: AdminSchemas.AdminRequiredActionRequester | null,
  at: string
) => string {
  const { t } = useTranslator();
  const time = useUtcTime();
  return (source, requestedBy, at) => {
    if (source === 'user_report') {
      return t('admin.users.required-actions.asked.report', { time: time(at) });
    }
    if (requestedBy === null) {
      return t('admin.users.required-actions.asked.unrecorded', {
        time: time(at),
      });
    }
    if (requestedBy.type === 'client') {
      return t('admin.users.required-actions.asked.client', {
        clientId: requestedBy.client_id,
        time: time(at),
      });
    }
    return requestedBy.userId === subject
      ? t('admin.users.required-actions.asked.you', { time: time(at) })
      : t('admin.users.required-actions.asked.admin', {
          accountId: requestedBy.userId,
          time: time(at),
        });
  };
}

/** The actions an admin may require, each with what it asks of the person. */
function ActionMeanings() {
  const actionName = useActionName();
  const actionHelp = useActionHelp();
  return (
    <dl className="flex flex-col gap-2">
      {ASKED_ACTIONS.map((action) => (
        <div key={action} className="flex flex-col gap-0.5">
          <dt className="text-foreground text-sm font-medium">
            {actionName(action)}
          </dt>
          <dd className="text-muted-foreground text-sm">
            {actionHelp(action)}
          </dd>
        </div>
      ))}
    </dl>
  );
}

/** A clearance waiting for the admin's confirmation, before its diff. */
interface PendingClear {
  readonly title: string;
  readonly body: string;
  readonly confirmLabel: string;
  readonly review: UserReview;
}

/**
 * The Required actions tab: what the account's next sign-in asks of the
 * person, who asked for each and when, the clearance of one an admin asked
 * for, and the form that requires another.
 */
export function RequiredActionsTab({
  list,
  security,
  realmId,
  userId,
  subject,
  changeable,
  nextHref,
  busy,
  onReview,
}: {
  readonly list: TabList<AdminSchemas.AdminUserRequiredAction>;
  readonly security: SecurityMap;
  readonly realmId: string;
  readonly userId: string;
  /** The signed-in admin's account id, so an action they asked for says "you". */
  readonly subject: string | null;
  /** Whether an admin requires or clears an action here: not of a service account's account. */
  readonly changeable: boolean;
  /** The address of the list's next page, from its cursor. */
  readonly nextHref: (cursor: string) => string;
  /** Whether a review is open: no other change starts meanwhile. */
  readonly busy: boolean;
  readonly onReview: (review: UserReview) => void;
}) {
  const { t } = useTranslator();
  const actionName = useActionName();
  const actionHelp = useActionHelp();
  const askedBy = useAskedBy(subject);
  const [pending, setPending] = useState<PendingClear | null>(null);
  const path = { realmId, userId };
  const owed = list.kind === 'shown' ? list.items : null;
  const owedNames = (owed ?? []).map((item) => actionName(item.action));
  const label = t('admin.users.required-actions.field');

  const reviewAdd = (action: AskedAction) => {
    const field: DescribedField =
      owed === null
        ? {
            path: 'requiredActions',
            label,
            before: null,
            after: actionName(action),
            direction: 'tightening',
          }
        : {
            path: 'requiredActions',
            label,
            before: owedNames,
            after: [...owedNames, actionName(action)],
            direction: 'tightening',
          };
    onReview({
      heading: t('admin.users.required-actions.add-review'),
      done: 'required-action-added',
      note: actionHelp(action),
      change: describedChange(
        'users.requiredActions.add',
        { path, body: { action } },
        security,
        [field]
      ),
    });
  };

  const reviewClear = (item: AdminSchemas.AdminUserRequiredAction) => {
    setPending({
      title: t('admin.users.required-actions.clear-confirm-title', {
        action: actionName(item.action),
      }),
      body: t('admin.users.required-actions.clear-effect'),
      confirmLabel: t('admin.users.required-actions.clear-confirm'),
      review: {
        heading: t('admin.users.required-actions.clear-review'),
        done: 'required-action-cleared',
        note: t('admin.users.required-actions.clear-effect'),
        change: describedChange(
          'users.requiredActions.delete',
          { path: { ...path, action: item.action } },
          security,
          [
            {
              path: 'requiredActions',
              label,
              before: owedNames,
              after: (owed ?? [])
                .filter((entry) => entry.action !== item.action)
                .map((entry) => actionName(entry.action)),
              // A duty taken away.
              direction: 'loosening',
            },
          ]
        ),
      },
    });
  };

  const choices = ASKED_ACTIONS.filter(
    (action) => owed === null || !owed.some((item) => item.action === action)
  );

  return (
    <div className="flex flex-col gap-6">
      <section
        aria-labelledby="user-required-actions-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="user-required-actions-heading">
          {t('admin.users.required-actions.heading')}
        </Heading>
        <Text>{t('admin.users.required-actions.body')}</Text>
        {list.kind !== 'shown' ? (
          <ListFailureNotice
            failure={list}
            refused={t('admin.users.required-actions.refused')}
          />
        ) : list.items.length === 0 ? (
          <Text>
            {list.firstPage
              ? t('admin.users.required-actions.none')
              : t('admin.users.empty.page')}
          </Text>
        ) : (
          <ul
            className="flex flex-col gap-3"
            aria-labelledby="user-required-actions-heading"
          >
            {list.items.map((item) => (
              <li
                key={item.action}
                className="border-border flex flex-wrap items-start justify-between gap-3 border-b pb-3"
                data-required-action={item.action}
                data-source={item.source}
              >
                <div className="flex min-w-0 flex-col gap-1">
                  <Text as="span" className="font-medium">
                    {actionName(item.action)}
                  </Text>
                  <Text as="span" size="sm">
                    {actionHelp(item.action)}
                  </Text>
                  <Text as="span" size="sm" tone="muted" className="break-all">
                    {askedBy(item.source, item.requestedBy, item.requestedAt)}
                  </Text>
                </div>
                {item.source === 'user_report' ? (
                  <Text as="span" size="sm" data-reported="">
                    {t('admin.users.required-actions.reported')}
                  </Text>
                ) : changeable ? (
                  <Button
                    type="button"
                    variant="outline"
                    disabled={busy}
                    onClick={() => reviewClear(item)}
                    aria-label={t('admin.users.required-actions.clear-label', {
                      action: actionName(item.action),
                    })}
                  >
                    {t('admin.users.required-actions.clear')}
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
        )}
        {list.kind === 'shown' && list.nextCursor !== null ? (
          <p>
            <a
              href={nextHref(list.nextCursor)}
              className="text-primary-text underline underline-offset-4"
            >
              {t('admin.administration.next-page')}
            </a>
          </p>
        ) : null}
      </section>
      {changeable ? (
        <section
          aria-labelledby="user-required-action-add-heading"
          className="flex flex-col gap-3"
        >
          <Heading level={2} id="user-required-action-add-heading">
            {t('admin.users.required-actions.add.heading')}
          </Heading>
          <Text>{t('admin.users.required-actions.add.body')}</Text>
          <ActionMeanings />
          {choices.length === 0 ? (
            <Text>{t('admin.users.required-actions.add.all-owed')}</Text>
          ) : (
            <PickForm
              label={t('admin.users.required-actions.add.label')}
              options={choices.map((action) => ({
                value: action,
                label: actionName(action),
              }))}
              locked={busy}
              onReview={(value) => reviewAdd(value as AskedAction)}
            />
          )}
        </section>
      ) : null}
      {pending === null ? null : (
        <ConfirmRemoval
          title={pending.title}
          confirmLabel={pending.confirmLabel}
          onCancel={() => setPending(null)}
          onConfirm={() => {
            const { review } = pending;
            setPending(null);
            onReview(review);
          }}
        >
          {pending.body}
        </ConfirmRemoval>
      )}
    </div>
  );
}

/** The review of an action required of every member of a group, as a group's page runs it. */
export interface GroupJobReview {
  readonly heading: string;
  readonly change: ProposedChange;
  readonly note: string;
}

/** A job's request waiting for the admin's confirmation, before its diff. */
interface PendingJob {
  readonly action: AskedAction;
  readonly review: GroupJobReview;
}

/**
 * A group's required actions: the form that requires an action of every
 * member, as a job, behind a confirmation and its diff.
 */
export function GroupRequiredActions({
  groupName,
  security,
  realmId,
  groupId,
  memberCount,
  busy,
  onReview,
}: {
  readonly groupName: string;
  readonly security: SecurityMap;
  readonly realmId: string;
  readonly groupId: string;
  /** How many members the group has, when its page read them all; `null` when it did not. */
  readonly memberCount: number | null;
  /** Whether a review is open: no other change starts meanwhile. */
  readonly busy: boolean;
  readonly onReview: (review: GroupJobReview) => void;
}) {
  const { t } = useTranslator();
  const actionName = useActionName();
  const [pending, setPending] = useState<PendingJob | null>(null);

  const confirm = (action: AskedAction) => {
    const effect = t('admin.groups.required-actions.effect');
    setPending({
      action,
      review: {
        heading: t('admin.groups.required-actions.review'),
        note:
          memberCount === null
            ? effect
            : `${effect} ${t('admin.groups.required-actions.members', { count: memberCount })}`,
        change: describedChange(
          'groups.requiredActionJobs.create',
          { path: { realmId, groupId }, body: { action } },
          security,
          [
            {
              path: 'requiredAction',
              label: t('admin.groups.required-actions.field'),
              before: null,
              after: actionName(action),
              // Every member gains a duty.
              direction: 'tightening',
            },
          ]
        ),
      },
    });
  };

  return (
    <section
      aria-labelledby="group-required-actions-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="group-required-actions-heading">
        {t('admin.groups.required-actions.heading')}
      </Heading>
      <Text>{t('admin.groups.required-actions.body')}</Text>
      <ActionMeanings />
      <PickForm
        label={t('admin.groups.required-actions.label')}
        options={ASKED_ACTIONS.map((action) => ({
          value: action,
          label: actionName(action),
        }))}
        locked={busy}
        onReview={(value) => confirm(value as AskedAction)}
      />
      {pending === null ? null : (
        <ConfirmRemoval
          title={t('admin.groups.required-actions.confirm-title', {
            action: actionName(pending.action),
            group: groupName,
          })}
          confirmLabel={t('admin.groups.required-actions.confirm')}
          onCancel={() => setPending(null)}
          onConfirm={() => {
            const { review } = pending;
            setPending(null);
            onReview(review);
          }}
        >
          {t('admin.groups.required-actions.effect')}
        </ConfirmRemoval>
      )}
    </section>
  );
}

/** A job's state in words. Each key is written out, so the catalog check reads it. */
function useJobState(): (
  state: AdminSchemas.AdminRequiredActionJob['state']
) => {
  readonly name: string;
  readonly explanation: string;
} {
  const { t } = useTranslator();
  return (state) => {
    switch (state) {
      case 'running':
        return {
          name: t('admin.groups.job.state.running'),
          explanation: t('admin.groups.job.state.running-body'),
        };
      case 'completed':
        return {
          name: t('admin.groups.job.state.completed'),
          explanation: t('admin.groups.job.state.completed-body'),
        };
      case 'failed':
        return {
          name: t('admin.groups.job.state.failed'),
          explanation: t('admin.groups.job.state.failed-body'),
        };
    }
  };
}

/**
 * The job that requires an action of every member, as the page read it once:
 * its state, the members it read of the group's total, and how many it asked,
 * found owing the action already or skipped; and a link that reads it again.
 * The page does not refresh itself.
 */
export function RequiredActionJob({
  job,
  subject,
  againHref,
}: {
  readonly job: RequiredActionJobView;
  /** The signed-in admin's account id, so a job they started says "you". */
  readonly subject: string | null;
  /** The group's page with this job: the link that reads it again. */
  readonly againHref: string;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const actionName = useActionName();
  const jobState = useJobState();
  const askedBy = useAskedBy(subject);
  const shown = job.kind === 'shown' ? job.job : null;
  const state = shown === null ? null : jobState(shown.state);
  return (
    <section
      aria-labelledby="group-job-heading"
      className="flex flex-col gap-3"
      data-job={shown?.id}
      data-job-state={shown?.state}
    >
      <Heading level={2} id="group-job-heading">
        {t('admin.groups.job.heading')}
      </Heading>
      {job.kind === 'not-found' ? (
        <Text>{t('admin.groups.job.not-found')}</Text>
      ) : job.kind !== 'shown' ? (
        <ListFailureNotice
          failure={job}
          refused={t('admin.groups.job.refused')}
        />
      ) : shown === null || state === null ? null : (
        <>
          <Text>{state.explanation}</Text>
          {shown.total > 0 ? (
            <progress
              value={shown.processed}
              max={shown.total}
              aria-label={t('admin.groups.job.progress')}
              className="accent-primary h-2 w-full sm:max-w-96"
            />
          ) : null}
          <KeyValueList
            aria-labelledby="group-job-heading"
            items={[
              {
                key: 'action',
                label: t('admin.groups.job.action'),
                value: actionName(shown.action),
              },
              {
                key: 'state',
                label: t('admin.groups.job.state'),
                value: state.name,
              },
              {
                key: 'total',
                label: t('admin.groups.job.total'),
                value: String(shown.total),
              },
              {
                key: 'processed',
                label: t('admin.groups.job.processed'),
                value: String(shown.processed),
              },
              {
                key: 'added',
                label: t('admin.groups.job.added'),
                value: String(shown.added),
              },
              {
                key: 'already-pending',
                label: t('admin.groups.job.already-pending'),
                value: String(shown.alreadyPending),
              },
              {
                key: 'skipped',
                label: t('admin.groups.job.skipped'),
                value: String(shown.skipped),
              },
              {
                key: 'asked',
                label: t('admin.groups.job.asked'),
                value: askedBy('admin', shown.requestedBy, shown.createdAt),
              },
              {
                key: 'moved',
                label: t('admin.groups.job.moved'),
                value: time(shown.updatedAt),
              },
              {
                key: 'finished',
                label: t('admin.groups.job.finished'),
                value:
                  shown.finishedAt === null
                    ? t('admin.groups.job.not-finished')
                    : time(shown.finishedAt),
              },
              {
                key: 'id',
                label: t('admin.groups.job.id'),
                value: shown.id,
                mono: true,
              },
            ]}
          />
        </>
      )}
      <p>
        <a
          href={againHref}
          className="text-primary-text underline underline-offset-4"
        >
          {t('admin.groups.job.read-again')}
        </a>
      </p>
    </section>
  );
}
