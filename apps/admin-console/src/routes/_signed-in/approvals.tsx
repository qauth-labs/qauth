import { Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useCallback, useId, useState } from 'react';

import {
  ChangeOutcome,
  ChangeReview,
  describedChange,
  ListFailureNotice,
  type ProposedChange,
  ScreenHeading,
} from '../../components/administration';
import {
  ApprovalCard,
  ApproversNotice,
  statusText,
} from '../../components/approvals';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import {
  APPROVAL_STATUSES,
  type ApprovalRow,
  type ApprovalsTab,
  type ApprovalsView,
  loadApprovals,
} from '../../server/approvals';
import type { ConsoleView } from '../../server/console-data';
import { useConsoleView } from '../_signed-in';

const approvals = createServerOnlyFn(loadApprovals);

/**
 * The approvals page, `/approvals` (#680, ADR-019 Decision 7, ADR-020 §4):
 * the approval requests of the realm the pages act on that the admin may
 * read, in two tabs. "My requests" (`?tab=mine`, the default) lists the
 * admin's own, of any status or the one `?status=` names; "Waiting for me"
 * (`?tab=waiting`) those they may approve now, and under them the other
 * admins' requests that still wait but that the two-admin rule keeps them
 * from approving, each with why. Each request shows its operation as the
 * admin API rendered it when it was filed and the requester's note as quoted
 * text. Approve opens the request's approval page, the ceremony app's, where
 * the admin approves with a passkey; the console approves nothing. Withdraw,
 * for the requester of a pending request, shows its diff and runs through the
 * step-up.
 */
export const Route = createFileRoute('/_signed-in/approvals')({
  loader: () => approvals(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.approvals.title')) },
      ],
    };
  },
  component: ApprovalsPage,
});

function ApprovalsPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="approvals">
      <section
        aria-labelledby="approvals-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="approvals-heading"
          heading={t('admin.approvals.heading')}
          body={t('admin.approvals.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <ApprovalsScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.approvals.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

/** The page's address for `tab` and `query`, on the realm the pages act on. */
function approvalsHref(
  view: ConsoleView,
  tab: ApprovalsTab,
  query: Record<string, string> = {}
) {
  const params = new URLSearchParams({
    ...(view.selected.id === view.realm.id ? {} : { realm: view.selected.id }),
    ...(tab === 'mine' ? {} : { tab }),
    ...query,
  });
  const search = params.toString();
  return search === '' ? '/approvals' : `/approvals?${search}`;
}

/** A withdrawal under review: the request, and its diff. */
interface Review {
  readonly row: ApprovalRow;
  readonly change: ProposedChange;
}

function ApprovalsScreen({
  data,
  view,
}: {
  readonly data: Extract<ApprovalsView, { readonly kind: 'shown' }>;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const [rows, setRows] = useState<readonly ApprovalRow[]>(data.approvals);
  const [review, setReview] = useState<Review | null>(null);
  const [withdrawn, setWithdrawn] = useState(false);

  const reviewCancel = (row: ApprovalRow) => {
    setWithdrawn(false);
    setReview({
      row,
      change: describedChange(
        'approvals.cancel',
        {
          path: { realmId: data.realm.id, approvalId: row.id },
          // The request's version as the list read it: one that moved on since is refused.
          headers: { 'if-match': `"${row.status}.${row.approvals.length}"` },
        },
        // A withdrawal is a security operation, but no approval gates it, only a sign-in of the
        // last five minutes, which the step-up function asks for: its review says it needs no
        // approval, and Save runs it at once.
        { 'approvals.cancel': false },
        [
          {
            path: 'status',
            label: t('admin.approvals.field.status'),
            before: statusText(t, row.status),
            after: statusText(t, 'cancelled'),
            direction: 'tightening',
          },
        ]
      ),
    });
  };
  const done = useCallback(() => {
    if (review === null) return;
    const { id } = review.row;
    setRows((current) =>
      current.map((row) =>
        row.id === id ? { ...row, status: 'cancelled', display: null } : row
      )
    );
    setWithdrawn(true);
    setReview(null);
  }, [review]);

  const next =
    data.nextCursor === null
      ? null
      : approvalsHref(view, data.tab, {
          ...(data.status === null ? {} : { status: data.status }),
          cursor: data.nextCursor,
        });

  return (
    <>
      <ApproversNotice count={data.approvers} realm={data.realm.name} />
      <nav aria-label={t('admin.approvals.tabs')}>
        <ul className="border-border flex flex-wrap gap-x-6 gap-y-2 border-b">
          {(['mine', 'waiting'] as const).map((tab) => (
            <li key={tab}>
              <a
                href={approvalsHref(view, tab)}
                aria-current={data.tab === tab ? 'page' : undefined}
                className={
                  data.tab === tab
                    ? 'border-primary text-foreground -mb-px inline-block border-b-2 pb-2 font-semibold'
                    : 'text-primary-text inline-block pb-2 underline underline-offset-4'
                }
              >
                {tab === 'mine'
                  ? t('admin.approvals.tab.mine')
                  : t('admin.approvals.tab.waiting')}
              </a>
            </li>
          ))}
        </ul>
      </nav>
      {withdrawn ? (
        <ChangeOutcome>{t('admin.approvals.cancelled')}</ChangeOutcome>
      ) : null}
      {review === null ? null : (
        <ChangeReview
          heading={t('admin.approvals.cancel.review')}
          change={review.change}
          csrf={view.csrf}
          onCancel={() => setReview(null)}
          onDone={done}
        >
          <Text>
            {t('admin.approvals.cancel.body', {
              operation: review.row.display?.title ?? review.row.operation,
            })}
          </Text>
        </ChangeReview>
      )}
      {data.tab === 'mine' ? (
        <StatusFilter view={view} status={data.status} />
      ) : null}
      <ApprovalList
        heading={
          data.tab === 'mine'
            ? t('admin.approvals.list.mine')
            : t('admin.approvals.list.waiting')
        }
        empty={
          data.tab === 'waiting'
            ? t('admin.approvals.none.waiting')
            : data.status === null
              ? t('admin.approvals.none.mine')
              : t('admin.approvals.none.mine-status')
        }
        rows={rows}
        subject={view.subject}
        busy={review !== null}
        onCancel={reviewCancel}
      />
      {next === null ? null : (
        <a
          href={next}
          className="text-primary-text underline underline-offset-4"
        >
          {t('admin.administration.next-page')}
        </a>
      )}
      {data.blocked === null || data.blocked.length === 0 ? null : (
        <ApprovalList
          heading={t('admin.approvals.blocked.heading')}
          body={t('admin.approvals.blocked.body')}
          empty=""
          rows={data.blocked}
          subject={view.subject}
          busy={review !== null}
        />
      )}
    </>
  );
}

/** The status filter of the admin's own requests: a `GET` form, so it works without JavaScript. */
function StatusFilter({
  view,
  status,
}: {
  readonly view: ConsoleView;
  readonly status: (typeof APPROVAL_STATUSES)[number] | null;
}) {
  const { t } = useTranslator();
  const id = useId();
  return (
    <form
      method="get"
      action="/approvals"
      className="flex flex-wrap items-end gap-2"
    >
      {view.selected.id === view.realm.id ? null : (
        <input type="hidden" name="realm" value={view.selected.id} />
      )}
      <div className="flex flex-col gap-1.5">
        <label htmlFor={id} className="text-foreground text-sm font-medium">
          {t('admin.approvals.filter.status')}
        </label>
        <select
          id={id}
          name="status"
          defaultValue={status ?? ''}
          className="rounded-control border-input bg-background text-foreground min-h-10 border px-2 text-sm"
        >
          <option value="">{t('admin.approvals.filter.any')}</option>
          {APPROVAL_STATUSES.map((entry) => (
            <option key={entry} value={entry}>
              {statusText(t, entry)}
            </option>
          ))}
        </select>
      </div>
      <Button type="submit" variant="outline" size="sm">
        {t('admin.approvals.filter.apply')}
      </Button>
    </form>
  );
}

/** A list of approval requests under its heading, each a card. */
function ApprovalList({
  heading,
  body,
  empty,
  rows,
  subject,
  busy,
  onCancel,
}: {
  readonly heading: string;
  readonly body?: string;
  readonly empty: string;
  readonly rows: readonly ApprovalRow[];
  readonly subject: string | null;
  readonly busy: boolean;
  readonly onCancel?: (row: ApprovalRow) => void;
}) {
  const listId = useId();
  return (
    <section aria-labelledby={listId} className="flex flex-col gap-3">
      <Heading level={2} id={listId}>
        {heading}
      </Heading>
      {body === undefined ? null : <Text>{body}</Text>}
      {rows.length === 0 ? (
        <Text>{empty}</Text>
      ) : (
        <ul className="flex flex-col gap-3">
          {rows.map((row) => (
            <li key={row.id}>
              <ApprovalCard
                row={row}
                subject={subject}
                busy={busy}
                onCancel={onCancel}
              />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
