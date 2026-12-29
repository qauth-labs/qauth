import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Button,
  Card,
  Heading,
  Input,
  KeyValueList,
  Label,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useCallback, useId, useState } from 'react';

import { AddedAdmin } from '../../components/added-admin';
import {
  ChangeOutcome,
  ChangeReview,
  describedChange,
  type DoneResult,
  type GrantChoice,
  GrantFields,
  grantRequestOf,
  ListFailureNotice,
  type ProposedChange,
  roleName,
  ScreenHeading,
  useGrantTarget,
  useUtcTime,
} from '../../components/administration';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import {
  type AdminRow,
  type AdminsView,
  loadAdmins,
} from '../../server/administration';
import type { ConsoleView } from '../../server/console-data';
import { useConsoleView } from '../_signed-in';

const admins = createServerOnlyFn(loadAdmins);

/** How long an enrolment link lives by default, in minutes, as the admin API's default. */
const DEFAULT_ENROLMENT_MINUTES = 60;
/** The longest an enrolment link may live, in minutes: a day. */
const MAX_ENROLMENT_MINUTES = 1440;

/**
 * The admins page, `/admins` (#679): the admins of the realm the pages act
 * on, each with its roles, its credentials and from when it may approve
 * another admin's request (`approvesFrom`: 7 days after it was added or
 * given a role, the two-admin rule). An admin adds an admin, which answers
 * a one-time enrolment link for its person's passkey, grants a role and
 * removes one, and deletes an account once it holds none. Each change shows
 * its diff and runs through the step-up, with an approval.
 */
export const Route = createFileRoute('/_signed-in/admins')({
  loader: () => admins(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.admins.title')) },
      ],
    };
  },
  component: AdminsPage,
});

function AdminsPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="admins">
      <section aria-labelledby="admins-heading" className="flex flex-col gap-6">
        <ScreenHeading
          id="admins-heading"
          heading={t('admin.admins.heading')}
          body={t('admin.admins.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <AdminsScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.admins.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

/** What the page is doing besides listing. */
type Editing =
  | { readonly kind: 'add' }
  | { readonly kind: 'grant'; readonly account: AdminRow }
  | {
      readonly kind: 'review';
      readonly heading: string;
      readonly change: ProposedChange;
      readonly apply: (result: DoneResult) => Outcome;
    };

/** What the last change did, as the page says it. */
type Outcome =
  | {
      readonly kind: 'added';
      readonly admin: AdminSchemas.AdminAccountCreated['admin'];
      /** The one-time link, until the page is left. */
      readonly enrolment: AdminSchemas.AdminAccountCreated['enrolment'] | null;
    }
  | { readonly kind: 'granted' }
  | { readonly kind: 'removed'; readonly account: AdminRow | null }
  | { readonly kind: 'deleted' };

function AdminsScreen({
  data,
  view,
}: {
  readonly data: Extract<AdminsView, { readonly kind: 'shown' }>;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const targetOf = useGrantTarget(view);
  const realmId = data.realm.id;
  const [rows, setRows] = useState<readonly AdminRow[]>(data.admins);
  const [editing, setEditing] = useState<Editing | null>(null);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const [minutes, setMinutes] = useState(String(DEFAULT_ENROLMENT_MINUTES));
  const minutesId = useId();

  const begin = (next: Editing | null) => {
    setOutcome(null);
    setEditing(next);
  };
  const done = useCallback(
    (result: DoneResult) => {
      if (editing?.kind !== 'review') return;
      setOutcome(editing.apply(result));
      setEditing(null);
    },
    [editing]
  );

  /** The row of an account the admin API answered, as the list shows it. */
  const rowOf = (account: AdminSchemas.AdminAccount): AdminRow => ({
    ...account,
    approvesNow:
      account.approvesFrom !== null &&
      Date.parse(account.approvesFrom) <= Date.now(),
  });

  const reviewAdd = (choice: GrantChoice) => {
    const expires = Number(minutes);
    const expiresInMinutes =
      Number.isInteger(expires) &&
      expires >= 1 &&
      expires <= MAX_ENROLMENT_MINUTES
        ? expires
        : DEFAULT_ENROLMENT_MINUTES;
    const body = { ...grantRequestOf(choice, realmId), expiresInMinutes };
    begin({
      kind: 'review',
      heading: t('admin.admins.add.review'),
      change: describedChange(
        'admins.create',
        { path: { realmId }, headers: { 'if-match': '*' }, body },
        data.security,
        [
          {
            path: 'account',
            label: t('admin.admins.field.account'),
            before: null,
            after: t('admin.admins.new-account'),
            direction: 'loosening',
          },
          {
            path: 'grant',
            label: t('admin.admins.field.grant'),
            before: null,
            after: t('admin.admins.grant-text', {
              role: choice.roleName,
              target: targetOf(choice.targetRealmId),
            }),
            direction: 'loosening',
          },
          {
            path: 'enrolment',
            label: t('admin.admins.field.enrolment'),
            before: null,
            after: t('admin.admins.enrolment-minutes', {
              minutes: expiresInMinutes,
            }),
            direction: 'neutral',
          },
        ]
      ),
      apply: (result) => {
        const created = result.data as AdminSchemas.AdminAccountCreated;
        setRows((current) => [...current, rowOf(created.admin)]);
        return { kind: 'added', ...created };
      },
    });
  };

  const reviewGrant = (account: AdminRow, choice: GrantChoice) => {
    begin({
      kind: 'review',
      heading: t('admin.admins.grant.review'),
      change: describedChange(
        'adminGrants.create',
        {
          path: { realmId, accountId: account.id },
          headers: { 'if-match': '*' },
          body: grantRequestOf(choice, realmId),
        },
        data.security,
        [
          {
            path: 'grants',
            label: t('admin.admins.field.grants', { accountId: account.id }),
            before: account.grants.map((grant) => grantText(grant)),
            after: [
              ...account.grants.map((grant) => grantText(grant)),
              t('admin.admins.grant-text', {
                role: choice.roleName,
                target: targetOf(choice.targetRealmId),
              }),
            ],
            direction: 'loosening',
          },
        ]
      ),
      apply: (result) => {
        const updated = rowOf(result.data as AdminSchemas.AdminAccount);
        setRows((current) =>
          current.map((row) => (row.id === updated.id ? updated : row))
        );
        return { kind: 'granted' };
      },
    });
  };

  const grantText = (grant: AdminSchemas.AdminGrant) =>
    t('admin.admins.grant-text', {
      role: roleName(grant.role),
      target: targetOf(grant.targetRealmId),
    });

  const reviewRemove = (account: AdminRow, grant: AdminSchemas.AdminGrant) => {
    const remaining = account.grants.filter((held) => held.id !== grant.id);
    begin({
      kind: 'review',
      heading: t('admin.admins.remove.review'),
      change: describedChange(
        'adminGrants.delete',
        {
          path: { realmId, accountId: account.id, grantId: grant.id },
          headers: { 'if-match': '*' },
        },
        data.security,
        [
          {
            path: 'grants',
            label: t('admin.admins.field.grants', { accountId: account.id }),
            before: account.grants.map((held) => grantText(held)),
            after: remaining.map((held) => grantText(held)),
            direction: 'tightening',
          },
        ]
      ),
      apply: () => {
        const left = { ...account, grants: remaining };
        setRows((current) =>
          remaining.length === 0
            ? current.filter((row) => row.id !== account.id)
            : current.map((row) => (row.id === account.id ? left : row))
        );
        return {
          kind: 'removed',
          account: remaining.length === 0 ? left : null,
        };
      },
    });
  };

  const reviewDelete = (account: AdminRow) => {
    begin({
      kind: 'review',
      heading: t('admin.admins.delete.review'),
      change: describedChange(
        'admins.delete',
        {
          path: { realmId, accountId: account.id },
          headers: { 'if-match': '*' },
        },
        data.security,
        [
          {
            path: 'account',
            label: t('admin.admins.field.account'),
            before: account.id,
            after: null,
            direction: 'tightening',
          },
        ]
      ),
      apply: () => ({ kind: 'deleted' }),
    });
  };

  return (
    <>
      {outcome === null ? null : (
        <AdminsOutcome
          outcome={outcome}
          onForget={() =>
            setOutcome((current) =>
              current?.kind === 'added'
                ? { ...current, enrolment: null }
                : current
            )
          }
          onDelete={reviewDelete}
        />
      )}
      {editing?.kind === 'review' ? (
        <ChangeReview
          heading={editing.heading}
          change={editing.change}
          csrf={view.csrf}
          onCancel={() => setEditing(null)}
          onDone={done}
        />
      ) : null}
      {editing?.kind === 'add' ? (
        <section
          aria-labelledby="admins-add-heading"
          className="rounded-surface border-border flex flex-col gap-4 border p-4"
        >
          <Heading level={2} id="admins-add-heading">
            {t('admin.admins.add.heading')}
          </Heading>
          <Text>{t('admin.admins.add.body')}</Text>
          <GrantFields
            view={view}
            customRoles={data.customRoles}
            onReview={reviewAdd}
            onCancel={() => setEditing(null)}
            reviewLabel={t('admin.administration.review')}
          >
            <div className="flex flex-col gap-1.5">
              <Label htmlFor={minutesId}>{t('admin.admins.add.minutes')}</Label>
              <Input
                id={minutesId}
                type="number"
                inputMode="numeric"
                min={1}
                max={MAX_ENROLMENT_MINUTES}
                value={minutes}
                onChange={(event) => setMinutes(event.target.value)}
                className="max-w-40"
              />
            </div>
          </GrantFields>
        </section>
      ) : null}
      {editing?.kind === 'grant' ? (
        <section
          aria-labelledby="admins-grant-heading"
          className="rounded-surface border-border flex flex-col gap-4 border p-4"
        >
          <Heading level={2} id="admins-grant-heading">
            {t('admin.admins.grant.heading')}
          </Heading>
          <Text>
            {t('admin.admins.grant.body', { accountId: editing.account.id })}
          </Text>
          <GrantFields
            view={view}
            customRoles={data.customRoles}
            onReview={(choice) => reviewGrant(editing.account, choice)}
            onCancel={() => setEditing(null)}
            reviewLabel={t('admin.administration.review')}
          />
        </section>
      ) : null}
      {editing === null ? (
        <div>
          <Button type="button" onClick={() => begin({ kind: 'add' })}>
            {t('admin.admins.add.open')}
          </Button>
        </div>
      ) : null}
      <AdminList
        rows={rows}
        view={view}
        busy={editing !== null}
        nextCursor={data.nextCursor}
        onGrant={(account) => begin({ kind: 'grant', account })}
        onRemove={reviewRemove}
        grantText={grantText}
      />
    </>
  );
}

function AdminsOutcome({
  outcome,
  onForget,
  onDelete,
}: {
  readonly outcome: Outcome;
  /** The page is left: drop the enrolment link the outcome holds. */
  readonly onForget: () => void;
  readonly onDelete: (account: AdminRow) => void;
}) {
  const { t } = useTranslator();
  switch (outcome.kind) {
    case 'added':
      return (
        <AddedAdmin
          admin={outcome.admin}
          enrolment={outcome.enrolment}
          onForget={onForget}
        />
      );
    case 'granted':
      return <ChangeOutcome>{t('admin.admins.granted')}</ChangeOutcome>;
    case 'removed':
      return (
        <ChangeOutcome>
          <div className="flex flex-col gap-3">
            <p>{t('admin.admins.removed')}</p>
            {outcome.account === null ? null : (
              <>
                <p>
                  {t('admin.admins.removed-last', {
                    accountId: outcome.account.id,
                  })}
                </p>
                <div>
                  <Button
                    type="button"
                    variant="destructive"
                    onClick={() => onDelete(outcome.account as AdminRow)}
                  >
                    {t('admin.admins.delete.open')}
                  </Button>
                </div>
              </>
            )}
          </div>
        </ChangeOutcome>
      );
    case 'deleted':
      return <ChangeOutcome>{t('admin.admins.deleted')}</ChangeOutcome>;
  }
}

/** The realm's admins, each a card: its kind, roles, credentials and when it may approve. */
function AdminList({
  rows,
  view,
  busy,
  nextCursor,
  onGrant,
  onRemove,
  grantText,
}: {
  readonly rows: readonly AdminRow[];
  readonly view: ConsoleView;
  readonly busy: boolean;
  readonly nextCursor: string | null;
  readonly onGrant: (account: AdminRow) => void;
  readonly onRemove: (
    account: AdminRow,
    grant: AdminSchemas.AdminGrant
  ) => void;
  readonly grantText: (grant: AdminSchemas.AdminGrant) => string;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const listId = useId();
  if (rows.length === 0) return <Text>{t('admin.admins.none')}</Text>;
  const next =
    nextCursor === null
      ? null
      : `/admins?${new URLSearchParams({
          ...(view.selected.id === view.realm.id
            ? {}
            : { realm: view.selected.id }),
          cursor: nextCursor,
        }).toString()}`;
  return (
    <section aria-labelledby={listId} className="flex flex-col gap-3">
      <Heading level={2} id={listId}>
        {t('admin.admins.list')}
      </Heading>
      <ul className="flex flex-col gap-3">
        {rows.map((row) => {
          const headingId = `${listId}-${row.id}`;
          return (
            <li key={row.id}>
              <Card className="flex flex-col gap-3 p-4" data-admin={row.id}>
                <Heading
                  level={3}
                  id={headingId}
                  className="font-mono text-base break-all"
                >
                  {row.id === view.subject
                    ? `${row.id} ${t('admin.admins.you')}`
                    : row.id}
                </Heading>
                <KeyValueList
                  aria-labelledby={headingId}
                  items={[
                    {
                      key: 'kind',
                      label: t('admin.admins.kind'),
                      value:
                        row.kind === 'service_account'
                          ? t('admin.admins.kind.service-account')
                          : t('admin.admins.kind.person'),
                    },
                    {
                      key: 'credentials',
                      label: t('admin.admins.credentials'),
                      value: t('admin.admins.credentials.count', {
                        count: row.credentials.length,
                      }),
                    },
                    {
                      key: 'approves',
                      label: t('admin.admins.approves'),
                      value: (
                        <span
                          data-approves={
                            row.approvesFrom === null
                              ? 'never'
                              : row.approvesNow
                                ? 'now'
                                : 'later'
                          }
                        >
                          {row.approvesFrom === null
                            ? t('admin.admins.approves.never')
                            : row.approvesNow
                              ? t('admin.admins.approves.now')
                              : t('admin.admins.approves.from', {
                                  time: time(row.approvesFrom),
                                })}
                        </span>
                      ),
                    },
                    ...(row.enabled
                      ? []
                      : [
                          {
                            key: 'state',
                            label: t('admin.admins.state'),
                            value: t('admin.admins.disabled'),
                          },
                        ]),
                  ]}
                />
                <div className="flex flex-col gap-2">
                  <Text className="font-semibold">
                    {t('admin.admins.roles')}
                  </Text>
                  <ul className="flex flex-col gap-2">
                    {row.grants.map((grant) => (
                      <li
                        key={grant.id}
                        className="flex flex-wrap items-center gap-x-3 gap-y-1"
                      >
                        <Text as="span">{grantText(grant)}</Text>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={busy}
                          aria-label={t('admin.admins.remove.label', {
                            grant: grantText(grant),
                            accountId: row.id,
                          })}
                          onClick={() => onRemove(row, grant)}
                        >
                          {t('admin.admins.remove.open')}
                        </Button>
                      </li>
                    ))}
                  </ul>
                </div>
                <div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={busy}
                    aria-label={t('admin.admins.grant.label', {
                      accountId: row.id,
                    })}
                    onClick={() => onGrant(row)}
                  >
                    {t('admin.admins.grant.open')}
                  </Button>
                </div>
              </Card>
            </li>
          );
        })}
      </ul>
      {next === null ? null : (
        <a href={next} className="text-primary underline underline-offset-4">
          {t('admin.administration.next-page')}
        </a>
      )}
    </section>
  );
}
