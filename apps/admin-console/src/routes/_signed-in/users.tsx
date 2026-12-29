import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Button,
  Card,
  Heading,
  Input,
  KeyValueList,
  Label,
  Link,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useCallback, useId, useState } from 'react';

import {
  ChangeOutcome,
  ChangeReview,
  describedChange,
  type DescribedField,
  type DoneResult,
  ListFailureNotice,
  type ProposedChange,
  ScreenHeading,
  useUtcTime,
} from '../../components/administration';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import {
  accountLabel,
  accountName,
  KNOWN_METHODS,
  useInvitationText,
  useMethodName,
  userPath,
  usersHref,
} from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import {
  loadUsers,
  type UserFilters,
  type UsersView,
} from '../../server/users';
import { useConsoleView } from '../_signed-in';

const users = createServerOnlyFn(loadUsers);

/** The longest name the admin API takes, in characters. */
const MAX_NAME_LENGTH = 255;

/** An address the invitation takes: one `@`, something on each side, no space. */
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+$/;

/**
 * The users page, `/users` (#681, ADR-020 §3): the accounts of the realm
 * the pages act on, newest first, a page at a time. A search box and the
 * filters (the switch, a sign-in method, a realm role, an attribute, and the
 * days an account was created and last signed in) are a `GET` form, so they
 * work without JavaScript and a filtered list has an address of its own. An
 * empty realm says what to do first. Invite creates an account with no
 * password, through its diff: the admin API mails one set-up link to the
 * contact address given, and to no other. Each account links to its page.
 */
export const Route = createFileRoute('/_signed-in/users')({
  loader: () => users(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.users.title')) },
      ],
    };
  },
  component: UsersPage,
});

function UsersPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="users">
      <section aria-labelledby="users-heading" className="flex flex-col gap-6">
        <ScreenHeading
          id="users-heading"
          heading={t('admin.users.heading')}
          body={t('admin.users.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <UsersScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.users.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

type ShownUsers = Extract<UsersView, { readonly kind: 'shown' }>;

/** What the page is doing besides listing. */
type Editing =
  | { readonly kind: 'invite'; readonly invite: Invitation }
  | {
      readonly kind: 'review';
      readonly change: ProposedChange;
      readonly invite: Invitation;
    };

/** What the last change did, as the page says it. */
type Outcome =
  | {
      readonly kind: 'invited';
      readonly user: AdminSchemas.AdminUser;
      /** Where the set-up link was mailed; `null` when none was. */
      readonly address: string | null;
    }
  | { readonly kind: 'deleted' };

function UsersScreen({
  data,
  view,
}: {
  readonly data: ShownUsers;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const [rows, setRows] = useState<readonly AdminSchemas.AdminUser[]>(
    data.users
  );
  const [editing, setEditing] = useState<Editing | null>(null);
  const [outcome, setOutcome] = useState<Outcome | null>(
    data.done === 'deleted' ? { kind: 'deleted' } : null
  );

  const begin = (next: Editing | null) => {
    setOutcome(null);
    setEditing(next);
  };
  const done = useCallback(
    (result: DoneResult) => {
      if (editing?.kind !== 'review') return;
      const created = result.data as AdminSchemas.AdminUser;
      setRows((current) => [
        created,
        ...current.filter((row) => row.id !== created.id),
      ]);
      const address = editing.invite.email;
      setOutcome({
        kind: 'invited',
        user: created,
        address: address === '' ? null : address,
      });
      setEditing(null);
    },
    [editing]
  );

  const reviewInvite = (invite: Invitation) => {
    const body = {
      ...(invite.firstName === '' ? {} : { firstName: invite.firstName }),
      ...(invite.lastName === '' ? {} : { lastName: invite.lastName }),
      ...(invite.email === '' ? {} : { email: invite.email }),
    };
    const fields: DescribedField[] = [
      {
        path: 'account',
        label: t('admin.users.diff.account'),
        before: null,
        after: t('admin.users.new-account'),
        direction: 'loosening',
      },
      ...(invite.firstName === ''
        ? []
        : [
            {
              path: 'firstName',
              label: t('admin.users.field.first-name'),
              before: null,
              after: invite.firstName,
              direction: 'neutral' as const,
            },
          ]),
      ...(invite.lastName === ''
        ? []
        : [
            {
              path: 'lastName',
              label: t('admin.users.field.last-name'),
              before: null,
              after: invite.lastName,
              direction: 'neutral' as const,
            },
          ]),
      {
        path: 'email',
        label: t('admin.users.diff.address'),
        before: null,
        after: invite.email === '' ? null : invite.email,
        direction: 'neutral',
      },
      {
        path: 'setup',
        label: t('admin.users.diff.setup'),
        before: null,
        after:
          invite.email === ''
            ? t('admin.users.setup.none')
            : t('admin.users.setup.mailed', { address: invite.email }),
        direction: 'neutral',
      },
    ];
    begin({
      kind: 'review',
      invite,
      change: describedChange(
        'users.create',
        { path: { realmId: data.realm.id }, body },
        data.security,
        fields
      ),
    });
  };

  const filtered = Object.keys(data.filters).length > 0;
  return (
    <>
      {outcome === null ? null : <UsersOutcome outcome={outcome} view={view} />}
      {editing?.kind === 'review' ? (
        <ChangeReview
          heading={t('admin.users.invite.review')}
          change={editing.change}
          csrf={view.csrf}
          onCancel={() =>
            setEditing({ kind: 'invite', invite: editing.invite })
          }
          onDone={done}
        />
      ) : null}
      {editing?.kind === 'invite' ? (
        <InviteForm
          initial={editing.invite}
          onReview={reviewInvite}
          onCancel={() => setEditing(null)}
        />
      ) : null}
      {editing === null ? (
        <div>
          <Button
            type="button"
            onClick={() => begin({ kind: 'invite', invite: NO_INVITATION })}
          >
            {t('admin.users.invite.open')}
          </Button>
        </div>
      ) : null}
      {rows.length === 0 &&
      !filtered &&
      data.firstPage &&
      data.nextCursor === null ? (
        <section
          aria-labelledby="users-empty-heading"
          className="flex flex-col gap-2"
        >
          <Heading level={2} id="users-empty-heading">
            {t('admin.users.empty.heading')}
          </Heading>
          <Text>{t('admin.users.empty.body', { realm: data.realm.name })}</Text>
        </section>
      ) : (
        <>
          <UserSearch data={data} view={view} />
          <UserList rows={rows} data={data} view={view} filtered={filtered} />
        </>
      )}
    </>
  );
}

/** The invitation the form holds. */
interface Invitation {
  readonly firstName: string;
  readonly lastName: string;
  readonly email: string;
}

/** A form with nothing typed yet. */
const NO_INVITATION: Invitation = { firstName: '', lastName: '', email: '' };

/** The invitation form: the names and the contact address, each optional. */
function InviteForm({
  initial,
  onReview,
  onCancel,
}: {
  /** What the form holds when it opens: what the admin typed before the review, if they went back. */
  readonly initial: Invitation;
  readonly onReview: (invite: Invitation) => void;
  readonly onCancel: () => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [firstName, setFirstName] = useState(initial.firstName);
  const [lastName, setLastName] = useState(initial.lastName);
  const [email, setEmail] = useState(initial.email);
  const [error, setError] = useState<string | undefined>();
  const review = () => {
    const address = email.trim();
    if (
      address !== '' &&
      (!EMAIL_PATTERN.test(address) || address.length > 254)
    ) {
      setError(t('admin.users.field.email-invalid'));
      return;
    }
    setError(undefined);
    onReview({
      firstName: firstName.trim(),
      lastName: lastName.trim(),
      email: address,
    });
  };
  return (
    <section
      aria-labelledby={`${id}-heading`}
      className="rounded-surface border-border flex flex-col gap-4 border p-4"
    >
      <Heading level={2} id={`${id}-heading`}>
        {t('admin.users.invite.heading')}
      </Heading>
      <Text>{t('admin.users.invite.body')}</Text>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor={`${id}-first`}>
          {t('admin.users.field.first-name')}
        </Label>
        <Input
          id={`${id}-first`}
          autoComplete="off"
          maxLength={MAX_NAME_LENGTH}
          value={firstName}
          onChange={(event) => setFirstName(event.target.value)}
          className="sm:max-w-96"
        />
      </div>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor={`${id}-last`}>{t('admin.users.field.last-name')}</Label>
        <Input
          id={`${id}-last`}
          autoComplete="off"
          maxLength={MAX_NAME_LENGTH}
          value={lastName}
          onChange={(event) => setLastName(event.target.value)}
          className="sm:max-w-96"
        />
      </div>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor={`${id}-email`}>{t('admin.users.field.email')}</Label>
        <Input
          id={`${id}-email`}
          type="email"
          autoComplete="off"
          spellCheck={false}
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          aria-describedby={`${id}-email-help`}
          aria-invalid={error === undefined ? undefined : true}
          className="sm:max-w-96"
        />
        <p
          id={`${id}-email-help`}
          className={
            error === undefined
              ? 'text-muted-foreground text-sm'
              : 'text-destructive text-sm'
          }
        >
          {error ?? t('admin.users.field.email-help')}
        </p>
      </div>
      <div className="flex flex-wrap gap-2">
        <Button type="button" onClick={review}>
          {t('admin.administration.review')}
        </Button>
        <Button type="button" variant="outline" onClick={onCancel}>
          {t('admin.administration.cancel')}
        </Button>
      </div>
    </section>
  );
}

function UsersOutcome({
  outcome,
  view,
}: {
  readonly outcome: Outcome;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  if (outcome.kind === 'deleted') {
    return <ChangeOutcome>{t('admin.users.done.deleted')}</ChangeOutcome>;
  }
  return (
    <ChangeOutcome>
      <div className="flex flex-col gap-3">
        <p>
          {t('admin.users.invited', { person: accountLabel(outcome.user) })}
        </p>
        <p>
          {outcome.address === null
            ? t('admin.users.invited.no-mail')
            : t('admin.users.invited.mailed', { address: outcome.address })}
        </p>
        <p>
          <Link href={usersHref(view, userPath(outcome.user.id))}>
            {t('admin.users.open-account')}
          </Link>
        </p>
      </div>
    </ChangeOutcome>
  );
}

/** A native `<select>` of the search form, with its label: it is sent as the form's field `name`. */
function FilterSelect({
  name,
  label,
  value,
  options,
}: {
  readonly name: string;
  readonly label: string;
  readonly value: string | undefined;
  readonly options: readonly {
    readonly value: string;
    readonly label: string;
  }[];
}) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <select
        id={id}
        name={name}
        defaultValue={value ?? ''}
        className="rounded-control border-input bg-background text-foreground min-h-10 max-w-full border px-2 text-sm sm:max-w-96"
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </div>
  );
}

/** The days the day filters take, as the console reads them: `YYYY-MM-DD`. */
const DAY_PATTERN = '[0-9]{4}-[0-9]{2}-[0-9]{2}';

/**
 * A field of the search form, sent as `name`: text, the search, or a day typed as
 * `YYYY-MM-DD`. A day is a text field, not the browser's date picker: its
 * parts each hold Tab, so the keyboard check finds focus kept there.
 */
function FilterField({
  name,
  label,
  value,
  kind = 'text',
  description,
  describedBy,
}: {
  readonly name: keyof UserFilters;
  readonly label: string;
  readonly value: string | undefined;
  readonly kind?: 'text' | 'search' | 'day';
  readonly description?: string;
  /** The id of help the field shares with others, such as the days' format. */
  readonly describedBy?: string;
}) {
  const id = useId();
  const help = description === undefined ? describedBy : `${id}-help`;
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        name={name}
        type={kind === 'search' ? 'search' : 'text'}
        defaultValue={value ?? ''}
        autoComplete="off"
        spellCheck={false}
        inputMode={kind === 'day' ? 'numeric' : undefined}
        pattern={kind === 'day' ? DAY_PATTERN : undefined}
        maxLength={kind === 'day' ? 10 : undefined}
        aria-describedby={help}
        className="sm:max-w-96"
      />
      {description === undefined ? null : (
        <p id={`${id}-help`} className="text-muted-foreground text-sm">
          {description}
        </p>
      )}
    </div>
  );
}

/**
 * The search box and the filters: a `GET` form to this page, so it works
 * without JavaScript and the list it shows has an address. The filters other
 * than the search are in a disclosure, open while any is set.
 */
function UserSearch({
  data,
  view,
}: {
  readonly data: ShownUsers;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const methodName = useMethodName();
  const { filters } = data;
  const filtered = Object.keys(filters).some((name) => name !== 'q');
  const daysHelp = useId();
  const methods = [
    ...KNOWN_METHODS,
    ...(filters.credentialType !== undefined &&
    !(KNOWN_METHODS as readonly string[]).includes(filters.credentialType)
      ? [filters.credentialType]
      : []),
  ];
  return (
    <form
      method="get"
      action="/users"
      role="search"
      aria-label={t('admin.users.search.label')}
      className="flex flex-col gap-4"
    >
      {view.selected.id === view.realm.id ? null : (
        <input type="hidden" name="realm" value={view.selected.id} />
      )}
      <div className="flex flex-wrap items-end gap-2">
        <div className="min-w-0 grow sm:grow-0">
          <FilterField
            name="q"
            kind="search"
            label={t('admin.users.search')}
            value={filters.q}
            description={t('admin.users.search-help')}
          />
        </div>
      </div>
      <details
        open={filtered}
        className="rounded-surface border-border border p-4"
      >
        <summary className="text-foreground cursor-pointer font-medium">
          {t('admin.users.filters')}
        </summary>
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <FilterSelect
            name="enabled"
            label={t('admin.users.filter.enabled')}
            value={filters.enabled}
            options={[
              { value: '', label: t('admin.users.filter.any') },
              { value: 'true', label: t('admin.users.enabled') },
              { value: 'false', label: t('admin.users.disabled') },
            ]}
          />
          <FilterSelect
            name="credentialType"
            label={t('admin.users.filter.method')}
            value={filters.credentialType}
            options={[
              { value: '', label: t('admin.users.filter.any') },
              ...methods.map((type) => ({
                value: type,
                label: methodName(type),
              })),
            ]}
          />
          {data.roles === null && filters.role === undefined ? null : (
            <FilterSelect
              name="role"
              label={t('admin.users.filter.role')}
              value={filters.role}
              options={[
                { value: '', label: t('admin.users.filter.any') },
                ...(data.roles ?? []).map((role) => ({
                  value: role.id,
                  label: role.name,
                })),
                // A role the page could not name (past the roles it read, or none read) stays
                // chosen by its id, so searching again keeps the filter the list shows.
                ...(filters.role !== undefined &&
                !(data.roles ?? []).some((role) => role.id === filters.role)
                  ? [{ value: filters.role, label: filters.role }]
                  : []),
              ]}
            />
          )}
          <FilterField
            name="attribute"
            label={t('admin.users.filter.attribute')}
            value={filters.attribute}
          />
          <FilterField
            name="attributeValue"
            label={t('admin.users.filter.attribute-value')}
            value={filters.attributeValue}
            description={t('admin.users.filter.attribute-help')}
          />
          <FilterField
            name="createdFrom"
            kind="day"
            label={t('admin.users.filter.created-from')}
            value={filters.createdFrom}
            describedBy={daysHelp}
          />
          <FilterField
            name="createdTo"
            kind="day"
            label={t('admin.users.filter.created-to')}
            value={filters.createdTo}
            describedBy={daysHelp}
          />
          <FilterField
            name="signedInFrom"
            kind="day"
            label={t('admin.users.filter.signed-in-from')}
            value={filters.signedInFrom}
            describedBy={daysHelp}
          />
          <FilterField
            name="signedInTo"
            kind="day"
            label={t('admin.users.filter.signed-in-to')}
            value={filters.signedInTo}
            describedBy={daysHelp}
          />
          <p id={daysHelp} className="text-muted-foreground text-sm">
            {t('admin.users.filter.days-help')}
          </p>
        </div>
      </details>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <Button type="submit">{t('admin.users.search.submit')}</Button>
        {Object.keys(filters).length === 0 ? null : (
          <Link href={usersHref(view, '/users')}>
            {t('admin.users.filter.clear')}
          </Link>
        )}
      </div>
    </form>
  );
}

/** The accounts of the page, each a card that links to the account's page. */
function UserList({
  rows,
  data,
  view,
  filtered,
}: {
  readonly rows: readonly AdminSchemas.AdminUser[];
  readonly data: ShownUsers;
  readonly view: ConsoleView;
  readonly filtered: boolean;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const methodName = useMethodName();
  const invitationText = useInvitationText();
  const listId = useId();
  const next =
    data.nextCursor === null
      ? null
      : usersHref(view, '/users', {
          ...Object.fromEntries(
            Object.entries(data.filters).filter(
              (entry): entry is [string, string] => typeof entry[1] === 'string'
            )
          ),
          cursor: data.nextCursor,
        });
  return (
    <section aria-labelledby={listId} className="flex flex-col gap-3">
      <Heading level={2} id={listId}>
        {t('admin.users.list')}
      </Heading>
      {rows.length === 0 ? (
        <Text data-empty>
          {filtered
            ? t('admin.users.empty.filtered')
            : t('admin.users.empty.page')}
        </Text>
      ) : (
        <ul className="flex flex-col gap-3">
          {rows.map((row) => {
            const headingId = `${listId}-${row.id}`;
            const name = accountName(row);
            const invitation = invitationText(row.invitation);
            const methods = [
              ...new Set(row.credentials.map((credential) => credential.type)),
            ];
            return (
              <li key={row.id}>
                <Card className="flex flex-col gap-3 p-4" data-user={row.id}>
                  <Heading
                    level={3}
                    id={headingId}
                    className="text-base break-all"
                  >
                    <a
                      href={usersHref(view, userPath(row.id))}
                      className="text-primary-text underline underline-offset-4"
                    >
                      {name ?? accountLabel(row)}
                    </a>
                  </Heading>
                  <KeyValueList
                    aria-labelledby={headingId}
                    items={[
                      {
                        key: 'id',
                        label: t('admin.users.account-id'),
                        value: row.id,
                        mono: true,
                      },
                      {
                        key: 'state',
                        label: t('admin.users.state'),
                        value: (
                          <span data-enabled={String(row.enabled)}>
                            {row.serviceAccount
                              ? t('admin.users.service-account')
                              : row.enabled
                                ? t('admin.users.enabled')
                                : t('admin.users.disabled')}
                          </span>
                        ),
                      },
                      {
                        key: 'methods',
                        label: t('admin.users.methods'),
                        value:
                          methods.length === 0
                            ? t('admin.users.methods.none')
                            : methods.map(methodName).join(', '),
                      },
                      ...(invitation === null
                        ? []
                        : [
                            {
                              key: 'invitation',
                              label: t('admin.users.invitation'),
                              value: invitation,
                            },
                          ]),
                      {
                        key: 'created',
                        label: t('admin.users.created'),
                        value: time(row.createdAt),
                      },
                      {
                        key: 'last-sign-in',
                        label: t('admin.users.last-sign-in'),
                        value:
                          row.lastSignInAt === null
                            ? t('admin.users.never')
                            : time(row.lastSignInAt),
                      },
                    ]}
                  />
                </Card>
              </li>
            );
          })}
        </ul>
      )}
      {next === null ? null : (
        <a
          href={next}
          className="text-primary-text underline underline-offset-4"
        >
          {t('admin.administration.next-page')}
        </a>
      )}
    </section>
  );
}
