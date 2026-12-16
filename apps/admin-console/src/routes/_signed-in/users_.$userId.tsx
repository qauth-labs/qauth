import type { AdminSchemas } from '@qauth-labs/admin';
import { Alert, Button, Heading, Input, KeyValueList, Label, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useCallback, useId, useState } from 'react';

import {
  ChangeOutcome,
  ChangeReview,
  describedChange,
  type DescribedField,
  ListFailureNotice,
  type ProposedChange,
  type RefusedResult,
  ScreenHeading,
  useUtcTime,
} from '../../components/administration';
import { ConsoleShell, headTranslator, pageTitle } from '../../components/console-shell';
import {
  accountLabel,
  useInvitationText,
  useMethodName,
  userPath,
  usersHref,
} from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import { loadUser, type UsersDone, type UserView } from '../../server/users';
import { useConsoleView } from '../_signed-in';

const user = createServerOnlyFn(loadUser);

/** The longest name the admin API takes, in characters. */
const MAX_NAME_LENGTH = 255;

/**
 * An account's page, `/users/<id>` (#681, ADR-020 §3): what the account
 * holds (its sign-in methods without a secret, its set-up link without the
 * link, its recovery codes, its attributes) and its three changes, each
 * through its diff:
 *
 * - the profile form, the fixed profile fields (first and last name) until
 *   the realm's profile schema says what an admin edits (#697): a write;
 * - the enabled switch: disabling is a write, which ends the account's
 *   sessions at once; enabling is a security operation, with a fresh passkey
 *   and an approval, through the step-up;
 * - delete, behind a typed confirmation, then its diff and the step-up: a
 *   security operation, immediate.
 *
 * An edit, a disable and an enable name the account's version as the page
 * read it (`If-Match`), so a change made since is refused, never overwritten.
 * Once a change ran, the page loads again (`?done=`), so it shows the account
 * as the admin API now holds it, with its new version.
 */
export const Route = createFileRoute('/_signed-in/users_/$userId')({
  loader: ({ params }) => user(params.userId),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return { meta: [{ title: pageTitle(translator, translator.t('admin.users.account.title')) }] };
  },
  component: UserPage,
});

function UserPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="users">
      <div className="flex flex-col gap-6">
        <p>
          <Link href={usersHref(view, '/users')}>{t('admin.users.back')}</Link>
        </p>
        {data.kind === 'shown' ? (
          <UserScreen data={data} view={view} />
        ) : data.kind === 'not-found' ? (
          <section aria-labelledby="user-heading" className="flex flex-col gap-3">
            <ScreenHeading
              id="user-heading"
              heading={t('admin.users.not-found.heading')}
              body={t('admin.users.not-found.body', { realm: view.selected.name })}
            />
          </section>
        ) : (
          <section aria-labelledby="user-heading" className="flex flex-col gap-3">
            <Heading level={1} id="user-heading">
              {t('admin.users.account.title')}
            </Heading>
            <ListFailureNotice failure={data} refused={t('admin.users.refused')} />
          </section>
        )}
      </div>
    </ConsoleShell>
  );
}

type ShownUser = Extract<UserView, { readonly kind: 'shown' }>;

/** A change the page reviews: its heading, the change, and what the page says once it ran. */
interface Review {
  readonly heading: string;
  readonly change: ProposedChange;
  readonly done: UsersDone;
}

function UserScreen({ data, view }: { readonly data: ShownUser; readonly view: ConsoleView }) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const { user: account, etag } = data;
  const label = accountLabel(account);
  const [review, setReview] = useState<Review | null>(null);
  const [confirming, setConfirming] = useState(false);
  // The admin API refused a change for naming an old version (412): the account changed since
  // this page read it, so no change made here can run until the page reads it again.
  const [moved, setMoved] = useState(false);
  const realmId = data.realm.id;
  const path = { realmId, userId: account.id };
  // A service account's account is its service account's to change: no admin edits, switches or
  // deletes it here (the admin API refuses each).
  const editable = !account.serviceAccount;
  const versioned = etag !== null && !moved;

  const done = useCallback(() => {
    if (review === null) return;
    // The page loads again: the account as it now stands, its new version, and what was done.
    window.location.assign(
      review.done === 'deleted'
        ? usersHref(view, '/users', { done: 'deleted' })
        : usersHref(view, userPath(account.id), { done: review.done })
    );
  }, [review, view, account.id]);

  const refused = useCallback((result: RefusedResult) => {
    if (result.status !== 412) return;
    setMoved(true);
    setReview(null);
  }, []);

  const reviewProfile = (firstName: string, lastName: string) => {
    const fields: DescribedField[] = [];
    const body: Record<string, string | null> = {};
    const next = {
      firstName: firstName === '' ? null : firstName,
      lastName: lastName === '' ? null : lastName,
    };
    if (next.firstName !== account.firstName) {
      body['firstName'] = next.firstName;
      fields.push({
        path: 'firstName',
        label: t('admin.users.field.first-name'),
        before: account.firstName,
        after: next.firstName,
        direction: 'neutral',
      });
    }
    if (next.lastName !== account.lastName) {
      body['lastName'] = next.lastName;
      fields.push({
        path: 'lastName',
        label: t('admin.users.field.last-name'),
        before: account.lastName,
        after: next.lastName,
        direction: 'neutral',
      });
    }
    setReview({
      heading: t('admin.users.profile.review'),
      done: 'updated',
      change: describedChange(
        'users.update',
        { path, headers: { 'if-match': etag ?? '' }, body },
        data.security,
        fields
      ),
    });
  };

  const reviewSwitch = () => {
    const operation = account.enabled ? 'users.disable' : 'users.enable';
    setReview({
      heading: account.enabled ? t('admin.users.disable.review') : t('admin.users.enable.review'),
      done: account.enabled ? 'disabled' : 'enabled',
      change: describedChange(
        operation,
        { path, headers: { 'if-match': etag ?? '' } },
        data.security,
        [
          {
            path: 'enabled',
            label: t('admin.users.switch'),
            before: account.enabled,
            after: !account.enabled,
            // Disabling takes away; enabling gives the account's credentials their power back.
            direction: account.enabled ? 'tightening' : 'loosening',
          },
        ]
      ),
    });
  };

  const reviewDelete = () => {
    setConfirming(false);
    setReview({
      heading: t('admin.users.delete.review'),
      done: 'deleted',
      change: describedChange(
        'users.delete',
        // The approval binds the account as it stood when it was filed, whatever If-Match names.
        { path, headers: { 'if-match': '*' } },
        data.security,
        [
          {
            path: 'account',
            label: t('admin.users.diff.account'),
            before: label,
            after: null,
            direction: 'tightening',
          },
        ]
      ),
    });
  };

  return (
    <section aria-labelledby="user-heading" className="flex flex-col gap-6">
      <ScreenHeading
        id="user-heading"
        heading={label}
        body={t('admin.users.account.body', {
          realm: data.realm.name,
          time: time(account.createdAt),
        })}
      />
      {data.done === null ? null : <DoneNotice done={data.done} />}
      {account.serviceAccount ? (
        <Alert variant="info">{t('admin.users.service-account.notice')}</Alert>
      ) : null}
      {moved ? (
        <Alert variant="warning">
          {t('admin.users.moved')}{' '}
          <a href={usersHref(view, userPath(account.id))}>{t('admin.users.moved-action')}</a>
        </Alert>
      ) : editable && !versioned ? (
        <Alert variant="warning">{t('admin.users.stale')}</Alert>
      ) : null}
      {review === null ? null : (
        <ChangeReview
          heading={review.heading}
          change={review.change}
          csrf={view.csrf}
          onCancel={() => setReview(null)}
          onDone={done}
          onRefused={refused}
        />
      )}
      <AccountDetails account={account} />
      <Credentials account={account} />
      <Attributes account={account} />
      {editable ? (
        <>
          <ProfileForm
            account={account}
            busy={review !== null || !versioned}
            onReview={reviewProfile}
          />
          <section aria-labelledby="user-access-heading" className="flex flex-col gap-3">
            <Heading level={2} id="user-access-heading">
              {t('admin.users.access.heading')}
            </Heading>
            <EnabledSwitch
              enabled={account.enabled}
              disabled={review !== null || !versioned}
              onChange={reviewSwitch}
            />
          </section>
          <section aria-labelledby="user-delete-heading" className="flex flex-col gap-3">
            <Heading level={2} id="user-delete-heading">
              {t('admin.users.delete.heading')}
            </Heading>
            <Text>{t('admin.users.delete.body')}</Text>
            <div>
              <Button
                type="button"
                variant="destructive"
                disabled={review !== null}
                onClick={() => setConfirming(true)}
              >
                {t('admin.users.delete.open')}
              </Button>
            </div>
          </section>
        </>
      ) : null}
      {confirming ? (
        <ConfirmDialog
          title={t('admin.users.delete.confirm-title', { person: label })}
          phrase={label}
          confirmLabel={t('admin.users.delete.confirm')}
          onConfirm={reviewDelete}
          onCancel={() => setConfirming(false)}
        >
          <p>{t('admin.users.delete.body')}</p>
        </ConfirmDialog>
      ) : null}
    </section>
  );
}

/** What the change before this page load did. Each key is written out, so the catalog check reads it. */
function DoneNotice({ done }: { readonly done: Exclude<UsersDone, 'deleted'> }) {
  const { t } = useTranslator();
  switch (done) {
    case 'updated':
      return <ChangeOutcome>{t('admin.users.done.updated')}</ChangeOutcome>;
    case 'disabled':
      return <ChangeOutcome>{t('admin.users.done.disabled')}</ChangeOutcome>;
    case 'enabled':
      return <ChangeOutcome>{t('admin.users.done.enabled')}</ChangeOutcome>;
  }
}

/** The account's facts: its id, its state, when it was created and last signed in. */
function AccountDetails({ account }: { readonly account: AdminSchemas.AdminUserDetail }) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const invitationText = useInvitationText();
  const invitation = account.invitation;
  return (
    <section aria-labelledby="user-details-heading" className="flex flex-col gap-3">
      <Heading level={2} id="user-details-heading">
        {t('admin.users.details')}
      </Heading>
      <KeyValueList
        aria-labelledby="user-details-heading"
        items={[
          { key: 'id', label: t('admin.users.account-id'), value: account.id, mono: true },
          {
            key: 'state',
            label: t('admin.users.state'),
            value: (
              <span data-enabled={String(account.enabled)}>
                {account.enabled ? t('admin.users.enabled') : t('admin.users.disabled')}
              </span>
            ),
          },
          ...(account.serviceAccount
            ? [
                {
                  key: 'kind',
                  label: t('admin.users.kind'),
                  value: t('admin.users.service-account'),
                },
              ]
            : []),
          { key: 'created', label: t('admin.users.created'), value: time(account.createdAt) },
          {
            key: 'last-sign-in',
            label: t('admin.users.last-sign-in'),
            value:
              account.lastSignInAt === null ? t('admin.users.never') : time(account.lastSignInAt),
          },
          {
            key: 'verified',
            label: t('admin.users.operator-verified'),
            value:
              account.operatorVerifiedAt === null
                ? t('admin.users.no')
                : time(account.operatorVerifiedAt),
          },
          ...(invitation === null
            ? []
            : [
                {
                  key: 'invitation',
                  label: t('admin.users.invitation'),
                  value: invitationText(invitation),
                },
                {
                  key: 'invitation-address',
                  label: t('admin.users.invitation.address'),
                  value:
                    invitation.address ??
                    (invitation.delivery === 'copy'
                      ? t('admin.users.invitation.copied')
                      : t('admin.users.invitation.password-address')),
                },
              ]),
          ...(account.recoveryCodes === null
            ? []
            : [
                {
                  key: 'recovery-codes',
                  label: t('admin.users.recovery-codes'),
                  value: t('admin.users.recovery-codes.value', {
                    count: account.recoveryCodes.unused,
                    time: time(account.recoveryCodes.issuedAt),
                  }),
                },
              ]),
        ]}
      />
    </section>
  );
}

/** The account's sign-in methods: each one's type, its address where it has one, and its state. */
function Credentials({ account }: { readonly account: AdminSchemas.AdminUserDetail }) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const methodName = useMethodName();
  return (
    <section aria-labelledby="user-methods-heading" className="flex flex-col gap-3">
      <Heading level={2} id="user-methods-heading">
        {t('admin.users.methods')}
      </Heading>
      {account.credentials.length === 0 ? (
        <Text>{t('admin.users.methods.empty')}</Text>
      ) : (
        <ul className="flex flex-col gap-2">
          {account.credentials.map((credential) => (
            <li
              key={credential.id}
              className="flex flex-col gap-0.5"
              data-credential={credential.type}
            >
              <Text as="span" className="font-semibold">
                {methodName(credential.type)}
                {credential.identifier === null ? null : (
                  <span className="font-normal break-all"> · {credential.identifier}</span>
                )}
              </Text>
              <Text as="span" size="sm" tone="muted">
                {[
                  t('admin.users.method.added', { time: time(credential.createdAt) }),
                  ...(credential.primary ? [t('admin.users.method.primary')] : []),
                  ...(credential.disabled ? [t('admin.users.method.disabled')] : []),
                ].join(' · ')}
              </Text>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** The account's attributes, read-only: what wrote each, and whether it was verified. */
function Attributes({ account }: { readonly account: AdminSchemas.AdminUserDetail }) {
  const { t } = useTranslator();
  return (
    <section aria-labelledby="user-attributes-heading" className="flex flex-col gap-3">
      <Heading level={2} id="user-attributes-heading">
        {t('admin.users.attributes.heading')}
      </Heading>
      <Text>{t('admin.users.attributes.body')}</Text>
      {account.attributes.length === 0 ? (
        <Text>{t('admin.users.attributes.none')}</Text>
      ) : (
        <ul className="flex flex-col gap-2">
          {account.attributes.map((attribute) => (
            <li key={`${attribute.key}:${attribute.source}`} className="flex flex-col gap-0.5">
              <Text as="span">
                <code className="font-mono">{attribute.key}</code>{' '}
                <span className="break-all">{attribute.value}</span>
              </Text>
              <Text as="span" size="sm" tone="muted">
                {attribute.verified
                  ? t('admin.users.attribute.verified', { label: attribute.source })
                  : t('admin.users.attribute.source', { label: attribute.source })}
              </Text>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** The fixed profile fields, the first and last name: an empty field clears the name. */
function ProfileForm({
  account,
  busy,
  onReview,
}: {
  readonly account: AdminSchemas.AdminUserDetail;
  readonly busy: boolean;
  readonly onReview: (firstName: string, lastName: string) => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [firstName, setFirstName] = useState(account.firstName ?? '');
  const [lastName, setLastName] = useState(account.lastName ?? '');
  const changed =
    firstName.trim() !== (account.firstName ?? '') || lastName.trim() !== (account.lastName ?? '');
  return (
    <section aria-labelledby={`${id}-heading`} className="flex flex-col gap-4">
      <Heading level={2} id={`${id}-heading`}>
        {t('admin.users.profile.heading')}
      </Heading>
      <Text>{t('admin.users.profile.body')}</Text>
      <form
        className="flex flex-col gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          if (changed && !busy) onReview(firstName.trim(), lastName.trim());
        }}
      >
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={`${id}-first`}>{t('admin.users.field.first-name')}</Label>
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
        <div>
          <Button type="submit" disabled={busy || !changed}>
            {t('admin.administration.review')}
          </Button>
        </div>
      </form>
    </section>
  );
}

/**
 * The enabled switch: a native checkbox with the `switch` role, which shows
 * the account's state as the admin API holds it. Pressing it does not flip
 * it: it opens the review of the change, and the page shows the new state
 * once the change ran.
 */
function EnabledSwitch({
  enabled,
  disabled,
  onChange,
}: {
  readonly enabled: boolean;
  readonly disabled: boolean;
  readonly onChange: () => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  return (
    <div className="flex items-start gap-3">
      <input
        id={id}
        type="checkbox"
        role="switch"
        checked={enabled}
        aria-checked={enabled}
        disabled={disabled}
        onChange={onChange}
        aria-describedby={`${id}-help`}
        className="accent-primary mt-0.5 size-5 shrink-0"
      />
      <div className="flex min-w-0 flex-col gap-0.5">
        <label htmlFor={id} className="text-foreground text-sm font-medium">
          {t('admin.users.switch')}
        </label>
        <p id={`${id}-help`} className="text-muted-foreground text-sm">
          {enabled ? t('admin.users.switch.on') : t('admin.users.switch.off')}
        </p>
      </div>
    </div>
  );
}
