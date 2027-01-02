import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Alert,
  Button,
  Heading,
  Input,
  KeyValueList,
  Label,
  Link,
  Text,
} from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useCallback, useEffect, useId, useState } from 'react';
import { flushSync } from 'react-dom';

import {
  ChangeOutcome,
  ChangeReview,
  describedChange,
  type DescribedField,
  type DoneResult,
  ListFailureNotice,
  OutOfDateNotice,
  type RefusedResult,
  ScreenHeading,
  useUtcTime,
} from '../../components/administration';
import { AgentsTab } from '../../components/agents';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { RequiredActionsTab } from '../../components/required-actions';
import { GroupsTab, RolesTab } from '../../components/user-access';
import {
  CopiedLink,
  CredentialsTab,
  type UserReview,
} from '../../components/user-credentials';
import {
  ConsentsTab,
  ExportSection,
  LinkedAccountsTab,
  SessionsTab,
} from '../../components/user-data';
import {
  profileChangeOf,
  profileChangeProblems,
  profileDraftsOf,
  ProfileValueField,
} from '../../components/user-profile-values';
import { accountLabel, userPath, usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import { userExportPath } from '../../server/user-export-path';
import {
  loadUser,
  USER_TABS,
  type UsersDone,
  type UserTab,
  type UserView,
} from '../../server/users';
import { useConsoleView } from '../_signed-in';

const user = createServerOnlyFn(loadUser);

/** The longest name the admin API takes, in characters. */
const MAX_NAME_LENGTH = 255;

/**
 * An account's page, `/users/<id>` (#681, ADR-020 §3), in nine tabs: the
 * overview; the credentials tab (`?tab=credentials`, #682), which shows
 * how the account signs in and recovers (its sign-in methods without a
 * secret, its recovery codes, its set-up or reset link without the link, its
 * address and its enterprise subjects) and runs the changes of each
 * (`components/user-credentials.tsx`); the Required actions tab
 * (`?tab=required-actions`, #700), which lists what the account's next
 * sign-in asks of the person, requires another and clears one an admin asked
 * for (`components/required-actions.tsx`); the Sessions, Consents and Linked
 * accounts tabs (`?tab=sessions`, `?tab=consents`, `?tab=linked-accounts`,
 * #699), which list the account's live sessions and end one or all, list the
 * clients it consented to and revoke one, and list its upstream and wallet
 * accounts (`components/user-data.tsx`); the Agents tab (`?tab=agents`, #1730),
 * which lists the agents the account owns, each linked to its page
 * (`components/agents.tsx`), and is there only while the server's Authority
 * Tree is on; and the Roles and Groups tabs
 * (`?tab=roles`, `?tab=groups`, #683), which show the roles it holds, directly
 * or through a group, and the groups it belongs to, and assign or remove one
 * (`components/user-access.tsx`). The overview shows the account's facts
 * and attributes, a link that downloads its data as JSON (#699), and its
 * three changes, each through its diff:
 *
 * - the profile form, the fixed profile fields (first and last name) until
 *   the realm's profile schema says what an admin edits (#697): a write;
 * - the enabled switch: disabling is a write, which ends the account's
 *   sessions at once; enabling is a security operation, with a fresh passkey
 *   and an approval, through the step-up;
 * - delete, behind a typed confirmation, then its diff and the step-up: a
 *   security operation, immediate.
 *
 * An edit, a disable, an enable and every change of the credentials tab but
 * the mailed link name the account's version as the page read it
 * (`If-Match`), so a change made since is refused, never overwritten. Once a
 * change ran, the page loads again on its tab (`?done=`), so it shows the
 * account as the admin API now holds it, with its new version; a copied link
 * is shown once first, and Done loads the page again.
 */
export const Route = createFileRoute('/_signed-in/users_/$userId')({
  loader: ({ params }) => user(params.userId),
  shouldReload: false,
  head: ({ matches, loaderData }) => {
    const translator = headTranslator(matches);
    const tab =
      loaderData?.kind === 'shown'
        ? tabName(translator.t, loaderData.tab)
        : undefined;
    const title = pageTitle(
      translator,
      translator.t('admin.users.account.title'),
      tab
    );
    return { meta: [{ title }] };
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
          <section
            aria-labelledby="user-heading"
            className="flex flex-col gap-3"
          >
            <ScreenHeading
              id="user-heading"
              heading={t('admin.users.not-found.heading')}
              body={t('admin.users.not-found.body', {
                realm: view.selected.name,
              })}
            />
          </section>
        ) : (
          <section
            aria-labelledby="user-heading"
            className="flex flex-col gap-3"
          >
            <Heading level={1} id="user-heading">
              {t('admin.users.account.title')}
            </Heading>
            <ListFailureNotice
              failure={data}
              refused={t('admin.users.refused')}
            />
          </section>
        )}
      </div>
    </ConsoleShell>
  );
}

type ShownUser = Extract<UserView, { readonly kind: 'shown' }>;

/** The address of an account's page on `tab`, with `query`. */
function userHref(
  view: ConsoleView,
  userId: string,
  tab: UserTab,
  query: Readonly<Record<string, string>> = {}
): string {
  return usersHref(view, userPath(userId), {
    ...(tab === 'overview' ? {} : { tab }),
    ...query,
  });
}

/** The link a copied link's answer holds, or `null` when the answer is not one. */
function copiedLinkOf(
  result: DoneResult
): AdminSchemas.AdminUserCopiedLink | null {
  const link = (result.data as { link?: unknown } | null | undefined)?.link;
  if (typeof link !== 'object' || link === null) return null;
  const { url, expiresAt } = link as Record<string, unknown>;
  return typeof url === 'string' && typeof expiresAt === 'string'
    ? { url, expiresAt }
    : null;
}

function UserScreen({
  data,
  view,
}: {
  readonly data: ShownUser;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const { user: account, etag } = data;
  const label = accountLabel(account);
  const [review, setReview] = useState<UserReview | null>(null);
  const [confirming, setConfirming] = useState(false);
  // A link the admin copied (#682): shown once, in this page's memory alone.
  const [copied, setCopied] = useState<AdminSchemas.AdminUserCopiedLink | null>(
    null
  );
  // A copied link leaves the page with it: a page kept for Back (bfcache) holds no link.
  useEffect(() => {
    if (copied === null) return;
    const forget = () => flushSync(() => setCopied(null));
    window.addEventListener('pagehide', forget);
    return () => window.removeEventListener('pagehide', forget);
  }, [copied]);
  const tab = data.tab;
  // The admin API refused a change for naming an old version (412): the account changed since
  // this page read it, so no change made here can run until the page reads it again.
  const [moved, setMoved] = useState(false);
  const realmId = data.realm.id;
  const path = { realmId, userId: account.id };
  // A service account's account is its service account's to change: no admin edits, switches or
  // deletes it here (the admin API refuses each).
  const editable = !account.serviceAccount;
  const versioned = etag !== null && !moved;

  const done = useCallback(
    (result: DoneResult) => {
      if (review === null) return;
      // A copied link is shown once before the page loads again, which forgets it.
      const link = review.done === 'link-copied' ? copiedLinkOf(result) : null;
      if (link !== null) {
        setReview(null);
        setCopied(link);
        return;
      }
      // An action the account owed already is no new request: its first one stands (#700).
      const outcome =
        review.done === 'required-action-added' &&
        (result.data as { changed?: unknown } | null | undefined)?.changed ===
          false
          ? 'required-action-owed'
          : review.done;
      // The page loads again: the account as it now stands, its new version, and what was done.
      window.location.assign(
        outcome === 'deleted'
          ? usersHref(view, '/users', { done: 'deleted' })
          : userHref(view, account.id, tab, { done: outcome })
      );
    },
    [review, view, account.id, tab]
  );

  const refused = useCallback((result: RefusedResult) => {
    if (result.status !== 412) return;
    setMoved(true);
    setReview(null);
  }, []);

  const reviewProfile = (
    firstName: string,
    lastName: string,
    profile: Readonly<Record<string, string | null>>
  ) => {
    const fields: DescribedField[] = [];
    const body: Record<string, unknown> = {};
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
    // The profile values an admin edits (#697), each named by its field's label.
    if (Object.keys(profile).length > 0) {
      body['profile'] = profile;
      for (const field of account.profile) {
        if (!Object.hasOwn(profile, field.name)) continue;
        fields.push({
          path: `profile.${field.name}`,
          label: field.label,
          before: field.value,
          after: profile[field.name] ?? null,
          direction: 'neutral',
        });
      }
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
      heading: account.enabled
        ? t('admin.users.disable.review')
        : t('admin.users.enable.review'),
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
      <nav aria-label={t('admin.users.tabs')}>
        <ul className="border-border flex flex-wrap gap-x-6 gap-y-2 border-b">
          {USER_TABS.filter(
            (entry) => entry !== 'agents' || data.hasAgents
          ).map((entry) => (
            <li key={entry}>
              <a
                href={userHref(view, account.id, entry)}
                aria-current={tab === entry ? 'page' : undefined}
                className={
                  tab === entry
                    ? 'border-primary text-foreground -mb-px inline-block border-b-2 pb-2 font-semibold'
                    : 'text-primary-text inline-block pb-2 underline underline-offset-4'
                }
              >
                {tabName(t, entry)}
              </a>
            </li>
          ))}
        </ul>
      </nav>
      {data.done === null ? null : <DoneNotice done={data.done} />}
      {account.serviceAccount ? (
        <Alert variant="info">{t('admin.users.service-account.notice')}</Alert>
      ) : null}
      {moved ? (
        <OutOfDateNotice>
          {tab === 'roles' || tab === 'groups'
            ? t('admin.users.access-moved')
            : t('admin.users.moved')}{' '}
          <a href={userHref(view, account.id, tab)}>
            {t('admin.users.moved-action')}
          </a>
        </OutOfDateNotice>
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
        >
          {review.note === undefined ? null : <Text>{review.note}</Text>}
        </ChangeReview>
      )}
      {copied === null ? null : (
        <CopiedLink
          link={copied}
          onDone={() =>
            // Replaced, not pushed: Back does not lead to the page that showed the link.
            window.location.replace(
              userHref(view, account.id, tab, { done: 'link-copied' })
            )
          }
        />
      )}
      {tab === 'roles' && data.access !== null ? (
        <RolesTab
          access={data.access}
          security={data.security}
          realmId={realmId}
          userId={account.id}
          href={(target) => usersHref(view, target)}
          busy={review !== null}
          onReview={setReview}
        />
      ) : tab === 'groups' && data.access !== null ? (
        <GroupsTab
          access={data.access}
          security={data.security}
          realmId={realmId}
          userId={account.id}
          href={(target) => usersHref(view, target)}
          busy={review !== null}
          onReview={setReview}
        />
      ) : tab === 'required-actions' && data.requiredActions !== null ? (
        <RequiredActionsTab
          list={data.requiredActions}
          security={data.security}
          realmId={realmId}
          userId={account.id}
          subject={view.subject}
          changeable={editable}
          nextHref={(cursor) =>
            userHref(view, account.id, 'required-actions', { cursor })
          }
          busy={review !== null}
          onReview={setReview}
        />
      ) : tab === 'sessions' && data.sessions !== null ? (
        <SessionsTab
          list={data.sessions}
          security={data.security}
          realmId={realmId}
          userId={account.id}
          label={label}
          etag={etag}
          versioned={versioned}
          nextHref={(cursor) =>
            userHref(view, account.id, 'sessions', { cursor })
          }
          busy={review !== null}
          onReview={setReview}
        />
      ) : tab === 'consents' && data.consents !== null ? (
        <ConsentsTab
          list={data.consents}
          security={data.security}
          realmId={realmId}
          userId={account.id}
          nextHref={(cursor) =>
            userHref(view, account.id, 'consents', { cursor })
          }
          busy={review !== null}
          onReview={setReview}
        />
      ) : tab === 'linked-accounts' && data.linkedAccounts !== null ? (
        <LinkedAccountsTab
          list={data.linkedAccounts}
          nextHref={(cursor) =>
            userHref(view, account.id, 'linked-accounts', { cursor })
          }
          credentialsHref={userHref(view, account.id, 'credentials')}
        />
      ) : tab === 'agents' && data.agents !== null ? (
        <AgentsTab
          list={data.agents}
          view={view}
          nextHref={(cursor) =>
            userHref(view, account.id, 'agents', { cursor })
          }
        />
      ) : tab === 'credentials' ? (
        <CredentialsTab
          account={account}
          security={data.security}
          realmId={realmId}
          etag={etag}
          versioned={versioned}
          busy={review !== null || copied !== null}
          onReview={setReview}
        />
      ) : (
        <>
          <AccountDetails account={account} />
          <Attributes account={account} />
          <ExportSection
            userId={account.id}
            href={usersHref(view, userExportPath(account.id))}
          />
        </>
      )}
      {tab === 'overview' && editable ? (
        <>
          <ProfileForm
            account={account}
            busy={review !== null || !versioned}
            onReview={reviewProfile}
          />
          <section
            aria-labelledby="user-access-heading"
            className="flex flex-col gap-3"
          >
            <Heading level={2} id="user-access-heading">
              {t('admin.users.access.heading')}
            </Heading>
            <EnabledSwitch
              enabled={account.enabled}
              disabled={review !== null || !versioned}
              onChange={reviewSwitch}
            />
          </section>
          <section
            aria-labelledby="user-delete-heading"
            className="flex flex-col gap-3"
          >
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

/** A tab's name. Each key is written out, so the catalog check reads it. */
function tabName(t: Translator['t'], tab: UserTab): string {
  switch (tab) {
    case 'overview':
      return t('admin.users.tab.overview');
    case 'credentials':
      return t('admin.users.tab.credentials');
    case 'required-actions':
      return t('admin.users.tab.required-actions');
    case 'sessions':
      return t('admin.users.tab.sessions');
    case 'consents':
      return t('admin.users.tab.consents');
    case 'linked-accounts':
      return t('admin.users.tab.linked-accounts');
    case 'agents':
      return t('admin.users.tab.agents');
    case 'roles':
      return t('admin.users.tab.roles');
    case 'groups':
      return t('admin.users.tab.groups');
  }
}

/** What the change before this page load did. Each key is written out, so the catalog check reads it. */
function DoneNotice({
  done,
}: {
  readonly done: Exclude<UsersDone, 'deleted'>;
}) {
  const { t } = useTranslator();
  switch (done) {
    case 'updated':
      return <ChangeOutcome>{t('admin.users.done.updated')}</ChangeOutcome>;
    case 'disabled':
      return <ChangeOutcome>{t('admin.users.done.disabled')}</ChangeOutcome>;
    case 'enabled':
      return <ChangeOutcome>{t('admin.users.done.enabled')}</ChangeOutcome>;
    case 'link-sent':
      return <ChangeOutcome>{t('admin.users.done.link-sent')}</ChangeOutcome>;
    case 'link-copied':
      return <ChangeOutcome>{t('admin.users.done.link-copied')}</ChangeOutcome>;
    case 'address-changed':
      return (
        <ChangeOutcome>{t('admin.users.done.address-changed')}</ChangeOutcome>
      );
    case 'passkey-removed':
      return (
        <ChangeOutcome>{t('admin.users.done.passkey-removed')}</ChangeOutcome>
      );
    case 'totp-removed':
      return (
        <ChangeOutcome>{t('admin.users.done.totp-removed')}</ChangeOutcome>
      );
    case 'recovery-codes-removed':
      return (
        <ChangeOutcome>
          {t('admin.users.done.recovery-codes-removed')}
        </ChangeOutcome>
      );
    case 'account-unlinked':
      return (
        <ChangeOutcome>{t('admin.users.done.account-unlinked')}</ChangeOutcome>
      );
    case 'subject-linked':
      return (
        <ChangeOutcome>{t('admin.users.done.subject-linked')}</ChangeOutcome>
      );
    case 'subject-unlinked':
      return (
        <ChangeOutcome>{t('admin.users.done.subject-unlinked')}</ChangeOutcome>
      );
    case 'session-ended':
      return (
        <ChangeOutcome>{t('admin.users.done.session-ended')}</ChangeOutcome>
      );
    case 'signed-out':
      return <ChangeOutcome>{t('admin.users.done.signed-out')}</ChangeOutcome>;
    case 'consent-revoked':
      return (
        <ChangeOutcome>{t('admin.users.done.consent-revoked')}</ChangeOutcome>
      );
    case 'required-action-added':
      return (
        <ChangeOutcome>
          {t('admin.users.done.required-action-added')}
        </ChangeOutcome>
      );
    case 'required-action-owed':
      return (
        <ChangeOutcome>
          {t('admin.users.done.required-action-owed')}
        </ChangeOutcome>
      );
    case 'required-action-cleared':
      return (
        <ChangeOutcome>
          {t('admin.users.done.required-action-cleared')}
        </ChangeOutcome>
      );
    case 'role-assigned':
      return (
        <ChangeOutcome>{t('admin.users.done.role-assigned')}</ChangeOutcome>
      );
    case 'role-removed':
      return (
        <ChangeOutcome>{t('admin.users.done.role-removed')}</ChangeOutcome>
      );
    case 'group-joined':
      return (
        <ChangeOutcome>{t('admin.users.done.group-joined')}</ChangeOutcome>
      );
    case 'group-left':
      return <ChangeOutcome>{t('admin.users.done.group-left')}</ChangeOutcome>;
  }
}

/**
 * The account's facts: its id, its state, when it was created and last signed in. How it signs in
 * and recovers is the credentials tab's.
 */
function AccountDetails({
  account,
}: {
  readonly account: AdminSchemas.AdminUserDetail;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  return (
    <section
      aria-labelledby="user-details-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="user-details-heading">
        {t('admin.users.details')}
      </Heading>
      <KeyValueList
        aria-labelledby="user-details-heading"
        items={[
          {
            key: 'id',
            label: t('admin.users.account-id'),
            value: account.id,
            mono: true,
          },
          {
            key: 'state',
            label: t('admin.users.state'),
            value: (
              <span data-enabled={String(account.enabled)}>
                {account.enabled
                  ? t('admin.users.enabled')
                  : t('admin.users.disabled')}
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
          {
            key: 'created',
            label: t('admin.users.created'),
            value: time(account.createdAt),
          },
          {
            key: 'last-sign-in',
            label: t('admin.users.last-sign-in'),
            value:
              account.lastSignInAt === null
                ? t('admin.users.never')
                : time(account.lastSignInAt),
          },
          {
            key: 'verified',
            label: t('admin.users.operator-verified'),
            value:
              account.operatorVerifiedAt === null
                ? t('admin.users.no')
                : time(account.operatorVerifiedAt),
          },
        ]}
      />
    </section>
  );
}

/** The account's attributes, read-only: what wrote each, and whether it was verified. */
function Attributes({
  account,
}: {
  readonly account: AdminSchemas.AdminUserDetail;
}) {
  const { t } = useTranslator();
  return (
    <section
      aria-labelledby="user-attributes-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="user-attributes-heading">
        {t('admin.users.attributes.heading')}
      </Heading>
      <Text>{t('admin.users.attributes.body')}</Text>
      {account.attributes.length === 0 ? (
        <Text>{t('admin.users.attributes.none')}</Text>
      ) : (
        <ul className="flex flex-col gap-2">
          {account.attributes.map((attribute) => (
            <li
              key={`${attribute.key}:${attribute.source}`}
              className="flex flex-col gap-0.5"
            >
              <Text as="span">
                <code className="font-mono">{attribute.key}</code>{' '}
                <span className="break-all">{attribute.value}</span>
              </Text>
              <Text as="span" size="sm" tone="muted">
                {attribute.verified
                  ? t('admin.users.attribute.verified', {
                      label: attribute.source,
                    })
                  : t('admin.users.attribute.source', {
                      label: attribute.source,
                    })}
              </Text>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/**
 * The account's profile: the fixed fields, the first and last name, where an empty field clears
 * the name; and the fields of the realm's profile schema (#697), each an admin edits with its
 * control, each the person edits shown with its value.
 */
function ProfileForm({
  account,
  busy,
  onReview,
}: {
  readonly account: AdminSchemas.AdminUserDetail;
  readonly busy: boolean;
  readonly onReview: (
    firstName: string,
    lastName: string,
    profile: Readonly<Record<string, string | null>>
  ) => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [firstName, setFirstName] = useState(account.firstName ?? '');
  const [lastName, setLastName] = useState(account.lastName ?? '');
  const [drafts, setDrafts] = useState(() => profileDraftsOf(account.profile));
  const profile = profileChangeOf(account.profile, drafts);
  const problems = profileChangeProblems(account.profile, profile);
  const changed =
    firstName.trim() !== (account.firstName ?? '') ||
    lastName.trim() !== (account.lastName ?? '') ||
    Object.keys(profile).length > 0;
  return (
    <section aria-labelledby={`${id}-heading`} className="flex flex-col gap-4">
      <Heading level={2} id={`${id}-heading`}>
        {t('admin.users.profile.heading')}
      </Heading>
      <Text>
        {account.profile.length === 0
          ? t('admin.users.profile.body')
          : t('admin.users.profile.body-schema')}
      </Text>
      <form
        className="flex flex-col gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          if (changed && problems.size === 0 && !busy) {
            onReview(firstName.trim(), lastName.trim(), profile);
          }
        }}
      >
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={`${id}-first`}>
            {t('admin.users.field.first-name')}
          </Label>
          <Input
            id={`${id}-first`}
            disabled={busy}
            autoComplete="off"
            maxLength={MAX_NAME_LENGTH}
            value={firstName}
            onChange={(event) => setFirstName(event.target.value)}
            className="sm:max-w-96"
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={`${id}-last`}>
            {t('admin.users.field.last-name')}
          </Label>
          <Input
            id={`${id}-last`}
            disabled={busy}
            autoComplete="off"
            maxLength={MAX_NAME_LENGTH}
            value={lastName}
            onChange={(event) => setLastName(event.target.value)}
            className="sm:max-w-96"
          />
        </div>
        {account.profile.map((field) => (
          <ProfileValueField
            key={field.name}
            id={`${id}-profile-${field.name}`}
            field={field}
            draft={drafts[field.name] ?? ''}
            problem={problems.get(field.name)}
            disabled={busy}
            onChange={(draft) => setDrafts({ ...drafts, [field.name]: draft })}
          />
        ))}
        <div>
          <Button
            type="submit"
            disabled={busy || !changed || problems.size > 0}
          >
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
