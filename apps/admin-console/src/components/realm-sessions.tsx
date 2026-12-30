import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Button,
  Heading,
  Input,
  KeyValueList,
  Label,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
import {
  type FormEvent,
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
} from 'react';

import type { ConsoleView } from '../server/console-data';
import type {
  RealmSessionsView,
  RealmSignOutView,
  SessionState,
} from '../server/realm-sessions';
import {
  ChangeReview,
  describedChange,
  type DoneResult,
  ListFailureNotice,
  type ProposedChange,
  ScreenHeading,
  useUtcTime,
} from './administration';
import { ConsoleShell } from './console-shell';
import { keyPath } from './realm-keys';
import { useAskedBy } from './required-actions';
import { ClientBlock, useClientName, useSessionKind } from './user-data';
import { userPath, usersHref } from './users';

/**
 * THE REALM SESSIONS SCREEN (#1510, ADR-020 Appendix "Active sessions"):
 *
 * - The Live tab lists the realm's live sessions (`realms.sessions.list`),
 *   whose each is and the apps it signed in to; the Ended tab (`?state=ended`)
 *   lists the ended ones, each with why it ended and where each app's
 *   back-channel logout stands. One account's sessions are ended on its page.
 * - Signing the realm out (`realms.sessions.revokeAll`) ends every session,
 *   or those used since a time, and revokes the refresh tokens with them. It
 *   is a security operation: a typed confirmation, its diff, then the step-up.
 * - It runs in batches, so the page that follows it shows how far it is
 *   (`realms.sessionRevocations.get`, `?revocation=<id>`), as it does for the
 *   sign-out a key's emergency retirement starts. The page does not refresh
 *   itself: a link reads it again.
 */

const SESSIONS_PATH = '/sessions';

type RealmSession = AdminSchemas.AdminRealmSession;
type SessionEnd = AdminSchemas.AdminRealmSessionEnd;
type LogoutDelivery = SessionEnd['logoutDeliveries'][number];
type ShownSessions = Extract<RealmSessionsView, { readonly kind: 'shown' }>;

/** The realm sessions page, in the console's shell. */
export function RealmSessionsPage({
  data,
  view,
}: {
  readonly data: RealmSessionsView;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  return (
    <ConsoleShell view={view} current="realm-sessions">
      <section
        aria-labelledby="realm-sessions-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="realm-sessions-heading"
          heading={t('admin.realm-sessions.heading')}
          body={t('admin.realm-sessions.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <RealmSessionsScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.realm-sessions.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

/** The page's address for `state`, with `query`. */
function sessionsHref(
  view: ConsoleView,
  state: SessionState,
  query: Readonly<Record<string, string>> = {}
): string {
  return usersHref(view, SESSIONS_PATH, {
    ...(state === 'live' ? {} : { state }),
    ...query,
  });
}

function RealmSessionsScreen({
  data,
  view,
}: {
  readonly data: ShownSessions;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  return (
    <>
      {data.signOut === null ? null : (
        <SignOutProgress signOut={data.signOut} view={view} />
      )}
      <nav aria-label={t('admin.realm-sessions.tabs')}>
        <ul className="border-border flex flex-wrap gap-x-6 gap-y-2 border-b">
          {(['live', 'ended'] as const).map((state) => (
            <li key={state}>
              <a
                href={sessionsHref(view, state)}
                aria-current={data.state === state ? 'page' : undefined}
                className={
                  data.state === state
                    ? 'border-primary text-foreground -mb-px inline-block border-b-2 pb-2 font-semibold'
                    : 'text-primary-text inline-block pb-2 underline underline-offset-4'
                }
              >
                {state === 'live'
                  ? t('admin.realm-sessions.tab.live')
                  : t('admin.realm-sessions.tab.ended')}
              </a>
            </li>
          ))}
        </ul>
      </nav>
      <SessionList data={data} view={view} />
      {data.state === 'live' ? <SignOutRealm data={data} view={view} /> : null}
    </>
  );
}

/** A page of the realm's sessions, live or ended. */
function SessionList({
  data,
  view,
}: {
  readonly data: ShownSessions;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const headingId = 'realm-sessions-list-heading';
  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-3">
      <Heading level={2} id={headingId}>
        {data.state === 'live'
          ? t('admin.realm-sessions.live.heading')
          : t('admin.realm-sessions.ended.heading')}
      </Heading>
      <Text>
        {data.state === 'live'
          ? t('admin.realm-sessions.live.body')
          : t('admin.realm-sessions.ended.body')}
      </Text>
      {data.sessions.length === 0 ? (
        <Text>
          {!data.firstPage
            ? t('admin.realm-sessions.empty.page')
            : data.state === 'live'
              ? t('admin.realm-sessions.empty.live')
              : t('admin.realm-sessions.empty.ended')}
        </Text>
      ) : (
        <ul className="flex flex-col gap-3" aria-labelledby={headingId}>
          {data.sessions.map((session) => (
            <SessionItem
              key={session.sessionId}
              session={session}
              view={view}
            />
          ))}
        </ul>
      )}
      {data.nextCursor === null ? null : (
        <p>
          <a
            href={sessionsHref(view, data.state, { cursor: data.nextCursor })}
            className="text-primary-text underline underline-offset-4"
          >
            {t('admin.administration.next-page')}
          </a>
        </p>
      )}
    </section>
  );
}

/** One session: whose it is, its times, and its apps while it is live or its end once it ended. */
function SessionItem({
  session,
  view,
}: {
  readonly session: RealmSession;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const kindName = useSessionKind();
  return (
    <li
      className="border-border flex min-w-0 flex-col gap-1 border-b pb-3"
      data-session={session.sessionId}
      data-state={session.state}
    >
      <a
        href={usersHref(view, userPath(session.user.id), { tab: 'sessions' })}
        className="text-primary-text font-medium wrap-anywhere underline underline-offset-4"
      >
        {session.user.displayName ?? session.user.id}
      </a>
      <Text as="span" size="sm">
        {t('admin.users.sessions.summary', {
          kind: kindName(session.kind),
          time: time(session.signedInAt),
        })}
      </Text>
      <Text as="span" size="sm">
        {session.end === null
          ? t('admin.users.sessions.used', {
              used: time(session.lastSeenAt),
              ends: time(session.expiresAt),
            })
          : t('admin.realm-sessions.last-used', {
              used: time(session.lastSeenAt),
            })}
      </Text>
      <Text as="span" size="sm" tone="muted" className="font-mono break-all">
        {t('admin.users.sessions.id', { sid: session.sessionId })}
      </Text>
      {session.end !== null ? (
        <SessionEnding end={session.end} />
      ) : session.clients.length === 0 ? (
        <Text as="span" size="sm">
          {t('admin.users.sessions.no-clients')}
        </Text>
      ) : (
        <div className="flex flex-col gap-2">
          <Text as="span" size="sm">
            {t('admin.users.sessions.clients')}
          </Text>
          <ul className="flex flex-col gap-2 ps-4">
            {session.clients.map((client) => (
              <li key={client.client_id}>
                <ClientBlock client={client} />
              </li>
            ))}
          </ul>
        </div>
      )}
    </li>
  );
}

/** Why a session ended, in words. Each key is written out, so the catalog check reads it. */
function useEndReason(): (reason: SessionEnd['reason']) => string {
  const { t } = useTranslator();
  return (reason) => {
    switch (reason) {
      case 'sign_out':
        return t('admin.realm-sessions.reason.sign-out');
      case 'sign_out_everywhere':
        return t('admin.realm-sessions.reason.sign-out-everywhere');
      case 'admin':
        return t('admin.realm-sessions.reason.admin');
      case 'reset':
        return t('admin.realm-sessions.reason.reset');
      case 'key_retired':
        return t('admin.realm-sessions.reason.key-retired');
      case 'browser_limit':
        return t('admin.realm-sessions.reason.browser-limit');
      case 'idle':
        return t('admin.realm-sessions.reason.idle');
      case 'expired':
        return t('admin.realm-sessions.reason.expired');
      case 'account_disabled':
        return t('admin.realm-sessions.reason.account-disabled');
    }
  };
}

/** When and why a session ended, and where each app's back-channel logout stands. */
function SessionEnding({ end }: { readonly end: SessionEnd }) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const reason = useEndReason();
  return (
    <div className="flex flex-col gap-2">
      <Text as="span" size="sm" data-end-reason={end.reason}>
        {t('admin.realm-sessions.ended-at', {
          time: time(end.at),
          reason: reason(end.reason),
        })}
      </Text>
      {end.logoutDeliveries.length === 0 ? (
        <Text as="span" size="sm">
          {t('admin.realm-sessions.delivery.none')}
        </Text>
      ) : (
        <>
          <Text as="span" size="sm">
            {t('admin.realm-sessions.delivery.heading')}
          </Text>
          <ul className="flex flex-col gap-2 ps-4">
            {end.logoutDeliveries.map((delivery) => (
              <DeliveryItem
                key={`${delivery.client.client_id} ${delivery.queuedAt}`}
                delivery={delivery}
              />
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

/** Where one app's back-channel logout stands, in one line. Each key is written out. */
function useDeliveryText(): (delivery: LogoutDelivery) => string {
  const { t } = useTranslator();
  const time = useUtcTime();
  return (delivery) => {
    switch (delivery.status) {
      case 'queued':
        return t('admin.realm-sessions.delivery.queued', {
          time: time(delivery.queuedAt),
        });
      case 'pending':
        return delivery.nextAttemptAt === null
          ? t('admin.realm-sessions.delivery.pending', {
              attempts: delivery.attempts,
            })
          : t('admin.realm-sessions.delivery.pending-next', {
              attempts: delivery.attempts,
              time: time(delivery.nextAttemptAt),
            });
      case 'delivered':
        return t('admin.realm-sessions.delivery.delivered', {
          time: time(delivery.finishedAt ?? delivery.queuedAt),
        });
      case 'failed':
        return t('admin.realm-sessions.delivery.failed', {
          attempts: delivery.attempts,
          time: time(delivery.finishedAt ?? delivery.queuedAt),
        });
    }
  };
}

function DeliveryItem({ delivery }: { readonly delivery: LogoutDelivery }) {
  const { t } = useTranslator();
  const clientName = useClientName();
  const deliveryText = useDeliveryText();
  const problem = [
    ...(delivery.lastStatusCode === null
      ? []
      : [
          t('admin.realm-sessions.delivery.status-code', {
            status: String(delivery.lastStatusCode),
          }),
        ]),
    ...(delivery.lastError === null
      ? []
      : [
          t('admin.realm-sessions.delivery.error', {
            error: delivery.lastError,
          }),
        ]),
  ];
  return (
    <li
      className="flex min-w-0 flex-col gap-0.5"
      data-client={delivery.client.client_id}
      data-delivery={delivery.status}
    >
      <Text as="span" size="sm" className="font-medium wrap-anywhere">
        {clientName(delivery.client)}
      </Text>
      <Text as="span" size="sm">
        {deliveryText(delivery)}
      </Text>
      {delivery.status === 'delivered' || problem.length === 0 ? null : (
        <Text as="span" size="sm" tone="muted" className="wrap-anywhere">
          {problem.join(' ')}
        </Text>
      )}
    </li>
  );
}

/** What the realm's sign-out form refused. */
type SinceProblem = 'invalid' | 'future';

interface SignOutChoice {
  /** The time in UTC, RFC 3339, or `null` for every session. */
  readonly activeSince: string | null;
}

/**
 * The sign-out of the whole realm: every session, or those used since a time
 * the admin gives in UTC. The realm's name is typed first, then the change is
 * reviewed. A time half typed is refused, never read as "every session".
 */
function SignOutRealm({
  data,
  view,
}: {
  readonly data: ShownSessions;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const id = useId();
  const [since, setSince] = useState('');
  const [problem, setProblem] = useState<SinceProblem | null>(null);
  const [pending, setPending] = useState<SignOutChoice | null>(null);
  const [change, setChange] = useState<ProposedChange | null>(null);
  const sinceRef = useRef<HTMLInputElement>(null);
  // The review takes the focus when it opens.
  const reviewRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (change !== null) reviewRef.current?.focus();
  }, [change]);

  const done = useCallback(
    (result: DoneResult) => {
      const started = result.data as { readonly id?: unknown } | null;
      window.location.assign(
        sessionsHref(
          view,
          'live',
          typeof started?.id === 'string' ? { revocation: started.id } : {}
        )
      );
    },
    [view]
  );

  const refuse = (found: SinceProblem) => {
    setProblem(found);
    sinceRef.current?.focus();
  };

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (sinceRef.current?.validity.badInput === true) return refuse('invalid');
    if (since === '') {
      setProblem(null);
      setPending({ activeSince: null });
      return;
    }
    // The field gives no zone: its label says UTC.
    const at = Date.parse(`${since}Z`);
    if (Number.isNaN(at)) return refuse('invalid');
    if (at > Date.now()) return refuse('future');
    setProblem(null);
    setPending({ activeSince: new Date(at).toISOString() });
  };

  const review = () => {
    if (pending === null) return;
    const { activeSince } = pending;
    const scope =
      activeSince === null
        ? t('admin.realm-sessions.sign-out.every')
        : t('admin.realm-sessions.sign-out.used-since', {
            time: time(activeSince),
          });
    setPending(null);
    setChange(
      describedChange(
        'realms.sessions.revokeAll',
        {
          path: { realmId: data.realm.id },
          body: activeSince === null ? {} : { activeSince },
        },
        data.security,
        [
          {
            path: 'sessions',
            label: t('admin.realm-sessions.sign-out.field.sessions'),
            before: scope,
            after: t('admin.realm-sessions.sign-out.ended'),
            direction: 'tightening',
          },
          {
            path: 'refreshTokens',
            label: t('admin.realm-sessions.sign-out.field.refresh-tokens'),
            before: scope,
            after: t('admin.realm-sessions.sign-out.revoked'),
            direction: 'tightening',
          },
        ]
      )
    );
  };

  const ownRealm = view.selected.id === view.realm.id;
  const locked = change !== null;
  return (
    <section
      aria-labelledby="realm-sign-out-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="realm-sign-out-heading">
        {t('admin.realm-sessions.sign-out.heading')}
      </Heading>
      <Text>{t('admin.realm-sessions.sign-out.body')}</Text>
      {ownRealm ? (
        <Text>{t('admin.realm-sessions.sign-out.own-realm')}</Text>
      ) : null}
      <form noValidate className="flex flex-col gap-3" onSubmit={submit}>
        <div className="flex flex-col gap-1.5 sm:max-w-96">
          <Label htmlFor={`${id}-since`}>
            {t('admin.realm-sessions.sign-out.since')}
          </Label>
          <Input
            ref={sinceRef}
            id={`${id}-since`}
            name="activeSince"
            type="datetime-local"
            value={since}
            disabled={locked}
            aria-invalid={problem === null ? undefined : true}
            aria-describedby={`${id}-help`}
            onChange={(event) => setSince(event.target.value)}
          />
          <p
            id={`${id}-help`}
            className={
              problem === null
                ? 'text-muted-foreground text-sm'
                : 'text-destructive text-sm'
            }
          >
            {problem === null
              ? t('admin.realm-sessions.sign-out.since-help')
              : problem === 'invalid'
                ? t('admin.realm-sessions.sign-out.since-invalid')
                : t('admin.realm-sessions.sign-out.since-future')}
          </p>
        </div>
        <div>
          <Button type="submit" variant="destructive" disabled={locked}>
            {t('admin.realm-sessions.sign-out.open')}
          </Button>
        </div>
      </form>
      {change === null ? null : (
        <div ref={reviewRef} tabIndex={-1} className="outline-none">
          <ChangeReview
            heading={t('admin.realm-sessions.sign-out.review')}
            change={change}
            csrf={view.csrf}
            onCancel={() => setChange(null)}
            onDone={done}
          >
            <Text>{t('admin.realm-sessions.sign-out.effect')}</Text>
          </ChangeReview>
        </div>
      )}
      {pending === null ? null : (
        <ConfirmDialog
          title={t('admin.realm-sessions.sign-out.confirm-title', {
            realm: data.realm.name,
          })}
          phrase={data.realm.name}
          confirmLabel={t('admin.realm-sessions.sign-out.confirm')}
          onConfirm={review}
          onCancel={() => setPending(null)}
        >
          <p>
            {pending.activeSince === null
              ? t('admin.realm-sessions.sign-out.confirm-every')
              : t('admin.realm-sessions.sign-out.confirm-since', {
                  time: time(pending.activeSince),
                })}
          </p>
          <p>{t('admin.realm-sessions.sign-out.effect')}</p>
        </ConfirmDialog>
      )}
    </section>
  );
}

/**
 * A sign-out of the realm, as the page read it once: its state, the sessions
 * it ended of those it covered when it started, the sign-ins whose refresh
 * tokens it revoked, who asked for it, and a link that reads it again.
 */
function SignOutProgress({
  signOut,
  view,
}: {
  readonly signOut: RealmSignOutView;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const askedBy = useAskedBy(view.subject);
  const headingId = 'realm-sign-out-progress-heading';
  const run = signOut.kind === 'shown' ? signOut.signOut : null;
  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-sign-out={run?.id}
      data-sign-out-state={run?.state}
    >
      <Heading level={2} id={headingId}>
        {t('admin.realm-sessions.progress.heading')}
      </Heading>
      {signOut.kind === 'not-found' ? (
        <Text>{t('admin.realm-sessions.progress.not-found')}</Text>
      ) : signOut.kind !== 'shown' ? (
        <ListFailureNotice
          failure={signOut}
          refused={t('admin.realm-sessions.progress.refused')}
        />
      ) : run === null ? null : (
        <>
          <Text>
            {run.state === 'running'
              ? t('admin.realm-sessions.progress.running-body')
              : t('admin.realm-sessions.progress.completed-body')}
          </Text>
          {run.state === 'running' && run.total > 0 ? (
            <progress
              value={Math.min(run.ended, run.total)}
              max={run.total}
              aria-label={t('admin.realm-sessions.progress.bar')}
              className="accent-primary h-2 w-full sm:max-w-96"
            />
          ) : null}
          <KeyValueList
            aria-labelledby={headingId}
            items={[
              {
                key: 'state',
                label: t('admin.realm-sessions.progress.state'),
                value:
                  run.state === 'running'
                    ? t('admin.realm-sessions.progress.running')
                    : t('admin.realm-sessions.progress.completed'),
              },
              {
                key: 'scope',
                label: t('admin.realm-sessions.progress.scope'),
                value:
                  run.activeSince === null
                    ? t('admin.realm-sessions.sign-out.every')
                    : t('admin.realm-sessions.sign-out.used-since', {
                        time: time(run.activeSince),
                      }),
              },
              ...(run.retiredKid === null
                ? []
                : [
                    {
                      key: 'key',
                      label: t('admin.realm-sessions.progress.key'),
                      value: (
                        <a
                          href={usersHref(view, keyPath(run.retiredKid))}
                          className="text-primary-text font-mono break-all underline underline-offset-4"
                        >
                          {run.retiredKid}
                        </a>
                      ),
                    },
                  ]),
              {
                key: 'total',
                label: t('admin.realm-sessions.progress.total'),
                value: String(run.total),
              },
              {
                key: 'ended',
                label: t('admin.realm-sessions.progress.ended'),
                value: String(run.ended),
              },
              {
                key: 'refresh',
                label: t('admin.realm-sessions.progress.refresh'),
                value: String(run.refreshFamilies),
              },
              {
                key: 'asked',
                label: t('admin.realm-sessions.progress.asked'),
                value: askedBy('admin', run.requestedBy, run.startedAt),
              },
              {
                key: 'moved',
                label: t('admin.realm-sessions.progress.moved'),
                value: time(run.updatedAt),
              },
              {
                key: 'finished',
                label: t('admin.realm-sessions.progress.finished'),
                value:
                  run.finishedAt === null
                    ? t('admin.realm-sessions.progress.not-finished')
                    : time(run.finishedAt),
              },
            ]}
          />
          {run.state === 'running' ? (
            <p>
              <a
                href={sessionsHref(view, 'live', { revocation: run.id })}
                className="text-primary-text underline underline-offset-4"
              >
                {t('admin.realm-sessions.progress.read-again')}
              </a>
            </p>
          ) : (
            <p>
              <a
                href={sessionsHref(view, 'ended')}
                className="text-primary-text underline underline-offset-4"
              >
                {t('admin.realm-sessions.progress.see-ended')}
              </a>
            </p>
          )}
        </>
      )}
    </section>
  );
}
