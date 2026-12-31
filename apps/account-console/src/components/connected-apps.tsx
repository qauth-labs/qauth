import {
  Alert,
  Button,
  Heading,
  KeyValueList,
  Link,
  Text,
} from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { Dialog } from '@qauth-labs/ui/interactive';
import { type ReactNode, useEffect, useId, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import type { ActionResult } from '../server/account-actions';
import { ActionOutcome, useAccountAction } from './account-action';
import { afterFocusReturns } from './after-focus-returns';
import {
  CONNECTED_APP_REMOVE_ACTION,
  type ConnectedApp,
  type ConnectedAppsView,
  hostParts,
  plainText,
} from './connected-apps-data';
import { sectionName } from './console-shell';
import { sectionIntro } from './section';
import { useHydrated } from './sign-in-methods';

/**
 * THE CONNECTED APPS SECTION (#691, ACC-11; ADR-020 §1 and §3, ADR-019
 * Decision 6): every app the person let use their account, and the removal
 * of its access.
 *
 * - Each app leads with what the server verified about it, as the consent
 *   screen does: its verified host, the registrable domain in bold, or
 *   "Unverified app". How it was verified, or that nothing was, comes next;
 *   then a warning on a shared hosting address, the name the app gave
 *   itself, marked as its own words, its id where its first line does not
 *   tell it from another app, and a notice on an app new to the realm. The
 *   page computes nothing about an app: the auth server's display rules
 *   decide it. Under it, what the app may do and when the person allowed it.
 * - "Remove access" opens an alert dialog that asks first. It keeps the
 *   focus inside while it is open and gives it back to its button when it
 *   closes; once the access is removed the button is gone with the app, and
 *   the focus moves to what the page says.
 *
 * The removal runs on the console's server (`server/connected-apps.ts`), and
 * asks for no recent sign-in: it only takes access away.
 */

/** A notice about an app is part of the page, not news: a note, not an alert. */
const NOTE = 'note';

/** What a scope lets an app do, in words; `undefined` for a scope that is not QAuth's own. */
function scopeText(t: Translator['t'], scope: string): string | undefined {
  switch (scope) {
    case 'openid':
      return t('account.connected-apps.scope.openid');
    case 'profile':
      return t('account.connected-apps.scope.profile');
    case 'email':
      return t('account.connected-apps.scope.email');
    case 'offline_access':
      return t('account.connected-apps.scope.offline-access');
    case 'agent:readonly':
      return t('account.connected-apps.scope.agent-readonly');
    case 'agent:admin':
      return t('account.connected-apps.scope.agent-admin');
    case 'agent:exec':
      return t('account.connected-apps.scope.agent-exec');
    default:
      return undefined;
  }
}

/** What the person let an app do: QAuth's own scopes in words, any other as the app asked for it. */
function Scopes({ scopes }: { readonly scopes: readonly string[] }) {
  const { t } = useTranslator();
  if (scopes.length === 0)
    return <>{t('account.connected-apps.scopes.none')}</>;
  return (
    <ul className="flex flex-col gap-1">
      {scopes.map((scope, index) => (
        <li key={index} data-scope={scope}>
          {scopeText(t, scope) ?? (
            <code className="font-mono wrap-anywhere">{plainText(scope)}</code>
          )}
        </li>
      ))}
    </ul>
  );
}

/**
 * When the person allowed an app: a date and a time with their zone, in the
 * reader's own zone once the page runs in their browser, in UTC in the
 * server's render (which knows no reader's zone), so the two renders agree
 * when it hydrates.
 */
function GrantTime({ at }: { readonly at: string }) {
  const { formatDate } = useTranslator();
  const hydrated = useHydrated();
  return (
    <time dateTime={at}>
      {formatDate(new Date(at), {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: 'numeric',
        minute: '2-digit',
        timeZoneName: 'short',
        ...(hydrated ? {} : { timeZone: 'UTC' }),
      })}
    </time>
  );
}

/** The first line about an app: its verified host, or that nothing is verified. */
function AppLead({ app }: { readonly app: ConnectedApp }) {
  const { t } = useTranslator();
  if (app.verified === undefined) {
    return (
      <span className="font-semibold" data-client-lead="unverified">
        {t('account.connected-apps.unverified')}
      </span>
    );
  }
  const { prefix, registrable } = hostParts(app.verified);
  return (
    <span data-client-lead="verified">
      {prefix === '' ? null : (
        <span
          className={registrable === '' ? undefined : 'text-muted-foreground'}
        >
          {prefix}
        </span>
      )}
      {registrable === '' ? null : (
        <strong className="font-semibold">{registrable}</strong>
      )}
    </span>
  );
}

/**
 * Whether the app's id is shown: its first line does not tell it from
 * another app. Anyone may register an unverified app under any name, a
 * genuine one's included, a shared host has many tenants, and any host may
 * publish the details of several apps, whose ids are the addresses of those
 * details. A person who removes one of two that look the same must see which,
 * so a published app shows its id on a host of the realm's allowlist too,
 * where the consent screen shows the host alone (ADR-019 Decision 6).
 */
const showsClientId = ({ verified }: ConnectedApp): boolean =>
  verified === undefined ||
  verified.how === 'published' ||
  verified.sharedHosting;

/** The ids of the lines that name an app beside its first one, for the elements about it. */
interface DetailIds {
  readonly name: string;
  readonly clientId: string;
}

/** What is known of an app under its first line, and what it says of itself. */
function AppDetails({
  app,
  ids,
}: {
  readonly app: ConnectedApp;
  readonly ids?: DetailIds;
}) {
  const { t, rich } = useTranslator();
  const { verified, declaredName } = app;
  return (
    <>
      <Text size="sm" tone="muted">
        {verified === undefined
          ? t('account.connected-apps.how.unverified')
          : verified.how === 'published'
            ? t('account.connected-apps.how.published')
            : t('account.connected-apps.how.operator')}
      </Text>
      {verified?.sharedHosting === true ? (
        <Alert variant="warning" role={NOTE} data-shared-hosting="">
          <span>{t('account.connected-apps.shared-hosting')}</span>
        </Alert>
      ) : null}
      {declaredName !== undefined ? (
        <Text
          size="sm"
          tone="muted"
          data-declared-name=""
          {...(ids === undefined ? {} : { id: ids.name })}
        >
          {rich('account.connected-apps.declared-name', {
            name: () => (
              <bdi className="text-foreground wrap-anywhere">
                {plainText(declaredName)}
              </bdi>
            ),
          })}
        </Text>
      ) : null}
      {showsClientId(app) ? (
        <Text
          size="sm"
          tone="muted"
          data-client-id=""
          {...(ids === undefined ? {} : { id: ids.clientId })}
        >
          {rich('account.connected-apps.client-id', {
            id: () => (
              <code className="text-foreground font-mono wrap-anywhere">
                {plainText(app.clientId)}
              </code>
            ),
          })}
        </Text>
      ) : null}
      {app.newClient ? (
        <Alert variant="warning" role={NOTE} data-new-client="">
          <span>{t('account.connected-apps.new-client')}</span>
        </Alert>
      ) : null}
    </>
  );
}

/**
 * An app in one line of text, for what the page says after a removal: its
 * verified host, with its id where the list shows it, or that it is
 * unverified, with the name it gave itself marked as such, and its id, as
 * another app may give the same name. A declared name is never the line alone.
 */
export function appName(t: Translator['t'], app: ConnectedApp): string {
  const id = plainText(app.clientId);
  if (app.verified !== undefined) {
    const { host } = app.verified;
    return showsClientId(app)
      ? t('account.connected-apps.client-id.after-host', { host, id })
      : host;
  }
  return app.declaredName === undefined
    ? t('account.connected-apps.unverified-nameless', { id })
    : t('account.connected-apps.unverified-named', {
        name: plainText(app.declaredName),
        id,
      });
}

/** One app: who it is, what it may do, since when, and the removal of its access. */
function AppEntry({
  app,
  onRemove,
}: {
  readonly app: ConnectedApp;
  readonly onRemove: (app: ConnectedApp) => void;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const ids: DetailIds = { name: useId(), clientId: useId() };
  // Every line that tells the app from another, as far as it has them.
  const label = [
    headingId,
    ...(app.declaredName === undefined ? [] : [ids.name]),
    ...(showsClientId(app) ? [ids.clientId] : []),
  ].join(' ');
  return (
    <li
      aria-labelledby={label}
      data-connected-app={app.id}
      className="border-border rounded-surface flex flex-col gap-3 border p-4"
    >
      <Heading
        level={3}
        id={headingId}
        className="font-sans text-lg leading-snug font-normal wrap-anywhere"
      >
        <AppLead app={app} />
      </Heading>
      <AppDetails app={app} ids={ids} />
      <KeyValueList
        items={[
          {
            key: 'scopes',
            label: t('account.connected-apps.scopes'),
            value: <Scopes scopes={app.scopes} />,
          },
          {
            key: 'granted',
            label: t('account.connected-apps.granted'),
            value: <GrantTime at={app.grantedAt} />,
          },
        ]}
      />
      <div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          aria-describedby={label}
          onClick={() => onRemove(app)}
        >
          {t('account.connected-apps.remove')}
        </Button>
      </div>
    </li>
  );
}

/** What a removal answered, and about which app. */
export interface RemovalOutcome {
  readonly app: ConnectedApp;
  /**
   * Removed now, or gone before: on another page, by an admin, or by the
   * app's end. An app allowed again since has a new entry, which this page
   * does not hold, so one gone before is never said to have no access.
   */
  readonly kind: 'removed' | 'already-removed';
}

/** What the page says above the list once an app's access is gone. */
function RemovalMessage({ outcome }: { readonly outcome: RemovalOutcome }) {
  const { t } = useTranslator();
  const app = appName(t, outcome.app);
  return outcome.kind === 'removed' ? (
    <Alert variant="success">
      <span className="wrap-anywhere">
        {t('account.connected-apps.removed', { app })}
      </span>
    </Alert>
  ) : (
    <Alert variant="info">
      <span className="wrap-anywhere">
        {t('account.connected-apps.already-removed', { app })}
      </span>
    </Alert>
  );
}

/** How the removal's answer leaves the app: gone, now or before, or still there. */
function removalOf(result: ActionResult): RemovalOutcome['kind'] | undefined {
  if (result.kind === 'done') return 'removed';
  return result.kind === 'refused' && result.code === 'not_found'
    ? 'already-removed'
    : undefined;
}

/**
 * The alert dialog of "Remove access": it says what the removal does and
 * which app it is about, and removes the access once the person confirms
 * (`connectedApps.remove`). An app that is gone closes it, and the page says
 * so; any other answer is said in it.
 */
function RemoveDialog({
  app,
  csrf,
  onClose,
  onGone,
}: {
  readonly app: ConnectedApp;
  readonly csrf: string;
  readonly onClose: () => void;
  readonly onGone: (kind: RemovalOutcome['kind']) => void;
}) {
  const { t } = useTranslator();
  const { state, run } = useAccountAction(csrf);
  const result = state.kind === 'finished' ? state.result : undefined;
  // Following a sign-in: the page is leaving, and nothing more is pressed.
  const leaving =
    result?.kind === 'renewSignIn' || result?.kind === 'signInAgain';
  const pending = state.kind === 'running' || leaving;

  const confirm = () => {
    void run(CONNECTED_APP_REMOVE_ACTION, { consentId: app.id }).then(
      (answer) => {
        const kind = removalOf(answer);
        if (kind !== undefined) onGone(kind);
      }
    );
  };

  return (
    <Dialog
      variant="alertdialog"
      title={t('account.connected-apps.remove.title')}
      dismissible={!pending}
      onClose={onClose}
      footer={
        <>
          <Button
            type="button"
            variant="outline"
            onClick={onClose}
            disabled={pending}
          >
            {t('account.connected-apps.remove.cancel')}
          </Button>
          <Button
            type="button"
            variant="destructive"
            onClick={confirm}
            loading={pending}
          >
            {t('account.connected-apps.remove.confirm')}
          </Button>
        </>
      }
    >
      <div className="border-border rounded-surface flex flex-col gap-2 border p-3">
        <p className="text-foreground text-base leading-snug wrap-anywhere">
          <AppLead app={app} />
        </p>
        <AppDetails app={app} />
      </div>
      <p>{t('account.connected-apps.remove.body')}</p>
      {result === undefined || removalOf(result) !== undefined ? null : (
        <ActionOutcome result={result} />
      )}
    </Dialog>
  );
}

/** The path of a page of the connected apps, from `cursor`. */
export function connectedAppsHref(cursor?: string): string {
  return cursor === undefined
    ? '/connected-apps'
    : `/connected-apps?${new URLSearchParams({ cursor })}`;
}

/** What the list says with no app in it: that none is connected, when the page knows it, or that none is left on it. */
function NoApps({ none }: { readonly none: boolean }): ReactNode {
  const { t } = useTranslator();
  return (
    <Text data-no-apps="">
      {none
        ? t('account.connected-apps.none')
        : t('account.connected-apps.none-here')}
    </Text>
  );
}

/** The apps of one page, each with its removal, the outcome of one, and the way to the others. */
function AppList({
  view,
  csrf,
  preview,
}: {
  readonly view: ConnectedAppsView;
  readonly csrf: string;
  readonly preview?: RemovalOutcome;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const [removed, setRemoved] = useState<ReadonlySet<string>>(() => new Set());
  const [removing, setRemoving] = useState<ConnectedApp | undefined>(undefined);
  const [outcome, setOutcome] = useState<RemovalOutcome | undefined>(preview);
  // An entry that was out of date: the app may be back under a newer one.
  const [stale, setStale] = useState(preview?.kind === 'already-removed');
  const outcomeRef = useRef<HTMLDivElement>(null);
  const focusOutcome = useRef(false);

  // The removed app's button is gone: the focus goes to what the page says.
  useEffect(() => {
    if (outcome !== undefined && focusOutcome.current) {
      focusOutcome.current = false;
      outcomeRef.current?.focus();
    }
  }, [outcome]);

  const settle = (app: ConnectedApp, kind: RemovalOutcome['kind']) => {
    // Closed first, so the focus returns to the button before the app leaves
    // the list; then it moves to what the page says.
    flushSync(() => setRemoving(undefined));
    afterFocusReturns(() => {
      focusOutcome.current = true;
      setRemoved((ids) => new Set([...ids, app.id]));
      setOutcome({ app, kind });
      if (kind === 'already-removed') setStale(true);
    });
  };

  const { nextCursor, items } = view.apps;
  const shown = items.filter((app) => !removed.has(app.id));
  const onlyPage = nextCursor === null && !view.later;
  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-connected-apps=""
    >
      <Heading level={2} id={headingId}>
        {t('account.connected-apps.list.heading')}
      </Heading>
      {outcome === undefined ? null : (
        <div
          ref={outcomeRef}
          tabIndex={-1}
          data-removal-outcome=""
          className="outline-none"
        >
          <RemovalMessage outcome={outcome} />
        </div>
      )}
      {shown.length === 0 ? (
        <NoApps none={onlyPage && !stale} />
      ) : (
        <ul className="flex flex-col gap-3">
          {shown.map((app) => (
            <AppEntry key={app.id} app={app} onRemove={setRemoving} />
          ))}
        </ul>
      )}
      {onlyPage ? null : (
        <div
          className="flex flex-wrap gap-x-6 gap-y-2"
          data-connected-apps-pages=""
        >
          {nextCursor === null ? null : (
            <Link href={connectedAppsHref(nextCursor)}>
              {t('account.connected-apps.more')}
            </Link>
          )}
          {view.later ? (
            <Link href={connectedAppsHref()}>
              {t('account.connected-apps.first')}
            </Link>
          ) : null}
        </div>
      )}
      {removing === undefined ? null : (
        // Mounted for each opening: it starts with no answer.
        <RemoveDialog
          app={removing}
          csrf={csrf}
          onClose={() => setRemoving(undefined)}
          onGone={(kind) => settle(removing, kind)}
        />
      )}
    </section>
  );
}

/**
 * The section's page, `/connected-apps`: its heading and line, and one page
 * of the person's connected apps. `preview` shows a removal's outcome with
 * nothing sent, for the checks' build alone.
 */
export function ConnectedAppsPage({
  view,
  csrf,
  preview,
}: {
  readonly view: ConnectedAppsView;
  readonly csrf: string;
  /** A removal's outcome the checks' build shows by `?state=`; nothing in any other. */
  readonly preview?: RemovalOutcome;
}) {
  const { t } = useTranslator();
  return (
    <div className="flex flex-col gap-6" data-section="connected-apps">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{sectionName(t, 'connected-apps')}</Heading>
        <Text>{sectionIntro(t, 'connected-apps')}</Text>
      </div>
      <AppList
        view={view}
        csrf={csrf}
        {...(preview === undefined ? {} : { preview })}
      />
    </div>
  );
}
