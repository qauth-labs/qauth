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
import { useEffect, useId, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import type { ActionResult } from '../server/account-actions';
import {
  ActionOutcome,
  useAccountAction,
  useResumedResult,
} from './account-action';
import { sectionName } from './console-shell';
import { sectionIntro } from './section';
import {
  SECURITY_LOG_KINDS,
  SECURITY_LOG_REPORT_ACTION,
  type SecurityLogCredential,
  type SecurityLogEntry,
  type SecurityLogKind,
  type SecurityLogLocation,
  type SecurityLogView,
} from './security-log-data';
import { useHydrated } from './sign-in-methods';

/**
 * THE SECURITY LOG (#689, ACC-06; ADR-017 Decision 8, ADR-020 §3): the
 * account's recent sign-ins and changes, the newest first, one page at a
 * time, and "This wasn't me" on a sign-in the person does not recognise.
 *
 * - Each entry shows what happened, when, and what the event recorded of it:
 *   the device (a label from the user agent), the approximate location (a
 *   city, a region and a country from the realm's offline database, never an
 *   address: the account API sends none), the app it concerns, and the
 *   credential of a credential's change. An entry an admin, a realm policy or
 *   QAuth itself caused says so, as does one made by an admin or an agent
 *   acting for the person.
 * - The filter by kind is a form that loads the page again (`?kind=`), and
 *   "Show older" a link to the next page (`?cursor=`): both work without
 *   JavaScript.
 * - "This wasn't me", on a sign-in not yet reported, opens an alert dialog
 *   that says what a report does and asks first; it keeps the focus while it
 *   is open and gives it back to its button when it closes. The report ends
 *   the session the sign-in started; the account API never offers the one
 *   this browser's console runs through (`server/security-log.ts`). Once it
 *   is made, the dialog closes, the entry is marked reported, and the focus
 *   moves to what the page says.
 */

/** What a kind of entry is called, in the list and in the filter. */
export function kindLabel(t: Translator['t'], kind: SecurityLogKind): string {
  switch (kind) {
    case 'signed_in':
      return t('account.security-log.kind.signed-in');
    case 'new_device':
      return t('account.security-log.kind.new-device');
    case 'second_factor_failed':
      return t('account.security-log.kind.second-factor-failed');
    case 'session_ended':
      return t('account.security-log.kind.session-ended');
    case 'password_changed':
      return t('account.security-log.kind.password-changed');
    case 'credential_added':
      return t('account.security-log.kind.credential-added');
    case 'credential_removed':
      return t('account.security-log.kind.credential-removed');
    case 'credential_disabled':
      return t('account.security-log.kind.credential-disabled');
    case 'recovery_code_used':
      return t('account.security-log.kind.recovery-code-used');
    case 'recovery_codes_regenerated':
      return t('account.security-log.kind.recovery-codes-regenerated');
    case 'recovery_codes_failed':
      return t('account.security-log.kind.recovery-codes-failed');
    case 'send_ceiling_reached':
      return t('account.security-log.kind.send-ceiling-reached');
    case 'identifier_changed':
      return t('account.security-log.kind.identifier-changed');
    case 'setup_link_issued':
      return t('account.security-log.kind.setup-link-issued');
    case 'account_linked':
      return t('account.security-log.kind.account-linked');
    case 'account_unlinked':
      return t('account.security-log.kind.account-unlinked');
    case 'consent_granted':
      return t('account.security-log.kind.consent-granted');
    case 'consent_revoked':
      return t('account.security-log.kind.consent-revoked');
  }
}

/** What an entry is called in the list: its kind, except that an AI agent's new grant says so (#1688). */
export function entryLabel(
  t: Translator['t'],
  entry: Pick<SecurityLogEntry, 'kind' | 'newAgentGrant'>
): string {
  return entry.newAgentGrant === true
    ? t('account.security-log.new-agent-grant')
    : kindLabel(t, entry.kind);
}

/** What a credential is called. */
function credentialLabel(
  t: Translator['t'],
  credential: SecurityLogCredential
): string {
  switch (credential) {
    case 'password':
      return t('account.security-log.credential.password');
    case 'passkey':
      return t('account.security-log.credential.passkey');
    case 'totp':
      return t('account.security-log.credential.totp');
    case 'recovery_codes':
      return t('account.security-log.credential.recovery-codes');
  }
}

/** The country `code` in the page's language, or the code where the browser has no name for it. */
function countryName(locale: string, code: string): string {
  try {
    return new Intl.DisplayNames([locale], { type: 'region' }).of(code) ?? code;
  } catch {
    return code;
  }
}

/**
 * Where an entry happened, in words: a city, a region and a country, as
 * many of them as the realm's database knew. A city that is its own region,
 * as Berlin is, is named once.
 */
export function placeText(
  translator: Pick<Translator, 't' | 'locale'>,
  location: SecurityLogLocation
): string {
  const { t, locale } = translator;
  const country = countryName(locale, location.country);
  const { city } = location;
  const region = location.region === city ? undefined : location.region;
  if (city !== undefined && region !== undefined) {
    return t('account.security-log.location.city-region', {
      city,
      region,
      country,
    });
  }
  if (city !== undefined)
    return t('account.security-log.location.city', { city, country });
  if (region !== undefined)
    return t('account.security-log.location.region', { region, country });
  return country;
}

/**
 * An entry's time: a date and a time with their zone, in the reader's own
 * zone once the page runs in their browser, in UTC in the server's render
 * (which knows no reader's zone), so the two renders agree when it hydrates.
 */
function EntryTime({ at, id }: { readonly at: string; readonly id?: string }) {
  const { formatDate } = useTranslator();
  const hydrated = useHydrated();
  return (
    <time dateTime={at} id={id}>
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

/** What the event recorded of an entry: when, and the device, place, app and credential it names. */
function EntryFacts({
  entry,
  timeId,
}: {
  readonly entry: SecurityLogEntry;
  readonly timeId?: string;
}) {
  const translator = useTranslator();
  const { t } = translator;
  const { device, location, client, credentialType } = entry;
  return (
    <KeyValueList
      items={[
        {
          key: 'when',
          label: t('account.security-log.when'),
          value: (
            <EntryTime
              at={entry.occurredAt}
              {...(timeId === undefined ? {} : { id: timeId })}
            />
          ),
        },
        ...(device === undefined
          ? []
          : [
              {
                key: 'device',
                label: t('account.security-log.device'),
                value: device,
              },
            ]),
        ...(location === undefined
          ? []
          : [
              {
                key: 'location',
                label: t('account.security-log.location'),
                value: placeText(translator, location),
              },
            ]),
        ...(client === undefined
          ? []
          : [
              {
                key: 'app',
                label: t('account.security-log.app'),
                // The name the app declared, else its id: text, never a link.
                value:
                  client.name ??
                  client.id ??
                  t('account.security-log.app.unreadable'),
              },
            ]),
        ...(credentialType === undefined
          ? []
          : [
              {
                key: 'credential',
                label: t('account.security-log.credential'),
                value: credentialLabel(t, credentialType),
              },
            ]),
      ]}
    />
  );
}

/** Who did it, when not the person themselves: an admin, a realm policy, QAuth, or someone acting for them. */
function EntryNotes({ entry }: { readonly entry: SecurityLogEntry }) {
  const { t } = useTranslator();
  const notes: string[] = [];
  if (entry.initiator === 'admin')
    notes.push(t('account.security-log.by.admin'));
  if (entry.initiator === 'policy')
    notes.push(t('account.security-log.by.policy'));
  if (entry.initiator === 'system')
    notes.push(t('account.security-log.by.system'));
  if (entry.delegated) notes.push(t('account.security-log.delegated'));
  if (notes.length === 0) return null;
  return (
    <div className="flex flex-col gap-1" data-security-log-note="">
      {notes.map((note) => (
        <Text key={note} size="sm" tone="muted">
          {note}
        </Text>
      ))}
    </div>
  );
}

/** One entry: what happened, its facts and notes, and "This wasn't me" on a sign-in not yet reported. */
function LogEntry({
  entry,
  reported,
  onReport,
}: {
  readonly entry: SecurityLogEntry;
  /** Whether this page reported it, or learnt it was reported. */
  readonly reported: boolean;
  readonly onReport: (entry: SecurityLogEntry) => void;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const timeId = useId();
  return (
    <li
      aria-labelledby={headingId}
      data-security-log-entry={entry.id}
      data-kind={entry.kind}
      className="border-border rounded-surface flex flex-col gap-3 border p-4"
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Heading level={3} id={headingId}>
          {entryLabel(t, entry)}
        </Heading>
        {reported ? (
          <span className="border-border text-foreground rounded-full border px-2 py-0.5 text-xs font-medium">
            {t('account.security-log.reported-mark')}
          </span>
        ) : null}
      </div>
      <EntryFacts entry={entry} timeId={timeId} />
      <EntryNotes entry={entry} />
      {entry.reportable && !reported ? (
        <div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            aria-describedby={`${headingId} ${timeId}`}
            onClick={() => onReport(entry)}
          >
            {t('account.security-log.report.open')}
          </Button>
        </div>
      ) : null}
    </li>
  );
}

/** Whether `result` is a report's answer the page says above the list: done, gone, or reported already. */
function isSettled(result: ActionResult): boolean {
  return (
    result.kind === 'done' ||
    (result.kind === 'refused' &&
      (result.code === 'not_found' || result.code === 'conflict'))
  );
}

/** What a report's answer says, above the list. */
function ReportMessage({ result }: { readonly result: ActionResult }) {
  const { t } = useTranslator();
  if (result.kind === 'done') {
    return (
      <Alert variant="success">
        {t('account.security-log.reported')}{' '}
        <Link href="/sessions">
          {t('account.security-log.reported.sessions-link')}
        </Link>
      </Alert>
    );
  }
  if (result.kind === 'refused' && result.code === 'not_found') {
    return (
      <Alert variant="info">{t('account.security-log.report.not-found')}</Alert>
    );
  }
  if (result.kind === 'refused' && result.code === 'conflict') {
    return (
      <Alert variant="info">{t('account.security-log.report.conflict')}</Alert>
    );
  }
  return <ActionOutcome result={result} />;
}

/**
 * The alert dialog of "This wasn't me": it says what a report does, and
 * reports the entry once the person confirms (`securityLog.report`). A
 * report made, an entry gone from the log, or one reported already closes
 * it, and the page says so; any other answer is said in it.
 */
function ReportDialog({
  entry,
  csrf,
  onClose,
  onSettled,
}: {
  readonly entry: SecurityLogEntry;
  readonly csrf: string;
  readonly onClose: () => void;
  readonly onSettled: (result: ActionResult) => void;
}) {
  const { t } = useTranslator();
  const { state, run } = useAccountAction(csrf);
  const result = state.kind === 'finished' ? state.result : undefined;
  // Following a sign-in: the page is leaving, and nothing more is pressed.
  const leaving =
    result?.kind === 'renewSignIn' || result?.kind === 'signInAgain';
  const pending = state.kind === 'running' || leaving;

  const confirm = () => {
    void run(SECURITY_LOG_REPORT_ACTION, { entryId: entry.id }).then(
      (answer) => {
        if (isSettled(answer)) onSettled(answer);
      }
    );
  };

  return (
    <Dialog
      variant="alertdialog"
      title={t('account.security-log.report.title')}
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
            {t('account.security-log.report.cancel')}
          </Button>
          <Button
            type="button"
            variant="destructive"
            onClick={confirm}
            loading={pending}
          >
            {t('account.security-log.report.confirm')}
          </Button>
        </>
      }
    >
      <p>{t('account.security-log.report.body')}</p>
      <EntryFacts entry={entry} />
      {result === undefined || isSettled(result) ? null : (
        <ActionOutcome result={result} />
      )}
    </Dialog>
  );
}

/**
 * Run `then` once the browser has drawn twice: after a closed dialog has
 * given the focus back to its button (React Aria does it a frame after the
 * dialog unmounts), so a button `then` takes away is not the focus's target.
 */
function afterFocusReturns(then: () => void): void {
  requestAnimationFrame(() => requestAnimationFrame(then));
}

/** A report's outcome the checks' build shows by `?state=`, about the entry it names. */
export interface ReportOutcome {
  readonly entryId: string;
  readonly result: ActionResult;
}

/** The id a resumed report names: the entry the report was made on. */
function reportedIdOf(result: ActionResult | undefined): string | undefined {
  if (result?.kind !== 'done') return undefined;
  const { data } = result;
  if (typeof data !== 'object' || data === null) return undefined;
  const id = (data as { readonly reported?: unknown }).reported;
  return typeof id === 'string' ? id : undefined;
}

/** The query of the log's page for `kind`, from `cursor`: a path of the console. */
export function logHref(
  kind: SecurityLogKind | undefined,
  cursor?: string
): string {
  const query = new URLSearchParams();
  if (kind !== undefined) query.set('kind', kind);
  if (cursor !== undefined) query.set('cursor', cursor);
  const search = query.toString();
  return search === '' ? '/security-log' : `/security-log?${search}`;
}

/** The entries of one page, each with its facts and its report, the outcome of a report, and the way to older ones. */
function EntryList({
  view,
  csrf,
  preview,
}: {
  readonly view: SecurityLogView;
  readonly csrf: string;
  readonly preview?: ReportOutcome;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const resumed = useResumedResult(SECURITY_LOG_REPORT_ACTION);
  const [reporting, setReporting] = useState<SecurityLogEntry | undefined>(
    undefined
  );
  const [outcome, setOutcome] = useState<ReportOutcome | undefined>(preview);
  const outcomeRef = useRef<HTMLDivElement>(null);
  const focusOutcome = useRef(false);

  // The answered entry's button is gone: the focus goes to what the page says.
  useEffect(() => {
    if (outcome !== undefined && focusOutcome.current) {
      focusOutcome.current = false;
      outcomeRef.current?.focus();
    }
  }, [outcome]);

  // Back from a sign-in the account API asked for, a report's result is the page's to say.
  const shown =
    outcome ??
    (resumed === undefined
      ? undefined
      : { entryId: reportedIdOf(resumed) ?? '', result: resumed });
  const gone =
    shown?.result.kind === 'refused' && shown.result.code === 'not_found'
      ? shown.entryId
      : undefined;
  const reportedId =
    shown !== undefined &&
    (shown.result.kind === 'done' ||
      (shown.result.kind === 'refused' && shown.result.code === 'conflict'))
      ? shown.entryId
      : undefined;
  const entries = view.log.items.filter((entry) => entry.id !== gone);
  const { kind } = view;

  const settle = (entry: SecurityLogEntry, result: ActionResult) => {
    // Closed first, so the focus returns to the button before it leaves the
    // entry; then it moves to what the page says.
    flushSync(() => setReporting(undefined));
    afterFocusReturns(() => {
      focusOutcome.current = true;
      setOutcome({ entryId: entry.id, result });
    });
  };

  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-security-log=""
    >
      <Heading level={2} id={headingId}>
        {view.older
          ? t('account.security-log.list.older')
          : t('account.security-log.list.heading')}
      </Heading>
      {kind === undefined ? null : (
        <Text size="sm" tone="muted">
          {t('account.security-log.list.filtered', {
            kind: kindLabel(t, kind),
          })}{' '}
          <Link href={logHref(undefined)}>
            {t('account.security-log.list.every-kind')}
          </Link>
        </Text>
      )}
      {shown === undefined ? null : (
        <div
          ref={outcomeRef}
          tabIndex={-1}
          data-security-log-outcome=""
          className="outline-none"
        >
          <ReportMessage result={shown.result} />
        </div>
      )}
      {entries.length === 0 ? (
        <Text>
          {kind === undefined
            ? t('account.security-log.none')
            : t('account.security-log.none-of-kind', {
                kind: kindLabel(t, kind),
              })}
        </Text>
      ) : (
        <ul className="flex flex-col gap-3">
          {entries.map((entry) => (
            <LogEntry
              key={entry.id}
              entry={entry}
              reported={entry.id === reportedId}
              onReport={setReporting}
            />
          ))}
        </ul>
      )}
      {view.log.unreadable === undefined ? null : (
        <Alert variant="warning">
          {t('account.security-log.unreadable', { count: view.log.unreadable })}
        </Alert>
      )}
      {view.log.nextCursor === null && !view.older ? null : (
        <div
          className="flex flex-wrap gap-x-6 gap-y-2"
          data-security-log-pages=""
        >
          {view.log.nextCursor === null ? null : (
            <Link href={logHref(kind, view.log.nextCursor)}>
              {t('account.security-log.older')}
            </Link>
          )}
          {view.older ? (
            <Link href={logHref(kind)}>{t('account.security-log.newest')}</Link>
          ) : null}
        </div>
      )}
      {reporting === undefined ? null : (
        <ReportDialog
          entry={reporting}
          csrf={csrf}
          onClose={() => setReporting(undefined)}
          onSettled={(result) => settle(reporting, result)}
        />
      )}
    </section>
  );
}

/** The filter by kind: a form that loads the page again with `?kind=`, which works without JavaScript. */
function KindFilter({ kind }: { readonly kind: SecurityLogKind | undefined }) {
  const { t } = useTranslator();
  const id = useId();
  return (
    <form
      method="get"
      action="/security-log"
      className="flex flex-wrap items-end gap-2"
      data-security-log-filter=""
    >
      <div className="flex max-w-full min-w-0 flex-col gap-1.5">
        <label htmlFor={id} className="text-foreground text-sm font-medium">
          {t('account.security-log.filter.label')}
        </label>
        <select
          id={id}
          name="kind"
          defaultValue={kind ?? ''}
          className="rounded-control border-input bg-background text-foreground min-h-10 max-w-full border px-2 text-sm"
        >
          <option value="">{t('account.security-log.filter.all')}</option>
          {SECURITY_LOG_KINDS.map((each) => (
            <option key={each} value={each}>
              {kindLabel(t, each)}
            </option>
          ))}
        </select>
      </div>
      <Button type="submit" variant="outline" size="sm">
        {t('account.security-log.filter.apply')}
      </Button>
    </form>
  );
}

/**
 * The section's page, `/security-log`: its heading and line, the filter by
 * kind, and one page of the log. `preview` shows a report's outcome with
 * nothing sent, for the checks' build alone.
 */
export function SecurityLogPage({
  view,
  csrf,
  preview,
}: {
  readonly view: SecurityLogView;
  readonly csrf: string;
  /** A report's outcome the checks' build shows by `?state=`; nothing in any other. */
  readonly preview?: ReportOutcome;
}) {
  const { t } = useTranslator();
  return (
    <div className="flex flex-col gap-6" data-section="security-log">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{sectionName(t, 'security-log')}</Heading>
        <Text>{sectionIntro(t, 'security-log')}</Text>
      </div>
      <KindFilter kind={view.kind} />
      <EntryList
        view={view}
        csrf={csrf}
        {...(preview === undefined ? {} : { preview })}
      />
    </div>
  );
}
