import {
  Alert,
  Button,
  Heading,
  KeyValueList,
  Link,
  Text,
} from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { Checkbox, Dialog } from '@qauth-labs/ui/interactive';
import { useEffect, useId, useRef, useState } from 'react';

import type { ActionResult } from '../server/account-actions';
import { ActionOutcome, useAccountAction } from './account-action';
import { sectionName } from './console-shell';
import { sectionIntro } from './section';
import {
  type ConsoleSession,
  type ConsoleSessions,
  SESSION_END_ACTION,
  type SessionLocation,
  SESSIONS_END_ALL_ACTION,
  SESSIONS_END_OTHERS_ACTION,
  SESSIONS_SHOWN,
} from './sessions-data';
import { useHydrated } from './sign-in-methods';

/**
 * THE SESSIONS SECTION (#688, ACC-06; ADR-017 Decision 8, ADR-020 §3): every
 * browser and device where the person is signed in, the most recently used
 * first, and the ways to end them.
 *
 * - Each session shows its device (a label from the user agent), its
 *   approximate location (from the realm's offline database, or "Unknown"),
 *   when it started and when it was last used, and "This session" on the one
 *   this browser signed in through. Every other one has a sign-out of its
 *   own, which needs no confirmation: it only takes access away, and asks
 *   for no recent sign-in.
 * - "Sign out everywhere" opens a confirmation dialog first, which holds the
 *   focus while it is open and gives it back to the button when it closes. It
 *   ends every session and stops every app's renewals; with "Stay signed in
 *   on this browser", every session but this one. Signed out everywhere, the
 *   page signs this browser out of the console too; kept, the console signs
 *   in again through the realm's session, as after a password change.
 * - Neither ends the agents the person allowed (#1726). The page and the dialog
 *   say so, and where the person ends one.
 *
 * Every change runs on the console's server (`server/sessions.ts`).
 */

/** The country `code` in the page's language, or the code where the browser has no name for it. */
function countryName(locale: string, code: string): string {
  try {
    return new Intl.DisplayNames([locale], { type: 'region' }).of(code) ?? code;
  } catch {
    return code;
  }
}

/** Where a session started, in words: a region and a country, a country, or "Unknown". */
export function locationText(
  translator: Pick<Translator, 't' | 'locale'>,
  location: SessionLocation | undefined
): string {
  const { t, locale } = translator;
  if (location === undefined) return t('account.sessions.location.unknown');
  const country = countryName(locale, location.country);
  return location.region === undefined
    ? country
    : t('account.sessions.location.region', {
        region: location.region,
        country,
      });
}

/**
 * A session's time: a date and a time with their zone, in the reader's own
 * zone once the page runs in their browser, in UTC in the server's render
 * (which knows no reader's zone), so the two renders agree when it hydrates.
 */
function SessionTime({ at }: { readonly at: string }) {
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

/** One session: its device, where and when, and its sign-out unless it is this browser's. */
function SessionEntry({
  session,
  onEnd,
  busy,
}: {
  readonly session: ConsoleSession;
  readonly onEnd: (session: ConsoleSession) => void;
  readonly busy: boolean;
}) {
  const translator = useTranslator();
  const { t } = translator;
  const headingId = useId();
  return (
    <li
      aria-labelledby={headingId}
      data-session={session.id}
      {...(session.current ? { 'data-current-session': '' } : {})}
      className="border-border rounded-surface flex flex-col gap-3 border p-4"
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Heading level={3} id={headingId}>
          {session.device}
        </Heading>
        {session.current ? (
          <span className="border-border text-foreground rounded-full border px-2 py-0.5 text-xs font-medium">
            {t('account.sessions.this-session')}
          </span>
        ) : null}
      </div>
      <KeyValueList
        items={[
          {
            key: 'location',
            label: t('account.sessions.location'),
            value: locationText(translator, session.location),
          },
          {
            key: 'created',
            label: t('account.sessions.created'),
            value: <SessionTime at={session.createdAt} />,
          },
          {
            key: 'last-seen',
            label: t('account.sessions.last-seen'),
            value: <SessionTime at={session.lastSeenAt} />,
          },
        ]}
      />
      {session.current ? (
        <Text size="sm" tone="muted">
          {t('account.sessions.this-session.note')}
        </Text>
      ) : (
        <div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            aria-describedby={headingId}
            disabled={busy}
            onClick={() => onEnd(session)}
          >
            {t('account.sessions.end')}
          </Button>
        </div>
      )}
    </li>
  );
}

/** What ending one session said, and about which device. */
export interface EndOutcome {
  readonly device: string;
  readonly result: ActionResult;
}

/** What a finished end of one session says. */
function EndMessage({ outcome }: { readonly outcome: EndOutcome }) {
  const { t } = useTranslator();
  const { result, device } = outcome;
  if (result.kind === 'done') {
    return (
      <Alert variant="success">{t('account.sessions.ended', { device })}</Alert>
    );
  }
  if (result.kind === 'refused' && result.code === 'not_found') {
    return (
      <Alert variant="info">
        {t('account.sessions.already-ended', { device })}
      </Alert>
    );
  }
  return <ActionOutcome result={result} />;
}

/** Whether a finished end took the session off the list: it ended, now or before. */
const isGone = (result: ActionResult) =>
  result.kind === 'done' ||
  (result.kind === 'refused' && result.code === 'not_found');

/** The person's sessions, each with what it shows and its sign-out. */
function SessionList({
  sessions,
  csrf,
  preview,
}: {
  readonly sessions: ConsoleSessions;
  readonly csrf: string;
  readonly preview?: EndOutcome;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const { state, run } = useAccountAction(csrf);
  const [ended, setEnded] = useState<ReadonlySet<string>>(() => new Set());
  const [outcome, setOutcome] = useState<EndOutcome | undefined>(preview);
  const outcomeRef = useRef<HTMLDivElement>(null);
  const answered = useRef(false);

  // The ended session's button is gone with it: the focus goes to what the page says.
  useEffect(() => {
    if (outcome !== undefined && answered.current) outcomeRef.current?.focus();
  }, [outcome]);

  const end = (session: ConsoleSession) => {
    void run(SESSION_END_ACTION, { sessionId: session.id }).then((result) => {
      if (isGone(result)) setEnded((ids) => new Set([...ids, session.id]));
      answered.current = true;
      setOutcome({ device: session.device, result });
    });
  };

  const shown = sessions.items.filter((session) => !ended.has(session.id));
  const running = state.kind === 'running';
  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-session-list=""
    >
      <Heading level={2} id={headingId}>
        {t('account.sessions.list.heading')}
      </Heading>
      {outcome === undefined ? null : (
        <div
          ref={outcomeRef}
          tabIndex={-1}
          data-session-outcome=""
          className="outline-none"
        >
          <EndMessage outcome={outcome} />
        </div>
      )}
      {running ? (
        <Text role="status" size="sm" tone="muted">
          {t('account.action.working')}
        </Text>
      ) : null}
      {shown.length === 0 ? (
        <Text>{t('account.sessions.none')}</Text>
      ) : (
        <ul className="flex flex-col gap-3">
          {shown.map((session) => (
            <SessionEntry
              key={session.id}
              session={session}
              onEnd={end}
              busy={running}
            />
          ))}
        </ul>
      )}
      {sessions.more ? (
        <Text size="sm" tone="muted">
          {t('account.sessions.more', { count: SESSIONS_SHOWN })}
        </Text>
      ) : null}
    </section>
  );
}

/** The heading's id of the sign-out everywhere block, which names it. */
const EVERYWHERE_ID = 'sign-out-everywhere';

/**
 * "Sign out everywhere": the button, and the dialog it opens, which asks
 * before anything ends and whether to stay signed in on this browser.
 */
function SignOutEverywhere({ csrf }: { readonly csrf: string }) {
  const { t } = useTranslator();
  const [open, setOpen] = useState(false);
  const signOutForm = useRef<HTMLFormElement>(null);

  return (
    <section
      aria-labelledby={`${EVERYWHERE_ID}-heading`}
      data-sign-out-everywhere=""
      className="flex flex-col gap-3"
    >
      <Heading level={2} id={`${EVERYWHERE_ID}-heading`}>
        {t('account.sessions.everywhere.heading')}
      </Heading>
      <Text tone="muted">{t('account.sessions.everywhere.lead')}</Text>
      <div>
        <Button
          type="button"
          variant="destructive"
          onClick={() => setOpen(true)}
        >
          {t('account.sessions.everywhere.open')}
        </Button>
      </div>
      <form ref={signOutForm} method="post" action="/auth/logout" hidden>
        <input type="hidden" name="csrf" value={csrf} />
      </form>
      {open ? (
        // Mounted for each opening: it starts with this browser not kept and no answer.
        <SignOutEverywhereDialog
          csrf={csrf}
          onClose={() => setOpen(false)}
          signOutHere={() => signOutForm.current?.submit()}
        />
      ) : null}
    </section>
  );
}

/**
 * The dialog of "Sign out everywhere": it ends every session, or every one
 * but this browser's, and says what follows. Once every session ended, this
 * browser's too, `signOutHere` signs the console out.
 */
function SignOutEverywhereDialog({
  csrf,
  onClose,
  signOutHere,
}: {
  readonly csrf: string;
  readonly onClose: () => void;
  readonly signOutHere: () => void;
}) {
  const { t } = useTranslator();
  const { state, run } = useAccountAction(csrf);
  const [keep, setKeep] = useState(false);
  const [signingOut, setSigningOut] = useState(false);

  const result = state.kind === 'finished' ? state.result : undefined;
  // Following a sign-in, or signing out: the page is leaving, and nothing more is pressed.
  const leaving =
    signingOut ||
    result?.kind === 'renewSignIn' ||
    result?.kind === 'signInAgain';
  const pending = state.kind === 'running' || leaving;

  const confirm = () => {
    void run(keep ? SESSIONS_END_OTHERS_ACTION : SESSIONS_END_ALL_ACTION).then(
      (answer) => {
        if (answer.kind === 'done' && answer.name === SESSIONS_END_ALL_ACTION) {
          // Every session ended, this browser's too: the console's sign-out
          // drops its own and goes through the realm's end-session endpoint.
          setSigningOut(true);
          signOutHere();
        }
      }
    );
  };

  return (
    <Dialog
      variant="alertdialog"
      title={t('account.sessions.everywhere.dialog.title')}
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
            {t('account.sessions.everywhere.dialog.cancel')}
          </Button>
          <Button
            type="button"
            variant="destructive"
            onClick={confirm}
            loading={pending}
          >
            {keep
              ? t('account.sessions.everywhere.dialog.confirm-others')
              : t('account.sessions.everywhere.dialog.confirm')}
          </Button>
        </>
      }
    >
      <p>{t('account.sessions.everywhere.dialog.body')}</p>
      <Checkbox
        name="keepCurrent"
        checked={keep}
        onChange={setKeep}
        disabled={pending}
        description={t('account.sessions.everywhere.dialog.keep.description')}
      >
        {t('account.sessions.everywhere.dialog.keep')}
      </Checkbox>
      {signingOut ? (
        <Alert variant="info">
          {t('account.sessions.everywhere.signing-out')}
        </Alert>
      ) : result?.kind === 'renewSignIn' ? (
        // Before the change, for a token that names this browser's
        // session, or after it, for the console's own ended refresh
        // token: either way the console signs in again, asking nothing.
        <Alert variant="info">
          {t('account.sessions.everywhere.renewing')}{' '}
          <a href={result.url}>{t('account.action.renewing-link')}</a>
        </Alert>
      ) : result === undefined ? null : (
        <ActionOutcome result={result} />
      )}
    </Dialog>
  );
}

/**
 * The section's page, `/sessions`: its heading and line, the person's
 * sessions, and "Sign out everywhere". `preview` shows the outcome of ending
 * one with nothing sent, for the checks' build alone.
 */
export function SessionsPage({
  sessions,
  csrf,
  preview,
}: {
  readonly sessions: ConsoleSessions;
  readonly csrf: string;
  /** An end's outcome the checks' build shows by `?state=`; nothing in any other. */
  readonly preview?: EndOutcome;
}) {
  const { t } = useTranslator();
  return (
    <div className="flex flex-col gap-6" data-section="sessions">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{sectionName(t, 'sessions')}</Heading>
        <Text>{sectionIntro(t, 'sessions')}</Text>
        <Text tone="muted">
          {t('account.sessions.agents')}{' '}
          <Link href="/connected-apps">
            {t('account.sessions.agents.link')}
          </Link>
        </Text>
      </div>
      <SessionList
        sessions={sessions}
        csrf={csrf}
        {...(preview === undefined ? {} : { preview })}
      />
      <SignOutEverywhere csrf={csrf} />
    </div>
  );
}
