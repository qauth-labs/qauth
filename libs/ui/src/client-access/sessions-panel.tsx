import { type ReactNode, useState } from 'react';

import { useTranslator } from '../i18n';
import { Dialog } from '../interactive/dialog';
import { Button } from '../primitives/button';
import { FormField } from '../primitives/form-field';
import { Input } from '../primitives/input';
import type {
  ClientAccessList,
  ClientAccessOutcome,
  ClientAccessRevocationResult,
  ClientAccessTime,
  ClientAccessUser,
  ClientRefreshFamilyRow,
  ClientSessionRow,
} from './types';

/** Which list of the panel a next page is for. */
export type ClientAccessListName = 'sessions' | 'families';

export interface ClientSessionsPanelProps {
  /** The client's name, which the revocation of all access names. */
  readonly clientName: string;
  /** The OAuth client_id, which a typed confirmation of revoking all access asks for. */
  readonly clientId: string;
  readonly sessions: ClientAccessList<ClientSessionRow>;
  readonly families: ClientAccessList<ClientRefreshFamilyRow>;
  /** Load the next page of `list` from `cursor`. */
  readonly onMore: (list: ClientAccessListName, cursor: string) => void;
  readonly endSession: (
    session: ClientSessionRow
  ) => Promise<ClientAccessOutcome>;
  readonly revokeFamily: (
    family: ClientRefreshFamilyRow
  ) => Promise<ClientAccessOutcome>;
  /** Revoke all access: `typed` is the confirmation typed, empty where the surface reviews it. */
  readonly revokeAll: (
    typed: string
  ) => Promise<ClientAccessOutcome<ClientAccessRevocationResult>>;
  /** The lists changed: load them again. */
  readonly onChanged: () => void;
  /** A time as the surface shows it. */
  readonly formatTime: (value: ClientAccessTime) => string;
  /**
   * How revoking all access is confirmed: `typed`, the client ID typed in a dialog (the developer
   * portal); `review`, by the surface's own review of the change, which asks the admin's passkey
   * (the admin console's step-up, ADR-020 Appendix).
   */
  readonly revokeAllConfirmation?: 'typed' | 'review';
  /** Show the lists alone, with nothing to revoke. */
  readonly readOnly?: boolean;
}

/** What a confirmation is about: one session, one refresh token, or everything. */
type Pending =
  | { readonly kind: 'session'; readonly session: ClientSessionRow }
  | { readonly kind: 'family'; readonly family: ClientRefreshFamilyRow }
  | { readonly kind: 'all' };

/**
 * A row of a list: the user and their times, and the action beside them while they fit, under
 * them on a narrow screen or at a large text size.
 */
const ROW = 'flex flex-wrap items-start justify-between gap-x-4 gap-y-2 py-3';

/**
 * A client's sessions and refresh tokens (#625, DEV-05, ADR-020 §3), the panel the developer
 * portal and the admin console both show (#701): who is signed in to the client and which grants
 * it can still refresh, each user named by their display name and opaque id, never by address.
 * One session or one refresh token is revoked after a confirmation; revoking all, which signs
 * every user out of the client, is confirmed as the surface asks.
 *
 * Ending a session here ends only this client's part of it: the user stays signed in to QAuth and
 * to other apps, and the client is told by back-channel logout when it registered a URI for it.
 */
export function ClientSessionsPanel({
  clientName,
  clientId,
  sessions,
  families,
  onMore,
  endSession,
  revokeFamily,
  revokeAll,
  onChanged,
  formatTime,
  revokeAllConfirmation = 'typed',
  readOnly = false,
}: ClientSessionsPanelProps) {
  const { t, rich } = useTranslator();
  const [pending, setPending] = useState<Pending | null>(null);
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | undefined>(undefined);
  const [done, setDone] = useState<string | undefined>(undefined);
  // An error of a revocation of all that no dialog shows: the surface's review confirmed it.
  const [allError, setAllError] = useState<string | undefined>(undefined);

  const time = (value: ClientAccessTime | null) =>
    value === null ? t('ui.client-sessions.not-yet') : formatTime(value);
  const userName = (user: ClientAccessUser) =>
    user.displayName ?? t('ui.client-sessions.unnamed');

  function open(next: Pending) {
    setActionError(undefined);
    setAllError(undefined);
    setDone(undefined);
    setTyped('');
    if (next.kind === 'all' && revokeAllConfirmation === 'review') {
      void confirm(next);
      return;
    }
    setPending(next);
  }

  async function confirm(what: Pending) {
    setBusy(true);
    setActionError(undefined);
    let outcome: ClientAccessOutcome<unknown>;
    if (what.kind === 'session') outcome = await endSession(what.session);
    else if (what.kind === 'family') outcome = await revokeFamily(what.family);
    else
      outcome = await revokeAll(revokeAllConfirmation === 'typed' ? typed : '');
    setBusy(false);
    if (outcome.ok) {
      if (what.kind === 'all') {
        const revoked = outcome.value as ClientAccessRevocationResult;
        setDone(
          t('ui.client-sessions.revoked-all', {
            tokens: revoked.revokedRefreshTokens,
            sessions: revoked.endedSessions,
          })
        );
      }
      setPending(null);
      onChanged();
      return;
    }
    if (outcome.message !== undefined) {
      if (pending === null && what.kind === 'all') setAllError(outcome.message);
      else setActionError(outcome.message);
    }
    // What ended meanwhile leaves the lists too.
    if (outcome.changed === true) onChanged();
  }

  const confirmed = typed === clientId;

  return (
    <div data-client-sessions="">
      <p className="text-body mb-4 text-sm">{t('ui.client-sessions.intro')}</p>

      {done ? (
        <p
          role="status"
          className="rounded-control bg-success-surface text-success mb-4 px-3 py-2 text-sm"
        >
          {done}
        </p>
      ) : null}

      <h4 className="text-foreground mb-2 text-sm font-semibold">
        {t('ui.client-sessions.sessions')}
      </h4>
      <ListView
        state={sessions}
        label={t('ui.client-sessions.sessions')}
        empty={t('ui.client-sessions.sessions-empty')}
        loading={t('ui.client-sessions.sessions-loading')}
        moreLabel={t('ui.client-sessions.sessions-more')}
        onMore={(cursor) => onMore('sessions', cursor)}
        render={(session) => (
          <li key={session.sessionId} className={ROW}>
            <UserLine user={session.user} name={userName(session.user)}>
              {t('ui.client-sessions.session-times', {
                signedIn: time(session.signedInAt),
                since: time(session.firstSeenAt),
                ends: time(session.expiresAt),
              })}
            </UserLine>
            {readOnly ? null : (
              <Button
                type="button"
                variant="outline"
                aria-label={t('ui.client-sessions.end-label', {
                  person: userName(session.user),
                })}
                disabled={busy}
                onClick={() => open({ kind: 'session', session })}
              >
                {t('ui.client-sessions.end')}
              </Button>
            )}
          </li>
        )}
      />

      <h4 className="text-foreground mt-6 mb-2 text-sm font-semibold">
        {t('ui.client-sessions.families')}
      </h4>
      <ListView
        state={families}
        label={t('ui.client-sessions.families')}
        empty={t('ui.client-sessions.families-empty')}
        loading={t('ui.client-sessions.families-loading')}
        moreLabel={t('ui.client-sessions.families-more')}
        onMore={(cursor) => onMore('families', cursor)}
        render={(family) => (
          <li key={family.familyId} className={ROW}>
            <UserLine user={family.user} name={userName(family.user)}>
              {t('ui.client-sessions.family-times', {
                granted: time(family.createdAt),
                refreshed: time(family.lastUsedAt),
                expires: time(family.expiresAt),
              })}
              {family.scopes.length > 0 ? ` · ${family.scopes.join(' ')}` : ''}
            </UserLine>
            {readOnly ? null : (
              <Button
                type="button"
                variant="outline"
                aria-label={t('ui.client-sessions.revoke-label', {
                  person: userName(family.user),
                })}
                disabled={busy}
                onClick={() => open({ kind: 'family', family })}
              >
                {t('ui.client-sessions.revoke')}
              </Button>
            )}
          </li>
        )}
      />

      {readOnly ? null : (
        <div className="border-destructive/40 rounded-control mt-6 border p-4">
          <h4 className="text-foreground text-sm font-semibold">
            {t('ui.client-sessions.all-heading')}
          </h4>
          <p className="text-body mt-1 mb-3 text-sm">
            {t('ui.client-sessions.all-body')}
          </p>
          <Button
            type="button"
            variant="destructive"
            disabled={busy}
            onClick={() => open({ kind: 'all' })}
          >
            {t('ui.client-sessions.all-open')}
          </Button>
          {allError === undefined ? null : (
            <p role="alert" className="text-destructive mt-2 text-sm">
              {allError}
            </p>
          )}
        </div>
      )}

      {pending !== null ? (
        <Dialog
          variant="alertdialog"
          title={
            pending.kind === 'session'
              ? t('ui.client-sessions.session-title')
              : pending.kind === 'family'
                ? t('ui.client-sessions.family-title')
                : t('ui.client-sessions.all-title')
          }
          dismissible={!busy}
          onClose={() => setPending(null)}
          footer={
            <>
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => setPending(null)}
              >
                {t('ui.client-sessions.cancel')}
              </Button>
              <Button
                type="button"
                variant="destructive"
                disabled={busy || (pending.kind === 'all' && !confirmed)}
                onClick={() => void confirm(pending)}
              >
                {busy
                  ? t('ui.client-sessions.revoking')
                  : pending.kind === 'session'
                    ? t('ui.client-sessions.session-confirm')
                    : pending.kind === 'family'
                      ? t('ui.client-sessions.family-confirm')
                      : t('ui.client-sessions.all-confirm')}
              </Button>
            </>
          }
        >
          {pending.kind === 'session' ? (
            <p>
              {rich('ui.client-sessions.session-body', {
                person: userName(pending.session.user),
                strong: (chunks) => <strong>{chunks}</strong>,
              })}
            </p>
          ) : null}
          {pending.kind === 'family' ? (
            <p>
              {rich('ui.client-sessions.family-body', {
                person: userName(pending.family.user),
                strong: (chunks) => <strong>{chunks}</strong>,
              })}
            </p>
          ) : null}
          {pending.kind === 'all' ? (
            <>
              <p>
                {rich('ui.client-sessions.all-dialog-body', {
                  client: clientName,
                  strong: (chunks) => <strong>{chunks}</strong>,
                })}
              </p>
              <FormField
                label={t('ui.client-sessions.all-typed', { clientId })}
                htmlFor="client-sessions-confirm"
              >
                <Input
                  id="client-sessions-confirm"
                  name="confirm"
                  autoComplete="off"
                  spellCheck={false}
                  value={typed}
                  onChange={(event) => setTyped(event.target.value)}
                  disabled={busy}
                />
              </FormField>
            </>
          ) : null}
          {actionError ? (
            <p role="alert" className="text-destructive text-sm">
              {actionError}
            </p>
          ) : null}
        </Dialog>
      ) : null}
    </div>
  );
}

/** A user's name and opaque id, and a line of times under them. */
function UserLine({
  user,
  name,
  children,
}: {
  readonly user: ClientAccessUser;
  readonly name: string;
  readonly children: ReactNode;
}) {
  return (
    <div className="min-w-0 flex-1 basis-60">
      <p className="text-foreground text-sm font-medium wrap-anywhere">
        {name}
      </p>
      <p className="text-muted-foreground mt-0.5 font-mono text-xs wrap-anywhere">
        {user.id}
      </p>
      <p className="text-muted-foreground mt-0.5 text-xs">{children}</p>
    </div>
  );
}

/** One list of the panel: its loading, error and empty states, its rows and its next page. */
function ListView<Item>({
  state,
  label,
  empty,
  loading,
  moreLabel,
  render,
  onMore,
}: {
  readonly state: ClientAccessList<Item>;
  readonly label: string;
  readonly empty: string;
  readonly loading: string;
  readonly moreLabel: string;
  readonly render: (item: Item) => ReactNode;
  readonly onMore: (cursor: string) => void;
}) {
  const { t } = useTranslator();
  if (state.status === 'loading') {
    return <p className="text-muted-foreground text-sm">{loading}</p>;
  }
  if (state.status === 'error') {
    return (
      <p
        role="alert"
        className="rounded-control bg-destructive-surface text-destructive px-3 py-2 text-sm"
      >
        {state.message}
      </p>
    );
  }
  if (state.items.length === 0) {
    return <p className="text-muted-foreground text-sm">{empty}</p>;
  }
  const { nextCursor } = state;
  return (
    <>
      <ul className="divide-border divide-y" aria-label={label}>
        {state.items.map(render)}
      </ul>
      {nextCursor !== null ? (
        <Button
          type="button"
          variant="outline"
          className="mt-2"
          disabled={state.more === true}
          onClick={() => onMore(nextCursor)}
        >
          {state.more === true
            ? t('ui.client-sessions.more-loading')
            : moreLabel}
        </Button>
      ) : null}
      {state.moreError === undefined ? null : (
        <p
          role="alert"
          className="rounded-control bg-destructive-surface text-destructive mt-2 px-3 py-2 text-sm"
        >
          {state.moreError}
        </p>
      )}
    </>
  );
}
