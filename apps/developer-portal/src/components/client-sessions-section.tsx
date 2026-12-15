import { Button, Card, CardContent, CardHeader, CardTitle, FormField, Input } from '@qauth-labs/ui';
import { Dialog } from '@qauth-labs/ui/interactive';
import { useEffect, useRef, useState } from 'react';

import {
  endClientSessionFn,
  listClientRefreshFamiliesFn,
  listClientSessionsFn,
  revokeAllClientAccessFn,
  revokeClientRefreshFamilyFn,
} from '../server/actions/client-sessions';
import type {
  ClientAccessRevocation,
  ClientRefreshFamily,
  ClientSession,
  ClientSessionUser,
  OAuthClient,
  Result,
} from '../server/auth-server-client';
import { clientErrorMessage } from './client-error';

interface ClientSessionsSectionProps {
  /** The client whose sessions and refresh tokens are shown. */
  client: OAuthClient;
  /** Called when the session has expired so the page can redirect to login. */
  onUnauthenticated: () => void;
}

type ListState<Item> =
  | { status: 'loading' }
  | {
      status: 'ready';
      items: Item[];
      nextCursor: string | null;
      /** A next page is loading. */
      more: boolean;
      /** Why the last next page failed: the rows already shown stay. */
      moreError?: string;
    }
  | { status: 'error'; message: string };

/** Which list a load is for. */
type ListName = 'sessions' | 'families';

type ApiError = Parameters<typeof clientErrorMessage>[0];

/** What a confirmation is about: one session, one refresh token, or everything. */
type Pending =
  | { kind: 'session'; session: ClientSession }
  | { kind: 'family'; family: ClientRefreshFamily }
  | { kind: 'all' };

/**
 * A row of a list: the user and their times, and the action beside them while
 * they fit, under them on a narrow screen or at a large text size.
 */
const ROW = 'flex flex-wrap items-start justify-between gap-x-4 gap-y-2 py-3';

function formatTimestamp(value: number | null): string {
  if (value === null) return 'Not yet';
  return new Date(value).toLocaleString();
}

/** A user as the lists name them: the display name, or a plain word when the profile has none. */
function userName(user: ClientSessionUser): string {
  return user.displayName ?? 'Unnamed user';
}

/** A 404 from a single revocation: it ended meanwhile. */
function revokeErrorMessage(error: ApiError): string {
  return error.code === 'NOT_FOUND'
    ? 'This is no longer active: it ended or was revoked meanwhile.'
    : clientErrorMessage(error);
}

/** A 400 from a revocation of all names a confirmation that does not match. */
function revokeAllErrorMessage(error: ApiError): string {
  return error.code === 'VALIDATION_ERROR'
    ? 'The confirmation did not match the client ID. Nothing was revoked.'
    : clientErrorMessage(error);
}

/**
 * A client's sessions and refresh tokens (#625, ADR-020 §3): who is signed in
 * to the client and which grants it can still refresh, each user named by
 * their display name and opaque id, never by address. One session or one
 * refresh token is revoked after a confirmation; revoking all, which signs
 * every user out of the client, needs the client ID typed first.
 *
 * Ending a session here ends only this client's part of it: the user stays
 * signed in to QAuth and to other apps, and the client is told by
 * back-channel logout when it registered a URI for it.
 */
export function ClientSessionsSection({ client, onUnauthenticated }: ClientSessionsSectionProps) {
  const [sessions, setSessions] = useState<ListState<ClientSession>>({ status: 'loading' });
  const [families, setFamilies] = useState<ListState<ClientRefreshFamily>>({
    status: 'loading',
  });
  const [pending, setPending] = useState<Pending | null>(null);
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | undefined>(undefined);
  const [done, setDone] = useState<string | undefined>(undefined);

  /** Handle a refused call: a lapsed sign-in leaves the page, anything else is a message. */
  function refused(error: ApiError, message: (error: ApiError) => string): string | undefined {
    if (error.code === 'UNAUTHENTICATED') {
      onUnauthenticated();
      return undefined;
    }
    return message(error);
  }

  /**
   * Each list's generation: a first page starts a new one, so an answer to a
   * load of an older generation (a next page asked for before a reload or
   * before the client changed) is dropped instead of mixed in.
   */
  const generation = useRef<Record<ListName, number>>({ sessions: 0, families: 0 });

  /** The generation a load of `list` belongs to: a first page starts a new one. */
  function startLoad(list: ListName, cursor: string | undefined): number {
    if (cursor === undefined) generation.current[list] += 1;
    return generation.current[list];
  }

  async function loadSessions(cursor?: string) {
    const mine = startLoad('sessions', cursor);
    const result = await listClientSessionsFn({
      data: { clientId: client.id, ...(cursor === undefined ? {} : { cursor }) },
    });
    if (generation.current.sessions === mine) applyPage(result, cursor, setSessions);
  }

  async function loadFamilies(cursor?: string) {
    const mine = startLoad('families', cursor);
    const result = await listClientRefreshFamiliesFn({
      data: { clientId: client.id, ...(cursor === undefined ? {} : { cursor }) },
    });
    if (generation.current.families === mine) applyPage(result, cursor, setFamilies);
  }

  /**
   * Put a page in its list: the first replaces it, a later one adds to it. A
   * next page that fails keeps the rows already shown, with the reason.
   */
  function applyPage<Item>(
    result: Result<{ items: Item[]; nextCursor: string | null }>,
    cursor: string | undefined,
    set: React.Dispatch<React.SetStateAction<ListState<Item>>>
  ) {
    if (result.ok) {
      set((current) => ({
        status: 'ready',
        items:
          cursor !== undefined && current.status === 'ready'
            ? [...current.items, ...result.data.items]
            : result.data.items,
        nextCursor: result.data.nextCursor,
        more: false,
      }));
      return;
    }
    const message = refused(result.error, clientErrorMessage);
    if (message === undefined) return;
    set((current) =>
      cursor !== undefined && current.status === 'ready'
        ? { ...current, more: false, moreError: message }
        : { status: 'error', message }
    );
  }

  function reload() {
    void loadSessions();
    void loadFamilies();
  }

  // Reload whenever the client changes. The loaders close over `client.id`.
  useEffect(() => {
    reload();
  }, [client.id]);

  function open(next: Pending) {
    setActionError(undefined);
    setDone(undefined);
    setTyped('');
    setPending(next);
  }

  async function confirm() {
    if (pending === null) return;
    setBusy(true);
    setActionError(undefined);
    let result: Result<unknown>;
    if (pending.kind === 'session') {
      result = await endClientSessionFn({
        data: { clientId: client.id, sessionId: pending.session.sessionId },
      });
    } else if (pending.kind === 'family') {
      result = await revokeClientRefreshFamilyFn({
        data: { clientId: client.id, familyId: pending.family.familyId },
      });
    } else {
      result = await revokeAllClientAccessFn({ data: { clientId: client.id, confirm: typed } });
    }
    setBusy(false);
    if (result.ok) {
      if (pending.kind === 'all') {
        const revoked = result.data as ClientAccessRevocation;
        setDone(
          `Revoked ${revoked.revokedRefreshTokens} refresh ${revoked.revokedRefreshTokens === 1 ? 'token' : 'tokens'} and ended ${revoked.endedSessions} ${revoked.endedSessions === 1 ? 'session' : 'sessions'}. Every user must sign in to this client again.`
        );
      }
      setPending(null);
      reload();
      return;
    }
    const message = refused(
      result.error,
      pending.kind === 'all' ? revokeAllErrorMessage : revokeErrorMessage
    );
    if (message !== undefined) setActionError(message);
    // What ended meanwhile leaves the lists too.
    if (pending.kind !== 'all' && result.error.code === 'NOT_FOUND') reload();
  }

  const confirmed = typed === client.clientId;

  return (
    <Card className="mt-6">
      <CardHeader>
        <CardTitle>Sessions</CardTitle>
      </CardHeader>
      <CardContent>
        <p className="text-body mb-4 text-sm">
          Who is signed in to this client, and which sign-ins it can still refresh. Ending one signs
          the user out of this client only: they stay signed in to other apps.
        </p>

        {done ? (
          <p
            role="status"
            className="rounded-control bg-success-surface text-success mb-4 px-3 py-2 text-sm"
          >
            {done}
          </p>
        ) : null}

        <h4 className="text-foreground mb-2 text-sm font-semibold">Signed-in sessions</h4>
        <ListView
          state={sessions}
          label="Signed-in sessions"
          empty="No one is signed in to this client."
          noun="sessions"
          onMore={(cursor) => {
            setSessions((current) =>
              current.status === 'ready'
                ? { ...current, more: true, moreError: undefined }
                : current
            );
            void loadSessions(cursor);
          }}
          render={(session) => (
            <li key={session.sessionId} className={ROW}>
              <UserLine user={session.user}>
                Signed in {formatTimestamp(session.signedInAt)} · Here since{' '}
                {formatTimestamp(session.firstSeenAt)} · Ends {formatTimestamp(session.expiresAt)}
              </UserLine>
              <Button
                type="button"
                variant="outline"
                aria-label={`End the session of ${userName(session.user)}`}
                onClick={() => open({ kind: 'session', session })}
              >
                End
              </Button>
            </li>
          )}
        />

        <h4 className="text-foreground mt-6 mb-2 text-sm font-semibold">Refresh tokens</h4>
        <ListView
          state={families}
          label="Refresh tokens"
          empty="This client holds no active refresh token."
          noun="refresh tokens"
          onMore={(cursor) => {
            setFamilies((current) =>
              current.status === 'ready'
                ? { ...current, more: true, moreError: undefined }
                : current
            );
            void loadFamilies(cursor);
          }}
          render={(family) => (
            <li key={family.familyId} className={ROW}>
              <UserLine user={family.user}>
                Granted {formatTimestamp(family.createdAt)} · Last refreshed{' '}
                {formatTimestamp(family.lastUsedAt)} · Expires {formatTimestamp(family.expiresAt)}
                {family.scopes.length > 0 ? ` · ${family.scopes.join(' ')}` : ''}
              </UserLine>
              <Button
                type="button"
                variant="outline"
                aria-label={`Revoke the refresh token of ${userName(family.user)}`}
                onClick={() => open({ kind: 'family', family })}
              >
                Revoke
              </Button>
            </li>
          )}
        />

        <div className="border-destructive/40 rounded-control mt-6 border p-4">
          <h4 className="text-foreground text-sm font-semibold">Revoke all access</h4>
          <p className="text-body mt-1 mb-3 text-sm">
            Ends every session and revokes every refresh token of this client at once: every user
            must sign in to it again.
          </p>
          <Button type="button" variant="destructive" onClick={() => open({ kind: 'all' })}>
            Revoke all access…
          </Button>
        </div>
      </CardContent>

      {pending !== null ? (
        <Dialog
          variant="alertdialog"
          title={
            pending.kind === 'session'
              ? 'End this session?'
              : pending.kind === 'family'
                ? 'Revoke this refresh token?'
                : 'Revoke all access to this client?'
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
                Cancel
              </Button>
              <Button
                type="button"
                variant="destructive"
                disabled={busy || (pending.kind === 'all' && !confirmed)}
                onClick={() => void confirm()}
              >
                {busy
                  ? 'Revoking…'
                  : pending.kind === 'session'
                    ? 'End session'
                    : pending.kind === 'family'
                      ? 'Revoke token'
                      : 'Revoke all access'}
              </Button>
            </>
          }
        >
          {pending.kind === 'session' ? (
            <p>
              <strong>{userName(pending.session.user)}</strong> is signed out of this client: its
              refresh tokens from this sign-in stop working, and the client is told to end its own
              session. They stay signed in to other apps and can sign in here again.
            </p>
          ) : null}
          {pending.kind === 'family' ? (
            <p>
              The refresh token of <strong>{userName(pending.family.user)}</strong> stops working at
              once: the client must ask them to sign in again to get a new one.
            </p>
          ) : null}
          {pending.kind === 'all' ? (
            <>
              <p>
                Every session of <strong>{client.name}</strong> ends and every refresh token it
                holds is revoked: every user must sign in to it again. This cannot be undone.
              </p>
              <FormField
                label={`Type the client ID, ${client.clientId}, to confirm`}
                htmlFor="client-sessions-confirm"
              >
                <Input
                  id="client-sessions-confirm"
                  name="confirm"
                  autoComplete="off"
                  spellCheck={false}
                  value={typed}
                  onChange={(e) => setTyped(e.target.value)}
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
    </Card>
  );
}

/** A user's name and opaque id, and a line of times under them. */
function UserLine({ user, children }: { user: ClientSessionUser; children: React.ReactNode }) {
  return (
    <div className="min-w-0 flex-1 basis-60">
      <p className="text-foreground text-sm font-medium wrap-anywhere">{userName(user)}</p>
      <p className="text-muted-foreground mt-0.5 font-mono text-xs wrap-anywhere">{user.id}</p>
      <p className="text-muted-foreground mt-0.5 text-xs">{children}</p>
    </div>
  );
}

/** One list of the section: its loading, error and empty states, its rows and its next page. */
function ListView<Item>({
  state,
  label,
  empty,
  noun,
  render,
  onMore,
}: {
  state: ListState<Item>;
  label: string;
  empty: string;
  noun: string;
  render: (item: Item) => React.ReactNode;
  onMore: (cursor: string) => void;
}) {
  if (state.status === 'loading') {
    return <p className="text-muted-foreground text-sm">Loading {noun}…</p>;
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
  return (
    <>
      <ul className="divide-border divide-y" aria-label={label}>
        {state.items.map(render)}
      </ul>
      {state.nextCursor !== null ? (
        <Button
          type="button"
          variant="outline"
          className="mt-2"
          disabled={state.more}
          onClick={() => {
            if (state.nextCursor !== null) onMore(state.nextCursor);
          }}
        >
          {state.more ? 'Loading…' : `Show more ${noun}`}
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
