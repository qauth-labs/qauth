import { Card, CardContent, CardHeader, CardTitle } from '@qauth-labs/ui';
import {
  type ClientAccessList,
  type ClientAccessListName,
  type ClientAccessOutcome,
  ClientSessionsPanel,
} from '@qauth-labs/ui/client-access';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { useEffect, useRef, useState } from 'react';

import {
  endClientSessionFn,
  listClientRefreshFamiliesFn,
  listClientSessionsFn,
  revokeAllClientAccessFn,
  revokeClientRefreshFamilyFn,
} from '../server/actions/client-sessions';
import type {
  ClientRefreshFamily,
  ClientSession,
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

type ApiError = Parameters<typeof clientErrorMessage>[0];

function formatTimestamp(value: number | string): string {
  return new Date(value).toLocaleString();
}

/**
 * A client's sessions and refresh tokens (#625, ADR-020 §3): the shared panel of
 * `@qauth-labs/ui/client-access`, which the admin console shows too (#701), on the developer
 * API's calls. Revoking all needs the client ID typed first. A single revocation answered 404
 * ended meanwhile, so the lists load again.
 */
export function ClientSessionsSection({
  client,
  onUnauthenticated,
}: ClientSessionsSectionProps) {
  const { t } = useTranslator();
  const [sessions, setSessions] = useState<ClientAccessList<ClientSession>>({
    status: 'loading',
  });
  const [families, setFamilies] = useState<
    ClientAccessList<ClientRefreshFamily>
  >({
    status: 'loading',
  });

  /** Handle a refused call: a lapsed sign-in leaves the page, anything else is a message. */
  function refused(
    error: ApiError,
    message: (error: ApiError) => string
  ): string | undefined {
    if (error.code === 'UNAUTHENTICATED') {
      onUnauthenticated();
      return undefined;
    }
    return message(error);
  }

  /**
   * Each list's generation: a first page starts a new one, so an answer to a load of an older
   * generation (a next page asked for before a reload or before the client changed) is dropped
   * instead of mixed in.
   */
  const generation = useRef<Record<ClientAccessListName, number>>({
    sessions: 0,
    families: 0,
  });

  /** The generation a load of `list` belongs to: a first page starts a new one. */
  function startLoad(
    list: ClientAccessListName,
    cursor: string | undefined
  ): number {
    if (cursor === undefined) generation.current[list] += 1;
    return generation.current[list];
  }

  async function loadSessions(cursor?: string) {
    const mine = startLoad('sessions', cursor);
    const result = await listClientSessionsFn({
      data: {
        clientId: client.id,
        ...(cursor === undefined ? {} : { cursor }),
      },
    });
    if (generation.current.sessions === mine)
      applyPage(result, cursor, setSessions);
  }

  async function loadFamilies(cursor?: string) {
    const mine = startLoad('families', cursor);
    const result = await listClientRefreshFamiliesFn({
      data: {
        clientId: client.id,
        ...(cursor === undefined ? {} : { cursor }),
      },
    });
    if (generation.current.families === mine)
      applyPage(result, cursor, setFamilies);
  }

  /**
   * Put a page in its list: the first replaces it, a later one adds to it. A next page that
   * fails keeps the rows already shown, with the reason.
   */
  function applyPage<Item>(
    result: Result<{ items: Item[]; nextCursor: string | null }>,
    cursor: string | undefined,
    set: React.Dispatch<React.SetStateAction<ClientAccessList<Item>>>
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

  /** A single revocation's answer as the panel takes it: a 404 ended meanwhile. */
  function revoked(result: Result<unknown>): ClientAccessOutcome {
    if (result.ok) return { ok: true, value: undefined };
    const message = refused(result.error, (error) =>
      error.code === 'NOT_FOUND'
        ? t('ui.client-sessions.error.gone')
        : clientErrorMessage(error)
    );
    return {
      ok: false,
      ...(message === undefined ? {} : { message }),
      changed: result.error.code === 'NOT_FOUND',
    };
  }

  return (
    <Card className="mt-6">
      <CardHeader>
        <CardTitle>Sessions</CardTitle>
      </CardHeader>
      <CardContent>
        <ClientSessionsPanel
          clientName={client.name}
          clientId={client.clientId}
          sessions={sessions}
          families={families}
          formatTime={formatTimestamp}
          onChanged={reload}
          onMore={(list, cursor) => {
            const set = list === 'sessions' ? setSessions : setFamilies;
            (
              set as React.Dispatch<
                React.SetStateAction<ClientAccessList<unknown>>
              >
            )((current) =>
              current.status === 'ready'
                ? { ...current, more: true, moreError: undefined }
                : current
            );
            void (list === 'sessions'
              ? loadSessions(cursor)
              : loadFamilies(cursor));
          }}
          endSession={async (session) =>
            revoked(
              await endClientSessionFn({
                data: { clientId: client.id, sessionId: session.sessionId },
              })
            )
          }
          revokeFamily={async (family) =>
            revoked(
              await revokeClientRefreshFamilyFn({
                data: { clientId: client.id, familyId: family.familyId },
              })
            )
          }
          revokeAll={async (typed) => {
            const result = await revokeAllClientAccessFn({
              data: { clientId: client.id, confirm: typed },
            });
            if (result.ok) return { ok: true, value: result.data };
            const message = refused(result.error, (error) =>
              error.code === 'VALIDATION_ERROR'
                ? t('ui.client-sessions.error.mismatch')
                : clientErrorMessage(error)
            );
            return { ok: false, ...(message === undefined ? {} : { message }) };
          }}
        />
      </CardContent>
    </Card>
  );
}
