import {
  Alert,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  CopyField,
  FormField,
  Input,
} from '@qauth-labs/ui';
import { Dialog, useForgetOnPageHide } from '@qauth-labs/ui/interactive';
import { useEffect, useState } from 'react';

import {
  createApiKeyFn,
  listApiKeysFn,
  revokeApiKeyFn,
} from '../server/actions/api-keys';
import type { ApiKey, OAuthClient } from '../server/auth-server-client';
import { clientErrorMessage } from './client-error';

interface ApiKeysSectionProps {
  /** The client whose keys are managed. `staticApiKeysAllowed` gates the form. */
  client: OAuthClient;
  /** Called when the session has expired so the page can redirect to login. */
  onUnauthenticated: () => void;
}

type LoadState =
  | { status: 'loading' }
  | { status: 'ready'; keys: ApiKey[] }
  | { status: 'error'; message: string };

function formatTimestamp(value: number | null): string {
  if (value === null) return 'Never';
  return new Date(value).toLocaleString();
}

/**
 * API-keys management for a single OAuth client (ADR-008 §6, issue #98).
 *
 * Environment gating: the create form renders ONLY when
 * `client.staticApiKeysAllowed` is true (a `development` client). For a
 * `staging`/`production` client the form is replaced with guidance to use the
 * OAuth `client_credentials` grant. As defense-in-depth, a `403` from the mint
 * endpoint is still handled gracefully (it surfaces the same guidance), so the
 * UI stays correct even if the gate flag is stale.
 *
 * The one-time plaintext key is shown in a non-dismissible reveal modal and is
 * never persisted: it lives only in this component's transient state and is
 * dropped the moment the modal closes. The masked list (prefix…last4) is the
 * only thing rendered afterwards.
 */
export function ApiKeysSection({
  client,
  onUnauthenticated,
}: ApiKeysSectionProps) {
  const [load, setLoad] = useState<LoadState>({ status: 'loading' });

  // Create form state.
  const [name, setName] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | undefined>(undefined);
  // One-time key from a create; never persisted beyond this modal.
  const [created, setCreated] = useState<{
    readonly key: string | null;
  } | null>(null);
  // The key leaves the page with it: a page the browser keeps for Back holds none.
  useForgetOnPageHide(created !== null && created.key !== null, () =>
    setCreated({ key: null })
  );

  // Revoke state.
  const [confirmRevoke, setConfirmRevoke] = useState<ApiKey | null>(null);
  const [revoking, setRevoking] = useState(false);
  const [revokeError, setRevokeError] = useState<string | undefined>(undefined);

  async function refresh() {
    const result = await listApiKeysFn({ data: { clientId: client.id } });
    if (result.ok) {
      setLoad({ status: 'ready', keys: result.data.apiKeys });
      return;
    }
    if (result.error.code === 'UNAUTHENTICATED') {
      onUnauthenticated();
      return;
    }
    setLoad({ status: 'error', message: clientErrorMessage(result.error) });
  }

  // Reload whenever the client changes. `refresh` closes over `client.id`.
  useEffect(() => {
    void refresh();
  }, [client.id]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (name.trim().length === 0) {
      setCreateError('Name is required.');
      return;
    }
    setCreating(true);
    setCreateError(undefined);
    const result = await createApiKeyFn({
      data: { clientId: client.id, name: name.trim() },
    });
    setCreating(false);
    if (result.ok) {
      setCreated({ key: result.data.key });
      setName('');
      return;
    }
    if (result.error.code === 'UNAUTHENTICATED') {
      onUnauthenticated();
      return;
    }
    // FORBIDDEN (the environment gate) and any other error map to a clear,
    // non-enumerating message via clientErrorMessage.
    setCreateError(clientErrorMessage(result.error));
  }

  async function handleRevoke() {
    if (!confirmRevoke) return;
    setRevoking(true);
    setRevokeError(undefined);
    const result = await revokeApiKeyFn({
      data: { clientId: client.id, keyId: confirmRevoke.id },
    });
    setRevoking(false);
    if (result.ok) {
      setConfirmRevoke(null);
      void refresh();
      return;
    }
    if (result.error.code === 'UNAUTHENTICATED') {
      onUnauthenticated();
      return;
    }
    setRevokeError(clientErrorMessage(result.error));
  }

  return (
    <Card className="mt-6">
      <CardHeader>
        <CardTitle>API keys</CardTitle>
      </CardHeader>
      <CardContent>
        <p className="text-body mb-4 text-sm">
          Static API keys are a development convenience for authenticating this
          client without the full OAuth flow. They are environment-gated:
          available only for development clients.
        </p>

        {client.staticApiKeysAllowed ? (
          <form
            onSubmit={(e) => void handleCreate(e)}
            noValidate
            className="mb-6 space-y-3"
          >
            {createError ? (
              <p
                role="alert"
                className="rounded-control bg-destructive-surface text-destructive px-3 py-2 text-sm"
              >
                {createError}
              </p>
            ) : null}
            <FormField
              label="Key name"
              htmlFor="api-key-name"
              helperText="A label to recognise this key later."
            >
              <Input
                id="api-key-name"
                name="name"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                disabled={creating}
                placeholder="e.g. Local development"
              />
            </FormField>
            <div className="flex justify-end">
              <Button type="submit" disabled={creating}>
                {creating ? 'Creating…' : 'Create API key'}
              </Button>
            </div>
          </form>
        ) : (
          <div
            role="note"
            className="rounded-control border-warning/40 bg-warning-surface text-warning mb-6 border px-3 py-2 text-sm"
          >
            <p>
              Static API keys are disabled for{' '}
              <strong>{client.environment}</strong> clients. For
              machine-to-machine access in staging and production, use the OAuth{' '}
              <code className="font-mono">client_credentials</code> grant
              instead.
            </p>
          </div>
        )}

        {load.status === 'loading' ? (
          <p className="text-muted-foreground text-sm">Loading keys…</p>
        ) : null}

        {load.status === 'error' ? (
          <p
            role="alert"
            className="rounded-control bg-destructive-surface text-destructive px-3 py-2 text-sm"
          >
            {load.message}
          </p>
        ) : null}

        {load.status === 'ready' && load.keys.length === 0 ? (
          <p className="text-muted-foreground text-sm">No API keys yet.</p>
        ) : null}

        {load.status === 'ready' && load.keys.length > 0 ? (
          <ul className="divide-border divide-y">
            {load.keys.map((key) => {
              const revoked = key.revokedAt !== null;
              return (
                <li
                  key={key.id}
                  className="flex items-start justify-between gap-4 py-3"
                >
                  <div className="min-w-0">
                    <p className="text-foreground flex items-center gap-2 text-sm font-medium">
                      <span className="truncate">{key.name}</span>
                      {revoked ? (
                        <span className="rounded-control bg-muted text-muted-foreground px-1.5 py-0.5 text-xs font-medium">
                          Revoked
                        </span>
                      ) : null}
                    </p>
                    <p className="text-muted-foreground font-mono text-xs break-all">
                      {key.prefix}…{key.last4}
                    </p>
                    <p className="text-muted-foreground mt-0.5 text-xs">
                      Created {formatTimestamp(key.createdAt)} · Last used{' '}
                      {formatTimestamp(key.lastUsedAt)}
                    </p>
                  </div>
                  {!revoked ? (
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => {
                        setRevokeError(undefined);
                        setConfirmRevoke(key);
                      }}
                    >
                      Revoke
                    </Button>
                  ) : null}
                </li>
              );
            })}
          </ul>
        ) : null}
      </CardContent>

      {confirmRevoke ? (
        <Dialog
          variant="alertdialog"
          title="Revoke this API key?"
          dismissible={!revoking}
          onClose={() => setConfirmRevoke(null)}
          footer={
            <>
              <Button
                type="button"
                variant="outline"
                disabled={revoking}
                onClick={() => setConfirmRevoke(null)}
              >
                Cancel
              </Button>
              <Button
                type="button"
                variant="destructive"
                disabled={revoking}
                onClick={() => void handleRevoke()}
              >
                {revoking ? 'Revoking…' : 'Revoke key'}
              </Button>
            </>
          }
        >
          <p>
            The key <strong>{confirmRevoke.name}</strong> is invalidated
            immediately. Any integration using it will stop working. This cannot
            be undone.
          </p>
          {revokeError ? (
            <p role="alert" className="text-destructive text-sm">
              {revokeError}
            </p>
          ) : null}
        </Dialog>
      ) : null}

      {created ? (
        <Dialog
          title="New API key"
          dismissible={false}
          onClose={() => {
            setCreated(null);
            void refresh();
          }}
          footer={
            <Button
              type="button"
              onClick={() => {
                setCreated(null);
                void refresh();
              }}
            >
              {created.key === null ? 'Close' : <>I&apos;ve stored the key</>}
            </Button>
          }
        >
          {created.key === null ? (
            <Alert variant="warning">
              <p>
                The key is no longer shown. If you did not store it, revoke it
                and create a new one.
              </p>
            </Alert>
          ) : (
            <>
              <Alert variant="warning">
                <p>
                  Copy this key now. For your security, it will{' '}
                  <strong>not</strong> be shown again. If you lose it you will
                  have to create a new one.
                </p>
              </Alert>
              <CopyField label="API key" value={created.key} />
            </>
          )}
        </Dialog>
      ) : null}
    </Card>
  );
}
