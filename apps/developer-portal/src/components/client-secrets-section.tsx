import { Button, Card, CardContent, CardHeader, CardTitle, FormField, Input } from '@qauth-labs/ui';
import { Dialog, SecretReveal } from '@qauth-labs/ui/interactive';
import { useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import {
  addClientSecretFn,
  listClientSecretsFn,
  retireClientSecretFn,
} from '../server/actions/client-secrets';
import type {
  ClientSecret,
  ClientSecretWithValue,
  OAuthClient,
} from '../server/auth-server-client';
import {
  CLIENT_SECRET_LABEL_MAX as LABEL_MAX,
  CLIENT_SECRET_LABEL_REFUSED as LABEL_REFUSED,
} from '../server/client-secret-label';
import { clientErrorMessage } from './client-error';

/** How many secrets a client holds at most: the old one and the new one. */
const SECRETS_MAX = 2;

interface ClientSecretsSectionProps {
  /** The confidential client whose secrets are managed. */
  client: OAuthClient;
  /** Called when the session has expired so the page can redirect to login. */
  onUnauthenticated: () => void;
}

type LoadState =
  | { status: 'loading' }
  | { status: 'ready'; secrets: ClientSecret[] }
  | { status: 'error'; message: string };

type ApiError = Parameters<typeof clientErrorMessage>[0];

function formatTimestamp(value: number | null): string {
  if (value === null) return 'Never';
  return new Date(value).toLocaleString();
}

/** A 409 from an add names the limit; the general conflict message names a stale edit. */
function addErrorMessage(error: ApiError): string {
  return error.code === 'CONFLICT'
    ? 'This client holds two secrets already. Retire one before you add another.'
    : clientErrorMessage(error);
}

/** A 409 from a retire names the client's only secret. */
function retireErrorMessage(error: ApiError): string {
  return error.code === 'CONFLICT'
    ? "This is the client's only secret. Add another before you retire it."
    : clientErrorMessage(error);
}

/**
 * A confidential client's secrets (#606): one or two at a time, and either
 * authenticates the client, so a secret rotates with no downtime. Add a
 * second secret, move the app to it, watch the old one's last use stop, then
 * retire the old one.
 *
 * The list shows each secret's label and times, never its value: the value of
 * a new secret is shown once, in a reveal that Escape and the backdrop cannot
 * close, and is dropped the moment the reveal closes.
 */
export function ClientSecretsSection({ client, onUnauthenticated }: ClientSecretsSectionProps) {
  const [load, setLoad] = useState<LoadState>({ status: 'loading' });

  // Add form state.
  const [label, setLabel] = useState('');
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState<string | undefined>(undefined);
  // The one-time value of a new secret; never kept beyond the reveal.
  const [added, setAdded] = useState<ClientSecretWithValue | null>(null);
  const addButton = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLUListElement>(null);

  // Retire state.
  const [confirmRetire, setConfirmRetire] = useState<ClientSecret | null>(null);
  const [retiring, setRetiring] = useState(false);
  const [retireError, setRetireError] = useState<string | undefined>(undefined);

  async function refresh() {
    const result = await listClientSecretsFn({ data: { clientId: client.id } });
    if (result.ok) {
      setLoad({ status: 'ready', secrets: result.data.secrets });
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

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = label.trim();
    if (trimmed.length > LABEL_MAX) {
      setAddError(`The label must be at most ${LABEL_MAX} characters.`);
      return;
    }
    // The server function refuses these too; checked here, the form says why.
    if (LABEL_REFUSED.test(trimmed)) {
      setAddError('The label may not hold control or invisible formatting characters.');
      return;
    }
    setAdding(true);
    setAddError(undefined);
    const result = await addClientSecretFn({
      data: { clientId: client.id, ...(trimmed.length > 0 ? { label: trimmed } : {}) },
    });
    setAdding(false);
    if (result.ok) {
      setAdded(result.data);
      setLabel('');
      return;
    }
    if (result.error.code === 'UNAUTHENTICATED') {
      onUnauthenticated();
      return;
    }
    setAddError(addErrorMessage(result.error));
  }

  async function handleRetire() {
    if (!confirmRetire) return;
    setRetiring(true);
    setRetireError(undefined);
    const result = await retireClientSecretFn({
      data: { clientId: client.id, secretId: confirmRetire.id },
    });
    setRetiring(false);
    if (result.ok) {
      setConfirmRetire(null);
      void refresh();
      return;
    }
    if (result.error.code === 'UNAUTHENTICATED') {
      onUnauthenticated();
      return;
    }
    setRetireError(retireErrorMessage(result.error));
  }

  const secrets = load.status === 'ready' ? load.secrets : [];
  const full = secrets.length >= SECRETS_MAX;
  const only = secrets.length === 1;

  return (
    <Card className="mt-6">
      <CardHeader>
        <CardTitle>Credentials</CardTitle>
      </CardHeader>
      <CardContent>
        <p className="text-body mb-4 text-sm">
          A client holds one or two secrets, and either one authenticates it. To rotate a secret
          with no downtime, add a second secret, move your app to it, wait until the old secret is
          no longer used, then retire the old one.
        </p>

        {load.status === 'loading' ? (
          <p className="text-muted-foreground text-sm">Loading secrets…</p>
        ) : null}

        {load.status === 'error' ? (
          <p
            role="alert"
            className="rounded-control bg-destructive-surface text-destructive px-3 py-2 text-sm"
          >
            {load.message}
          </p>
        ) : null}

        {load.status === 'ready' && secrets.length === 0 ? (
          <p className="text-muted-foreground text-sm">This client holds no secret.</p>
        ) : null}

        {secrets.length > 0 ? (
          <ul
            ref={list}
            tabIndex={-1}
            className="divide-border mb-6 divide-y outline-none"
            aria-label="Client secrets"
          >
            {secrets.map((secret) => (
              <li key={secret.id} className="flex items-start justify-between gap-4 py-3">
                <div className="min-w-0">
                  <p className="text-foreground truncate text-sm font-medium">{secret.label}</p>
                  <p className="text-muted-foreground mt-0.5 text-xs">
                    Created {formatTimestamp(secret.createdAt)} · Last used{' '}
                    {formatTimestamp(secret.lastUsedAt)}
                  </p>
                </div>
                {only ? (
                  <p className="text-muted-foreground text-xs">
                    The only secret: add another before you retire it.
                  </p>
                ) : (
                  <Button
                    type="button"
                    variant="outline"
                    aria-label={`Retire ${secret.label}`}
                    onClick={() => {
                      setRetireError(undefined);
                      setConfirmRetire(secret);
                    }}
                  >
                    Retire
                  </Button>
                )}
              </li>
            ))}
          </ul>
        ) : null}

        {load.status === 'ready' ? (
          full ? (
            <p role="note" className="text-muted-foreground text-sm">
              This client holds two secrets. Retire one before you add another.
            </p>
          ) : (
            <form onSubmit={(e) => void handleAdd(e)} noValidate className="space-y-3">
              {addError ? (
                <p
                  role="alert"
                  className="rounded-control bg-destructive-surface text-destructive px-3 py-2 text-sm"
                >
                  {addError}
                </p>
              ) : null}
              <FormField
                label="Label"
                htmlFor="client-secret-label"
                helperText="Optional. Names the secret in this list, e.g. where it is deployed."
              >
                <Input
                  id="client-secret-label"
                  name="label"
                  maxLength={LABEL_MAX}
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  disabled={adding}
                  placeholder="e.g. Production, December"
                />
              </FormField>
              <div className="flex justify-end">
                <Button ref={addButton} type="submit" disabled={adding}>
                  {adding ? 'Adding…' : 'Add a secret'}
                </Button>
              </div>
            </form>
          )
        ) : null}
      </CardContent>

      {confirmRetire ? (
        <Dialog
          variant="alertdialog"
          title="Retire this secret?"
          dismissible={!retiring}
          onClose={() => setConfirmRetire(null)}
          footer={
            <>
              <Button
                type="button"
                variant="outline"
                disabled={retiring}
                onClick={() => setConfirmRetire(null)}
              >
                Cancel
              </Button>
              <Button
                type="button"
                variant="destructive"
                disabled={retiring}
                onClick={() => void handleRetire()}
              >
                {retiring ? 'Retiring…' : 'Retire secret'}
              </Button>
            </>
          }
        >
          <p>
            The secret <strong>{confirmRetire.label}</strong> stops authenticating this client
            immediately: an app still using it is refused. It was last used{' '}
            {confirmRetire.lastUsedAt === null
              ? 'never'
              : formatTimestamp(confirmRetire.lastUsedAt)}
            . This cannot be undone.
          </p>
          {retireError ? (
            <p role="alert" className="text-destructive text-sm">
              {retireError}
            </p>
          ) : null}
        </Dialog>
      ) : null}

      {added ? (
        <SecretReveal
          title="New client secret"
          clientId={client.clientId}
          clientSecret={added.clientSecret}
          onDone={() => {
            // Close the reveal now and put focus on the list, which reloads with the new
            // secret in it: the add form that opened the reveal is gone once two are held.
            flushSync(() => setAdded(null));
            (list.current ?? addButton.current)?.focus();
            void refresh();
          }}
        />
      ) : null}
    </Card>
  );
}
