import { Button, Card, CardContent, CardHeader, CardTitle, CopyField } from '@qauth-labs/ui';
import { Dialog, SecretReveal } from '@qauth-labs/ui/interactive';
import { createFileRoute, Link, useRouter } from '@tanstack/react-router';
import { useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import { ApiKeysSection } from '../../components/api-keys-section';
import { clientErrorMessage } from '../../components/client-error';
import { ClientForm, type ClientFormValues } from '../../components/client-form';
import {
  deleteClientFn,
  getClientFn,
  regenerateSecretFn,
  updateClientFn,
} from '../../server/actions/clients';
import type { ClientWithSecret, OAuthClient } from '../../server/auth-server-client';

export const Route = createFileRoute('/_authed/clients/$clientId')({
  component: ClientDetailsPage,
});

type LoadState =
  | { status: 'loading' }
  | { status: 'ready'; client: OAuthClient }
  | { status: 'error'; message: string };

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="py-2">
      <dt className="text-muted-foreground text-xs font-medium tracking-wide uppercase">{label}</dt>
      <dd className="text-foreground mt-0.5 text-sm">{children}</dd>
    </div>
  );
}

/** The client as the page keeps it: never with a secret, which only the reveal modal holds. */
function withoutSecret(client: ClientWithSecret): OAuthClient {
  const copy: ClientWithSecret = { ...client };
  delete copy.clientSecret;
  return copy;
}

function ClientDetailsPage() {
  const router = useRouter();
  const { clientId } = Route.useParams();

  const [load, setLoad] = useState<LoadState>({ status: 'loading' });
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | undefined>(undefined);

  // Dialog state.
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [confirmRegenerate, setConfirmRegenerate] = useState(false);
  const [actionError, setActionError] = useState<string | undefined>(undefined);
  // One-time secret from a regenerate; never persisted beyond this modal.
  const [regenerated, setRegenerated] = useState<ClientWithSecret | null>(null);
  const regenerateButton = useRef<HTMLButtonElement>(null);

  async function refresh() {
    const result = await getClientFn({ data: { id: clientId } });
    if (result.ok) {
      setLoad({ status: 'ready', client: result.data });
      return;
    }
    if (result.error.code === 'UNAUTHENTICATED') {
      await router.navigate({ to: '/login' });
      return;
    }
    setLoad({ status: 'error', message: clientErrorMessage(result.error) });
  }

  // Reload whenever the route param changes. `refresh` closes over `clientId`,
  // so keying the effect on it is sufficient.
  useEffect(() => {
    void refresh();
  }, [clientId]);

  async function handleSave(values: ClientFormValues) {
    setBusy(true);
    setFormError(undefined);
    const result = await updateClientFn({
      data: {
        id: clientId,
        // The version the form was filled from: a client changed since is
        // refused (412) instead of overwritten.
        ...(load.status === 'ready' && load.client.etag ? { ifMatch: load.client.etag } : {}),
        name: values.name,
        description: values.description || null,
        redirectUris: values.redirectUris,
        scopes: values.scopes,
        grantTypes: values.grantTypes,
        tokenEndpointAuthMethod: values.tokenEndpointAuthMethod,
      },
    });
    setBusy(false);
    if (result.ok) {
      setLoad({ status: 'ready', client: result.data });
      setEditing(false);
      return;
    }
    if (result.error.code === 'UNAUTHENTICATED') {
      await router.navigate({ to: '/login' });
      return;
    }
    setFormError(clientErrorMessage(result.error));
  }

  async function handleDelete() {
    setBusy(true);
    setActionError(undefined);
    const result = await deleteClientFn({ data: { id: clientId } });
    setBusy(false);
    if (result.ok) {
      setConfirmDelete(false);
      await router.navigate({ to: '/clients' });
      return;
    }
    if (result.error.code === 'UNAUTHENTICATED') {
      await router.navigate({ to: '/login' });
      return;
    }
    setActionError(clientErrorMessage(result.error));
  }

  async function handleRegenerate() {
    setBusy(true);
    setActionError(undefined);
    const result = await regenerateSecretFn({ data: { id: clientId } });
    setBusy(false);
    if (result.ok) {
      setConfirmRegenerate(false);
      setRegenerated(result.data);
      // A new secret is a change of the client: its `updatedAt`, and so its
      // `ETag`, moved. The page takes the version the answer names, or the
      // next save would name the old one and be refused as stale (412). The
      // secret itself stays in the reveal modal only.
      setLoad({ status: 'ready', client: withoutSecret(result.data) });
      return;
    }
    if (result.error.code === 'UNAUTHENTICATED') {
      await router.navigate({ to: '/login' });
      return;
    }
    setActionError(clientErrorMessage(result.error));
  }

  return (
    <main className="mx-auto max-w-2xl px-6 py-10">
      <div className="mb-6">
        <Link
          to="/clients"
          className="text-primary-text text-sm underline-offset-4 hover:underline"
        >
          ← Back to clients
        </Link>
      </div>

      {load.status === 'loading' ? <p className="text-muted-foreground text-sm">Loading…</p> : null}

      {load.status === 'error' ? (
        <p
          role="alert"
          className="rounded-control bg-destructive-surface text-destructive px-3 py-2 text-sm"
        >
          {load.message}
        </p>
      ) : null}

      {load.status === 'ready' && !editing ? (
        <>
          <Card>
            <CardHeader className="flex-row items-start justify-between space-y-0">
              <CardTitle>{load.client.name}</CardTitle>
              <div className="flex gap-2">
                <Button type="button" variant="outline" onClick={() => setEditing(true)}>
                  Edit
                </Button>
                <Button
                  type="button"
                  variant="destructive"
                  onClick={() => {
                    setActionError(undefined);
                    setConfirmDelete(true);
                  }}
                >
                  Delete
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <dl className="divide-border divide-y">
                <Field label="Client ID">
                  <CopyField label="Client ID" value={load.client.clientId} />
                </Field>
                <Field label="Description">{load.client.description ?? '—'}</Field>
                <Field label="Redirect URIs">
                  {load.client.redirectUris.length > 0 ? (
                    <ul className="list-disc space-y-0.5 pl-5">
                      {load.client.redirectUris.map((u) => (
                        <li key={u} className="font-mono text-xs break-all">
                          {u}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    '—'
                  )}
                </Field>
                <Field label="Scopes">
                  {load.client.scopes.length > 0 ? load.client.scopes.join(', ') : '—'}
                </Field>
                <Field label="Grant types">{load.client.grantTypes.join(', ')}</Field>
                <Field label="Token endpoint auth method">
                  {load.client.tokenEndpointAuthMethod}
                </Field>
                <Field label="Status">
                  {load.client.suspended
                    ? 'Suspended by the operator'
                    : load.client.enabled
                      ? 'Enabled'
                      : 'Disabled'}
                </Field>
                <Field label="Client secret">
                  <div className="flex items-center justify-between gap-4">
                    <span className="text-muted-foreground text-sm">
                      {load.client.tokenEndpointAuthMethod === 'none'
                        ? 'Public client — no secret.'
                        : 'Hidden. Secrets are shown only once, at creation or regeneration.'}
                    </span>
                    {load.client.tokenEndpointAuthMethod !== 'none' ? (
                      <Button
                        ref={regenerateButton}
                        type="button"
                        variant="outline"
                        onClick={() => {
                          setActionError(undefined);
                          setConfirmRegenerate(true);
                        }}
                      >
                        Regenerate
                      </Button>
                    ) : null}
                  </div>
                </Field>
              </dl>
            </CardContent>
          </Card>

          <ApiKeysSection
            client={load.client}
            onUnauthenticated={() => {
              void router.navigate({ to: '/login' });
            }}
          />
        </>
      ) : null}

      {load.status === 'ready' && editing ? (
        <Card>
          <CardHeader>
            <CardTitle>Edit client</CardTitle>
          </CardHeader>
          <CardContent>
            <ClientForm
              initial={load.client}
              submitLabel="Save changes"
              busy={busy}
              error={formError}
              onSubmit={(v) => void handleSave(v)}
              onCancel={() => {
                setFormError(undefined);
                setEditing(false);
              }}
            />
          </CardContent>
        </Card>
      ) : null}

      {confirmDelete ? (
        <Dialog
          variant="alertdialog"
          title="Delete this client?"
          dismissible={!busy}
          onClose={() => setConfirmDelete(false)}
          footer={
            <>
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => setConfirmDelete(false)}
              >
                Cancel
              </Button>
              <Button
                type="button"
                variant="destructive"
                disabled={busy}
                onClick={() => void handleDelete()}
              >
                {busy ? 'Deleting…' : 'Delete client'}
              </Button>
            </>
          }
        >
          <p>
            This permanently deletes the client. It can no longer authenticate or start new
            authorization flows, and any dependent data is removed. This cannot be undone.
          </p>
          {actionError ? (
            <p role="alert" className="text-destructive text-sm">
              {actionError}
            </p>
          ) : null}
        </Dialog>
      ) : null}

      {confirmRegenerate ? (
        <Dialog
          variant="alertdialog"
          title="Regenerate client secret?"
          dismissible={!busy}
          onClose={() => setConfirmRegenerate(false)}
          footer={
            <>
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => setConfirmRegenerate(false)}
              >
                Cancel
              </Button>
              <Button type="button" disabled={busy} onClick={() => void handleRegenerate()}>
                {busy ? 'Regenerating…' : 'Regenerate secret'}
              </Button>
            </>
          }
        >
          <p>
            The current secret is invalidated immediately. Existing integrations using the old
            secret will stop working until you update them with the new one.
          </p>
          {actionError ? (
            <p role="alert" className="text-destructive text-sm">
              {actionError}
            </p>
          ) : null}
        </Dialog>
      ) : null}

      {regenerated ? (
        <SecretReveal
          title="New client secret"
          clientId={regenerated.clientId}
          clientSecret={regenerated.clientSecret}
          onDone={() => {
            // The reveal opened as the confirmation closed, so the element it would hand focus
            // back to is gone: close it now and put focus back on Regenerate, where it started.
            flushSync(() => setRegenerated(null));
            regenerateButton.current?.focus();
            void refresh();
          }}
        />
      ) : null}
    </main>
  );
}
