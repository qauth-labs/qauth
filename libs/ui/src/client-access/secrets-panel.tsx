import { type FormEvent, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import { useTranslator } from '../i18n';
import { Dialog } from '../interactive/dialog';
import { SecretReveal } from '../interactive/secret-reveal';
import { Button } from '../primitives/button';
import { FormField } from '../primitives/form-field';
import { Input } from '../primitives/input';
import {
  CLIENT_SECRET_LABEL_MAX,
  CLIENT_SECRET_LABEL_REFUSED,
  CLIENT_SECRETS_MAX,
  type ClientAccessOutcome,
  type ClientAccessTime,
  type ClientSecretRow,
} from './types';

/** The secrets of a client, as the surface loaded them. */
export type ClientSecretsState =
  | { readonly status: 'loading' }
  | { readonly status: 'ready'; readonly secrets: readonly ClientSecretRow[] }
  | { readonly status: 'error'; readonly message: string };

export interface ClientSecretsPanelProps {
  /** The OAuth client_id, which the reveal of a new secret shows beside it. */
  readonly clientId: string;
  readonly state: ClientSecretsState;
  /** Add a secret: its one-time value, or why not. */
  readonly add: (
    label: string | undefined
  ) => Promise<ClientAccessOutcome<{ readonly clientSecret: string }>>;
  /** Retire `secret`. */
  readonly retire: (secret: ClientSecretRow) => Promise<ClientAccessOutcome>;
  /** The secrets changed: an add's reveal closed, or a secret was retired. Load them again. */
  readonly onChanged: () => void;
  /** A time as the surface shows it. */
  readonly formatTime: (value: ClientAccessTime) => string;
  /**
   * Whether retiring a secret asks its own confirmation first. Off where the surface reviews the
   * change itself before it runs, as the admin console's diff and step-up do.
   */
  readonly confirmsRetire?: boolean;
  /** Show the secrets alone, with nothing to change: a client this admin or page may not change. */
  readonly readOnly?: boolean;
}

/**
 * A confidential client's secrets (#606, DEV-04), the panel the developer portal and the admin
 * console both show (#701): one or two at a time, and either authenticates the client, so a secret
 * rotates with no downtime. Add a second secret, move the app to it, watch the old one's last use
 * stop, then retire the old one.
 *
 * The list shows each secret's label and times, never its value: the value of a new secret is
 * shown once, in a reveal that Escape and the backdrop cannot close, and is dropped the moment the
 * reveal closes. The calls are the surface's: the panel holds no data of its own beyond the form.
 */
export function ClientSecretsPanel({
  clientId,
  state,
  add,
  retire,
  onChanged,
  formatTime,
  confirmsRetire = true,
  readOnly = false,
}: ClientSecretsPanelProps) {
  const { t, rich } = useTranslator();
  const [label, setLabel] = useState('');
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState<string | undefined>(undefined);
  // The one-time value of a new secret; never kept beyond the reveal.
  const [added, setAdded] = useState<{
    readonly secret: string | undefined;
  } | null>(null);
  const addButton = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLUListElement>(null);

  const [confirmRetire, setConfirmRetire] = useState<ClientSecretRow | null>(
    null
  );
  const [retiring, setRetiring] = useState<string | null>(null);
  const [retireError, setRetireError] = useState<string | undefined>(undefined);

  const time = (value: ClientAccessTime | null) =>
    value === null ? t('ui.client-secrets.never') : formatTime(value);

  async function handleAdd(event: FormEvent) {
    event.preventDefault();
    const trimmed = label.trim();
    if (trimmed.length > CLIENT_SECRET_LABEL_MAX) {
      setAddError(
        t('ui.client-secrets.label-too-long', { max: CLIENT_SECRET_LABEL_MAX })
      );
      return;
    }
    // The server refuses these too; checked here, the form says why.
    if (CLIENT_SECRET_LABEL_REFUSED.test(trimmed)) {
      setAddError(t('ui.client-secrets.label-refused'));
      return;
    }
    setAdding(true);
    setAddError(undefined);
    const outcome = await add(trimmed.length > 0 ? trimmed : undefined);
    setAdding(false);
    if (outcome.ok) {
      setAdded({ secret: outcome.value.clientSecret });
      setLabel('');
      return;
    }
    if (outcome.message !== undefined) setAddError(outcome.message);
    if (outcome.changed === true) onChanged();
  }

  async function handleRetire(secret: ClientSecretRow) {
    setRetiring(secret.id);
    setRetireError(undefined);
    const outcome = await retire(secret);
    setRetiring(null);
    if (outcome.ok) {
      setConfirmRetire(null);
      onChanged();
      return;
    }
    if (outcome.message !== undefined) setRetireError(outcome.message);
    if (outcome.changed === true) onChanged();
  }

  const secrets = state.status === 'ready' ? state.secrets : [];
  const full = secrets.length >= CLIENT_SECRETS_MAX;
  const only = secrets.length === 1;

  return (
    <div data-client-secrets="">
      <p className="text-body mb-4 text-sm">{t('ui.client-secrets.intro')}</p>

      {state.status === 'loading' ? (
        <p className="text-muted-foreground text-sm">
          {t('ui.client-secrets.loading')}
        </p>
      ) : null}

      {state.status === 'error' ? (
        <p
          role="alert"
          className="rounded-control bg-destructive-surface text-destructive px-3 py-2 text-sm"
        >
          {state.message}
        </p>
      ) : null}

      {state.status === 'ready' && secrets.length === 0 ? (
        <p className="text-muted-foreground text-sm">
          {t('ui.client-secrets.none')}
        </p>
      ) : null}

      {secrets.length > 0 ? (
        <ul
          ref={list}
          tabIndex={-1}
          className="divide-border mb-6 divide-y outline-none"
          aria-label={t('ui.client-secrets.list-label')}
        >
          {secrets.map((secret) => (
            <li
              key={secret.id}
              className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 py-3"
            >
              <div className="min-w-0 flex-1 basis-48">
                <p className="text-foreground text-sm font-medium wrap-anywhere">
                  {secret.label}
                </p>
                <p className="text-muted-foreground mt-0.5 text-xs">
                  {t('ui.client-secrets.times', {
                    created: time(secret.createdAt),
                    used: time(secret.lastUsedAt),
                  })}
                </p>
              </div>
              {readOnly ? null : only ? (
                <p className="text-muted-foreground text-xs">
                  {t('ui.client-secrets.only')}
                </p>
              ) : (
                <Button
                  type="button"
                  variant="outline"
                  aria-label={t('ui.client-secrets.retire-label', {
                    label: secret.label,
                  })}
                  disabled={retiring !== null}
                  onClick={() => {
                    setRetireError(undefined);
                    if (confirmsRetire) setConfirmRetire(secret);
                    else void handleRetire(secret);
                  }}
                >
                  {retiring === secret.id && !confirmsRetire
                    ? t('ui.client-secrets.retiring')
                    : t('ui.client-secrets.retire')}
                </Button>
              )}
            </li>
          ))}
        </ul>
      ) : null}

      {!confirmsRetire && retireError !== undefined ? (
        <p role="alert" className="text-destructive mb-4 text-sm">
          {retireError}
        </p>
      ) : null}

      {state.status === 'ready' && !readOnly ? (
        full ? (
          <p role="note" className="text-muted-foreground text-sm">
            {t('ui.client-secrets.full')}
          </p>
        ) : (
          <form
            onSubmit={(event) => void handleAdd(event)}
            noValidate
            className="space-y-3"
          >
            {addError ? (
              <p
                role="alert"
                className="rounded-control bg-destructive-surface text-destructive px-3 py-2 text-sm"
              >
                {addError}
              </p>
            ) : null}
            <FormField
              label={t('ui.client-secrets.label')}
              htmlFor="client-secret-label"
              helperText={t('ui.client-secrets.label-help')}
            >
              <Input
                id="client-secret-label"
                name="label"
                maxLength={CLIENT_SECRET_LABEL_MAX}
                value={label}
                onChange={(event) => setLabel(event.target.value)}
                disabled={adding}
                placeholder={t('ui.client-secrets.label-placeholder')}
              />
            </FormField>
            <div className="flex justify-end">
              <Button ref={addButton} type="submit" disabled={adding}>
                {adding
                  ? t('ui.client-secrets.adding')
                  : t('ui.client-secrets.add')}
              </Button>
            </div>
          </form>
        )
      ) : null}

      {confirmRetire ? (
        <Dialog
          variant="alertdialog"
          title={t('ui.client-secrets.confirm-title')}
          dismissible={retiring === null}
          onClose={() => setConfirmRetire(null)}
          footer={
            <>
              <Button
                type="button"
                variant="outline"
                disabled={retiring !== null}
                onClick={() => setConfirmRetire(null)}
              >
                {t('ui.client-secrets.cancel')}
              </Button>
              <Button
                type="button"
                variant="destructive"
                disabled={retiring !== null}
                onClick={() => void handleRetire(confirmRetire)}
              >
                {retiring !== null
                  ? t('ui.client-secrets.retiring')
                  : t('ui.client-secrets.confirm-retire')}
              </Button>
            </>
          }
        >
          <p>
            {confirmRetire.lastUsedAt === null
              ? rich('ui.client-secrets.confirm-body-unused', {
                  label: confirmRetire.label,
                  strong: (chunks) => <strong>{chunks}</strong>,
                })
              : rich('ui.client-secrets.confirm-body', {
                  label: confirmRetire.label,
                  used: formatTime(confirmRetire.lastUsedAt),
                  strong: (chunks) => <strong>{chunks}</strong>,
                })}
          </p>
          {retireError ? (
            <p role="alert" className="text-destructive text-sm">
              {retireError}
            </p>
          ) : null}
        </Dialog>
      ) : null}

      {added !== null ? (
        <SecretReveal
          title={t('ui.client-secrets.reveal-title')}
          clientId={clientId}
          clientSecret={added.secret}
          onForget={() => setAdded({ secret: undefined })}
          onDone={() => {
            // Close the reveal now and put focus on the list, which reloads with the new
            // secret in it: the add form that opened the reveal is gone once two are held.
            flushSync(() => setAdded(null));
            (list.current ?? addButton.current)?.focus();
            onChanged();
          }}
        />
      ) : null}
    </div>
  );
}
