import { useState } from 'react';

import { useTranslator } from '../i18n/context';
import { Alert } from '../primitives/alert';
import { Button } from '../primitives/button';
import { CopyField } from '../primitives/copy-field';
import { Text } from '../primitives/text';
import { Dialog } from './dialog';
import { useForgetOnPageHide } from './forget-on-page-hide';

export interface SecretRevealProps {
  /** The OAuth client identifier (safe to show again later). */
  clientId: string;
  /**
   * The one-time plaintext secret. Public clients have none — in that case only the `clientId` is
   * shown.
   */
  clientSecret?: string;
  /** Dialog title; differs for create vs. regenerate. */
  title: string;
  /** Called when the developer acknowledges they have stored the secret. */
  onDone: () => void;
  /**
   * Called when the page is left with the secret on it: drop the value from the parent's state too.
   * The reveal shows it no more, also when the browser brings the page back.
   */
  onForget?: () => void;
}

/**
 * A client's credentials, its secret shown once, in a dialog that Escape and the backdrop cannot
 * close, so the secret is not lost by a stray click. The secret is a prop and is never written to
 * any store: when the parent removes this component, the value is gone. Leaving the page takes it off
 * the page too, so a page the browser keeps for Back holds none.
 *
 * **Role:** `dialog`, named by the title; the warning is an `alert`.
 *
 * **Keyboard:** Tab cycles through the copy buttons and "I've stored the secret"; Escape does
 * nothing.
 *
 * **States:** with a secret (a confidential client); without (a public client); brought back after
 * the page was left, which says that the secret is no longer shown.
 */
export function SecretReveal({
  clientId,
  clientSecret,
  title,
  onDone,
  onForget,
}: SecretRevealProps) {
  const { t, rich } = useTranslator();
  const [gone, setGone] = useState(false);
  const secret = gone ? undefined : clientSecret;
  useForgetOnPageHide(Boolean(secret), () => {
    setGone(true);
    onForget?.();
  });
  return (
    <Dialog
      title={title}
      dismissible={false}
      onClose={onDone}
      footer={
        <Button type="button" onClick={onDone}>
          {gone ? t('ui.secret-reveal.close') : t('ui.secret-reveal.done')}
        </Button>
      }
    >
      {gone ? (
        <Alert variant="warning">
          <p>{t('ui.secret-reveal.gone')}</p>
        </Alert>
      ) : secret ? (
        <Alert variant="warning">
          <p>
            {rich('ui.secret-reveal.warning', {
              strong: (chunks) => <strong>{chunks}</strong>,
            })}
          </p>
        </Alert>
      ) : (
        <Text size="sm">{t('ui.secret-reveal.public-client')}</Text>
      )}

      <CopyField label={t('ui.secret-reveal.client-id')} value={clientId} />
      {secret ? (
        <CopyField label={t('ui.secret-reveal.client-secret')} value={secret} />
      ) : null}
    </Dialog>
  );
}
