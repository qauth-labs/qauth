import { useTranslator } from '../i18n/context';
import { Alert } from '../primitives/alert';
import { Button } from '../primitives/button';
import { CopyField } from '../primitives/copy-field';
import { Text } from '../primitives/text';
import { Dialog } from './dialog';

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
}

/**
 * A client's credentials, its secret shown once, in a dialog that Escape and the backdrop cannot
 * close, so the secret is not lost by a stray click. The secret is a prop and is never written to
 * any store: when the parent removes this component, the value is gone.
 *
 * **Role:** `dialog`, named by the title; the warning is an `alert`.
 *
 * **Keyboard:** Tab cycles through the copy buttons and "I've stored the secret"; Escape does
 * nothing.
 *
 * **States:** with a secret (a confidential client); without (a public client).
 */
export function SecretReveal({ clientId, clientSecret, title, onDone }: SecretRevealProps) {
  const { t, rich } = useTranslator();
  return (
    <Dialog
      title={title}
      dismissible={false}
      onClose={onDone}
      footer={
        <Button type="button" onClick={onDone}>
          {t('ui.secret-reveal.done')}
        </Button>
      }
    >
      {clientSecret ? (
        <Alert variant="warning">
          <p>
            {rich('ui.secret-reveal.warning', { strong: (chunks) => <strong>{chunks}</strong> })}
          </p>
        </Alert>
      ) : (
        <Text size="sm">{t('ui.secret-reveal.public-client')}</Text>
      )}

      <CopyField label={t('ui.secret-reveal.client-id')} value={clientId} />
      {clientSecret ? (
        <CopyField label={t('ui.secret-reveal.client-secret')} value={clientSecret} />
      ) : null}
    </Dialog>
  );
}
