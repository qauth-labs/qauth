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
 * A client's credentials, its secret shown once, in a {@link Dialog} that Escape and the backdrop
 * cannot close, so the secret is not lost by a stray click. The secret is a prop and is never
 * written to any store: when the parent removes this component, the value is gone.
 *
 * **Role:** `dialog`, named by the title; the warning is an `alert`.
 *
 * **Keyboard:** Tab cycles through the copy buttons and "I've stored the secret"; Escape does
 * nothing.
 *
 * **States:** with a secret (a confidential client); without (a public client).
 */
export function SecretReveal({ clientId, clientSecret, title, onDone }: SecretRevealProps) {
  return (
    <Dialog
      title={title}
      dismissible={false}
      onClose={onDone}
      footer={
        <Button type="button" onClick={onDone}>
          I&apos;ve stored the secret
        </Button>
      }
    >
      {clientSecret ? (
        <Alert variant="warning">
          <p>
            Copy this secret now. For your security, it will <strong>not</strong> be shown again. If
            you lose it you will have to regenerate it.
          </p>
        </Alert>
      ) : (
        <Text size="sm">
          This is a public client, so it has no secret. Use PKCE for the authorization code flow.
        </Text>
      )}

      <CopyField label="Client ID" value={clientId} />
      {clientSecret ? <CopyField label="Client secret" value={clientSecret} /> : null}
    </Dialog>
  );
}
