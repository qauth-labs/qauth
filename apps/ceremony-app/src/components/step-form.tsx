import type { Interaction } from '@qauth-labs/shared-interaction-client';
import type { FormHTMLAttributes, ReactNode } from 'react';

import {
  ANSWER_TYPE_MEMBER,
  answerPath,
  cancelPath,
  CSRF_MEMBER,
  FORM_ENCODING,
} from '../contract';

type FormProps = Omit<
  FormHTMLAttributes<HTMLFormElement>,
  'action' | 'method' | 'encType' | 'target' | 'children'
>;

export interface StepFormProps extends FormProps {
  /** The interaction id of the page's path. */
  readonly interactionId: string;
  /** The step read: the form answers its `step` with its `csrf`. */
  readonly interaction: Pick<Interaction, 'step' | 'csrf'>;
  /** The step's own fields and its submit button. */
  readonly children: ReactNode;
}

/**
 * The form of a screen: it posts the answer to the current step straight to
 * the auth server (`POST /interaction/v1-rc.0/{id}/answer`), as a plain HTML
 * form post, so the step works with JavaScript off (ADR-020 §5 criterion 5).
 *
 * The browser sends the flow cookie with it, which the ceremony app's server
 * never sees, and the form carries the step's name and its CSRF value from the
 * step read: the app embeds the value, it never mints one, and it never puts
 * it in a URL (ADR-019 Decision 6). The auth server answers with a `303` to the
 * next page. A script may enhance the form, but never replaces the post.
 */
export function StepForm({
  interactionId,
  interaction,
  children,
  ...props
}: StepFormProps) {
  return (
    <form
      {...props}
      method="post"
      action={answerPath(interactionId)}
      encType={FORM_ENCODING}
    >
      <input type="hidden" name={ANSWER_TYPE_MEMBER} value={interaction.step} />
      <input type="hidden" name={CSRF_MEMBER} value={interaction.csrf} />
      {children}
    </form>
  );
}

export interface CancelFormProps extends FormProps {
  readonly interactionId: string;
  readonly interaction: Pick<Interaction, 'csrf'>;
  /** Its submit button. */
  readonly children: ReactNode;
}

/**
 * The form that cancels the interaction (`POST /interaction/v1-rc.0/{id}/cancel`):
 * the same rules as {@link StepForm}, with the CSRF value alone.
 */
export function CancelForm({
  interactionId,
  interaction,
  children,
  ...props
}: CancelFormProps) {
  return (
    <form
      {...props}
      method="post"
      action={cancelPath(interactionId)}
      encType={FORM_ENCODING}
    >
      <input type="hidden" name={CSRF_MEMBER} value={interaction.csrf} />
      {children}
    </form>
  );
}
