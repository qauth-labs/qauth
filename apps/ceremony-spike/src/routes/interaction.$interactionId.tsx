import { Button, FormField, Input } from '@qauth-labs/ui';
import { createFileRoute } from '@tanstack/react-router';
import type { ReactNode } from 'react';

import { CeremonyPage } from '../components/ceremony-page';
import {
  IDENTIFIER_STEP,
  INTERACTION_API_PREFIX,
  PASSWORD_STEP,
  type StepRead,
} from '../contract';
import personalScript from '../enhance/personal.js?url';
import { readStep } from '../server/read-step';

/**
 * The ceremony page of an interaction, `/ui/interaction/{id}`: the one URL
 * the authorization endpoint and every form post's `303` lead to. It reads the
 * current step from the Interaction API and renders the screen for it. Every
 * form posts straight to the auth server with the step's CSRF value, so it
 * works with JavaScript off (ADR-020 §5 criterion 5).
 */
export const Route = createFileRoute('/interaction/$interactionId')({
  loader: ({ params }) => readStep({ data: params.interactionId }),
  // The page's only script: a file from 'self', which shows who is signing in
  // once JavaScript runs. Nothing on the page depends on it.
  head: () => ({ scripts: [{ src: personalScript, type: 'module' }] }),
  component: InteractionPage,
  errorComponent: () => <Ended />,
});

function InteractionPage() {
  const result = Route.useLoaderData();
  if (result.kind === 'gone') return <Ended />;
  const { interactionId, read } = result;
  const answerUrl = `${INTERACTION_API_PREFIX}/${interactionId}/answer`;
  switch (read.step) {
    case IDENTIFIER_STEP:
      return (
        <CeremonyPage title="Sign in">
          <AnswerForm action={answerUrl} read={read} submit="Continue">
            <FormField label="Email or username" htmlFor="login_hint">
              <Input
                id="login_hint"
                name="login_hint"
                type="text"
                inputMode="email"
                autoComplete="username"
                autoCapitalize="none"
                spellCheck={false}
                required
                maxLength={256}
              />
            </FormField>
          </AnswerForm>
        </CeremonyPage>
      );
    case PASSWORD_STEP:
      return (
        <CeremonyPage title="Enter your password">
          {/* Who is signing in is personal data: the step read never carries
              it, and the proxy keeps the flow cookie from this server, so
              only the browser can read it (`…/personal`). Filled by
              enhance/personal.js; empty with JavaScript off. */}
          <p
            className="text-muted-foreground text-sm"
            data-personal-read={`${INTERACTION_API_PREFIX}/${interactionId}/personal`}
            hidden
          />
          {read.error === 'invalid_credentials' ? (
            <p
              role="alert"
              className="text-destructive text-sm"
              data-testid="step-error"
            >
              That password is not right, or this account cannot sign in with
              one. Try again.
            </p>
          ) : null}
          <AnswerForm action={answerUrl} read={read} submit="Sign in">
            <FormField label="Password" htmlFor="password">
              <Input
                id="password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                maxLength={256}
                aria-invalid={
                  read.error === 'invalid_credentials' ? true : undefined
                }
              />
            </FormField>
          </AnswerForm>
        </CeremonyPage>
      );
    default:
      return <Ended />;
  }
}

/**
 * A plain HTML form that answers the current step: the step's name and its
 * CSRF value as hidden members (ADR-019 Decision 6), posted to the auth
 * server, which answers `303 See Other`.
 */
function AnswerForm({
  action,
  read,
  submit,
  children,
}: {
  action: string;
  read: StepRead;
  submit: string;
  children: ReactNode;
}) {
  return (
    <form method="post" action={action} className="flex flex-col gap-4">
      <input type="hidden" name="type" value={read.step} />
      <input type="hidden" name="csrf" value={read.csrf} />
      {children}
      <Button type="submit">{submit}</Button>
    </form>
  );
}

function Ended() {
  return (
    <CeremonyPage title="This sign-in has ended">
      <p>Go back to the app you came from and start again.</p>
    </CeremonyPage>
  );
}
