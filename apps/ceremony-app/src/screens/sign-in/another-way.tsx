import type { StepName } from '@qauth-labs/shared-interaction-client';
import { Heading } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import type { ComponentType } from 'react';

import { stepShortName } from '../../components/ceremony-shell';
import { PasskeyGetForm } from '../passkey/passkey-control';
import { assertionParams, isPasskeyFirst } from '../passkey/steps';
import { RecoveryCodeForm } from '../recovery/recovery-code-form';
import { RECOVERY_CODE_STEP } from '../recovery/steps';
import type { ScreenProps } from '../registry';
import { TOTP_STEP, WEBAUTHN_GET_STEP } from '../reset/steps';
import { TotpForm } from '../reset/totp-form';
import { WALLET_STEP } from '../wallet/steps';
import { type MethodFormProps, PasswordForm } from './password-form';
import {
  IDENTIFIER_STEP,
  methodAlternatives,
  PASSWORD_STEP,
  UPSTREAM_STEP,
} from './steps';

/** "Use a passkey" inside "Try another way" (#652): the passkey's form alone. */
function PasskeyMethodForm({ interactionId, interaction }: MethodFormProps) {
  return (
    <PasskeyGetForm
      interactionId={interactionId}
      interaction={interaction}
      way="another-way"
    />
  );
}

/**
 * The form of each sign-in method this app can show inside "Try another way",
 * by its step: the passkey's (#652), the password's, a recovery code's (#650),
 * and a TOTP code's, which a reset's passkey page offers beside it (#645).
 */
export const METHOD_FORMS: ReadonlyMap<
  string,
  ComponentType<MethodFormProps>
> = new Map<string, ComponentType<MethodFormProps>>([
  [WEBAUTHN_GET_STEP, PasskeyMethodForm],
  [PASSWORD_STEP, PasswordForm],
  [RECOVERY_CODE_STEP, RecoveryCodeForm],
  [TOTP_STEP, TotpForm],
]);

/**
 * The methods that need the page's script: a passkey (#652). Their item is
 * drawn hidden, and the passkey script shows it once it found WebAuthn, so
 * without JavaScript the list holds the other methods alone.
 */
const NEEDS_SCRIPT: ReadonlySet<string> = new Set([WEBAUTHN_GET_STEP]);

/**
 * The methods whose form asks for the method's secret alone, so the
 * transaction must already hold the identifier: none of them is listed beside
 * the identifier step itself, where the password answer would need a
 * `login_hint` of its own (the contract's page that asks for both at once).
 * A recovery code is not one: beside the sign-in's first step the engine
 * finds its account by the code alone, an account with no address whose
 * passkey was lost (#655); beside a second factor it is that account's. A
 * TOTP code is a second factor, which proves an account the transaction
 * already holds. The passkey-first page (#652) holds no identifier either:
 * its address form leads to the password. Nor does a refused upstream
 * sign-in's (`upstream`), which is offered before anyone is named, or the
 * wallet's page (`wallet`).
 */
const NEEDS_IDENTIFIER: ReadonlySet<string> = new Set([
  PASSWORD_STEP,
  TOTP_STEP,
]);

function methodLabel(t: Translator['t'], step: StepName): string | undefined {
  switch (step) {
    case 'urn:qauth:ia:webauthn_get:v1-rc.0':
      return t('ceremony.sign-in.method.passkey');
    case 'urn:qauth:ia:totp:v1-rc.0':
      return t('ceremony.sign-in.method.totp');
    case 'urn:qauth:ia:password:v1-rc.0':
      return t('ceremony.sign-in.method.password');
    case 'urn:qauth:ia:recovery_code:v1-rc.0':
      return t('ceremony.sign-in.method.recovery-code');
    default:
      return undefined;
  }
}

/**
 * The methods "Try another way" draws for the read, in its order: those this
 * app has a form for, less those that need an identifier the transaction does
 * not hold yet, and a passkey whose params the read does not hold. A screen
 * asks it to know whether the page offers another way.
 */
export function drawnMethods(
  interaction: ScreenProps['interaction']
): StepName[] {
  const noIdentifier =
    interaction.step === IDENTIFIER_STEP ||
    interaction.step === UPSTREAM_STEP ||
    interaction.step === WALLET_STEP ||
    isPasskeyFirst(interaction);
  return methodAlternatives(interaction.alternatives).filter(
    (step) =>
      METHOD_FORMS.has(step) &&
      !(noIdentifier && NEEDS_IDENTIFIER.has(step)) &&
      (step !== WEBAUTHN_GET_STEP || assertionParams(interaction) !== undefined)
  );
}

/**
 * "Try another way" (ADR-020 §3, ADR-017 Decision 4): the sign-in methods the
 * read offers beside its step, in its order, the strongest first. Before a
 * first factor succeeds the engine offers every account the same ones, so the
 * list reveals nothing about the account; after it, the account's remaining
 * methods. Each is a disclosure that holds the method's own form, which
 * answers that step straight away: it works without JavaScript, and the page's
 * URL never changes.
 *
 * Nothing renders when the read offers no method this app can show.
 */
export function TryAnotherWay({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  const methods = drawnMethods(interaction).flatMap((step) => {
    const Form = METHOD_FORMS.get(step);
    const label = methodLabel(t, step);
    return Form === undefined || label === undefined
      ? []
      : [{ step, Form, label }];
  });
  if (methods.length === 0) return null;
  // Only ways that need the script: without it the whole section waits, so no heading is left
  // over an empty list.
  const scripted = methods.every(({ step }) => NEEDS_SCRIPT.has(step));
  return (
    <section
      aria-labelledby="another-way"
      className="flex flex-col gap-3"
      {...(scripted ? { 'data-passkey-control': '', hidden: true } : {})}
    >
      <Heading level={2} id="another-way">
        {t('ceremony.sign-in.another-way.heading')}
      </Heading>
      <ul className="flex flex-col gap-2">
        {methods.map(({ step, Form, label }) => (
          <li
            key={step}
            data-method={stepShortName(step)}
            {...(NEEDS_SCRIPT.has(step)
              ? { 'data-passkey-control': '', hidden: true }
              : {})}
          >
            <details className="rounded-control border-border border">
              <summary className="text-foreground flex min-h-11 cursor-pointer items-center px-3 text-sm font-medium">
                {label}
              </summary>
              <div className="border-border border-t p-3">
                <Form
                  interactionId={interactionId}
                  interaction={interaction}
                  idPrefix={`another-way-${stepShortName(step)}-`}
                />
              </div>
            </details>
          </li>
        ))}
      </ul>
    </section>
  );
}
