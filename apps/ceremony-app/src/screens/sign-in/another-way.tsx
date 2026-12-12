import type { StepName } from '@qauth-labs/shared-interaction-client';
import { Heading } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import type { ComponentType } from 'react';

import { stepShortName } from '../../components/ceremony-shell';
import { RecoveryCodeForm } from '../recovery/recovery-code-form';
import { RECOVERY_CODE_STEP } from '../recovery/steps';
import type { ScreenProps } from '../registry';
import { TOTP_STEP } from '../reset/steps';
import { TotpForm } from '../reset/totp-form';
import { type MethodFormProps, PasswordForm } from './password-form';
import { IDENTIFIER_STEP, methodAlternatives, PASSWORD_STEP } from './steps';

/**
 * The form of each sign-in method this app can show inside "Try another way",
 * by its step: the password's, a recovery code's (#650), and a TOTP code's,
 * which a reset's passkey page offers beside it (#645). The passkey screens
 * (#652) add the passkey's here; until then the list leaves it out, as a page
 * leaves out a step it has no screen for.
 */
export const METHOD_FORMS: ReadonlyMap<string, ComponentType<MethodFormProps>> = new Map<
  string,
  ComponentType<MethodFormProps>
>([
  [PASSWORD_STEP, PasswordForm],
  [RECOVERY_CODE_STEP, RecoveryCodeForm],
  [TOTP_STEP, TotpForm],
]);

/**
 * The methods whose form asks for the method's secret alone, so the
 * transaction must already hold the identifier: none of them is listed beside
 * the identifier step itself, where the password answer would need a
 * `login_hint` of its own (the contract's page that asks for both at once).
 * A recovery code is not one: beside the sign-in's first step the engine
 * finds its account by the code alone, an account with no address whose
 * passkey was lost (#655); beside a second factor it is that account's. A
 * TOTP code is a second factor, which proves an account the transaction
 * already holds.
 */
const NEEDS_IDENTIFIER: ReadonlySet<string> = new Set([PASSWORD_STEP, TOTP_STEP]);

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
  const atIdentifier = interaction.step === IDENTIFIER_STEP;
  const methods = methodAlternatives(interaction.alternatives).flatMap((step) => {
    if (atIdentifier && NEEDS_IDENTIFIER.has(step)) return [];
    const Form = METHOD_FORMS.get(step);
    const label = methodLabel(t, step);
    return Form === undefined || label === undefined ? [] : [{ step, Form, label }];
  });
  if (methods.length === 0) return null;
  return (
    <section aria-labelledby="another-way" className="flex flex-col gap-3">
      <Heading level={2} id="another-way">
        {t('ceremony.sign-in.another-way.heading')}
      </Heading>
      <ul className="flex flex-col gap-2">
        {methods.map(({ step, Form, label }) => (
          <li key={step} data-method={stepShortName(step)}>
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
