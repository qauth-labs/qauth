import type {
  Interaction,
  StepName,
} from '@qauth-labs/shared-interaction-client';
import { Alert, Button, Heading, Text } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';

import { stringsLanguage } from '../../brand';
import { StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import {
  ADD_ACCOUNT_STEP,
  offers,
  PASSWORD_RESET_STEP,
  REGISTER_STEP,
  SIGN_IN_STEP,
} from './steps';

/**
 * The parts the sign-in screens share. Each renders on the server from the
 * step read alone, which holds no personal data: the account a screen shows
 * is filled in by the page's script (`enhance/sign-in.js`) from the personal
 * read, which needs the flow cookie the app never sees (ADR-020 §6, "Spike
 * result").
 */

/** What the heading of a sign-in screen says, by what the read offers. */
export type SignInVariant = 'sign-in' | 'again' | 'register';

/**
 * Which copy a sign-in screen shows. `add_account` is offered only beside a
 * sign-in the app asked for again over a browser that is signed in (`max_age`,
 * `prompt=login`, a dangerous scope): the re-authentication variant. `sign_in`
 * is offered only beside a registration's address step.
 */
export function signInVariant(
  interaction: Pick<Interaction, 'alternatives'>
): SignInVariant {
  if (offers(interaction.alternatives, ADD_ACCOUNT_STEP)) return 'again';
  if (offers(interaction.alternatives, SIGN_IN_STEP)) return 'register';
  return 'sign-in';
}

/**
 * The screen's heading and its lead: `heading` for a first sign-in, or the
 * re-authentication variant's own copy.
 *
 * On the page a sign-in starts on, `brand` gives the heading instead when the
 * realm wrote one (`strings.title`, "the sign-in page heading" of the
 * contract), in the language of the realm's strings. The variants keep their
 * own: "Confirm it's you" and "Create your account" say what the page asks.
 */
export function SignInHeading({
  variant,
  heading,
  brand,
}: {
  readonly variant: SignInVariant;
  readonly heading: string;
  readonly brand?: ScreenProps['brand'];
}) {
  const { t } = useTranslator();
  if (variant === 'sign-in' && brand?.title !== undefined) {
    return (
      <Heading level={1} className="wrap-anywhere" {...stringsLanguage(brand)}>
        {brand.title}
      </Heading>
    );
  }
  return (
    <div className="flex flex-col gap-2">
      <Heading level={1}>
        {variant === 'again'
          ? t('ceremony.sign-in.again.heading')
          : variant === 'register'
            ? t('ceremony.sign-in.register.heading')
            : heading}
      </Heading>
      {variant === 'again' ? (
        <Text tone="muted">{t('ceremony.sign-in.again.lead')}</Text>
      ) : null}
    </div>
  );
}

/**
 * A form that answers a path marker or a switch the read offers beside its
 * step (`step`), with the step view's CSRF value and nothing else: one button.
 * It works without JavaScript, as every form of the screens does.
 */
export function PathForm({
  interactionId,
  interaction,
  step,
  children,
}: ScreenProps & { readonly step: StepName; readonly children: ReactNode }) {
  return (
    <StepForm
      interactionId={interactionId}
      interaction={{ step, csrf: interaction.csrf }}
    >
      <Button type="submit" variant="ghost" className="w-full">
        {children}
      </Button>
    </StepForm>
  );
}

/**
 * "Use another account", beside "Not you? Sign out" (#658, #964): the
 * `add_account` marker, which the read offers beside every step of a sign-in
 * the app asked for again over a browser that is signed in, and beside the
 * consent. It ends no session and starts the sign-in at the identifier step.
 * Nothing where the read does not offer it.
 */
export function AddAccountForm({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  if (!offers(interaction.alternatives, ADD_ACCOUNT_STEP)) return null;
  return (
    <PathForm
      interactionId={interactionId}
      interaction={interaction}
      step={ADD_ACCOUNT_STEP}
    >
      {t('ceremony.sign-in.add-account')}
    </PathForm>
  );
}

/**
 * The paths at the foot of a sign-in's first page, each shown only while the
 * read offers it: "Forgot password?" (`password_reset`), "Create account"
 * (`register`), "I have an account" (`sign_in`) and "Use another account"
 * (`add_account`).
 */
export function SignInPaths({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  const { alternatives } = interaction;
  return (
    <div className="flex flex-col gap-1">
      {offers(alternatives, PASSWORD_RESET_STEP) ? (
        <PathForm
          interactionId={interactionId}
          interaction={interaction}
          step={PASSWORD_RESET_STEP}
        >
          {t('ceremony.sign-in.password-reset')}
        </PathForm>
      ) : null}
      {offers(alternatives, REGISTER_STEP) ? (
        <PathForm
          interactionId={interactionId}
          interaction={interaction}
          step={REGISTER_STEP}
        >
          {t('ceremony.sign-in.register')}
        </PathForm>
      ) : null}
      {offers(alternatives, SIGN_IN_STEP) ? (
        <PathForm
          interactionId={interactionId}
          interaction={interaction}
          step={SIGN_IN_STEP}
        >
          {t('ceremony.sign-in.sign-in')}
        </PathForm>
      ) : null}
      <AddAccountForm interactionId={interactionId} interaction={interaction} />
    </div>
  );
}

/**
 * The messages a step's answer may come back with when the page's script
 * sends it (`enhance/sign-in.js`): a throttled answer (`429`), with the wait
 * its `Retry-After` names, and a service that cannot answer (`503`). Hidden
 * until the script shows one; each is a live region, so it is read out when
 * shown. The form keeps what was typed in it.
 */
export function AnswerAlerts() {
  const { t, rich } = useTranslator();
  return (
    <>
      <Alert
        variant="warning"
        title={t('ceremony.sign-in.throttled.title')}
        data-answer-alert="429"
        hidden
      >
        <span>
          {rich('ceremony.sign-in.throttled.wait', {
            wait: (chunks) => <span data-wait="">{chunks}</span>,
          })}
        </span>
      </Alert>
      <Alert
        variant="error"
        title={t('ceremony.sign-in.unavailable.title')}
        data-answer-alert="503"
        hidden
      >
        <span>{t('ceremony.sign-in.unavailable.description')}</span>
      </Alert>
    </>
  );
}

/**
 * The step's error, from its closed set, with the trace id the server logged
 * the refusal under (ADR-020 §3). `invalid_credentials` says the same for any
 * account, known, unknown or disabled (ADR-017 Decision 4). A screen whose
 * step has words of its own for an error passes them as `text`; `title` and
 * `children`, when given, come before and after them.
 */
export function StepError({
  id,
  interaction,
  text,
  title,
  children,
}: {
  readonly id: string;
  readonly interaction: Pick<Interaction, 'error' | 'trace_id'>;
  readonly text?: string;
  readonly title?: string;
  readonly children?: ReactNode;
}) {
  const { t, rich } = useTranslator();
  if (interaction.error === undefined) return null;
  return (
    <Alert variant="error" id={id} {...(title === undefined ? {} : { title })}>
      {text === undefined && children !== undefined ? null : (
        <span>
          {text ??
            (interaction.error === 'invalid_credentials'
              ? t('ceremony.sign-in.error.invalid-credentials')
              : t('ceremony.sign-in.error.other'))}
        </span>
      )}
      {children}
      {interaction.trace_id === undefined ? null : (
        <span className="text-xs">
          {rich('ui.error-page.trace-id', {
            label: t('ui.error-page.trace-id-label'),
            traceId: interaction.trace_id,
            code: (chunks) => (
              <code className="font-mono wrap-anywhere">{chunks}</code>
            ),
          })}
        </span>
      )}
    </Alert>
  );
}

/**
 * Why the sign-in is back at its first step (#1081), when the read says so: a
 * notice that names no account, the same for every identifier.
 */
export function SignInNotice({
  notice,
  held = false,
}: Pick<Interaction, 'notice'> & { readonly held?: boolean }) {
  const { t } = useTranslator();
  const text = noticeText(t, notice);
  if (text !== undefined) return <Alert variant="info">{text}</Alert>;
  if (!held) return null;
  return (
    <>
      {RESTART_NOTICES.map((code) => (
        <Alert key={code} variant="info" data-notice={code} hidden>
          {noticeText(t, code)}
        </Alert>
      ))}
    </>
  );
}

/**
 * The notices a sign-in that started again shows (#1081). A form post's
 * answer leaves its notice in the next step read; a JSON answer, which the
 * page's script sends, returns it in its result instead, and the script
 * reloads the page. So the first step's page holds each one hidden
 * (`held`), and the script shows the one the answer named.
 */
const RESTART_NOTICES = ['code_burned', 'subject_mismatch', 'expired'] as const;

function noticeText(
  t: Translator['t'],
  notice: Interaction['notice']
): string | undefined {
  switch (notice) {
    case 'code_burned':
      return t('ceremony.sign-in.notice.code-burned');
    case 'subject_mismatch':
      return t('ceremony.sign-in.notice.subject-mismatch');
    case 'expired':
      return t('ceremony.sign-in.notice.expired');
    default:
      // A notice this app does not know: the step is shown without it.
      return undefined;
  }
}
