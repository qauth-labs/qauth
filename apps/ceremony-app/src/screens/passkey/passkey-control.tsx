import type { StepName } from '@qauth-labs/shared-interaction-client';
import { Alert, Button, FormField, Input, Text } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';

import { StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import { WEBAUTHN_GET_STEP } from '../reset/steps';
import { AnswerAlerts } from '../sign-in/parts';
import { WEBAUTHN_CREATE_STEP } from '../sign-up/steps';
import { assertionParams, creationParams } from './steps';

/**
 * The passkey controls (#652; ADR-020 §3, ADR-017 Phasing F2b): the button
 * that runs a WebAuthn ceremony, the states it shows, and the note shown in
 * its place where it cannot run. The page's script (`enhance/passkey.js`)
 * does the ceremony: a passkey needs JavaScript, so everything here that
 * needs it is drawn hidden, and the script shows it once it found WebAuthn.
 *
 * The options are the engine's, as the read's params carry them, in the
 * form's `data-options`: the screen never decides the RP ID or anything else
 * of the ceremony. They hold no personal data; a creation's user entity and
 * the passkeys it excludes are the step's personal data, which the script
 * reads with the flow cookie.
 *
 * The answer posts to the Interaction API as JSON through the sign-in script
 * (`data-answer`), with its throttled and unavailable messages: the form has
 * the step's CSRF value and a hidden `webauthn_response` the script fills.
 */

/**
 * Where a person goes when the passkey does not work: what the page offers
 * besides it. An account set-up (#1388) offers its password (`password`), or,
 * with none, the link again later (`setup`). An approval (#622) offers to
 * decline it (`approval`); an admin enrolment, the link again later or on
 * another device (`enrolment`). A registration that takes no address (#1504)
 * offers nothing else (`register`).
 */
export type PasskeyWay =
  | 'another-way'
  | 'address'
  | 'register'
  | 'not-now'
  | 'cancel'
  | 'password'
  | 'setup'
  | 'approval'
  | 'enrolment';

/** What the passkey does: sign in with one, or create one. */
type PasskeyKind = 'get' | 'create';

/** A state of a ceremony, or the note of a browser that cannot run one. */
type PasskeyState =
  | 'waiting'
  | 'cancelled'
  | 'timeout'
  | 'failed'
  | 'unsupported';

/** What a state of `kind` says first: the waiting line, or a message's title. */
function stateText(
  t: Translator['t'],
  kind: PasskeyKind,
  state: PasskeyState
): string {
  if (kind === 'get') {
    switch (state) {
      case 'waiting':
        return t('ceremony.passkey.get.waiting');
      case 'cancelled':
        return t('ceremony.passkey.get.cancelled');
      case 'timeout':
        return t('ceremony.passkey.get.timeout');
      case 'failed':
        return t('ceremony.passkey.get.failed');
      default:
        return t('ceremony.passkey.get.unsupported');
    }
  }
  switch (state) {
    case 'waiting':
      return t('ceremony.passkey.create.waiting');
    case 'cancelled':
      return t('ceremony.passkey.create.cancelled');
    case 'timeout':
      return t('ceremony.passkey.create.timeout');
    case 'failed':
      return t('ceremony.passkey.create.failed');
    default:
      return t('ceremony.passkey.create.unsupported');
  }
}

/** What to do next after a ceremony that did not end in a passkey, on a page that offers `way`. */
function nextText(t: Translator['t'], way: PasskeyWay): string {
  switch (way) {
    case 'another-way':
      return t('ceremony.passkey.next.another-way');
    case 'address':
      return t('ceremony.passkey.next.address');
    case 'register':
      return t('ceremony.passkey.next.register');
    case 'not-now':
      return t('ceremony.passkey.next.not-now');
    case 'password':
      return t('ceremony.passkey.next.password');
    case 'setup':
      return t('ceremony.passkey.next.setup');
    case 'approval':
      return t('ceremony.passkey.next.approval');
    case 'enrolment':
      return t('ceremony.passkey.next.enrolment');
    default:
      return t('ceremony.passkey.next.cancel');
  }
}

/** What to do instead where no passkey can be used, on a page that offers `way`. */
function unsupportedText(t: Translator['t'], way: PasskeyWay): string {
  switch (way) {
    case 'another-way':
      return t('ceremony.passkey.unsupported.another-way');
    case 'address':
      return t('ceremony.passkey.unsupported.address');
    case 'register':
      return t('ceremony.passkey.unsupported.register');
    case 'not-now':
      return t('ceremony.passkey.unsupported.not-now');
    case 'password':
      return t('ceremony.passkey.unsupported.password');
    case 'setup':
      return t('ceremony.passkey.unsupported.setup');
    case 'approval':
      return t('ceremony.passkey.unsupported.approval');
    case 'enrolment':
      return t('ceremony.passkey.unsupported.enrolment');
    default:
      return t('ceremony.passkey.unsupported.cancel');
  }
}

/**
 * The states of a ceremony, each drawn hidden for the script to show one at a
 * time (`data-passkey-state`): `waiting` while the browser's prompt is open,
 * then `cancelled`, `timeout` or `failed`, each with what to do next. Each is
 * a live region, so it is read out when shown. A refusal by the server is the
 * step's own error, which the reloaded page shows.
 */
function PasskeyStates({
  kind,
  way,
}: {
  readonly kind: PasskeyKind;
  readonly way: PasskeyWay;
}) {
  const { t } = useTranslator();
  const next = <span>{nextText(t, way)}</span>;
  return (
    <>
      <Alert variant="info" data-passkey-state="waiting" hidden>
        <span>{stateText(t, kind, 'waiting')}</span>
      </Alert>
      <Alert
        variant="info"
        title={stateText(t, kind, 'cancelled')}
        data-passkey-state="cancelled"
        hidden
      >
        {next}
      </Alert>
      <Alert
        variant="warning"
        title={stateText(t, kind, 'timeout')}
        data-passkey-state="timeout"
        hidden
      >
        {next}
      </Alert>
      <Alert
        variant="error"
        title={stateText(t, kind, 'failed')}
        data-passkey-state="failed"
        hidden
      >
        {next}
      </Alert>
    </>
  );
}

/**
 * The note shown where a passkey cannot be used: without JavaScript, and in a
 * browser without WebAuthn. The script hides it once it found WebAuthn
 * (`data-passkey-unsupported`); it says what the page offers instead.
 */
function UnsupportedNote({
  kind,
  way,
}: {
  readonly kind: PasskeyKind;
  readonly way: PasskeyWay;
}) {
  const { t } = useTranslator();
  return (
    <Alert
      variant="info"
      title={stateText(t, kind, 'unsupported')}
      data-passkey-unsupported=""
    >
      <span>{unsupportedText(t, way)}</span>
    </Alert>
  );
}

/**
 * Another step that answers with a passkey assertion, in place of
 * `webauthn_get` (#622): the approval's. `options` are its request options as
 * the read holds them, `fields` the answer's other members, each a hidden
 * input, `submit` the button's words. A `held` button is drawn disabled, and
 * the page's own script enables it once the page shows what the passkey
 * answers: an approval is never given for an operation the page did not show.
 */
export interface PasskeyAssertion {
  readonly step: StepName;
  readonly options: unknown;
  readonly fields: Readonly<Record<string, string>>;
  readonly submit: string;
  readonly held: boolean;
}

/**
 * The `webauthn_get` form: "Use a passkey" and its states, with no wrapper of
 * its own, for "Try another way", which hides the whole item without the
 * script. Nothing when the read holds no params for the step. `assertion`
 * names another step that answers with an assertion, and its options.
 */
export function PasskeyGetForm({
  interactionId,
  interaction,
  way,
  assertion,
}: ScreenProps & {
  readonly way: PasskeyWay;
  readonly assertion?: PasskeyAssertion;
}) {
  const { t } = useTranslator();
  const options =
    assertion === undefined ? assertionParams(interaction) : assertion.options;
  if (options === undefined) return null;
  return (
    <StepForm
      interactionId={interactionId}
      interaction={{
        step: assertion?.step ?? WEBAUTHN_GET_STEP,
        csrf: interaction.csrf,
      }}
      className="flex flex-col gap-3"
      data-answer=""
      data-passkey="get"
      data-options={JSON.stringify(options)}
    >
      {Object.entries(assertion?.fields ?? {}).map(([name, value]) => (
        <input key={name} type="hidden" name={name} value={value} />
      ))}
      <input type="hidden" name="webauthn_response" defaultValue="" />
      <Button
        type="button"
        data-passkey-start=""
        disabled={assertion?.held === true}
      >
        {assertion?.submit ?? t('ceremony.passkey.get.submit')}
      </Button>
      <PasskeyStates kind="get" way={way} />
      <AnswerAlerts />
    </StepForm>
  );
}

/**
 * The passkey control of a page that asks for one (`webauthn_get`): the form,
 * hidden until the script shows it, and the note in its place. `note` false
 * leaves the note out, where the page's other ways need none (the first
 * sign-in page); `children` go with the form, hidden with it.
 */
export function PasskeyGetControl({
  note = true,
  children,
  ...props
}: ScreenProps & {
  readonly way: PasskeyWay;
  readonly note?: boolean;
  readonly children?: ReactNode;
  readonly assertion?: PasskeyAssertion;
}) {
  const options =
    props.assertion === undefined
      ? assertionParams(props.interaction)
      : props.assertion.options;
  if (options === undefined) return null;
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-col gap-6" data-passkey-control="" hidden>
        <PasskeyGetForm {...props} />
        {children}
      </div>
      {note ? <UnsupportedNote kind="get" way={props.way} /> : null}
    </div>
  );
}

/**
 * The passkey control of a page that creates one (`webauthn_create`): the
 * name field, when `nickname`, and the button (`submit`) with its states,
 * hidden until the script shows them, and the note in their place. The
 * button stays disabled until the script has the personal data. A name left
 * empty is not sent; the passkey then has none until the account page names
 * it. `creation` names another step that creates one, and its options: the
 * account set-up's (#1388).
 */
export function PasskeyCreateControl({
  interactionId,
  interaction,
  way,
  submit,
  nickname,
  children,
  creation,
}: ScreenProps & {
  readonly way: PasskeyWay;
  readonly submit: string;
  readonly nickname: boolean;
  readonly children?: ReactNode;
  readonly creation?: { readonly step: StepName; readonly options: unknown };
}) {
  const { t } = useTranslator();
  const step = creation?.step ?? WEBAUTHN_CREATE_STEP;
  const options =
    creation === undefined
      ? creationParams(interaction)?.options
      : creation.options;
  if (options === undefined) return null;
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-col gap-6" data-passkey-control="" hidden>
        <StepForm
          interactionId={interactionId}
          interaction={{ step, csrf: interaction.csrf }}
          className="flex flex-col gap-4"
          data-answer=""
          data-passkey="create"
          data-options={JSON.stringify(options)}
        >
          <input type="hidden" name="webauthn_response" defaultValue="" />
          {nickname ? (
            <FormField
              label={t('ceremony.passkey.nickname.label')}
              htmlFor="passkey-nickname"
            >
              <Input
                id="passkey-nickname"
                name="nickname"
                type="text"
                autoComplete="off"
                maxLength={64}
                aria-describedby="passkey-nickname-hint"
              />
              <Text id="passkey-nickname-hint" size="sm" tone="muted">
                {t('ceremony.passkey.nickname.hint')}
              </Text>
            </FormField>
          ) : null}
          <Button type="button" data-passkey-start="">
            {submit}
          </Button>
          <PasskeyStates kind="create" way={way} />
          <AnswerAlerts />
        </StepForm>
        {children}
      </div>
      <UnsupportedNote kind="create" way={way} />
    </div>
  );
}

/** "or", between the passkey and the address form of a page that offers both. */
export function OrDivider() {
  const { t } = useTranslator();
  return (
    <div className="text-muted-foreground flex items-center gap-3 text-sm">
      <span className="bg-border h-px flex-1" />
      <span>{t('ceremony.passkey.or')}</span>
      <span className="bg-border h-px flex-1" />
    </div>
  );
}
