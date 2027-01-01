import type { ConsentParams } from '@qauth-labs/shared-interaction-client';
import { Alert, Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';

import { StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import { AddAccountForm, PathForm } from '../sign-in/parts';
import { IDENTIFIER_STEP, offers } from '../sign-in/steps';
import { ClientBlock } from './client-block';
import { durationText, plainText } from './display';
import { CONSENT_STEP } from './steps';

/**
 * The consent step (#630; ADR-020 §3, ADR-019 Decision 6): the person allows
 * or denies what the client asks for.
 *
 * - The client block leads (`client-block.tsx`): the verified domain first,
 *   or that the app is unverified with the host that receives the code; the
 *   name the client declared comes only after that, marked as declared.
 * - Who is signing in is personal data: the line that names the account is
 *   rendered hidden, and the page's script (`enhance/sign-in.js`) fills it in
 *   from the personal read. "Not you? Sign out" and "Use another account" are
 *   the switches the read offers beside the step.
 * - For an AI agent, a note in QAuth's own words says so and how long it may
 *   keep working (ADR-014 §11), from the read's typed `agent` alone.
 * - What an agent asks to do (#1695), after the scopes and where they can be
 *   used: every right it asks for, a line each and never a count, then a box for
 *   what it says of itself, which says that the app wrote it. All of it is the
 *   app's own text, shown as text.
 * - The scopes, each with the realm's words for it when it has any and its
 *   value, a dangerous scope marked "High risk" and a sensitive one
 *   "Sensitive"; then where the tokens can be used: the resources the request
 *   named, marked as named by the app, or the audience the operator set, or
 *   the app itself.
 * - "Remember this decision", checked as the read's `remember_default` says,
 *   and Allow and Deny: two submit buttons of one form, the same size, so
 *   Deny is as plain a choice as Allow. The form posts the step's CSRF value
 *   and works without JavaScript; the page's script (`enhance/consent.js`)
 *   holds Allow back until the page has been in front of the person for a
 *   second. The checkbox sends `remember=true`, and
 *   its absence means `false`.
 *
 * The device authorization grant shows this same screen at its consent step
 * (#661): its read names no redirect, and the block then says nothing of one.
 */
export function ConsentScreen({ interactionId, interaction }: ScreenProps) {
  const { t, rich } = useTranslator();
  const params = interaction.params[CONSENT_STEP];
  // A read without them shows the error page instead (`screenFor`).
  if (params === undefined) return null;
  const { alternatives } = interaction;
  return (
    <div className="flex flex-col gap-6">
      <Heading level={1}>{t('ceremony.consent.heading')}</Heading>
      <ClientBlock
        {...(interaction.client === undefined
          ? {}
          : { client: interaction.client })}
      />
      <div className="flex flex-col gap-1">
        <Text data-personal-line="" hidden>
          {rich('ceremony.consent.account', {
            account: () => (
              <strong className="wrap-anywhere" data-personal="identifier" />
            ),
          })}
        </Text>
        {offers(alternatives, IDENTIFIER_STEP) ? (
          <PathForm
            interactionId={interactionId}
            interaction={interaction}
            step={IDENTIFIER_STEP}
          >
            {t('ceremony.sign-in.not-you')}
          </PathForm>
        ) : null}
      </div>
      {params.agent === undefined ? null : <AgentNote agent={params.agent} />}
      <Section
        id="consent-scopes"
        heading={t('ceremony.consent.scopes.heading')}
      >
        <Scopes scopes={params.scopes} />
      </Section>
      <Section
        id="consent-audience"
        heading={t('ceremony.consent.audience.heading')}
      >
        <Audience params={params} />
      </Section>
      {params.agent?.tree === undefined ? null : (
        <AgentTask tree={params.agent.tree} />
      )}
      <StepForm
        interactionId={interactionId}
        interaction={interaction}
        className="flex flex-col gap-4"
      >
        <label
          htmlFor="consent-remember"
          className="text-body flex w-fit cursor-pointer items-start gap-2 text-sm"
        >
          <input
            id="consent-remember"
            type="checkbox"
            name="remember"
            value="true"
            defaultChecked={params.remember_default}
            className="accent-primary mt-0.5 size-4 shrink-0 cursor-pointer"
          />
          <span>{t('ceremony.consent.remember')}</span>
        </label>
        <div className="grid grid-cols-2 gap-3">
          <Button type="submit" name="decision" value="deny" variant="outline">
            {t('ceremony.consent.deny')}
          </Button>
          <Button type="submit" name="decision" value="allow">
            {t('ceremony.consent.allow')}
          </Button>
        </div>
      </StepForm>
      <AddAccountForm interactionId={interactionId} interaction={interaction} />
    </div>
  );
}

/** A part of the screen with a heading of its own. */
function Section({
  id,
  heading,
  children,
}: {
  readonly id: string;
  readonly heading: string;
  readonly children: ReactNode;
}) {
  return (
    <div className="flex flex-col gap-2">
      <Heading
        level={2}
        id={id}
        className="font-sans text-lg leading-snug font-semibold"
      >
        {heading}
      </Heading>
      {children}
    </div>
  );
}

/** What an AI agent client is, in QAuth's own words (ADR-014 §11): never the client's. */
function AgentNote({
  agent,
}: {
  readonly agent: NonNullable<ConsentParams['agent']>;
}) {
  const { t, locale, formatNumber } = useTranslator();
  const lifespan = agent.max_lifespan;
  return (
    <Alert
      variant="info"
      role="note"
      title={t('ceremony.consent.agent')}
      data-agent=""
    >
      <span>
        {lifespan === undefined
          ? t('ceremony.consent.agent.until-revoked')
          : t('ceremony.consent.agent.lifespan', {
              duration: durationText(lifespan, locale, formatNumber),
            })}
      </span>
    </Alert>
  );
}

type AgentTree = NonNullable<NonNullable<ConsentParams['agent']>['tree']>;

/** The actions or the locations of one right, a line each, letter for letter. */
function Lines({
  label,
  values,
  name,
}: {
  readonly label: string;
  readonly values: readonly string[];
  readonly name: 'action' | 'location';
}) {
  return (
    <div className="flex flex-col gap-1">
      <span className="text-foreground text-sm">{label}</span>
      <ul className="text-body flex flex-col gap-1 text-sm" aria-label={label}>
        {values.map((value, index) => (
          <li key={index} {...{ [`data-${name}`]: '' }}>
            <code className="font-mono wrap-anywhere">{plainText(value)}</code>
          </li>
        ))}
      </ul>
    </div>
  );
}

/**
 * What the agent asks to do (ADR-014 §5 and §11): its rights, and apart from
 * them, in a box of their own, its words for what it is about to do. The words
 * stand for no right: a person decides by the lines above them.
 */
function AgentTask({ tree }: { readonly tree: AgentTree }) {
  const { t, rich } = useTranslator();
  const { purpose, task, session_ref: sessionRef, rights } = tree;
  return (
    <>
      {rights.length === 0 ? null : (
        <Section
          id="consent-rights"
          heading={t('ceremony.consent.rights.heading')}
        >
          <ul className="flex flex-col gap-4" aria-labelledby="consent-rights">
            {rights.map(({ actions, locations }, index) => (
              <li key={index} className="flex flex-col gap-2" data-right="">
                <Lines
                  label={t('ceremony.consent.rights.actions')}
                  values={actions}
                  name="action"
                />
                <Lines
                  label={t('ceremony.consent.rights.locations')}
                  values={locations}
                  name="location"
                />
              </li>
            ))}
          </ul>
        </Section>
      )}
      {purpose === undefined &&
      task === undefined &&
      sessionRef === undefined ? null : (
        <Alert
          variant="info"
          role="note"
          title={t('ceremony.consent.agent.says')}
          data-agent-says=""
        >
          {purpose === undefined ? null : (
            // Clipped to its own lines: a mark drawn above a letter covers no right.
            <bdi
              className="block overflow-clip wrap-anywhere whitespace-pre-wrap"
              data-purpose=""
            >
              {plainText(purpose)}
            </bdi>
          )}
          {task === undefined ? null : (
            <span data-task="">
              {rich('ceremony.consent.agent.says.task', {
                task: () => (
                  <code className="font-mono wrap-anywhere">
                    {plainText(task)}
                  </code>
                ),
              })}
            </span>
          )}
          {sessionRef === undefined ? null : (
            <span data-session-ref="">
              {rich('ceremony.consent.agent.says.session', {
                session: () => (
                  <code className="font-mono wrap-anywhere whitespace-pre-wrap">
                    {plainText(sessionRef)}
                  </code>
                ),
              })}
            </span>
          )}
        </Alert>
      )}
    </>
  );
}

/** The class of a scope's mark: the colours of an alert of its kind, which meet 4.5:1. */
const MARK =
  'rounded-control inline-block border px-1.5 py-0.5 text-xs font-semibold';
const DANGEROUS_MARK = `${MARK} border-destructive/30 bg-destructive-surface text-destructive`;
const SENSITIVE_MARK = `${MARK} border-warning/40 bg-warning-surface text-warning`;

/**
 * The scopes the person would allow, in the read's order: the realm's words
 * for each when it has any, and the scope's value. A dangerous scope is
 * marked "High risk", in words as well as colour, and a note under the list
 * says what that means; a scope the realm flagged is marked "Sensitive".
 */
function Scopes({ scopes }: { readonly scopes: ConsentParams['scopes'] }) {
  const { t } = useTranslator();
  if (scopes.length === 0)
    return <Text size="sm">{t('ceremony.consent.scopes.none')}</Text>;
  return (
    <>
      <ul
        className="text-body flex flex-col gap-3"
        aria-labelledby="consent-scopes"
      >
        {scopes.map((scope, index) => (
          <li
            key={index}
            className="flex flex-col gap-0.5"
            data-scope={scope.scope}
            {...(scope.dangerous ? { 'data-dangerous': '' } : {})}
          >
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="text-foreground wrap-anywhere">
                {scope.text === undefined ? (
                  <code className="font-mono">{plainText(scope.scope)}</code>
                ) : (
                  plainText(scope.text)
                )}
              </span>
              {scope.dangerous ? (
                <span className={DANGEROUS_MARK}>
                  {t('ceremony.consent.scope.dangerous')}
                </span>
              ) : scope.sensitive ? (
                <span className={SENSITIVE_MARK}>
                  {t('ceremony.consent.scope.sensitive')}
                </span>
              ) : null}
            </span>
            {scope.text === undefined ? null : (
              <code className="text-muted-foreground font-mono text-xs wrap-anywhere">
                {plainText(scope.scope)}
              </code>
            )}
          </li>
        ))}
      </ul>
      {scopes.some((scope) => scope.dangerous) ? (
        <Text size="sm" tone="muted">
          {t('ceremony.consent.scope.dangerous-note')}
        </Text>
      ) : null}
    </>
  );
}

/**
 * Where the tokens can be used (the token audience): the resource indicators
 * the request named, marked as named by the app; else the audience the
 * operator set for the client; else the app alone.
 */
function Audience({ params }: { readonly params: ConsentParams }) {
  const { t, rich } = useTranslator();
  if (params.resources.length > 0) {
    return (
      <ul
        className="text-body flex flex-col gap-1 text-sm"
        aria-labelledby="consent-audience"
      >
        {params.resources.map((resource, index) => (
          <li key={index} data-resource="">
            {rich('ceremony.consent.resource.declared', {
              resource: () => (
                <code className="font-mono wrap-anywhere">
                  {plainText(resource)}
                </code>
              ),
            })}
          </li>
        ))}
      </ul>
    );
  }
  if (params.audience !== undefined && params.audience.length > 0) {
    return (
      <ul
        className="text-body flex flex-col gap-1 text-sm"
        aria-labelledby="consent-audience"
      >
        {params.audience.map((audience, index) => (
          <li key={index} data-audience="">
            <code className="font-mono wrap-anywhere">
              {plainText(audience)}
            </code>
          </li>
        ))}
      </ul>
    );
  }
  return <Text size="sm">{t('ceremony.consent.audience.self')}</Text>;
}
