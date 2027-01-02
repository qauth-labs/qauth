import type { ConsentParams } from '@qauth-labs/shared-interaction-client';
import { Alert, Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';

import { sameOriginImage } from '../../brand';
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
 * - An agent's approval allows a whole tree of agents (`agent.tree`, #1714), so
 *   the page has all of what the tree may do, a line each and never a count: in
 *   the note, which agent of the person's own it is, when the request names one
 *   (#1696), and how far the agent may pass the access on; under it the code to
 *   compare with the agent's session; after the scopes and where they can be
 *   used, the agents it may start and every right it asks for, by the system
 *   that gives it; and last a box for what the agent says of itself, which says
 *   that the app wrote it. A tree the person allowed before says so first.
 * - The scopes, each with the realm's words for it when it has any and its
 *   value, a dangerous scope marked "High risk" and a sensitive one
 *   "Sensitive"; then where the tokens can be used: the resources the request
 *   named, marked as named by the app, and the audience the operator set, or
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
  const tree = params.agent?.tree;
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
      {tree?.continues === true ? <ContinuedNote /> : null}
      {params.agent === undefined ? null : <AgentNote agent={params.agent} />}
      {tree?.binding_code === undefined ? null : (
        <BindingCode code={tree.binding_code} />
      )}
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
      {tree === undefined ? null : (
        <>
          <Agents agents={tree.agents} />
          <Rights rights={tree.rights} />
          <AgentWords tree={tree} />
        </>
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

type Agent = NonNullable<ConsentParams['agent']>;
type AgentTree = NonNullable<Agent['tree']>;

/** That the person allowed this tree before, for a session that was resumed (ADR-014 §1). */
function ContinuedNote() {
  const { t } = useTranslator();
  return (
    <Alert
      variant="info"
      role="note"
      title={t('ceremony.consent.agent.continues')}
      data-continues=""
    >
      <span>{t('ceremony.consent.agent.continues.unchanged')}</span>
    </Alert>
  );
}

/** What an AI agent client is, in QAuth's own words (ADR-014 §11): never the client's. */
function AgentNote({ agent }: { readonly agent: Agent }) {
  const { t, locale, formatNumber } = useTranslator();
  const { max_lifespan: lifespan, tree } = agent;
  return (
    <Alert
      variant="info"
      role="note"
      title={t('ceremony.consent.agent')}
      data-agent=""
    >
      {tree?.principal === undefined ? null : (
        <NamedAgent principal={tree.principal} />
      )}
      {tree === undefined ? (
        <span>
          {lifespan === undefined
            ? t('ceremony.consent.agent.until-revoked')
            : t('ceremony.consent.agent.lifespan', {
                duration: durationText(lifespan, locale, formatNumber),
              })}
        </span>
      ) : (
        <TreeSentences tree={tree} />
      )}
    </Alert>
  );
}

/** A host no page has: an image the read names by anything but a path is dropped. */
const NO_HOST = 'path-only.invalid';

/**
 * Which agent of the person's own the tree roots in (ADR-014 §11, #1696): its
 * picture, its name and that the person owns it, which the server checked, and
 * its handle, since two agents may have one name.
 */
function NamedAgent({
  principal: { name, handle, avatar },
}: {
  readonly principal: NonNullable<AgentTree['principal']>;
}) {
  const { rich } = useTranslator();
  const picture = sameOriginImage(avatar, NO_HOST);
  return (
    <span className="flex items-center gap-3 py-1" data-named-agent="">
      {picture === undefined ? null : (
        // Its name is right beside it.
        <img
          src={picture.src}
          width={picture.width}
          height={picture.height}
          alt=""
          className="rounded-control size-10 shrink-0 object-cover"
        />
      )}
      <span className="flex min-w-0 flex-col">
        <span className="font-semibold">
          {rich('ceremony.consent.agent.named', {
            name: () => <bdi className="wrap-anywhere">{plainText(name)}</bdi>,
          })}
        </span>
        <code className="font-mono text-xs wrap-anywhere">
          {plainText(handle)}
        </code>
      </span>
    </span>
  );
}

/** When a tree ends at the latest. The page is the same for every time zone, so it names one. */
const END_FORMAT: Intl.DateTimeFormatOptions = {
  year: 'numeric',
  month: 'long',
  day: 'numeric',
  hour: 'numeric',
  minute: '2-digit',
  timeZone: 'UTC',
  timeZoneName: 'short',
};

/**
 * How long the agent of a tree may keep working, true for both answers to
 * "Remember this decision" (#916), and how far it may pass the access on. Where
 * the operator lists no agent for it to start, another can work for it only if its
 * audience happens to name one, so the page then says no more than the bound.
 */
function TreeSentences({ tree }: { readonly tree: AgentTree }) {
  const { t, formatDate } = useTranslator();
  const { agents, ends_at: endsAt, max_depth: levels } = tree;
  return (
    <>
      <span data-tree-end="">
        {endsAt === undefined
          ? t('ceremony.consent.agent.remembered.until-revoked')
          : t('ceremony.consent.agent.remembered.until-date', {
              date: formatDate(new Date(endsAt), END_FORMAT),
            })}
      </span>
      <span>{t('ceremony.consent.agent.not-remembered')}</span>
      <span data-tree-depth="">
        {agents.length === 0
          ? t('ceremony.consent.agent.bounds', { levels })
          : t('ceremony.consent.agent.delegates', { levels })}
      </span>
    </>
  );
}

/** The code the agent's session shows too, for the person to compare (ADR-014 §1). */
function BindingCode({ code }: { readonly code: string }) {
  const { t } = useTranslator();
  return (
    <Section
      id="consent-binding-code"
      heading={t('ceremony.consent.binding-code.heading')}
    >
      <p
        className="text-foreground font-mono text-3xl font-semibold tracking-widest wrap-anywhere"
        aria-describedby="consent-binding-code-compare"
        data-binding-code=""
      >
        {plainText(code)}
      </p>
      <Text id="consent-binding-code-compare" size="sm">
        {t('ceremony.consent.binding-code.compare')}
      </Text>
    </Section>
  );
}

/**
 * The agents the agent may start, each by its `client_id`, and the name it is
 * registered with beside that and never in its place.
 */
function Agents({ agents }: { readonly agents: AgentTree['agents'] }) {
  const { t, rich } = useTranslator();
  if (agents.length === 0) return null;
  return (
    <Section id="consent-agents" heading={t('ceremony.consent.agents.heading')}>
      <ul
        className="text-body flex flex-col gap-1 text-sm"
        aria-labelledby="consent-agents"
      >
        {agents.map(({ client_id: clientId, name }, index) => {
          const id = (
            <code className="font-mono wrap-anywhere">
              {plainText(clientId)}
            </code>
          );
          return (
            <li key={index} data-spawns="">
              {name === undefined || name === clientId
                ? id
                : rich('ceremony.consent.agents.named', {
                    id: () => id,
                    name: () => (
                      <bdi className="wrap-anywhere">{plainText(name)}</bdi>
                    ),
                  })}
            </li>
          );
        })}
      </ul>
    </Section>
  );
}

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

/** The systems that may give the agent one right, in the words of the page's locale. */
function Adapters({ names }: { readonly names: readonly string[] }) {
  const { locale } = useTranslator();
  return new Intl.ListFormat(locale, { style: 'long', type: 'conjunction' })
    .formatToParts(names)
    .map(({ type, value }, index) =>
      type === 'element' ? (
        <code key={index} className="font-mono wrap-anywhere">
          {plainText(value)}
        </code>
      ) : (
        value
      )
    );
}

/**
 * The rights the agent asks for (ADR-014 §5 and §11): a group for each object of
 * its request, under the system that may give it, every action and every place a
 * line of its own.
 */
function Rights({ rights }: { readonly rights: AgentTree['rights'] }) {
  const { t, rich } = useTranslator();
  if (rights.length === 0) return null;
  return (
    <Section id="consent-rights" heading={t('ceremony.consent.rights.heading')}>
      <ul className="flex flex-col gap-4" aria-labelledby="consent-rights">
        {rights.map(({ adapters, actions, locations }, index) => (
          <li key={index} className="flex flex-col gap-2" data-right="">
            <span className="text-foreground font-semibold" data-adapters="">
              {rich('ceremony.consent.rights.adapters', {
                adapters: () => <Adapters names={adapters} />,
              })}
            </span>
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
  );
}

/**
 * What the agent says it is about to do and the id of its session, in a box that
 * says the app wrote them. The words stand for no right: a person decides by
 * what is above them.
 */
function AgentWords({
  tree: { purpose, task, session_ref: sessionRef },
}: {
  readonly tree: AgentTree;
}) {
  const { t, rich } = useTranslator();
  if (purpose === undefined && task === undefined && sessionRef === undefined)
    return null;
  return (
    <Alert
      variant="info"
      role="note"
      title={t('ceremony.consent.agent.says')}
      data-agent-says=""
    >
      {purpose === undefined ? null : (
        // Clipped to its own lines: a mark drawn above a letter covers no right.
        // The text alone has a direction of its own; the block stays on the page's side.
        <span
          className="block overflow-clip wrap-anywhere whitespace-pre-wrap"
          data-purpose=""
        >
          <bdi>{plainText(purpose)}</bdi>
        </span>
      )}
      {task === undefined ? null : (
        <span data-task="">
          {rich('ceremony.consent.agent.says.task', {
            task: () => (
              <code className="font-mono wrap-anywhere">{plainText(task)}</code>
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
 * the request named, marked as named by the app, then the rest of the audience,
 * which an operator set. The agents an AI agent may start are in it too
 * (ADR-014 §11), and have a list of their own. The app alone when the read names
 * neither, with those agents where it may start any.
 */
function Audience({ params }: { readonly params: ConsentParams }) {
  const { t, rich } = useTranslator();
  const agents = params.agent?.tree?.agents ?? [];
  const audience = (params.audience ?? []).filter(
    (value) => !agents.some((agent) => agent.client_id === value)
  );
  if (params.resources.length === 0 && audience.length === 0)
    return (
      <Text size="sm">
        {agents.length === 0
          ? t('ceremony.consent.audience.self')
          : t('ceremony.consent.audience.self-and-agents')}
      </Text>
    );
  return (
    <ul
      className="text-body flex flex-col gap-1 text-sm"
      aria-labelledby="consent-audience"
    >
      {params.resources.map((resource, index) => (
        <li key={`resource-${index}`} data-resource="">
          {rich('ceremony.consent.resource.declared', {
            resource: () => (
              <code className="font-mono wrap-anywhere">
                {plainText(resource)}
              </code>
            ),
          })}
        </li>
      ))}
      {audience.map((value, index) => (
        <li key={`audience-${index}`} data-audience="">
          <code className="font-mono wrap-anywhere">{plainText(value)}</code>
        </li>
      ))}
    </ul>
  );
}
