import type { AdminSchemas } from '@qauth-labs/admin';
import { Button, Heading, KeyValueList, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useCallback, useState } from 'react';

import {
  ChangeOutcome,
  ChangeReview,
  describedChange,
  type DoneResult,
  ListFailureNotice,
  type ProposedChange,
  ScreenHeading,
  useUtcTime,
} from '../../components/administration';
import {
  AgentAvatar,
  agentPath,
  AgentSessions,
  useAgentState,
  useAgentVisibility,
} from '../../components/agents';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { ConfirmRemoval } from '../../components/user-credentials';
import { plainText } from '../../components/user-data';
import { userPath, usersHref } from '../../components/users';
import {
  type AgentDone,
  type AgentView,
  loadAgent,
  MAX_ENDED_TYPES,
} from '../../server/agents';
import type { ConsoleView } from '../../server/console-data';
import { useConsoleView } from '../_signed-in';

const agent = createServerOnlyFn(loadAgent);

/**
 * An agent's page, `/agents/<id>` (#1730; ADR-014 §6 and §13, ADR-020 Appendix "The user's agents"):
 * what the realm holds of the agent, its owner, its public names on other platforms, and its live
 * sessions. An admin who was told that an agent misbehaves ends them all here.
 *
 * "End every session" is the security operation `agents.revoke`, behind a confirmation, its diff and
 * the step-up: a fresh passkey and an approval, a second admin's too where the realm says so. It is
 * offered only when the admin API says that the caller may run it, so an admin who may read and no
 * more sees no button, and why.
 *
 * It stops what runs and nothing that comes: the owner can start the agent again, unless their
 * account or the agent type is disabled too. So the page loads again after it (`?done=`) with a link
 * to both: the types of the sessions the page showed (`?types=`), or, where it showed none, the
 * realm's agent types.
 */
export const Route = createFileRoute('/_signed-in/agents/$agentId')({
  loader: ({ params }) => agent(params.agentId),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.agents.title')) },
      ],
    };
  },
  component: AgentPage,
});

type ShownAgent = Extract<AgentView, { readonly kind: 'shown' }>;

function AgentPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="users">
      <div className="flex flex-col gap-6">
        {data.kind === 'shown' ? (
          <AgentScreen data={data} view={view} />
        ) : (
          <>
            <p>
              <Link href={usersHref(view, '/users')}>
                {t('admin.users.back')}
              </Link>
            </p>
            <section
              aria-labelledby="agent-heading"
              className="flex flex-col gap-3"
            >
              {data.kind === 'not-found' ? (
                <ScreenHeading
                  id="agent-heading"
                  heading={t('admin.agents.not-found.heading')}
                  body={t('admin.agents.not-found.body', {
                    realm: view.selected.name,
                  })}
                />
              ) : (
                <>
                  <Heading level={1} id="agent-heading">
                    {t('admin.agents.title')}
                  </Heading>
                  <ListFailureNotice
                    failure={data}
                    refused={t('admin.agents.refused-one')}
                  />
                </>
              )}
            </section>
          </>
        )}
      </div>
    </ConsoleShell>
  );
}

/** Where the page is of an end: the button, its confirmation, or its diff. */
type Ending =
  | { readonly step: 'confirming' }
  | { readonly step: 'reviewing'; readonly change: ProposedChange };

function AgentScreen({
  data,
  view,
}: {
  readonly data: ShownAgent;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const { agent: shown, sessions, done, security } = data;
  const name = plainText(shown.displayName);
  const owner = data.ownerLabel ?? shown.ownerUserId;
  const [ending, setEnding] = useState<Ending | null>(null);
  const agentHref = (query: Readonly<Record<string, string>> = {}) =>
    usersHref(view, agentPath(shown.id), query);

  const ended = useCallback(
    (result: DoneResult) => {
      const count = (result.data as { endedSessions?: unknown } | null)
        ?.endedSessions;
      const outcome: AgentDone = count === 0 ? 'nothing-live' : 'revoked';
      const types = [
        ...new Set(
          sessions.kind === 'shown'
            ? sessions.items.flatMap(({ agentType }) => agentType.id ?? [])
            : []
        ),
      ].slice(0, MAX_ENDED_TYPES);
      // The page loads again: the agent as it now stands, and what was done.
      window.location.assign(
        usersHref(view, agentPath(shown.id), {
          done: outcome,
          ...(types.length === 0 ? {} : { types: types.join(',') }),
        })
      );
    },
    [sessions, view, shown.id]
  );

  const review = () =>
    setEnding({
      step: 'reviewing',
      change: describedChange(
        'agents.revoke',
        {
          path: { realmId: data.realm.id, agentId: shown.id },
          // The approval binds the agent and its owner, whatever else of it changes.
          headers: { 'if-match': '*' },
        },
        security,
        [
          {
            path: 'sessions',
            label: t('admin.agents.revoke.field'),
            before: t('admin.agents.revoke.count', {
              sessions: shown.liveSessions,
              nodes: shown.liveNodes,
            }),
            after: t('admin.agents.revoke.count', { sessions: 0, nodes: 0 }),
            direction: 'tightening',
          },
        ]
      ),
    });

  return (
    <>
      <p>
        <Link
          href={usersHref(view, userPath(shown.ownerUserId), { tab: 'agents' })}
        >
          {t('admin.agents.back', { person: owner })}
        </Link>
      </p>
      <section aria-labelledby="agent-heading" className="flex flex-col gap-6">
        <div className="flex items-start gap-4">
          <AgentAvatar agent={shown} view={view} />
          <div className="flex min-w-0 flex-col gap-3">
            <ScreenHeading
              id="agent-heading"
              heading={name}
              body={t('admin.agents.page-body', { realm: data.realm.name })}
              className="wrap-anywhere"
            />
          </div>
        </div>
        {done === null ? null : (
          <Ended
            done={done}
            types={data.endedTypes}
            ownerHref={usersHref(view, userPath(shown.ownerUserId))}
            view={view}
          />
        )}
        {ending?.step === 'reviewing' ? (
          <ChangeReview
            heading={t('admin.agents.revoke.review')}
            change={ending.change}
            csrf={view.csrf}
            onCancel={() => setEnding(null)}
            onDone={ended}
          >
            <Text>{t('admin.agents.revoke.effect')}</Text>
          </ChangeReview>
        ) : null}
        <AgentDetails
          agent={shown}
          owner={owner}
          ownerHref={usersHref(view, userPath(shown.ownerUserId))}
        />
        <PlatformNames names={shown.platformNames} />
        <AgentSessions
          list={sessions}
          view={view}
          nextHref={(cursor) => agentHref({ cursor })}
        />
        <section
          aria-labelledby="agent-revoke-heading"
          className="flex flex-col gap-3"
        >
          <Heading level={2} id="agent-revoke-heading">
            {t('admin.agents.revoke.heading')}
          </Heading>
          <Text>{t('admin.agents.revoke.body')}</Text>
          {shown.caller.mayRevoke ? (
            <div>
              <Button
                type="button"
                variant="destructive"
                disabled={ending?.step === 'reviewing'}
                onClick={() => setEnding({ step: 'confirming' })}
              >
                {t('admin.agents.revoke.open')}
              </Button>
            </div>
          ) : (
            <Text>{t('admin.agents.revoke.not-allowed')}</Text>
          )}
        </section>
        {ending?.step === 'confirming' ? (
          <ConfirmRemoval
            title={t('admin.agents.revoke.confirm-title', { name })}
            confirmLabel={t('admin.agents.revoke.confirm')}
            onCancel={() => setEnding(null)}
            onConfirm={review}
          >
            {t('admin.agents.revoke.effect')}
          </ConfirmRemoval>
        ) : null}
      </section>
    </>
  );
}

/** What the end of the sessions did, and what it does not stop: the owner can start the agent again. */
function Ended({
  done,
  types,
  ownerHref,
  view,
}: {
  readonly done: AgentDone;
  readonly types: ShownAgent['endedTypes'];
  readonly ownerHref: string;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  return (
    <ChangeOutcome>
      <div className="flex flex-col gap-2">
        <p>
          {done === 'revoked'
            ? t('admin.agents.done.revoked')
            : t('admin.agents.done.nothing-live')}
        </p>
        <p>{t('admin.agents.done.again')}</p>
        <ul className="flex flex-col items-start gap-1">
          <li>
            <a href={ownerHref} className="underline underline-offset-4">
              {t('admin.agents.done.owner')}
            </a>
          </li>
          {types.length === 0 ? (
            <li>
              <a
                href={usersHref(view, '/clients', { kind: 'agent' })}
                className="underline underline-offset-4"
              >
                {t('admin.agents.done.types')}
              </a>
            </li>
          ) : (
            types.map((type) => (
              <li key={type.id}>
                <a
                  // Where a client is suspended.
                  href={usersHref(view, `/clients/${type.id}`, {
                    tab: 'danger',
                  })}
                  className="wrap-anywhere underline underline-offset-4"
                >
                  {t('admin.agents.type', {
                    clientId: plainText(type.client_id),
                  })}
                </a>
              </li>
            ))
          )}
        </ul>
      </div>
    </ChangeOutcome>
  );
}

/** What the realm holds of the agent. */
function AgentDetails({
  agent: shown,
  owner,
  ownerHref,
}: {
  readonly agent: AdminSchemas.AdminAgent;
  /** What the screens call its owner. */
  readonly owner: string;
  readonly ownerHref: string;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const state = useAgentState();
  const visibility = useAgentVisibility();
  return (
    <section
      aria-labelledby="agent-details-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="agent-details-heading">
        {t('admin.agents.details')}
      </Heading>
      <KeyValueList
        aria-labelledby="agent-details-heading"
        items={[
          {
            key: 'handle',
            label: t('admin.agents.handle'),
            value: shown.handle,
            mono: true,
          },
          {
            key: 'id',
            label: t('admin.agents.id'),
            value: shown.id,
            mono: true,
          },
          {
            key: 'owner',
            label: t('admin.agents.owner'),
            value: (
              <a
                href={ownerHref}
                className="text-primary-text underline underline-offset-4"
              >
                <bdi>{owner}</bdi>
              </a>
            ),
          },
          {
            key: 'description',
            label: t('admin.agents.description'),
            value:
              shown.description === null ? (
                t('admin.agents.no-description')
              ) : (
                <bdi>{plainText(shown.description)}</bdi>
              ),
          },
          {
            key: 'state',
            label: t('admin.agents.state'),
            value: (
              <span data-active={String(shown.active)}>
                {state(shown.active)}
              </span>
            ),
          },
          {
            key: 'visibility',
            label: t('admin.agents.visibility'),
            value: (
              <span data-visibility={shown.profileVisibility}>
                {visibility(shown.profileVisibility)}
              </span>
            ),
          },
          {
            key: 'created',
            label: t('admin.agents.created'),
            value: time(shown.createdAt),
          },
        ]}
      />
    </section>
  );
}

/** What other platforms call the agent. */
function PlatformNames({
  names,
}: {
  readonly names: AdminSchemas.AdminAgent['platformNames'];
}) {
  const { t } = useTranslator();
  return (
    <section
      aria-labelledby="agent-names-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="agent-names-heading">
        {t('admin.agents.names.heading')}
      </Heading>
      <Text>{t('admin.agents.names.body')}</Text>
      {names.length === 0 ? (
        <Text>{t('admin.agents.names.none')}</Text>
      ) : (
        <KeyValueList
          aria-labelledby="agent-names-heading"
          items={names.map(({ platform, name }) => ({
            key: platform,
            label: platform,
            value: <bdi>{plainText(name)}</bdi>,
          }))}
        />
      )}
    </section>
  );
}
