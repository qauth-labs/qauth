import type { AdminSchemas } from '@qauth-labs/admin';
import { Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { agentAvatarHref } from '../server/agent-avatar-path';
import type { ConsoleView } from '../server/console-data';
import type { TabList } from '../server/users';
import { ListFailureNotice, useUtcTime } from './administration';
import { ClientBlock, NextPage, plainText } from './user-data';
import { usersHref } from './users';

/**
 * A USER'S AGENTS (#1730, ADR-020 Appendix "The user's agents"): the Agents tab of an account's
 * page, and what an agent's page (`routes/_signed-in/agents.$agentId.tsx`) shows with it.
 *
 * - The tab lists the agents the account owns (`users.agents.list`), each with its picture, its
 *   names, whether it is active, whether its profile is private, and how many live sessions it has.
 *   A private one is shown and marked: an admin may see what the public profile hides.
 * - The sessions of an agent (`agents.sessions.list`) each name the agent type that runs it, as the
 *   admin API's display rules name a client, when it started, when its approval ends and how many
 *   live nodes it has. What a node holds is its owner's to read, and no answer has it.
 *
 * What the owner wrote of the agent, and what a platform calls it, is shown as plain text, kept
 * apart from the words around it.
 */

/** The page of one agent. */
export const agentPath = (agentId: string) =>
  `/agents/${encodeURIComponent(agentId)}`;

const LINK = 'text-primary-text underline underline-offset-4';

/** The first letter of `name`, as a person counts letters. */
function firstLetterOf(name: string): string {
  const [first] = new Intl.Segmenter(undefined, {
    granularity: 'grapheme',
  }).segment(name);
  return (first?.segment ?? '').toUpperCase();
}

/**
 * An agent's picture, or the first letter of its name. Its name is always beside it, so a screen
 * reader is told of neither.
 */
export function AgentAvatar({
  agent,
  view,
}: {
  readonly agent: Pick<
    AdminSchemas.AdminUserAgent,
    'id' | 'avatar' | 'displayName'
  >;
  readonly view: ConsoleView;
}) {
  const className =
    'rounded-control border-border bg-muted text-muted-foreground size-12 shrink-0 border';
  if (agent.avatar === null)
    return (
      <span
        aria-hidden="true"
        data-avatar="none"
        className={`${className} flex items-center justify-center text-lg font-semibold`}
      >
        {firstLetterOf(plainText(agent.displayName))}
      </span>
    );
  return (
    <img
      src={agentAvatarHref(
        agent.id,
        agent.avatar.sha256,
        view.selected.id === view.realm.id ? undefined : view.selected.id
      )}
      alt=""
      width={agent.avatar.width}
      height={agent.avatar.height}
      loading="lazy"
      data-avatar={agent.avatar.sha256}
      className={`${className} object-contain`}
    />
  );
}

/** Whether a new session may start in the agent, in a word. Each key is written out, so the catalog check reads it. */
export function useAgentState(): (active: boolean) => string {
  const { t } = useTranslator();
  return (active) =>
    active ? t('admin.agents.active') : t('admin.agents.inactive');
}

/** Who may see the agent's profile, in words. */
export function useAgentVisibility(): (
  visibility: AdminSchemas.AdminUserAgent['profileVisibility']
) => string {
  const { t } = useTranslator();
  return (visibility) =>
    visibility === 'private'
      ? t('admin.agents.private')
      : t('admin.agents.public');
}

/** The Agents tab: the agents the account owns, each linked to its page. Nothing is changed here. */
export function AgentsTab({
  list,
  view,
  nextHref,
}: {
  readonly list: TabList<AdminSchemas.AdminUserAgent>;
  readonly view: ConsoleView;
  /** The address of the tab's next page, from its cursor. */
  readonly nextHref: (cursor: string) => string;
}) {
  const { t } = useTranslator();
  const state = useAgentState();
  const visibility = useAgentVisibility();
  return (
    <section
      aria-labelledby="user-agents-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="user-agents-heading">
        {t('admin.agents.heading')}
      </Heading>
      <Text>{t('admin.agents.body')}</Text>
      {list.kind !== 'shown' ? (
        <ListFailureNotice failure={list} refused={t('admin.agents.refused')} />
      ) : list.items.length === 0 ? (
        <Text>
          {list.firstPage
            ? t('admin.agents.none')
            : t('admin.users.empty.page')}
        </Text>
      ) : (
        <ul
          className="flex flex-col gap-3"
          aria-labelledby="user-agents-heading"
        >
          {list.items.map((agent) => (
            <li
              key={agent.id}
              className="border-border flex items-start gap-3 border-b pb-3"
              data-agent={agent.id}
              data-active={String(agent.active)}
              data-visibility={agent.profileVisibility}
            >
              <AgentAvatar agent={agent} view={view} />
              <div className="flex min-w-0 flex-col gap-1">
                <a
                  href={usersHref(view, agentPath(agent.id))}
                  className={`${LINK} font-medium wrap-anywhere`}
                >
                  <bdi>{plainText(agent.displayName)}</bdi>
                </a>
                <Text
                  as="span"
                  size="sm"
                  tone="muted"
                  className="font-mono break-all"
                >
                  {agent.handle}
                </Text>
                <Text as="span" size="sm">
                  {`${state(agent.active)} · ${visibility(agent.profileVisibility)}`}
                </Text>
                <Text as="span" size="sm">
                  {t('admin.agents.live-sessions', {
                    count: agent.liveSessions,
                  })}
                </Text>
              </div>
            </li>
          ))}
        </ul>
      )}
      {list.kind === 'shown' ? (
        <NextPage nextCursor={list.nextCursor} href={nextHref} />
      ) : null}
    </section>
  );
}

/** The live sessions of an agent. */
export function AgentSessions({
  list,
  view,
  nextHref,
}: {
  readonly list: TabList<AdminSchemas.AdminAgentSession>;
  readonly view: ConsoleView;
  readonly nextHref: (cursor: string) => string;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  /** Until when the session may go on. */
  const ends = ({ refreshFamily }: AdminSchemas.AdminAgentSession) => {
    if (refreshFamily === null)
      return t('admin.agents.sessions.ends-with-token');
    return refreshFamily.endsAt === null
      ? t('admin.agents.sessions.no-end')
      : t('admin.agents.sessions.ends', { time: time(refreshFamily.endsAt) });
  };
  return (
    <section
      aria-labelledby="agent-sessions-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="agent-sessions-heading">
        {t('admin.agents.sessions.heading')}
      </Heading>
      <Text>{t('admin.agents.sessions.body')}</Text>
      {list.kind !== 'shown' ? (
        <ListFailureNotice
          failure={list}
          refused={t('admin.agents.sessions.refused')}
        />
      ) : list.items.length === 0 ? (
        <Text>
          {list.firstPage
            ? t('admin.agents.sessions.none')
            : t('admin.users.empty.page')}
        </Text>
      ) : (
        <ul
          className="flex flex-col gap-3"
          aria-labelledby="agent-sessions-heading"
        >
          {list.items.map((session) => (
            <li
              key={session.treeId}
              className="border-border flex flex-col gap-1 border-b pb-3"
              data-agent-session={session.treeId}
            >
              <ClientBlock client={session.agentType} />
              <Text as="span" size="sm">
                {t('admin.agents.sessions.started', {
                  time: time(session.startedAt),
                })}
              </Text>
              <Text as="span" size="sm">
                {ends(session)}
              </Text>
              <Text as="span" size="sm">
                {t('admin.agents.sessions.nodes', { count: session.liveNodes })}
              </Text>
              <Text
                as="span"
                size="sm"
                tone="muted"
                className="font-mono break-all"
              >
                {t('admin.agents.sessions.id', { treeId: session.treeId })}
              </Text>
              {session.agentType.id === null ? null : (
                <a
                  href={usersHref(view, `/clients/${session.agentType.id}`)}
                  className={`${LINK} self-start text-sm wrap-anywhere`}
                >
                  {t('admin.agents.type', {
                    clientId: plainText(session.agentType.client_id),
                  })}
                </a>
              )}
            </li>
          ))}
        </ul>
      )}
      {list.kind === 'shown' ? (
        <NextPage nextCursor={list.nextCursor} href={nextHref} />
      ) : null}
    </section>
  );
}
