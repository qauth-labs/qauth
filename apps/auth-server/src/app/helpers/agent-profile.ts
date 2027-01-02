import { AGENT_HANDLE_PATTERN } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { agentNameOf } from './agent-name';
import { readDisplayNameOf } from './profile-claims';
import { buildRealmUrl } from './realm-url';
import type { RealmRow } from './request-realm';

/**
 * THE PUBLIC PROFILE OF AN AGENT (ADR-014 §13, ADR-016 §1 and §5, #1666): what
 * anybody may read of an agent whose owner keeps its profile public. A platform
 * identity of the agent links back to it, so it is what its name rests on.
 *
 * It says who owns the agent and which platform identities are its own, and
 * nothing of what the agent does: no tree, token, scope, client or model, and no
 * id or address of the owner. {@link agentProfileSchema} is that list, and the
 * answer is written by it, so a column that is added to a table is not shown.
 */

/** The format id of the JSON form: a release candidate until QAuth 1.0.0 (ADR-018 §5). */
export const AGENT_PROFILE_FORMAT = 'qauth-agent-profile/1-rc.0';

/**
 * What the profile attests, the same for every agent. A commit or a message that
 * names the agent is the word of whoever wrote it (threat T7 of ADR-014), and so
 * are the display names and the description here.
 */
export const AGENT_PROFILE_STATEMENT =
  'This agent is a principal of this issuer, and the person shown as its owner owns it. This profile confirms no commit, message or action that names the agent elsewhere. The display names and the description are as they were entered, and are not verified.';

/** The JSON form of a profile. */
export const agentProfileSchema = z
  .object({
    format: z.literal(AGENT_PROFILE_FORMAT).meta({
      description:
        'The format of this document, a release candidate until QAuth 1.0.0.',
    }),
    name: z.string().meta({
      description:
        'The name of the agent outside its realm, `handle@issuer-host`.',
    }),
    displayName: z.string().meta({
      description: 'The name people read, as its owner wrote it.',
    }),
    description: z.string().nullable().meta({
      description:
        'What the agent does, as its owner wrote it; `null` for none.',
    }),
    avatar: z.url().nullable().meta({
      description:
        "The agent's picture, a PNG on the realm's own origin; `null` when it has none.",
    }),
    active: z.boolean().meta({
      description:
        'Whether the agent is in use. One that is not is deactivated, never deleted.',
    }),
    owner: z.object({
      displayName: z.string().nullable().meta({
        description:
          'The name in the profile of the account that owns the agent; `null` when that has none, and never an address or a username in its place. The owner is then a verified account of this issuer.',
      }),
    }),
    bindings: z
      .array(
        z.object({
          platform: z.string().meta({
            description: 'The name of the credential adapter of the platform.',
          }),
          externalLogin: z.string().nullable().meta({
            description:
              'What the platform calls the identity the agent acts as there; `null` when the platform gives it no name.',
          }),
        })
      )
      .meta({ description: 'The platform identities of the agent.' }),
    statement: z.string().meta({
      description: 'What this document attests, the same for every agent.',
    }),
  })
  .meta({ id: 'AgentProfile' });

/** {@link agentProfileSchema}. */
export type AgentProfile = z.infer<typeof agentProfileSchema>;

type AgentRecord = NonNullable<
  Awaited<ReturnType<FastifyInstance['repositories']['agents']['findByHandle']>>
>;

/** The path of an agent's picture on its realm's origin. */
export function agentAvatarPath(handle: string): string {
  return `/agents/${handle}/avatar.png`;
}

/**
 * The agent of the realm with that handle, while its profile is public. A private
 * agent is `undefined`, as a handle that no agent has, and nothing more has been
 * read for the one than for the other: read the rest of the agent after this.
 */
export async function findPublicAgent(
  { repositories }: Pick<FastifyInstance, 'repositories'>,
  realm: RealmRow,
  handle: string
): Promise<AgentRecord | undefined> {
  if (!AGENT_HANDLE_PATTERN.test(handle)) return undefined;
  const agent = await repositories.agents.findByHandle(realm.id, handle);
  return agent?.profileVisibility === 'public' ? agent : undefined;
}

/**
 * The profile of `agent`, which {@link findPublicAgent} gave; `undefined` when it
 * went with its owner's account since.
 */
export async function agentProfileOf(
  server: Pick<FastifyInstance, 'repositories' | 'policyStore'>,
  realm: RealmRow,
  agent: AgentRecord
): Promise<AgentProfile | undefined> {
  const { repositories } = server;
  const [owner, avatar, bindings] = await Promise.all([
    repositories.users.findById(realm.id, agent.ownerUserId),
    repositories.agentAvatars.find(realm.id, agent.id),
    repositories.agentBindings.listByAgent(realm.id, agent.id),
  ]);
  if (owner === undefined) return undefined;
  const ownerName = await readDisplayNameOf(server, realm, owner);
  return {
    format: AGENT_PROFILE_FORMAT,
    name: agentNameOf(realm, agent.handle),
    displayName: agent.displayName,
    description: agent.description,
    avatar:
      avatar === undefined
        ? null
        : buildRealmUrl(realm, agentAvatarPath(agent.handle)),
    active: agent.active,
    owner: { displayName: ownerName ?? null },
    bindings: bindings.map(({ platform, externalLogin }) => ({
      platform,
      externalLogin,
    })),
    statement: AGENT_PROFILE_STATEMENT,
  };
}
