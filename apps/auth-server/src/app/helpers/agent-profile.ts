import {
  assertedProfileValue,
  DISPLAY_NAME_FIELD,
} from '@qauth-labs/shared-user-profile';
import { AGENT_HANDLE_PATTERN } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { agentNameOf } from './agent-name';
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
          'The name in the profile of the account that owns the agent; `null` when that has none or holds an email address, and nothing stands in for it. The owner is then a verified account of this issuer.',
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

/** What of the server a profile is read from. */
type ProfileServer = Pick<FastifyInstance, 'repositories' | 'policyStore'>;

type PublicAgent = NonNullable<
  Awaited<
    ReturnType<FastifyInstance['repositories']['agents']['findPublicByHandle']>
  >
>;

/** The path of an agent's picture on its realm's origin. */
export function agentAvatarPath(handle: string): string {
  return `/agents/${handle}/avatar.png`;
}

/**
 * The agent of the realm with that handle, while anybody may see it: its owner
 * keeps the profile public, and the account of the owner is enabled, so an
 * operator who disables an account takes its pages down. Any other is `undefined`,
 * as a handle that no agent has, and costs the same one read. What else there is
 * of the agent is read after this.
 */
export async function findPublicAgent(
  { repositories }: Pick<FastifyInstance, 'repositories'>,
  realm: RealmRow,
  handle: string
): Promise<PublicAgent | undefined> {
  return AGENT_HANDLE_PATTERN.test(handle)
    ? repositories.agents.findPublicByHandle(realm.id, handle)
    : undefined;
}

/** A text that holds an address: something before an `@`, and something after it. */
const HOLDS_ADDRESS = /\S@\S/;

/**
 * The name of the agent's owner: what the field `name` of their profile holds,
 * and `null` without one. The `name` claim says more, and only to apps the person
 * approved: here anybody reads it. So the first and last name that an admin or an
 * import gave the account do not stand in for it, and a name that holds an email
 * address is none.
 */
async function ownerNameOf(
  { repositories, policyStore }: ProfileServer,
  realm: RealmRow,
  ownerUserId: string
): Promise<string | null> {
  const field = policyStore
    .ofRealm(realm)
    .policies.userProfile.fields.find(
      ({ name }) => name === DISPLAY_NAME_FIELD
    );
  if (field === undefined) return null;
  const name = assertedProfileValue(
    field,
    await repositories.userAttributes.listForAccount(realm.id, ownerUserId)
  );
  return name === undefined || HOLDS_ADDRESS.test(name) ? null : name;
}

/** The profile of `agent`, which {@link findPublicAgent} gave. */
export async function agentProfileOf(
  server: ProfileServer,
  realm: RealmRow,
  agent: PublicAgent
): Promise<AgentProfile> {
  const { repositories } = server;
  const [ownerName, avatar, bindings] = await Promise.all([
    ownerNameOf(server, realm, agent.ownerUserId),
    repositories.agentAvatars.find(realm.id, agent.id),
    repositories.agentBindings.listByAgent(realm.id, agent.id),
  ]);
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
    owner: { displayName: ownerName },
    bindings: bindings.map(({ platform, externalLogin }) => ({
      platform,
      externalLogin,
    })),
    statement: AGENT_PROFILE_STATEMENT,
  };
}
