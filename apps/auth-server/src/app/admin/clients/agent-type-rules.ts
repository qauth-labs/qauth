import {
  type AgentRights,
  type AgentTypeSettings,
  isAgentType,
} from '@qauth-labs/shared-validation';

/**
 * WHAT A CLIENT MAY NAME OF THE AUTHORITY TREE (ADR-014 §5, §7 and §11): the
 * rules of `spawnAllowlist`, `registeredRights` and `eventAudiences` that read
 * the rest of the client, or the realm. The admin API's client operations
 * (`./operations.ts`, #1741), a realm-file import and the seed command
 * (`admin/imports/clients-section.ts`) hold a client to these functions, each
 * at its own pointer, so no message names a member in the spelling of one of
 * them.
 *
 * They are checks of a change and not of a stored client: a list names clients
 * and refers to none, so one of them may stop being an agent type under it, and
 * a realm that holds such a list must still export.
 */

/** The settings of a client the rules read. */
export interface AgentTypeRuleClient extends AgentTypeSettings {
  readonly spawnAllowlist?: readonly string[] | null | undefined;
  readonly registeredRights?: AgentRights | null | undefined;
  readonly tokenEndpointAuthMethod?: string | undefined;
  readonly eventAudiences?: readonly string[] | null | undefined;
}

/** What is wrong with a list, or with the one entry at `place`. */
export interface ListProblem {
  readonly place?: number;
  readonly message: string;
}

/** How a client becomes an agent type, as each refusal says it. */
const MAKE_IT_ONE = 'make the client an agent and give it an agent mode';

/**
 * Why the agent types `client` may start cannot be stored (ADR-014 §11,
 * #1687): it is no agent type itself, or an entry is none of `types`, the
 * agent types there are once the change is made. Without `types` no entry is
 * looked at.
 */
export function spawnAllowlistProblems(
  client: AgentTypeRuleClient,
  types?: ReadonlySet<string>
): ListProblem[] {
  const listed = client.spawnAllowlist ?? [];
  if (listed.length > 0 && !isAgentType(client)) {
    return [
      {
        message: `lists agent types to start on a client that is no agent type: ${MAKE_IT_ONE}, or leave the list out`,
      },
    ];
  }
  if (types === undefined) return [];
  return listed.flatMap((clientId, place) =>
    types.has(clientId)
      ? []
      : [
          {
            place,
            message:
              'names no agent type: the realm has no agent with an agent mode under this client_id once the change is made',
          },
        ]
  );
}

/**
 * Why the most an agent of `client` may hold cannot be stored (ADR-014 §5,
 * #1701), or `undefined`: it is no agent type, and nothing would hold it to them.
 */
export function registeredRightsProblem(
  client: AgentTypeRuleClient
): string | undefined {
  return Object.keys(client.registeredRights ?? {}).length === 0 ||
    isAgentType(client)
    ? undefined
    : `registers rights for a client that is no agent type: ${MAKE_IT_ONE}, or leave them out`;
}

/**
 * Why the resources `client` may report about cannot be stored (ADR-014 §7,
 * #1678), or `undefined`: it is a public client, which proves nothing by its
 * `client_id`, so nothing it says of an agent is taken.
 */
export function eventAudiencesProblem(
  client: AgentTypeRuleClient
): string | undefined {
  return (client.eventAudiences ?? []).length === 0 ||
    client.tokenEndpointAuthMethod !== 'none'
    ? undefined
    : 'lets a public client report what an agent did: have the client authenticate, or leave the list out';
}
