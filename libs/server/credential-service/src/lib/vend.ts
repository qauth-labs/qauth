import { randomUUID } from 'node:crypto';

import type {
  CredentialAdapter,
  CredentialAdapterLogger,
  VendedCredential,
} from '@qauth-labs/plugin-sdk/credential-adapter';
import type { EgressClient } from '@qauth-labs/server-egress';
import type {
  AgentRights,
  AgentTaskDetail,
  CredentialRefusalReason,
} from '@qauth-labs/shared-validation';

import {
  type AskedRights,
  outsideCeiling,
  outsideRegisteredRights,
} from './ceiling';
import { openPlatform } from './platform';
import type { FindUpstreamIdentity } from './upstream-identity';

/**
 * ONE REQUEST FOR A CREDENTIAL (ADR-014 §9, ADR-016 §3, #1716), once the access token
 * and the proof of its key are checked: what it may get, from whom, and the record of
 * it. QAuth decides all of that from the token before the adapter is called, and holds
 * what the adapter brings back to it.
 *
 * Every answer is recorded first. A credential that is not handed out is deleted at
 * the platform, and one is handed out only once its record is written: nobody has one
 * that the record does not know.
 */

/** Who asks, and for what. */
export interface CredentialRequest extends AskedRights {
  readonly adapter: CredentialAdapter;
  readonly realm: { readonly id: string; readonly name: string };
  /** The agent the token's tree is rooted in, or `null`. */
  readonly agentId: string | null;
  /** The `authorization_details` of the token. */
  readonly ceiling: readonly AgentTaskDetail[];
  /** What the token's agent type is registered for now. */
  readonly registeredRights: AgentRights;
}

/** A credential the platform gave, as the record knows it: never the credential. */
export interface CredentialOnRecord {
  /** An id QAuth gave it, which says nothing about it. */
  readonly credentialId: string;
  /** The platform's id of the grant it came from: the installation of the identity. */
  readonly upstreamGrantId: string;
  /** When the platform stops taking it, in epoch ms. */
  readonly expiresAt: number;
}

/** What became of a request. */
export type CredentialDecision =
  | ({ readonly decision: 'granted' } & CredentialOnRecord)
  | {
      readonly decision: 'refused';
      readonly reason: CredentialRefusalReason;
      /** A credential the platform gave all the same, and when it was deleted there; `null` when it was not. */
      readonly withheld?: CredentialOnRecord & {
        readonly deletedAt: number | null;
      };
    };

/** What the request is answered. */
export type CredentialAnswer =
  | {
      readonly decision: 'granted';
      readonly granted: CredentialOnRecord;
      readonly credential: VendedCredential;
    }
  | { readonly decision: 'refused'; readonly reason: CredentialRefusalReason };

/** What the service reaches outside itself. */
export interface CredentialServicePorts {
  readonly egress: Pick<EgressClient, 'request'>;
  readonly log: CredentialAdapterLogger;
  readonly findIdentity: FindUpstreamIdentity;
  /** Whether the token's row still is not revoked, read from the ledger. */
  isTokenLive(): Promise<boolean>;
  /** Write the one record of the request. */
  record(decision: CredentialDecision): Promise<void>;
  /** Epoch milliseconds; the system's clock unless a test sets it. */
  readonly now?: () => number;
}

/**
 * Answer `request`.
 *
 * @throws what `record` threw: then nothing is handed out, and a credential that was
 *   made is deleted
 */
export async function vendCredential(
  request: CredentialRequest,
  ports: CredentialServicePorts
): Promise<CredentialAnswer> {
  const refuse = async (
    reason: CredentialRefusalReason,
    withheld?: CredentialOnRecord & { readonly deletedAt: number | null }
  ): Promise<CredentialAnswer> => {
    await ports.record({
      decision: 'refused',
      reason,
      ...(withheld === undefined ? {} : { withheld }),
    });
    return { decision: 'refused', reason };
  };

  const beyond = beyondToken(request);
  if (beyond !== undefined) return refuse(beyond);
  // An agent's identity on a platform is its own (ADR-014 §13), and nothing finds that
  // one yet. So it gets none, and never the one of an organisation.
  const identity =
    request.agentId === null
      ? await ports.findIdentity({
          realmId: request.realm.id,
          adapter: request.adapter.name,
        })
      : undefined;
  if (identity === undefined) return refuse('no_identity');

  const platform = openPlatform(request, {
    identity,
    egress: ports.egress,
    log: ports.log,
    now: ports.now ?? Date.now,
  });
  if (platform === undefined) return refuse('upstream_unavailable');
  const made = await platform.make();
  if ('refused' in made) return refuse(made.refused);

  const onRecord: CredentialOnRecord = {
    credentialId: randomUUID(),
    upstreamGrantId: made.upstreamGrantId,
    expiresAt: made.credential.expiresAt,
  };
  const withhold = async () => ({
    ...onRecord,
    deletedAt: await platform.delete(made.credential.credential, onRecord),
  });
  if (!made.asAsked) return refuse('upstream_unavailable', await withhold());
  let isLive: boolean;
  try {
    // The platform took its time, and the node may have ended meanwhile: whoever ended
    // it was told that it gets nothing any more.
    isLive = await ports.isTokenLive();
    if (isLive) await ports.record({ decision: 'granted', ...onRecord });
  } catch (error) {
    await withhold();
    throw error;
  }
  return isLive
    ? {
        decision: 'granted',
        granted: onRecord,
        credential: made.credential,
      }
    : refuse('token_revoked', await withhold());
}

/** Why the token does not give what was asked for, or `undefined`. */
function beyondToken(
  request: CredentialRequest
): CredentialRefusalReason | undefined {
  const { resources, permissions, adapter, ceiling, registeredRights } =
    request;
  // A platform may read a list that is empty as everything.
  if (resources.length === 0 || permissions.length === 0) return 'empty_list';
  return (
    outsideCeiling(request, ceiling) ??
    outsideRegisteredRights(request, adapter.name, registeredRights)
  );
}
