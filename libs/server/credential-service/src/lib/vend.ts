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
import { type HeldCredential, openPlatform } from './platform';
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

/** A credential the platform gave and nobody got. */
export interface WithheldCredential extends Omit<
  CredentialOnRecord,
  'expiresAt'
> {
  /** `null` when the platform's answer could not be read. */
  readonly expiresAt: number | null;
  /** When the service deleted it at the platform; `null` when it did not. */
  readonly deletedAt: number | null;
}

/** What became of a request. */
export type CredentialDecision =
  | ({ readonly decision: 'granted' } & CredentialOnRecord)
  | {
      readonly decision: 'refused';
      readonly reason: CredentialRefusalReason;
      /** A credential the platform gave all the same. */
      readonly withheld?: WithheldCredential;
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
  /** What the token may get now, or why it gets nothing any more. */
  holderNow(): Promise<
    | Pick<CredentialRequest, 'ceiling' | 'registeredRights'>
    | { readonly refused: CredentialRefusalReason }
  >;
  /** Whether whoever asked hung up: nobody would have the credential, or delete it. */
  isCallerGone(): boolean;
  /** Write the one record of the request. */
  record(decision: CredentialDecision): Promise<void>;
  /** Epoch milliseconds; the system's clock unless a test sets it. */
  readonly now?: () => number;
}

/**
 * Answer `request`.
 *
 * @throws what `holderNow` or `record` threw: then nothing is handed out, and a
 *   credential that was made is deleted
 */
export async function vendCredential(
  request: CredentialRequest,
  ports: CredentialServicePorts
): Promise<CredentialAnswer> {
  const refuse = async (
    reason: CredentialRefusalReason,
    withheld?: WithheldCredential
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
  // It may have waited for its turn for longer than its caller did.
  if (ports.isCallerGone()) return refuse('caller_gone');

  const platform = openPlatform(request, {
    identity,
    egress: ports.egress,
    log: ports.log,
    now: ports.now ?? Date.now,
  });
  if (platform === undefined) return refuse('upstream_unavailable');
  const withhold = async (
    { credential, ...held }: HeldCredential,
    credentialId: string = randomUUID()
  ): Promise<WithheldCredential> => {
    const which = { credentialId, ...held };
    return { ...which, deletedAt: await platform.delete(credential, which) };
  };
  const made = await platform.make();
  if ('refused' in made)
    return refuse(
      made.refused,
      made.held === undefined ? undefined : await withhold(made.held)
    );

  const onRecord: CredentialOnRecord = {
    credentialId: randomUUID(),
    upstreamGrantId: made.upstreamGrantId,
    expiresAt: made.credential.expiresAt,
  };
  const withholdMade = () =>
    withhold(
      {
        credential: made.credential.credential,
        upstreamGrantId: made.upstreamGrantId,
        expiresAt: made.credential.expiresAt,
      },
      onRecord.credentialId
    );
  let refusal: CredentialRefusalReason | undefined;
  try {
    // The platform took its time. Whoever ended the node meanwhile, switched off its
    // person or its client, or took a right from its type, was told that it gets nothing
    // any more.
    const now = await ports.holderNow();
    refusal =
      'refused' in now ? now.refused : beyondToken({ ...request, ...now });
    if (refusal === undefined && ports.isCallerGone()) refusal = 'caller_gone';
    if (refusal === undefined)
      await ports.record({ decision: 'granted', ...onRecord });
  } catch (error) {
    await withholdMade();
    throw error;
  }
  return refusal === undefined
    ? {
        decision: 'granted',
        granted: onRecord,
        credential: made.credential,
      }
    : refuse(refusal, await withholdMade());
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
