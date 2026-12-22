import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { requestRealm } from './request-realm';
import {
  readCookie,
  readWalletFlowBindings,
  setWalletFlowCookie,
  WALLET_FLOW_COOKIE_NAME,
} from './session-cookie';
import {
  createWalletLoginFlow,
  generateWalletFlowSecret,
  type WalletLoginFlow,
} from './wallet-login-flow';
import { buildWalletLoginInvocation, type WalletLoginCapability } from './wallet-login-request';

/** What a presentation is started for: a sign-in, or a link to a signed-in user's account. */
export type WalletFlowStart = {
  /** The interaction the flow is a step of (#620); see {@link WalletLoginFlow.interactionId}. */
  readonly interactionId?: string;
} & (
  | {
      readonly mode: 'login';
      /** The account the person asserts, normalized (ADR-009 §1). */
      readonly assertedIdentifier: string;
      /** Whether the wallet is on this device (#405, ADR-013). */
      readonly sameDevice: boolean;
    }
  | {
      /** A link is same-device only (ADR-013, amended 2026-11-07): it takes no choice. */
      readonly mode: 'link';
      /** `users.id` from a VERIFIED session. */
      readonly linkUserId: string;
    }
);

/** A started presentation, ready to show. */
export interface StartedWalletFlow {
  readonly handle: string;
  /** The wallet invocation URI. OPAQUE: a caller shows it and interprets nothing. */
  readonly invocationUri: string;
  readonly sameDevice: boolean;
  /** When the presentation request ends, in epoch milliseconds. */
  readonly expiresAt: number;
}

/**
 * Start one OID4VP presentation for this browser (#238, #239, #405): build the
 * request, store the row the wallet's response redeems, store the flow record
 * the browser's side reads, and bind that flow to the browser.
 *
 * The ONE place either kind of flow starts, so the two records always say the
 * same thing:
 *
 * - `same_device` goes on the ROW because the Response Endpoint decides from
 *   the row alone whether to hand the wallet a `redirect_uri`; it cannot read
 *   the flow record and must not be able to. The same value goes on the FLOW,
 *   where it makes the state machines wait for the return leg instead of
 *   completing by polling. A boolean names no browser. See
 *   {@link WalletLoginFlow.sameDevice}.
 * - The response mode and the DCQL query are read off the request that was
 *   built, never restated (#377 Phase C): the intake refuses a submission that
 *   arrives in another mode, so the column has to be the truth.
 * - The per-request decryption key of a `direct_post.jwt` request lands on the
 *   ROW and never on the flow record: all three columns or none, as the
 *   schema's CHECK says. The browser's record has no business carrying a
 *   private key.
 * - `nonce`, `client_id` and the query go on the FLOW, so a presentation is
 *   checked against values the wallet cannot choose (#234).
 *
 * The binding is ADDED to whatever this browser already holds rather than
 * replacing it: a second sign-in started while the first one's code is still on
 * screen must leave both usable. See `WALLET_FLOW_COOKIE_NAME`.
 *
 * @throws whatever the request build or a store throws. Never partially
 * started: the row and the flow are written before the cookie is set.
 */
export async function startWalletFlow(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  capability: WalletLoginCapability,
  start: WalletFlowStart
): Promise<StartedWalletFlow> {
  const realm = requestRealm(request);
  const sameDevice = start.mode === 'link' ? true : start.sameDevice;
  const invocation = await buildWalletLoginInvocation(fastify, capability, realm);

  await fastify.repositories.oid4vpRequestStates.create({
    realmId: realm.id,
    stateHash: invocation.stateHash,
    nonce: invocation.nonce,
    verifierProfile: capability.profile.id,
    sameDevice,
    responseMode: invocation.request.response_mode,
    // A fresh object literal: the column is typed `Record<string, unknown>`,
    // and an interface has no implicit index signature. Nothing is reshaped.
    dcqlQuery: { ...invocation.request.dcql_query },
    expiresAt: invocation.expiresAt,
    ...(invocation.responseEncryption === undefined
      ? {}
      : {
          responseEncryptionKid: invocation.responseEncryption.kid,
          responseEncryptionPrivateJwk: invocation.responseEncryption.privateJwk,
          responseEncryptionSealingKid: invocation.responseEncryption.sealingKid,
        }),
  });

  const binder = generateWalletFlowSecret();
  const flow: WalletLoginFlow = {
    stateHash: invocation.stateHash,
    // A link asserts no identifier: the account is the session's. Stored empty
    // rather than omitted, so nothing downstream can treat it as an account to
    // resolve.
    assertedIdentifier: start.mode === 'login' ? start.assertedIdentifier : '',
    mode: start.mode,
    ...(start.mode === 'link' ? { linkUserId: start.linkUserId } : {}),
    invocationUri: invocation.invocationUri,
    // Carried so the outcome that ends this flow also removes the parked
    // request object (#377). Absent for an unsigned request.
    ...(invocation.requestObjectHandle === undefined
      ? {}
      : { requestObjectHandle: invocation.requestObjectHandle }),
    nonce: invocation.nonce,
    clientId: invocation.request.client_id,
    dcqlQuery: { ...invocation.request.dcql_query },
    ...(sameDevice ? { sameDevice } : {}),
    ...(start.interactionId === undefined ? {} : { interactionId: start.interactionId }),
    binder,
    realmId: realm.id,
    verifierProfile: capability.profile.id,
    expiresAt: invocation.expiresAt,
    createdAt: Date.now(),
  };
  const handle = await createWalletLoginFlow(fastify, flow);

  const held = await readWalletFlowBindings(
    fastify,
    realm.id,
    readCookie(request, WALLET_FLOW_COOKIE_NAME)
  );
  await setWalletFlowCookie(fastify, reply, realm.id, [
    ...held,
    { handle, binder, expiresAt: invocation.expiresAt },
  ]);

  return {
    handle,
    invocationUri: invocation.invocationUri,
    sameDevice,
    expiresAt: invocation.expiresAt,
  };
}
