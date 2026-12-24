import type { FastifyInstance, FastifyRequest } from 'fastify';

import { cookieKeyRing } from './cookie-keys';
import type { InteractionSignIn } from './interaction';
import { requestRealm } from './request-realm';
import {
  csrfTokensEqual,
  findWalletFlowBinder,
  readCookie,
  WALLET_FLOW_COOKIE_NAME,
} from './session-cookie';
import { walletSignInAllowed } from './sign-in-policy';
import { emitUserEvent } from './user-events';
import {
  claimWalletPresentation,
  decideSignalGate,
  readWalletLoginFlow,
  readWalletPresentationSignalRecord,
  terminateWalletFlow,
  type WalletFlowSurface,
  type WalletLoginFlow,
} from './wallet-login-flow';
import { resolveWalletPresentation } from './wallet-presentation';
import { runWithCredentialStatusAuditContext } from './wallet-verification';

/**
 * The wallet SIGN-IN state machine (#239, #405, ADR-004 / ADR-009 / ADR-013):
 * whether a presentation proved an account. It decides, and creates no browser
 * session: the interaction the flow is a step of does (#620,
 * `answerInteraction`), once the machine says who was proved.
 *
 * ## The asserted identifier
 *
 * ADR-009 Decision §1: `asserted-lookup` is the universal default because no
 * protocol-guaranteed stable wallet subject identifier exists. The person says
 * which account they mean; the presentation proves entitlement to it. There is
 * therefore no usernameless wallet sign-in. The identifier is never looked up
 * before the presentation arrives, so starting a flow is no account oracle,
 * and it never names a new account: a presentation for an identifier with no
 * account is refused like every other non-match (ADR-009 §1, amended
 * 2026-10-19). A wallet reaches an account by a link from a signed-in session.
 *
 * ## One refusal, always
 *
 * A wallet-reported error, a presentation that does not validate, an untrusted
 * issuer, an unknown account and a disabled one are all `rejected`. #236's
 * rule is that an untrusted issuer must not be distinguishable from a
 * malformed presentation, and on a sign-in the difference between "no such
 * account" and "credential rejected" would be an account oracle available to
 * anyone. The reason is logged and recorded server-side only.
 */

/** How a wallet sign-in stands, once the machine advanced it as far as it can go. */
export type WalletSignInOutcome =
  /** The wallet has not answered, or its return leg may still arrive. */
  | { readonly status: 'pending' }
  | { readonly status: 'expired' }
  | { readonly status: 'rejected' }
  | {
      readonly status: 'authenticated';
      readonly signIn: InteractionSignIn;
      /** The verifier profile the credential was checked under, for the sign-in's event. */
      readonly verifierProfile: string;
    };

/**
 * Read a flow, apply the browser binder, and advance it as far as it can go.
 *
 * The ONE place a wallet sign-in changes state, shared by the answer to the
 * `wallet_presentation` step (`poll`) and the return leg (`return`). Two
 * surfaces observing one flow through two implementations is how one of them
 * ends up skipping the binder check.
 *
 * A missing flow, one of another realm (#489), a wrong binder, a flow of
 * another interaction and an expired flow are all `expired`: indistinguishable
 * to the caller by design, so a handle harvested from a log cannot be probed
 * for whether it was ever real.
 *
 * ## The same-device gate (#405, ADR-013 D7)
 *
 * After the binder, expiry and mode gates, the signal record decides, in
 * `decideSignalGate`, the ONE function both this machine and the link machine
 * call: a wallet error or a foreign landing is `rejected` on either surface;
 * `received` on a same-device flow is `pending` by poll until the Response
 * Code deadline and `rejected` after it; `received` on the return leg, or on a
 * cross-device flow by poll, is resolved.
 *
 * ## The flow ends here
 *
 * Every outcome but `pending` ends the flow before it is returned, so nothing
 * can be resolved twice. The caller holds the interaction's turn meanwhile, so
 * the tab that waits is told `stale`, never "expired", until the interaction
 * stands at its next step.
 *
 * @param held - the interaction's own flow: its handle, and the interaction id
 * the flow must name
 */
export async function advanceWalletSignInFlow(
  fastify: FastifyInstance,
  request: FastifyRequest,
  held: {
    readonly handle: string;
    readonly interactionId: string;
    /** The client the interaction signs the person in to, if any (#1511). */
    readonly clientId?: string | undefined;
  },
  via: WalletFlowSurface
): Promise<WalletSignInOutcome> {
  const { handle } = held;
  // The browser binding. Without it, an attacker could start a flow, present
  // their own credential and hand the victim the way in: the victim's browser
  // would finish the flow and be signed in as the attacker. Looked up BY
  // HANDLE, so a second flow in the same browser does not unbind this one.
  // See `WALLET_FLOW_COOKIE_NAME`.
  const binder = await findWalletFlowBinder(
    fastify,
    requestRealm(request).id,
    readCookie(request, WALLET_FLOW_COOKIE_NAME),
    handle
  );
  const flow = await readWalletLoginFlow(fastify, handle);
  if (flow === null || flow.realmId !== requestRealm(request).id) return { status: 'expired' };

  if (!binder || !csrfTokensEqual(flow.binder, binder)) {
    fastify.log.warn(
      { ip: request.ip },
      'wallet-login flow accessed without its browser binder cookie'
    );
    return { status: 'expired' };
  }
  // A flow completes only in the interaction it was started in (#620).
  if (flow.interactionId !== held.interactionId) {
    fastify.log.warn({ ip: request.ip }, 'wallet-login flow accessed from another interaction');
    return { status: 'expired' };
  }

  if (Date.now() >= flow.expiresAt) {
    await terminateWalletFlow(fastify, handle, flow);
    return { status: 'expired' };
  }

  // A LINK flow may never be completed here (#238). Doing so would sign this
  // browser in as the linking user without any credential of that account's
  // having been checked: the flow was started by an already-authenticated
  // session, so its handle is no sign-in proof. Refused rather than ignored.
  if ((flow.mode ?? 'login') !== 'login') {
    fastify.log.warn({ ip: request.ip }, 'a wallet LINK flow was submitted to the login path');
    await terminateWalletFlow(fastify, handle, flow);
    return { status: 'rejected' };
  }

  const record = await readWalletPresentationSignalRecord(fastify, flow.stateHash);
  if (record === null) return { status: 'pending' };

  // A same-device presentation completes ONLY on the return leg (OID4VP 1.0
  // §14.2); by polling it is pending while the wallet could still bring the
  // browser back, and rejected once the code it was handed can no longer be
  // redeemed (HAIP 1.0 §5.1, "do not follow the redirect back").
  const gate = decideSignalGate(record, flow, via);
  if (gate.verdict === 'pending') return { status: 'pending' };
  if (gate.verdict === 'rejected') {
    if (gate.warn !== undefined) fastify.log.warn({ ip: request.ip }, gate.warn);
    await terminateWalletFlow(fastify, handle, flow);
    return { status: 'rejected' };
  }

  // The realm, or the client the person signs in to (#1511), turned wallet
  // sign-in off since the presentation started (#1504): its credential is not
  // validated and signs nobody in.
  if (!(await walletSignInAllowed(fastify, { realmId: flow.realmId, clientId: held.clientId }))) {
    await terminateWalletFlow(fastify, handle, flow);
    await recordRefusal(request, flow, 'method_not_allowed');
    return { status: 'rejected' };
  }

  // The session cookie is signed with the realm's cookie key (#493): read the
  // keys before anything claims the presentation or ends the flow, so a signer
  // that cannot answer fails this request while the flow can be tried again.
  await cookieKeyRing(fastify).keys(flow.realmId);

  // One validation per presentation (ANT-2026-IOU62CQU). The interaction's
  // turn already lets one answer through at a time, so a claim that is taken
  // was taken by an attempt that failed half-way: its presentation is spent.
  if (!(await claimWalletPresentation(fastify, flow.stateHash))) {
    fastify.log.warn({ ip: request.ip }, 'a wallet presentation was already claimed');
    await terminateWalletFlow(fastify, handle, flow);
    return { status: 'rejected' };
  }

  // A presentation arrived. Validate it (#234), trust the issuer (#236) and
  // resolve the subject to an EXISTING account (#300, #235). Note where each
  // input comes from: the presented bytes are the wallet's, everything they
  // are checked against is this flow record's. The audit context gives the
  // credential-status lines this request's id (#378).
  const resolution = await runWithCredentialStatusAuditContext(
    { log: request.log, realmId: flow.realmId },
    () =>
      resolveWalletPresentation(fastify, {
        realmId: flow.realmId,
        stateHash: flow.stateHash,
        assertedIdentifier: flow.assertedIdentifier,
        nonce: flow.nonce ?? '',
        clientId: flow.clientId ?? '',
        dcqlQuery: flow.dcqlQuery ?? {},
      })
  );
  await terminateWalletFlow(fastify, handle, flow);

  if (resolution.status !== 'authenticated') {
    await recordRefusal(request, flow, 'not_resolved');
    return { status: 'rejected' };
  }

  // The `enabled` gate, exactly as the password sign-in applies it: a valid
  // credential for a disabled account is still a refused sign-in, and it must
  // look like every other refusal. The session's issue time is taken before
  // the read (#748): a disablement that commits after the read is not seen by it.
  const issuedAt = Date.now();
  const user = await fastify.repositories.users.findById(flow.realmId, resolution.userId);
  if (!user || !user.enabled) {
    fastify.log.warn(
      { userId: resolution.userId },
      'wallet presentation resolved to a missing or disabled user'
    );
    await recordRefusal(request, flow, 'user_unavailable');
    return { status: 'rejected' };
  }

  return {
    status: 'authenticated',
    verifierProfile: flow.verifierProfile,
    signIn: {
      userId: user.id,
      // The value stored as this credential's `external_sub`: the asserted,
      // normalized identifier (ADR-009 §1), as the password sign-in shows it.
      identifier: resolution.externalSub,
      // The eIDAS LoA the credential and its issuer established (#237), which
      // the session carries to `acr`. A resolution that established nothing
      // above `low` stores NULL, as every other sign-in does: "no assurance"
      // must have one representation.
      assuranceLevel:
        resolution.assuranceLevel === 'substantial' || resolution.assuranceLevel === 'high'
          ? resolution.assuranceLevel
          : null,
      issuedAt,
      // No RFC 8176 value names a wallet's credential, and it is outside the
      // factors' ranking (ADR-017 Decision 4).
      amr: [],
    },
  };
}

/**
 * Record a refused wallet sign-in. It names no subject: the presentation
 * reached no usable account. The asserted identifier is what the person typed,
 * and is never recorded.
 */
async function recordRefusal(
  request: FastifyRequest,
  flow: WalletLoginFlow,
  reason: 'not_resolved' | 'user_unavailable' | 'method_not_allowed'
): Promise<void> {
  await emitUserEvent(
    request,
    'urn:qauth:event:user.sign_in_failed:v1-rc.0',
    { method: 'wallet', reason, verifierProfile: flow.verifierProfile },
    { realmId: flow.realmId, actor: 'user' }
  );
}
