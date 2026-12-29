import type { FastifyInstance, FastifyRequest } from 'fastify';

import type { EngineMailer } from './engine-mail';
import { requestRealm } from './request-realm';
import { tellAccount } from './security-notice';
import {
  csrfTokensEqual,
  findWalletFlowBinder,
  readCookie,
  WALLET_FLOW_COOKIE_NAME,
} from './session-cookie';
import { signInMethodAllowed } from './sign-in-policy';
import { emitUserEvent } from './user-events';
import {
  askWalletLinkConfirmation,
  claimWalletPresentation,
  decideSignalGate,
  readWalletLoginFlow,
  readWalletPresentationSignalRecord,
  terminateWalletFlow,
  type WalletFlowSurface,
  type WalletLoginFlow,
} from './wallet-login-flow';
import {
  linkWalletPresentation,
  type PresentedWalletLink,
  previewWalletLink,
} from './wallet-presentation';

/**
 * The ACCOUNT-LINKING wallet flow (issue #238, ADR-004 / ADR-009 §5).
 *
 * Structurally the wallet-login flow (#239) with one difference that changes
 * everything about it: the account is not resolved from the presentation, it is
 * the one the caller is **already authenticated as**. ADR-009 §5 calls
 * `session-binding` *"the only correct path for attaching a wallet credential to
 * a pre-existing account"*, and ADR-009 §1's second bootstrap case is why —
 * `asserted-lookup` REFUSES an existing account that carries no wallet binding,
 * because letting a presentation create one *"would let any holder of any
 * trusted credential claim an existing account by asserting its email"*.
 *
 * ## Three independent things must hold at completion
 *
 * 1. **The browser binder cookie** matches the flow — the same defence the login
 *    flow applies, and for the same reason: without it an attacker starts a
 *    flow, presents their own credential, and hands the victim the URL.
 * 2. **A live session**, re-read at completion time.
 * 3. **That session is the SAME user the flow was started by.** Not merely "some
 *    session": a handle captured from a shared screen must not be completable by
 *    a different signed-in user, which would attach the attacker's wallet to the
 *    victim's flow (or the victim's account to the attacker's session).
 *
 * The mode discriminator is the fourth: `advanceWalletSignInFlow` refuses a
 * `link` flow and this refuses a `login` one, so neither path can complete the
 * other's handle.
 *
 * ## No identifier field, deliberately
 *
 * The login flow needs one (ADR-009 §1 — there is no usernameless wallet login).
 * Linking does not: the account is the session's, and asking the user to name it
 * would introduce an input that could disagree with the session. The identifier
 * written to `external_sub` is read from the ACCOUNT, in
 * `linkWalletPresentation`.
 *
 * ## Same device only (#405, ADR-013 as amended 2026-11-07)
 *
 * A link is made only with a wallet on THIS device, and it ends the way a
 * same-device login ends: the Response Endpoint hands the wallet a
 * `redirect_uri` carrying a Response Code (OID4VP 1.0 §8.2, §14.2; HAIP 1.0
 * §5.1), the wallet brings the browser to `/interaction/v1-rc.0/wallet/return`,
 * and the link completes from THERE — never by polling, and only once the
 * person confirmed, on the page that return shows, the credential it brought
 * back (ADR-013 as amended 2026-12-26). The return route dispatches on
 * `mode` and, for a link flow, re-resolves the browser session before calling
 * {@link advanceWalletLinkFlow} with `via: 'return'`, so the three things above
 * must hold on that leg exactly as on the poll. Every flow is recorded as
 * same-device at start, in both records at once (`startWalletFlow`); the gate
 * that keeps the poll from completing a link and the deadline that rejects one
 * whose redirect was never followed mirror the login state machine's, and are
 * documented on {@link advanceWalletLinkFlow}. The tab that started the link
 * reads how it ended from its interaction, which stands at `wallet_result`
 * (#620).
 *
 * ## No cross-device link
 *
 * Linking is same-device only; a cross-device link is refused (ADR-013 as
 * amended 2026-11-07). The `wallet_link` step takes no other device, a start
 * never records one, and a cross-device flow recorded before that decision is
 * refused at completion, twice (here and in `linkWalletPresentation`). Wallet
 * SIGN-IN keeps its cross-device path.
 */

/** How a linking flow ended, as far as the browser is concerned. */
export type WalletLinkFlowOutcome =
  | { status: 'pending'; flow: WalletLoginFlow }
  /** The return leg found a credential: `token` confirms the link of what is `presented`. */
  | { status: 'confirm'; token: string; presented: PresentedWalletLink }
  | { status: 'linked'; rebound: boolean }
  | { status: 'conflict' }
  | { status: 'expired' }
  | { status: 'rejected' };

/** The answer to the page that shows the credential a link would add. */
export interface WalletLinkConfirmation {
  readonly token: string;
  readonly decision: 'link' | 'cancel';
}

/**
 * Which surface is asking the state machine to advance (#405); see
 * `WalletFlowSurface`. Optional with `poll` as the default so a caller that
 * predates #405 keeps its meaning.
 */
export interface AdvanceWalletLinkFlowOptions {
  via?: WalletFlowSurface;
  /**
   * What the person answered on the confirmation page, with the token the
   * page carried. Without it nothing is linked: the outcome is `confirm`.
   */
  confirmation?: WalletLinkConfirmation;
  /** Tells the account's owner by email of a wallet that was linked (#1507). */
  mailer: EngineMailer;
}

/**
 * The log line for a link flow refused because it is not recorded as
 * same-device (ADR-013 as amended 2026-11-07): one started before linking
 * became same-device only.
 */
export const CROSS_DEVICE_LINK_REFUSED_WARNING =
  'cross-device wallet link refused: linking is same-device only';

/**
 * Read a linking flow, apply every gate, and advance it as far as it can go.
 *
 * The ONE place a linking flow changes state, shared by the answer to an
 * interaction's `wallet_presentation` step (#620) and the return route (#405).
 * Two surfaces observing one flow through two implementations is how one of
 * them ends up skipping the binder check.
 *
 * Missing flow, wrong binder, wrong user, expired flow and a login-mode flow all
 * return `expired`: indistinguishable by design, so a handle harvested from a
 * screen share or a log cannot be probed for whether it was ever real.
 *
 * ## The cross-device gate (ADR-013 as amended 2026-11-07)
 *
 * After the mode, binder, same-user and expiry gates, a flow that is not
 * recorded as same-device is refused: `rejected`, a warning in the log, the
 * flow terminated, and nothing read of whatever the wallet parked. Since
 * linking became same-device only, `startWalletFlow` records no other kind, so
 * the flows this refuses are the ones started before that, and still pending
 * when the server was upgraded; such a flow must not complete on either
 * surface. The gate runs before the signal is read, so a pending one is
 * refused on its first poll rather than once a wallet has answered.
 *
 * ## The same-device gate (#405, ADR-013 D7)
 *
 * After the cross-device gate, the signal record decides — in
 * `decideSignalGate`, the ONE function both this machine and the login
 * machine call, documented there: a wallet error or a foreign
 * landing is `rejected` on every flow via either surface; `received` on a
 * same-device flow is `pending` by poll until the Response Code deadline and
 * `rejected` after it; `received` via the return leg, or on a cross-device
 * flow by poll, proceeds to the link. This machine does what the verdict
 * says — logs the reason, terminates, answers — so the flow still changes
 * state in one place while the rule lives in one place.
 *
 * ## The confirmation (ADR-013 as amended 2026-12-26)
 *
 * The return leg is a navigation, and a navigation links nothing. It verifies
 * what was presented, writes a random token to the flow and answers `confirm`
 * with both; the flow, its signal and the parked presentation stay. Only a
 * call that carries that token back links the credential, through every gate
 * above again. One that cancels ends the flow as `rejected`.
 *
 * ## One ending for both surfaces
 *
 * Every terminal outcome deletes the flow, its signal and the parked
 * presentation. The binder cookie is left alone: its entry names a flow that
 * is gone, and expires with the presentation request.
 *
 * @param fastify - server instance.
 * @param request - the authenticated request.
 * @param handle - the flow handle.
 * @param userId - `users.id` from a session verified by the CALLER, now.
 * @param options - which surface is asking (#405); see
 * {@link AdvanceWalletLinkFlowOptions}.
 */
export async function advanceWalletLinkFlow(
  fastify: FastifyInstance,
  request: FastifyRequest,
  handle: string,
  userId: string,
  options: AdvanceWalletLinkFlowOptions
): Promise<WalletLinkFlowOutcome> {
  const via = options.via ?? 'poll';

  // A flow is resumed only at a host of the realm it was started in (#489):
  // one of another realm is an unknown flow here, answered exactly as one,
  // and left untouched for its own realm.
  const flow = await readWalletLoginFlow(fastify, handle);
  if (flow === null || flow.realmId !== requestRealm(request).id) {
    return { status: 'expired' };
  }

  // A LOGIN flow may never be completed here. It carries no `linkUserId`, so
  // the check below would refuse it anyway — refused explicitly so the reason is
  // in the log and so the property survives a future change to that field.
  if (flow.mode !== 'link') {
    fastify.log.warn(
      { ip: request.ip },
      'a wallet LOGIN flow was submitted to the linking path'
    );
    return { status: 'expired' };
  }

  const binder = await findWalletFlowBinder(
    fastify,
    requestRealm(request).id,
    readCookie(request, WALLET_FLOW_COOKIE_NAME),
    handle
  );
  if (!binder || !csrfTokensEqual(flow.binder, binder)) {
    fastify.log.warn(
      { ip: request.ip },
      'wallet-link flow accessed without its browser binder'
    );
    return { status: 'expired' };
  }

  // The session is re-checked against the user the flow was STARTED by. A
  // different signed-in user holding this handle must not be able to finish it.
  if (
    typeof flow.linkUserId !== 'string' ||
    !csrfTokensEqual(flow.linkUserId, userId)
  ) {
    fastify.log.warn(
      { ip: request.ip },
      'wallet-link flow completed by a different session than started it'
    );
    return { status: 'expired' };
  }

  if (Date.now() >= flow.expiresAt) {
    await terminateWalletFlow(fastify, handle, flow);
    return { status: 'expired' };
  }

  // Linking is same-device only (ADR-013 as amended 2026-11-07). A flow not
  // recorded as same-device predates that decision and is refused, before
  // the signal is read, so no parked presentation is ever validated for it.
  if (flow.sameDevice !== true) {
    fastify.log.warn({ ip: request.ip }, CROSS_DEVICE_LINK_REFUSED_WARNING);
    await terminateWalletFlow(fastify, handle, flow);
    return { status: 'rejected' };
  }

  const record = await readWalletPresentationSignalRecord(
    fastify,
    flow.stateHash
  );
  if (record === null) return { status: 'pending', flow };

  // The same-device gate, shared with the login machine (D7). A same-device
  // presentation links ONLY on the return leg (OID4VP 1.0 §14.2); by polling
  // it is pending while the wallet could still bring the browser back, and
  // rejected once the code it was handed can no longer be redeemed (HAIP
  // 1.0 §5.1, "do not follow the redirect back").
  const gate = decideSignalGate(record, flow, via);
  if (gate.verdict === 'pending') return { status: 'pending', flow };
  if (gate.verdict === 'rejected') {
    if (gate.warn !== undefined)
      fastify.log.warn({ ip: request.ip }, gate.warn);
    await terminateWalletFlow(fastify, handle, flow);
    return { status: 'rejected' };
  }

  // The realm turned wallet sign-in off since the link started (#1504): the
  // account gets no wallet credential, and nothing presented is validated.
  if (!(await signInMethodAllowed(fastify, flow.realmId, 'wallet'))) {
    fastify.log.warn(
      { ip: request.ip },
      'wallet link refused: the realm no longer allows wallet sign-in'
    );
    await terminateWalletFlow(fastify, handle, flow);
    return { status: 'rejected' };
  }

  const presentation = {
    realmId: flow.realmId,
    stateHash: flow.stateHash,
    authenticatedUserId: userId,
    // Checked again by the writer itself: the gate above is not the only
    // thing between a cross-device flow and a credential row.
    sameDevice: flow.sameDevice === true,
    nonce: flow.nonce ?? '',
    clientId: flow.clientId ?? '',
    dcqlQuery: flow.dcqlQuery ?? {},
  };

  const { confirmation } = options;
  if (confirmation === undefined) {
    const presented = await previewWalletLink(fastify, presentation);
    if (presented === undefined)
      return refuseLink(fastify, request, handle, flow, 'rejected');
    return {
      status: 'confirm',
      token: await askWalletLinkConfirmation(fastify, handle, flow),
      presented,
    };
  }
  if (
    flow.linkConfirmToken === undefined ||
    !csrfTokensEqual(flow.linkConfirmToken, confirmation.token)
  ) {
    fastify.log.warn(
      { ip: request.ip },
      'wallet link confirmed without the token of its page'
    );
    return { status: 'expired' };
  }
  if (confirmation.decision !== 'link') {
    await terminateWalletFlow(fastify, handle, flow);
    return { status: 'rejected' };
  }

  // One validation per link (ANT-2026-IOU62CQU): see the login machine. The
  // caller that loses the claim answers `pending`.
  if (!(await claimWalletPresentation(fastify, flow.stateHash))) {
    return { status: 'pending', flow };
  }

  const resolution = await linkWalletPresentation(fastify, {
    ...presentation,
    // The `wallet.linked` event, in the link's own transaction: it commits
    // with the credential row, or neither does.
    onLinked: async (tx, linked) => {
      await emitUserEvent(
        request,
        'urn:qauth:event:wallet.linked:v1-rc.0',
        {
          credentialId: linked.credentialId,
          subjectSource: linked.subjectSource,
          rebound: linked.rebound,
          verifierProfile: flow.verifierProfile,
        },
        { tx, realmId: flow.realmId, userId, actor: 'user' }
      );
    },
  });

  if (resolution.status !== 'linked') {
    return refuseLink(fastify, request, handle, flow, resolution.status);
  }

  // The credential row and its event are committed; the flow ends with them.
  await terminateWalletFlow(fastify, handle, flow);
  await tellAccount(fastify, options.mailer, requestRealm(request), userId, {
    template: 'wallet_linked',
  });
  return { status: 'linked', rebound: resolution.rebound };
}

/** End a link that was refused: its event, which changed nothing and so is written on its own. */
async function refuseLink(
  fastify: FastifyInstance,
  request: FastifyRequest,
  handle: string,
  flow: WalletLoginFlow,
  reason: 'conflict' | 'rejected'
): Promise<WalletLinkFlowOutcome> {
  await emitUserEvent(
    request,
    'urn:qauth:event:wallet.link_failed:v1-rc.0',
    { reason, verifierProfile: flow.verifierProfile },
    { realmId: flow.realmId, userId: flow.linkUserId as string, actor: 'user' }
  );
  await terminateWalletFlow(fastify, handle, flow);
  return { status: reason };
}
