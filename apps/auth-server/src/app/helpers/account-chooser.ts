import { createHmac, timingSafeEqual } from 'node:crypto';

import type { BrowserSession } from '@qauth-labs/fastify-plugin-sessions';
import { interactionPersonalView } from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyInstance } from 'fastify';

import {
  IDENTIFIER_STEP,
  type InteractionPersonalData,
  type InteractionStep,
  SELECT_ACCOUNT_STEP,
} from './interaction-record';
import { readSessionSideRecord } from './session-side-record';

/**
 * THE ACCOUNT CHOOSER (#657; ADR-019 Decisions 3 and 6, ADR-020 §3): the
 * Interaction API's `select_account` step, which `prompt=select_account`
 * starts while the browser is signed in to at least one account of the realm.
 *
 * - The step lists every account the browser holds a live session for, one
 *   or several, the one it acts as first. "Use another account" is the
 *   step's `identifier` alternative: the user switch, which ends no session
 *   and starts the request's sign-in in a new interaction
 *   (`switchInteractionUser`).
 * - The list is personal data (ADR-019 Decision 6): the interaction keeps it,
 *   and only the personal-data read, which needs the flow cookie, returns
 *   it. Each entry is display data and an opaque reference, never a token or
 *   a session id: {@link accountReference} derives the reference from the
 *   session id under the interaction's own key, so it names the session for
 *   this interaction only and tells nothing about the id.
 * - An answer names a reference. The server resolves it against the sessions
 *   the browser's session cookie lists when the answer arrives, never against
 *   the list it showed: a session that ended since, or a reference the list
 *   never held, names no account (`account_unavailable`). So a choice can
 *   only ever pick one of the browser's own live accounts.
 * - "Sign out of this account" (#658) is the same answer with the decision
 *   `sign_out`: the session it names ends in this browser alone, and the
 *   step is shown again with the accounts left.
 */

/** The HMAC input's label: a reference is never a CSRF value of the same key. */
const ACCOUNT_REFERENCE_LABEL = 'urn:qauth:interaction:account:v1-rc.0';

/** What separates the parts of the HMAC input: never in a label or a session id. */
const SEPARATOR = '\u0000';

/** Exactly what a reference is: 32 bytes, base64url. */
const REFERENCE_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** The error the chooser's step shows again with when the account chosen cannot be used. */
export const ACCOUNT_UNAVAILABLE = 'account_unavailable';

/**
 * The account chooser's step: no params, and "Use another account" as its
 * `identifier` alternative, which the user switch answers. With `error`, the
 * step shown again after a choice that named no usable account.
 */
export function accountChooserStep(
  error?: typeof ACCOUNT_UNAVAILABLE
): InteractionStep {
  return {
    name: SELECT_ACCOUNT_STEP,
    params: {},
    alternatives: [IDENTIFIER_STEP],
    ...(error === undefined ? {} : { error }),
  };
}

/** One account the chooser lists, as the server holds it until the references are derived. */
export interface AccountChoice {
  /** The account's session in this browser: never shown. */
  readonly sid: string;
  /**
   * What the list shows: the identifier the session signed in with (its side
   * record, #230), else the account's `sub`, as the logout confirm step
   * shows an account.
   */
  readonly identifier: string;
  /** Whether it is the account the browser acts as, the one it last used. */
  readonly current: boolean;
}

/**
 * The reference the chooser shows for the session `sid`: HMAC-SHA-256 under
 * the interaction's own key (the one its CSRF values come from, kept in its
 * record and never sent), over a label of its own and the session id. It is
 * the same on every read of one interaction, another in every other
 * interaction, and the session id cannot be read back from it.
 */
export function accountReference(key: string, sid: string): string {
  return createHmac('sha256', Buffer.from(key, 'base64url'))
    .update([ACCOUNT_REFERENCE_LABEL, sid].join(SEPARATOR))
    .digest('base64url');
}

/**
 * Whether `presented` is the reference of the session `sid` under `key`,
 * compared timing-safely. Anything that is not a well-formed reference is not.
 */
export function namesSession(
  key: string,
  sid: string,
  presented: unknown
): boolean {
  if (typeof presented !== 'string' || !REFERENCE_PATTERN.test(presented))
    return false;
  const expected = Buffer.from(accountReference(key, sid), 'base64url');
  const actual = Buffer.from(presented, 'base64url');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

/** A reference of the right form, to check a label against the step's grammar. */
const SAMPLE_REFERENCE = 'A'.repeat(43);

/**
 * What the chooser shows for `session`: its sign-in identifier, else its
 * `sub`, whichever the step's grammar can carry first; `undefined` when
 * neither can be shown. A side record that cannot be read (Redis down) shows
 * the `sub`: the list is a convenience, never a condition of the choice.
 */
async function shownLabel(
  fastify: FastifyInstance,
  session: BrowserSession
): Promise<string | undefined> {
  const side = await readSessionSideRecord(fastify, session).catch(
    (error: unknown) => {
      fastify.log.warn(
        { err: error, realmId: session.realmId },
        "a session's side record could not be read; the account chooser shows its sub"
      );
      return null;
    }
  );
  const candidates =
    side?.identifier === undefined
      ? [session.userId]
      : [side.identifier, session.userId];
  for (const identifier of candidates) {
    try {
      interactionPersonalView(accountChooserStep(), {
        accounts: [{ account: SAMPLE_REFERENCE, identifier, current: false }],
      });
      return identifier;
    } catch {
      // Not one the step's grammar can carry: the next one.
    }
  }
  return undefined;
}

/**
 * The accounts the chooser lists for `sessions`, the browser's live sessions
 * in the cookie's order: the one it acts as (`activeSid`) first, then the
 * others. An account whose label the step cannot carry is left out, and
 * logged: the person reaches it through "Use another account".
 */
export async function accountChoicesOf(
  fastify: FastifyInstance,
  sessions: readonly BrowserSession[],
  activeSid: string | null
): Promise<AccountChoice[]> {
  const ordered = [
    ...sessions.filter((session) => session.sid === activeSid),
    ...sessions.filter((session) => session.sid !== activeSid),
  ];
  const labelled = await Promise.all(
    ordered.map(async (session) => ({
      session,
      identifier: await shownLabel(fastify, session),
    }))
  );
  const choices: AccountChoice[] = [];
  for (const { session, identifier } of labelled) {
    if (identifier === undefined) {
      fastify.log.warn(
        { realmId: session.realmId },
        'the account chooser cannot show an account; it is left out of the list'
      );
      continue;
    }
    choices.push({
      sid: session.sid,
      identifier,
      current: session.sid === activeSid,
    });
  }
  return choices;
}

/**
 * The chooser step's personal data for `choices`, each session id replaced by
 * its reference under the interaction's key ({@link accountReference}).
 */
export function accountChooserPersonal(
  key: string,
  choices: readonly AccountChoice[]
): InteractionPersonalData {
  return {
    accounts: choices.map((choice) => ({
      account: accountReference(key, choice.sid),
      identifier: choice.identifier,
      current: choice.current,
    })),
  };
}
