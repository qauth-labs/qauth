import { z } from 'zod';

import { defineEventType, type SsfEventMapping } from '../definition';
import { extensibleEnum } from '../envelope';
import { CAEP_SESSION_REVOKED } from '../ssf-mapping';
import { AGENTS_RELEASE, recordId } from './fields';

/**
 * The ends of authority in an Authority Tree (ADR-014 §6, #1736). Each is written
 * from a row of `agent_tree_ends`, whoever or whatever caused it: a request, a
 * trigger of the database or another role. So neither names a request or a client,
 * and their `time` is the row's, also where the event is stored later.
 *
 * They hold identifiers and a code: no token, no scope and nothing of a purpose.
 */

/** By whose hand a tree or a node ended. */
export const AGENT_END_ACTORS = [
  'user',
  'admin',
  'client',
  'node',
  'system',
] as const;

/**
 * Why a tree or a node ended, `AGENT_TREE_END_REASONS` of the database but for
 * `refresh_repeated`, which ends neither (#1729). A test there holds this list to
 * it. Each has the message a receiver's log gets, but for `unknown`, which is no
 * reason.
 */
const AGENT_END_REASON_MESSAGES = {
  client_revocation: 'The client of a token of the agent revoked it.',
  node_revocation: 'An agent of the session ended it.',
  owner_revocation: 'The person whose session it is ended it.',
  admin_revocation:
    'An admin ended every session of the agent it is rooted in.',
  agent_deactivated: 'The person deactivated the agent it is rooted in.',
  code_replay: 'An authorization code was redeemed a second time.',
  device_code_replay: 'A device code was redeemed a second time.',
  replay_detected: 'A refresh token was used a second time.',
  consent_revoked: 'The consent the session started from was withdrawn.',
  client_access_revoked: 'The access of the client was revoked.',
  session_ended: 'The browser session it was approved in ended.',
  logout: 'The person signed out.',
  admin_signed_out: 'An admin signed the account out everywhere.',
  realm_signed_out: 'An admin signed the whole realm out.',
  password_changed: 'The password of the account was changed.',
  password_reset: 'The password of the account was reset.',
  identifier_changed: 'The sign-in identifier of the account was changed.',
  new_credential_removed:
    'The new credential it was approved with was removed from the account.',
  credentials_removed: 'An admin removed credentials of the account.',
  linked_account_removed: 'A linked account was removed from the account.',
  account_disabled: 'The account was disabled.',
  user_disabled: 'The account is disabled.',
  issued_before_disablement:
    'The approval is older than the last disablement of the account.',
  client_suspended: 'The client was suspended.',
  issued_before_client_suspension:
    'The approval is older than the last suspension of the client.',
  client_deleted: 'The client was deleted.',
  agent_mode_lowered:
    'The client may no longer have the agent mode its tokens hold.',
  account_deleted: 'The account was deleted.',
  cimd_client_id_mismatch: 'The client is not the one the approval was for.',
  first_party_profile_removed:
    'The first-party profile of the client was removed.',
  administrative_consent_lapsed:
    'The client no longer has the consent an operator gave for everyone.',
  key_retired: 'A signing key of the realm was retired in an emergency.',
  family_expired: 'The approval reached its end.',
  authority_tree_off: 'The Authority Tree is off.',
  rotated: 'An earlier release of QAuth refreshed the approval.',
} as const;

/** The value of a reason the database holds and {@link AGENT_END_REASONS} lacks. */
export const UNKNOWN_AGENT_END_REASON = 'unknown';

export const AGENT_END_REASONS = [
  UNKNOWN_AGENT_END_REASON,
  ...(Object.keys(
    AGENT_END_REASON_MESSAGES
  ) as (keyof typeof AGENT_END_REASON_MESSAGES)[]),
] as const;

/** What both events say of an end. */
const endMembers = () => ({
  treeId: recordId(
    'The session’s id: the `tree_id` of every token of its Authority Tree.'
  ),
  endedBy: extensibleEnum(AGENT_END_ACTORS).describe(
    '`user`: the person whose tree it is, by ending it or by withdrawing the consent it started from. `admin`: an administrator. `client`: the client of a token, by revoking it, or an agent that withdrew the consent for the person. `node`: an agent of the tree. `system`: QAuth, for what `reason` says, such as a changed password or a refresh token that was used twice. The set may grow in a minor release.'
  ),
  reason: extensibleEnum(AGENT_END_REASONS).describe(
    'Why it ended: a revocation that named it or its agent (`client_revocation`, `node_revocation`, `owner_revocation`, `admin_revocation`), the deactivation of that agent (`agent_deactivated`), what the refresh token of the approval was revoked for, such as `consent_revoked`, `password_changed` or `replay_detected`, or what was taken from the client or the account, such as `client_deleted`. `unknown` when none was recorded. The set may grow in a minor release.'
  ),
});

/** What both are sent as, but for the subject. */
const SESSION_REVOKED = {
  event: CAEP_SESSION_REVOKED,
  initiatingEntity: {
    data: 'endedBy',
    map: {
      user: 'user',
      admin: 'admin',
      client: 'system',
      node: 'system',
      system: 'system',
    },
  },
  members: {
    reason_admin: {
      data: 'reason',
      map: Object.fromEntries(
        Object.entries(AGENT_END_REASON_MESSAGES).map(([reason, en]) => [
          reason,
          { en },
        ])
      ),
    },
  },
} satisfies SsfEventMapping;

/** When both are recorded, and for what not. */
const RECORDED_ONCE =
  'Recorded once for each end, whatever caused it, as a rule within two seconds; where many end at once, as in the sign-out of a whole realm, it takes longer. The time is that of the end. An end of what had ended before records none. The subject is the person.';

export const agentTreeRevoked = defineEventType({
  name: 'agent.tree_revoked',
  version: 1,
  rc: 0,
  title: 'Authority Tree revoked',
  description: `An Authority Tree ended, with every agent in it and the refresh token of its approval (ADR-014 §6): no new token of it is issued, and introspection answers each that it had as inactive. A server that only verifies tokens itself accepts one until it expires, unless it acts on this event. ${RECORDED_ONCE}`,
  category: 'user',
  severity: 'info',
  since: AGENTS_RELEASE,
  subject: 'user',
  data: z.strictObject(endMembers()),
  security: true,
  ssf: { ...SESSION_REVOKED, session: 'treeId' },
  ssfNote:
    'The `session` of its subject is the `tree_id` the tokens of the tree carry, never a `sid`. A receiver that learned of the tree from a token drops what it holds for it.',
});

export const agentNodeRevoked = defineEventType({
  name: 'agent.node_revoked',
  version: 1,
  rc: 0,
  title: 'Node of an Authority Tree revoked',
  description: `A node of an Authority Tree, which is one agent under its key, ended with every node below it, and the rest of the tree goes on (ADR-014 §6). One event for each token the node was started or renewed with that had not expired: after a renewal it can have two, and more when it renews more often. ${RECORDED_ONCE}`,
  category: 'user',
  severity: 'info',
  since: AGENTS_RELEASE,
  subject: 'user',
  data: z.strictObject({
    ...endMembers(),
    jti: recordId(
      'The `jti` of the token of the node. The chain of each token below the node names it, or another token of the node, which has an event of its own.'
    ),
  }),
  security: true,
  ssf: { ...SESSION_REVOKED, token: 'jti' },
  ssfNote:
    'CAEP 1.0 has no event for a part of a session: that the `jwt_id` of one token stands for the node that held it and for everything below that node is QAuth’s own reading of `session-revoked`. A receiver drops that token, and each token whose `qauth_delegation.chain` at introspection names it. A token that the node narrowed for itself, and each of the nodes below, gets no event of its own.',
});

export const AGENT_EVENT_TYPES = [agentTreeRevoked, agentNodeRevoked] as const;
