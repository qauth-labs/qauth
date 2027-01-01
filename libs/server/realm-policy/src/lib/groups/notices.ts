import { z } from 'zod';

import { groupDocsLink } from '../docs';
import { policyField } from '../field';

/**
 * The security notices a realm may switch off (`notices`, #693; ADR-020 §3,
 * Emails): the mail that tells a person of a sign-in from a new device, of an
 * AI agent given access to their account (#1688), and of 100 wrong recovery
 * codes in a row. All three are on by default.
 *
 * The group holds a field for each of these and for no other notice. The
 * ones about a changed credential, the ones that carry a reset pass and the
 * notice of a wrong second factor after a correct password always go out
 * (ADR-017 Decisions 5 and 7), so they have no field here: an update that
 * names one is refused as an unknown policy. The mail library's
 * `engine-mail/notices.test.ts` keeps the fields matched to the notices the
 * account contract does not mark mandatory.
 *
 * A field stops the mail alone. The event is recorded either way, so the
 * person's security log and the operator's alert are the same.
 *
 * On is the stricter value, but turning one off changes none of the effects
 * of ADR-019 Decision 7's closed list, as it changes no way to sign in and
 * nothing a token asserts, so either way is a write. No environment key
 * seeds them.
 */
export const NOTICES_POLICY_GROUP = {
  newDevice: policyField(z.boolean(), {
    seedEnv: null,
    default: true,
    direction: 'true-is-stricter',
    securityWhen: 'never',
    effects: [],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'Whether a person is told by email when their account is signed in to from a browser it had not been used in before; off, only their security log says so.',
      link: groupDocsLink('notices'),
    },
  }),
  newAgentGrant: policyField(z.boolean(), {
    seedEnv: null,
    default: true,
    direction: 'true-is-stricter',
    securityWhen: 'never',
    effects: [],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'Whether a person is told by email when an AI agent is given access to their account, while `AUTHORITY_TREE_ENABLED` is on; off, only their security log says so.',
      link: groupDocsLink('notices'),
    },
  }),
  recoveryCodesFailed: policyField(z.boolean(), {
    seedEnv: null,
    default: true,
    direction: 'true-is-stricter',
    securityWhen: 'never',
    effects: [],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'Whether a person is told by email, at most once a day, when 100 wrong recovery codes in a row were tried on their account; off, only their security log and the operator’s alert say so.',
      link: groupDocsLink('notices'),
    },
  }),
} as const;
