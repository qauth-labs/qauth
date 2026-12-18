import { z } from 'zod';

import { groupDocsLink } from '../docs';
import { policyField } from '../field';

const link = groupDocsLink('sessions');

/**
 * A session limit in whole seconds, or `null` for none. Any positive number
 * is accepted, as the row's CHECK constraints (`realms_sso_max_lifespan_positive`,
 * `realms_sso_idle_timeout_positive`) accept it: a stored limit the schema
 * refused would stop the realm's requests rather than end its sessions.
 */
const limit = () => z.number().int().positive().nullable();

/**
 * Browser session lifetimes (`sessions`, #695; the realm row's
 * `sso_max_lifespan` and `sso_idle_timeout` since #469 and #552).
 *
 * The realm row keeps both fields in those columns, which the session
 * service reads on every request (`sessionEnds` of
 * `@qauth-labs/server-sessions`). `null` is no realm limit: the maximum
 * lifespan is then the deployment's `SESSION_COOKIE_TTL`, and a session has no
 * idle limit. No environment key seeds them: `SESSION_COOKIE_TTL` is a
 * deployment key, the lifetime of a realm that sets none.
 *
 * Shorter is stricter. Lengthening a limit is a security operation with the
 * effect `posture-loosening` ("lengthens a token or session lifetime",
 * ADR-019 Decision 7); shortening one is a write. A change to or from `null`
 * is one the schema cannot place, since `null` stands for the deployment's
 * value or for no limit, so it counts as a loosening and takes the security
 * path (`compareDirection` fails closed).
 */
export const SESSIONS_POLICY_GROUP = {
  maxLifespanSeconds: policyField(limit(), {
    seedEnv: null,
    default: null,
    direction: 'lower-is-stricter',
    securityWhen: 'loosening',
    effects: ['posture-loosening'],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'The longest a browser session of the realm lasts, in seconds, counted from sign-in, or null for the deployment’s `SESSION_COOKIE_TTL`.',
      link,
    },
  }),
  idleTimeoutSeconds: policyField(limit(), {
    seedEnv: null,
    default: null,
    direction: 'lower-is-stricter',
    securityWhen: 'loosening',
    effects: ['posture-loosening'],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'How long a browser session of the realm lasts without being used, in seconds, or null for no idle limit.',
      link,
    },
  }),
} as const;
