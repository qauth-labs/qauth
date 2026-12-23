import { defineKeys } from '../types';

/**
 * DPoP (RFC 9449; ADR-014 §3, ADR-017 Decision 14, issues #479 and #480): the
 * keys of `dpopEnvSchema`.
 *
 * `advanced`: the first-party endpoint (ADR-017 phase F3, #716) reads the same
 * switch, the Authority Tree (ADR-014 phase P1) will, and what it turns on
 * there may still change in a minor release.
 */
export const DPOP_KEYS = defineKeys([
  {
    name: 'DPOP_ENABLED',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'tokens',
    default: 'false',
    since: '0.2.0',
    docs: 'Turn DPoP-bound tokens on (RFC 9449): the token endpoint binds tokens to the key of a DPoP proof, and refuses a client marked `dpop_bound_access_tokens` (the default of a first-party `native_backend` client) that sends none, and the authorization challenge endpoint binds the sign-in and its code too; while it is off, that endpoint refuses a `DPoP` header and each boot names every `native_backend` client.',
  },
]);
