import { defineKeys } from '../types';

/**
 * The scheduled key rotation (ADR-019 Decision 9, issue #542): the keys of
 * `keyRotationEnvSchema`. Advanced keys: the defaults follow ADR-019, and a
 * deployment changes them only for a reason of its own.
 */
export const KEY_ROTATION_KEYS = defineKeys([
  {
    name: 'KEY_ROTATION_PERIOD_DAYS',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['signer'],
    owner: 'key-custody',
    default: '90',
    since: '0.2.5',
    docs: "The days a realm's signing, cookie and data-at-rest keys serve before the rotation job replaces each with a new key, at least `KEY_PREPUBLISH_DAYS`, which the boot checks.",
  },
  {
    name: 'KEY_PREPUBLISH_DAYS',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['signer'],
    owner: 'key-custody',
    default: '7',
    since: '0.2.5',
    docs: "The days a new key is published in the realm's JWKS, signing nothing, before it replaces the active key, so relying parties fetch it first; a rotation job that was down waits this long again before the switch.",
  },
  {
    name: 'KEY_RETIRED_RETENTION_DAYS',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['signer'],
    owner: 'key-custody',
    default: '14',
    since: '0.2.5',
    docs: 'The days a replaced key stays published and verifying, or keeps verifying cookies and decrypting stored data, at least; the rotation job keeps it longer while a token, cookie or stored value it made may still be in use.',
  },
  {
    name: 'KEY_ROTATION_TEST_DAY_SECONDS',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['signer'],
    owner: 'testing',
    default: null,
    since: '0.2.11',
    developmentOnly: true,
    docs: "Test support for a test of the key rotation, refused unless `NODE_ENV` is `test`: the length in seconds (10 to 86400) of the day the three rotation windows count in, with the rotation job run four times such a day, while what a replaced key must outlive (a token's, a session's or a stored value's lifetime) stays in real time.",
  },
]);
