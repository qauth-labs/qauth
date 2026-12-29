import { describe, expect, it } from 'vitest';

import {
  MAX_FAILED_LOGIN_ATTEMPTS,
  MAX_FAILED_LOGIN_LOCKOUT_SECONDS,
  MIN_FAILED_LOGIN_LOCKOUT_SECONDS,
  observabilityEnvSchema,
} from './observability';

/** The paths of the variables `env` is refused for, or `[]` when it parses. */
function refusedPaths(env: Record<string, string>): string[] {
  const result = observabilityEnvSchema.safeParse(env);
  return result.success
    ? []
    : result.error.issues.map((issue) => issue.path.join('.'));
}

describe('observabilityEnvSchema: the seeds of the password failure ladder (#1603)', () => {
  it('takes 1 to 5 wrong passwords before the wait, and no more', () => {
    expect(MAX_FAILED_LOGIN_ATTEMPTS).toBe(5);
    for (const FAILED_LOGIN_MAX_ATTEMPTS of ['1', '5']) {
      expect(refusedPaths({ FAILED_LOGIN_MAX_ATTEMPTS })).toEqual([]);
    }
    for (const FAILED_LOGIN_MAX_ATTEMPTS of ['0', '6', '100']) {
      expect(refusedPaths({ FAILED_LOGIN_MAX_ATTEMPTS })).toEqual([
        'FAILED_LOGIN_MAX_ATTEMPTS',
      ]);
    }
  });

  it('takes a longest wait of 15 minutes to a day, and refuses a second less or more', () => {
    expect(MIN_FAILED_LOGIN_LOCKOUT_SECONDS).toBe(900);
    expect(MAX_FAILED_LOGIN_LOCKOUT_SECONDS).toBe(86_400);
    for (const FAILED_LOGIN_LOCKOUT_DURATION of ['900', '86400']) {
      expect(refusedPaths({ FAILED_LOGIN_LOCKOUT_DURATION })).toEqual([]);
    }
    for (const FAILED_LOGIN_LOCKOUT_DURATION of ['899', '86401']) {
      expect(refusedPaths({ FAILED_LOGIN_LOCKOUT_DURATION })).toEqual([
        'FAILED_LOGIN_LOCKOUT_DURATION',
      ]);
    }
  });

  it('keeps the defaults', () => {
    const parsed = observabilityEnvSchema.parse({});
    expect(parsed.FAILED_LOGIN_MAX_ATTEMPTS).toBe(5);
    expect(parsed.FAILED_LOGIN_LOCKOUT_DURATION).toBe(900);
  });
});
