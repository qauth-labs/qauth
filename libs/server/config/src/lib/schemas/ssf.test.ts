import { describe, expect, it } from 'vitest';

import { ssfEnvSchema } from './ssf';

/** The SSF transmitter's settings (issues #410, #1659). */

describe('ssfEnvSchema', () => {
  it('is off when unset or blank, and false is accepted', () => {
    expect(ssfEnvSchema.parse({}).SSF_TRANSMITTER_ENABLED).toBe(false);
    expect(
      ssfEnvSchema.parse({ SSF_TRANSMITTER_ENABLED: ' ' })
        .SSF_TRANSMITTER_ENABLED
    ).toBe(false);
    expect(
      ssfEnvSchema.parse({ SSF_TRANSMITTER_ENABLED: 'false' })
        .SSF_TRANSMITTER_ENABLED
    ).toBe(false);
  });

  it('turns on with true', () => {
    expect(
      ssfEnvSchema.parse({ SSF_TRANSMITTER_ENABLED: 'true' })
        .SSF_TRANSMITTER_ENABLED
    ).toBe(true);
  });

  it('lets 200 polls wait in a process unless told otherwise, and takes 0 for none (#1659)', () => {
    const waiting = (value?: string) =>
      ssfEnvSchema.parse({ SSF_POLL_MAX_WAITING: value }).SSF_POLL_MAX_WAITING;
    expect(waiting()).toBe(200);
    expect(waiting(' ')).toBe(200);
    expect(waiting('0')).toBe(0);
    expect(waiting('10000')).toBe(10_000);
    for (const value of ['-1', '1.5', '10001', 'many']) {
      expect(
        ssfEnvSchema.safeParse({ SSF_POLL_MAX_WAITING: value }).success,
        value
      ).toBe(false);
    }
  });

  it('refuses a value that is not true or false', () => {
    for (const value of ['yes', 'TRUE', '1']) {
      expect(
        ssfEnvSchema.safeParse({ SSF_TRANSMITTER_ENABLED: value }).success
      ).toBe(false);
    }
  });
});
