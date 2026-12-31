import { describe, expect, it } from 'vitest';

import { ACCOUNT_KEYS } from '../registry/keys/accounts';
import {
  ARGON2ID_MINIMUM_COSTS,
  passwordCostWarnings,
  passwordEnvSchema,
  passwordPolicyWarnings,
} from './password';

describe('PASSWORD_MIN_SCORE', () => {
  it('reads blank as unset, so the default, never the weakest score', () => {
    for (const blank of ['', '  ']) {
      expect(
        passwordEnvSchema.parse({ PASSWORD_MIN_SCORE: blank })
          .PASSWORD_MIN_SCORE
      ).toBe(2);
    }
    expect(passwordEnvSchema.parse({}).PASSWORD_MIN_SCORE).toBe(2);
  });

  it('still reads a set score, 0 included', () => {
    expect(
      passwordEnvSchema.parse({ PASSWORD_MIN_SCORE: '0' }).PASSWORD_MIN_SCORE
    ).toBe(0);
    expect(
      passwordEnvSchema.parse({ PASSWORD_MIN_SCORE: '4' }).PASSWORD_MIN_SCORE
    ).toBe(4);
    expect(
      passwordEnvSchema.safeParse({ PASSWORD_MIN_SCORE: '5' }).success
    ).toBe(false);
  });
});

describe('PASSWORD_MIN_LENGTH (#634)', () => {
  it('defaults to 15, and reads blank as unset', () => {
    expect(passwordEnvSchema.parse({}).PASSWORD_MIN_LENGTH).toBe(15);
    for (const blank of ['', '  ']) {
      expect(
        passwordEnvSchema.parse({ PASSWORD_MIN_LENGTH: blank })
          .PASSWORD_MIN_LENGTH
      ).toBe(15);
    }
  });

  it('accepts 8 to 64', () => {
    for (const value of ['8', '12', '15', '64']) {
      expect(
        passwordEnvSchema.parse({ PASSWORD_MIN_LENGTH: value })
          .PASSWORD_MIN_LENGTH
      ).toBe(Number(value));
    }
  });

  it('fails below 8, so the boot fails (acceptance criterion), and above 64', () => {
    for (const value of ['7', '0', '-1', '65', '12.5', 'fifteen']) {
      expect(
        passwordEnvSchema.safeParse({ PASSWORD_MIN_LENGTH: value }).success
      ).toBe(false);
    }
  });

  it('warns below 15 (acceptance criterion), naming the variable, and not from 15 up', () => {
    for (const minLength of [8, 14]) {
      const warnings = passwordPolicyWarnings({
        PASSWORD_MIN_LENGTH: minLength,
      });
      expect(warnings).toHaveLength(1);
      expect(warnings[0]?.variable).toBe('PASSWORD_MIN_LENGTH');
      expect(warnings[0]?.message).toContain(
        `PASSWORD_MIN_LENGTH is ${minLength}, below 15`
      );
      expect(warnings[0]?.message).toContain('NIST SP 800-63B-4');
    }
    for (const minLength of [15, 16, 64]) {
      expect(
        passwordPolicyWarnings({ PASSWORD_MIN_LENGTH: minLength })
      ).toEqual([]);
    }
  });
});

describe('PASSWORD_MEMORY_COST and PASSWORD_TIME_COST (#1864)', () => {
  /** The warnings for a memory cost (KiB) and passes, as the environment gives them. */
  const warningsFor = (memory?: string, time?: string) =>
    passwordCostWarnings(
      passwordEnvSchema.parse({
        PASSWORD_MEMORY_COST: memory,
        PASSWORD_TIME_COST: time,
      })
    );

  it('names the five pairs of the OWASP Password Storage Cheat Sheet', () => {
    expect(
      ARGON2ID_MINIMUM_COSTS.map(({ memoryCost, timeCost }) => [
        memoryCost,
        timeCost,
      ])
    ).toEqual([
      [47104, 1],
      [19456, 2],
      [12288, 3],
      [9216, 4],
      [7168, 5],
    ]);
  });

  it('says nothing about the default, nor about a cost that reaches a pair', () => {
    expect(warningsFor()).toEqual([]);
    for (const [memory, time] of [
      ['47104', '1'],
      ['19456', '2'],
      ['12288', '3'],
      ['9216', '4'],
      ['7168', '5'],
      ['65536', '1'],
      ['7168', '10'],
    ]) {
      expect(warningsFor(memory, time), `${memory} and ${time}`).toEqual([]);
    }
  });

  it('gives one warning for a cost that reaches none of the pairs, and takes the value', () => {
    for (const [memory, time] of [
      ['47103', '1'],
      ['19455', '2'],
      ['12287', '3'],
      ['9215', '4'],
      ['7167', '5'],
      ['7167', '100'],
      ['1', '10'],
      ['1', '1'],
    ]) {
      expect(warningsFor(memory, time), `${memory} and ${time}`).toHaveLength(
        1
      );
    }
  });

  it('names both keys, their values, the pairs and the default', () => {
    expect(warningsFor('19455', '2')).toEqual([
      {
        variable: 'PASSWORD_MEMORY_COST',
        message:
          "PASSWORD_MEMORY_COST is 19455 and PASSWORD_TIME_COST is 2, below OWASP's minimum for Argon2id: the passwords are cheap to guess once somebody copies their hashes. Raise them to at least one of these pairs of memory (KiB) and passes: 47104 and 1, 19456 and 2, 12288 and 3, 9216 and 4, 7168 and 5; or remove both keys to take the default, 65536 and 3",
      },
    ]);
  });

  it('is what the configuration page says of the two keys', () => {
    for (const name of ['PASSWORD_MEMORY_COST', 'PASSWORD_TIME_COST']) {
      const docs = ACCOUNT_KEYS.find((key) => key.name === name)?.docs ?? '';
      const numbers = [...docs.matchAll(/\d+/g)].map(Number);
      for (const { memoryCost, timeCost } of ARGON2ID_MINIMUM_COSTS) {
        expect(numbers, name).toContain(memoryCost);
        expect(numbers, name).toContain(timeCost);
      }
    }
  });
});

describe('PASSWORD_BREACH_LIST_SOURCE (#635)', () => {
  it('defaults to off, and reads blank as unset', () => {
    expect(passwordEnvSchema.parse({}).PASSWORD_BREACH_LIST_SOURCE).toBe('off');
    for (const blank of ['', '  ']) {
      expect(
        passwordEnvSchema.parse({ PASSWORD_BREACH_LIST_SOURCE: blank })
          .PASSWORD_BREACH_LIST_SOURCE
      ).toBe('off');
    }
  });

  it('accepts off, local and k_anonymity, and nothing else', () => {
    for (const value of ['off', 'local', 'k_anonymity'] as const) {
      expect(
        passwordEnvSchema.parse({ PASSWORD_BREACH_LIST_SOURCE: value })
          .PASSWORD_BREACH_LIST_SOURCE
      ).toBe(value);
    }
    for (const value of ['OFF', 'hibp', 'k-anonymity', 'true']) {
      expect(
        passwordEnvSchema.safeParse({ PASSWORD_BREACH_LIST_SOURCE: value })
          .success
      ).toBe(false);
    }
  });
});

describe('BREACHED_PASSWORD_LIST_PATH (#635)', () => {
  it('is unset when absent or blank, and read as given otherwise', () => {
    expect(
      passwordEnvSchema.parse({}).BREACHED_PASSWORD_LIST_PATH
    ).toBeUndefined();
    expect(
      passwordEnvSchema.parse({ BREACHED_PASSWORD_LIST_PATH: ' ' })
        .BREACHED_PASSWORD_LIST_PATH
    ).toBeUndefined();
    expect(
      passwordEnvSchema.parse({
        BREACHED_PASSWORD_LIST_PATH: '/etc/qauth/pwned.txt',
      }).BREACHED_PASSWORD_LIST_PATH
    ).toBe('/etc/qauth/pwned.txt');
  });
});

describe('BREACHED_PASSWORD_RANGE_URL (#635)', () => {
  const parse = (value: string | undefined) =>
    passwordEnvSchema.safeParse({ BREACHED_PASSWORD_RANGE_URL: value });

  it('is unset when absent or blank', () => {
    expect(parse(undefined)).toMatchObject({
      success: true,
      data: { BREACHED_PASSWORD_RANGE_URL: undefined },
    });
    expect(parse('')).toMatchObject({
      success: true,
      data: { BREACHED_PASSWORD_RANGE_URL: undefined },
    });
  });

  it('accepts an absolute https URL, read as the URL parser writes it', () => {
    expect(parse('https://api.pwnedpasswords.com/range/')).toMatchObject({
      success: true,
      data: {
        BREACHED_PASSWORD_RANGE_URL: 'https://api.pwnedpasswords.com/range/',
      },
    });
    // A bare origin gets its path, so the prefix lands in the path, never the host.
    expect(parse('https://pwned.internal.example:8443')).toMatchObject({
      success: true,
      data: {
        BREACHED_PASSWORD_RANGE_URL: 'https://pwned.internal.example:8443/',
      },
    });
  });

  it('fails the boot for anything else, naming the variable', () => {
    for (const value of [
      'http://api.pwnedpasswords.com/range/',
      'api.pwnedpasswords.com/range/',
      '/range/',
      'https://user:secret@api.pwnedpasswords.com/range/',
      'https://api.pwnedpasswords.com/range/?prefix=',
      'https://api.pwnedpasswords.com/range/?',
      'https://api.pwnedpasswords.com/range/#x',
      'https://api.pwnedpasswords.com/range',
    ]) {
      const result = parse(value);
      expect(result.success, value).toBe(false);
      expect(JSON.stringify(result.error?.issues), value).toContain(
        'BREACHED_PASSWORD_RANGE_URL'
      );
      expect(JSON.stringify(result.error?.issues), value).not.toContain(
        'secret'
      );
    }
  });
});
