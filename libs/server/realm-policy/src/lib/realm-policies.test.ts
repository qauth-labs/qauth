import { assert, describe, expect, expectTypeOf, it, vi } from 'vitest';
import { z } from 'zod';

import { policyField } from './field';
import {
  defaultsFromEnv,
  diffPolicies,
  diffPolicyPatch,
  parseRealmPolicies,
  REALM_POLICY_ENV,
  REALM_POLICY_REGISTRY,
  type RealmPolicies,
  type RealmPoliciesRepresentation,
  registerPolicyGroup,
  toJsonSchema,
  toRealmPoliciesRepresentation,
} from './realm-policies';
import { PolicySeedError, PolicyValidationError } from './registry';
import { REALM_POLICY_SCHEMA_VERSION } from './version';

/**
 * The defaults of the issue's table (#514), as a realm whose environment sets
 * none of the seed keys gets them. One row differs from the table on purpose:
 * `accounts.requireVerifiedAccount` is `true`, the default of
 * `REQUIRE_VERIFIED_ACCOUNT` since 2026-10-19, so a seeded realm is never
 * looser than the server is today. `mail.smtp.secure` is `true`, the default
 * of `SMTP_SECURE`, where the table says "none" for the SMTP settings.
 */
const TABLE_DEFAULTS: RealmPolicies = {
  tokens: {
    accessTokenLifespanSeconds: 900,
    developmentAccessTokenLifespanSeconds: 28800,
    refreshTokenLifespanSeconds: 604800,
    adminAccessTokenLifespanSeconds: 600,
  },
  sessions: { maxLifespanSeconds: null, idleTimeoutSeconds: null },
  accounts: {
    requireVerifiedAccount: true,
    allowSignUp: false,
    allowIdentifierChange: true,
    allowSelfDeletion: true,
    newFactorWindowDays: 7,
    consoleUrl: null,
  },
  signIn: {
    methods: ['password', 'passkey', 'wallet', 'upstream'],
    mfa: 'off',
    passkeyFirst: true,
    stepUp: { freshSignInSeconds: 120 },
  },
  password: { minLength: 15, minScore: 2, breachListSource: 'off' },
  bruteForce: { maxAttempts: 5, lockoutSeconds: 900 },
  botChallenge: { requiredAtSignUp: false, difficulty: 18 },
  passkeys: { offerAfterSignIn: true },
  ceremonyApp: { errorPage: null },
  resourceServers: { approvalRequired: true },
  registration: {
    dynamicRegistrationEnabled: true,
    dynamicRegistrationAllowedScopes: [
      'openid',
      'profile',
      'email',
      'offline_access',
    ],
    cimd: {
      enabled: true,
      trustPolicy: 'accept-any-https',
      trustedDomains: [],
      deniedDomains: [],
    },
  },
  mail: {
    provider: 'mock',
    fromAddress: null,
    fromName: 'QAuth',
    smtp: { host: null, port: null, secure: true, user: null },
    resend: {},
    verificationTokenExpirySeconds: 86400,
    invalidateExistingTokensOnResend: true,
  },
  notices: { newDevice: true, newAgentGrant: true, recoveryCodesFailed: true },
  posture: { maxEnvironmentLaxity: 'production' },
  retention: { userEventDays: 90, adminEventDays: 365 },
  brand: {
    colors: { light: null, dark: null },
    font: 'system',
    darkMode: true,
    links: { terms: null, privacy: null, help: null },
    strings: {},
  },
  localization: { overrides: {} },
  // #1094: the person's display name, optional.
  userProfile: {
    fields: [
      {
        name: 'name',
        label: 'Name',
        help: 'The apps you sign in to may show it to other people.',
        type: 'text',
        required: false,
        editor: 'user',
        validators: [{ kind: 'length', min: 1, max: 100 }],
      },
    ],
  },
  admin: { twoAdminMandatoryOperations: [], workloadIssuers: [] },
};

/** The default policies with `patch` merged in, one group deep. */
function withPolicies(
  patch: Record<string, Record<string, unknown>>
): Record<string, unknown> {
  const document: Record<string, unknown> = structuredClone(TABLE_DEFAULTS);
  for (const [group, members] of Object.entries(patch)) {
    document[group] = { ...(document[group] as object), ...members };
  }
  return document;
}

/** Trusted domains the type accepts, as a writer may send them, and those it refuses. */
const DOMAINS = {
  accepted: [
    'example.com',
    'auth.eu.example.co.uk',
    '*.example.com',
    'Login.Example.ORG',
    'xn--bcher-kva.example',
    '1password.com',
    `${'a'.repeat(63)}.com`,
  ],
  refused: [
    'com',
    '*.com',
    'a..b',
    'a.-b',
    '-a.com',
    'a-.com',
    '.example.com',
    'example.com.',
    '*.',
    '**.example.com',
    'example.com/path',
    '192.168.0.1',
    '*.10.0.0.1',
    '[::1]',
    '::1',
    `${'a'.repeat(64)}.com`,
  ],
};
/** A trusted workload issuer entry (#526), with `overrides`. */
function workloadIssuer(overrides: Record<string, unknown> = {}) {
  return {
    issuer: 'https://ci.example.com',
    audience: 'https://auth.example.com',
    subject: 'repo:acme/infra:ref:refs/heads/main',
    serviceAccount: 'ci-realm-import',
    ...overrides,
  };
}

const ISSUERS = {
  accepted: ['https://ci.example.com', 'https://ci.example.com:8443/oidc'],
  refused: [
    'https:ci.example.com',
    'https:/ci.example.com',
    'HTTPS://ci.example.com',
    'http://ci.example.com',
  ],
};

describe('the schema version', () => {
  it('is a release candidate of version 1 until QAuth 1.0.0 (ADR-018 §5)', () => {
    expect(REALM_POLICY_SCHEMA_VERSION).toMatch(/^1-rc\.\d+$/);
    expect(REALM_POLICY_REGISTRY.version).toBe(REALM_POLICY_SCHEMA_VERSION);
    expect(toJsonSchema()['x-qauth-schema-version']).toBe(
      REALM_POLICY_SCHEMA_VERSION
    );
  });
});

describe('diffPolicies', () => {
  // Acceptance criterion of #514.
  it('marks lowering password.minScore as a loosening security change', () => {
    const diff = diffPolicies(
      TABLE_DEFAULTS,
      withPolicies({ password: { minScore: 1 } })
    );
    expect(diff.changes).toEqual([
      {
        path: 'password.minScore',
        before: 2,
        after: 1,
        direction: 'loosening',
        class: 'security',
        effects: ['credential-path'],
        secret: false,
        environmentBound: false,
      },
    ]);
    expect(diff.class).toBe('security');
    expect(diff.effects).toEqual(['credential-path']);
  });

  // Acceptance criterion of #514.
  it('marks raising password.minScore as a tightening write change', () => {
    const diff = diffPolicies(
      TABLE_DEFAULTS,
      withPolicies({ password: { minScore: 4 } })
    );
    expect(diff.changes).toEqual([
      expect.objectContaining({
        path: 'password.minScore',
        direction: 'tightening',
        class: 'write',
        effects: [],
      }),
    ]);
    expect(diff.class).toBe('write');
    expect(diff.effects).toEqual([]);
  });

  // Acceptance criterion of #514.
  it('marks a change of mail.fromAddress as a security change in both directions', () => {
    const set = withPolicies({ mail: { fromAddress: 'noreply@example.com' } });
    const other = withPolicies({ mail: { fromAddress: 'auth@example.org' } });
    for (const [before, after] of [
      [TABLE_DEFAULTS, set],
      [set, TABLE_DEFAULTS],
      [set, other],
      [other, set],
    ]) {
      const { changes, class: changeClass } = diffPolicies(before, after);
      expect(changes).toEqual([
        expect.objectContaining({
          path: 'mail.fromAddress',
          direction: 'neutral',
          class: 'security',
          effects: ['credential-path'],
          environmentBound: true,
        }),
      ]);
      expect(changeClass).toBe('security');
    }
  });

  it('lists no change for equal documents, and reads a missing member as its default', () => {
    expect(
      diffPolicies(TABLE_DEFAULTS, structuredClone(TABLE_DEFAULTS)).changes
    ).toEqual([]);
    expect(diffPolicies({}, TABLE_DEFAULTS).changes).toEqual([]);
    expect(diffPolicies({}, { password: { minScore: 1 } }).changes).toEqual([
      expect.objectContaining({
        path: 'password.minScore',
        before: 2,
        after: 1,
      }),
    ]);
  });

  it('compares a set as a set: another order of the same entries is no change', () => {
    const reordered = withPolicies({
      registration: {
        dynamicRegistrationAllowedScopes: [
          'offline_access',
          'email',
          'profile',
          'openid',
        ],
        cimd: TABLE_DEFAULTS.registration.cimd,
      },
    });
    expect(diffPolicies(TABLE_DEFAULTS, reordered).changes).toEqual([]);
  });

  it('counts an added registration scope as a loosening and a removed one as a tightening', () => {
    const scopes = (list: string[]) =>
      withPolicies({
        registration: {
          dynamicRegistrationAllowedScopes: list,
          cimd: TABLE_DEFAULTS.registration.cimd,
        },
      });
    const added = diffPolicies(
      TABLE_DEFAULTS,
      scopes(['openid', 'profile', 'email', 'offline_access', 'notes:read'])
    );
    expect(added.changes[0]).toMatchObject({
      direction: 'loosening',
      class: 'security',
      effects: ['token-content'],
    });
    const removed = diffPolicies(TABLE_DEFAULTS, scopes(['openid']));
    expect(removed.changes[0]).toMatchObject({
      direction: 'tightening',
      class: 'write',
    });
    // One added and one removed: an added scope can reach a token, so it loosens.
    const swapped = diffPolicies(
      TABLE_DEFAULTS,
      scopes(['openid', 'profile', 'email', 'notes:read'])
    );
    expect(swapped.changes[0]).toMatchObject({
      direction: 'loosening',
      class: 'security',
    });
  });

  // #508's rule for realms.policies.update: lengthening a token lifetime is
  // posture-loosening, shortening one is a write.
  it('counts a longer token lifetime as posture-loosening and a shorter one as a write', () => {
    for (const field of [
      'accessTokenLifespanSeconds',
      'developmentAccessTokenLifespanSeconds',
      'refreshTokenLifespanSeconds',
      'adminAccessTokenLifespanSeconds',
    ] as const) {
      const current = TABLE_DEFAULTS.tokens[field];
      const longer = diffPolicies(
        TABLE_DEFAULTS,
        withPolicies({ tokens: { [field]: current + 60 } })
      );
      expect(longer.changes).toEqual([
        expect.objectContaining({
          path: `tokens.${field}`,
          direction: 'loosening',
          class: 'security',
          effects: ['posture-loosening'],
        }),
      ]);
      const shorter = diffPolicies(
        TABLE_DEFAULTS,
        withPolicies({ tokens: { [field]: current - 60 } })
      );
      expect(shorter.changes).toEqual([
        expect.objectContaining({
          direction: 'tightening',
          class: 'write',
          effects: [],
        }),
      ]);
    }
  });

  it('counts loosening the environment posture as posture-loosening, and tightening it as a write', () => {
    const staging = withPolicies({
      posture: { maxEnvironmentLaxity: 'staging' },
    });
    const development = withPolicies({
      posture: { maxEnvironmentLaxity: 'development' },
    });
    expect(diffPolicies(TABLE_DEFAULTS, staging).changes[0]).toMatchObject({
      direction: 'loosening',
      class: 'security',
      effects: ['posture-loosening'],
    });
    expect(diffPolicies(development, staging).changes[0]).toMatchObject({
      direction: 'tightening',
      class: 'write',
    });
  });

  it('counts every change of the two-admin set as a security change, an added entry included', () => {
    const one = withPolicies({
      admin: { twoAdminMandatoryOperations: ['users.passkeys.delete'] },
    });
    expect(diffPolicies(TABLE_DEFAULTS, one).changes[0]).toMatchObject({
      direction: 'tightening',
      class: 'security',
      effects: ['administration'],
    });
    expect(diffPolicies(one, TABLE_DEFAULTS).changes[0]).toMatchObject({
      direction: 'loosening',
      class: 'security',
      effects: ['administration'],
    });
  });

  it('counts the verified-account switch, brute force, CIMD and mail links by their direction', () => {
    const cimd = (changes: Record<string, unknown>) => ({
      registration: {
        ...TABLE_DEFAULTS.registration,
        cimd: { ...TABLE_DEFAULTS.registration.cimd, ...changes },
      },
    });
    const cases: Array<
      [Record<string, Record<string, unknown>>, string, string, string]
    > = [
      [
        { accounts: { requireVerifiedAccount: false } },
        'accounts.requireVerifiedAccount',
        'loosening',
        'security',
      ],
      [
        { bruteForce: { maxAttempts: 3 } },
        'bruteForce.maxAttempts',
        'tightening',
        'write',
      ],
      [
        { bruteForce: { lockoutSeconds: 3600 } },
        'bruteForce.lockoutSeconds',
        'tightening',
        'write',
      ],
      [
        cimd({ trustPolicy: 'allowlist' }),
        'registration.cimd.trustPolicy',
        'tightening',
        'write',
      ],
      [
        cimd({ enabled: false }),
        'registration.cimd.enabled',
        'tightening',
        'write',
      ],
      [
        cimd({ trustedDomains: ['*.example.com'] }),
        'registration.cimd.trustedDomains',
        'loosening',
        'security',
      ],
      [
        { mail: { verificationTokenExpirySeconds: 172800 } },
        'mail.verificationTokenExpirySeconds',
        'loosening',
        'security',
      ],
      [
        { mail: { verificationTokenExpirySeconds: 3600 } },
        'mail.verificationTokenExpirySeconds',
        'tightening',
        'write',
      ],
      [
        { mail: { invalidateExistingTokensOnResend: false } },
        'mail.invalidateExistingTokensOnResend',
        'loosening',
        'write',
      ],
    ];
    for (const [patch, path, direction, changeClass] of cases) {
      const { changes } = diffPolicies(TABLE_DEFAULTS, withPolicies(patch));
      expect(
        changes.map((change) => [change.path, change.direction, change.class]),
        path
      ).toEqual([[path, direction, changeClass]]);
    }
    // And back again: each change reversed moves the other way.
    const allowlist = withPolicies(
      cimd({ trustPolicy: 'allowlist', enabled: false })
    );
    expect(
      diffPolicies(allowlist, TABLE_DEFAULTS).changes.map((change) => [
        change.path,
        change.direction,
        change.class,
      ])
    ).toEqual([
      ['registration.cimd.enabled', 'loosening', 'security'],
      ['registration.cimd.trustPolicy', 'loosening', 'security'],
    ]);
  });

  it('reads -0 as 0, as JSON does', () => {
    const zero = withPolicies({ password: { minScore: 0 } });
    expect(
      diffPolicies(zero, withPolicies({ password: { minScore: -0 } })).changes
    ).toEqual([]);
  });

  it('gives a mixed change the strictest class and every effect, in the list order', () => {
    const diff = diffPolicies(
      TABLE_DEFAULTS,
      withPolicies({
        tokens: { accessTokenLifespanSeconds: 300 },
        posture: { maxEnvironmentLaxity: 'development' },
        password: { minScore: 0 },
      })
    );
    expect(diff.changes.map((change) => [change.path, change.class])).toEqual([
      ['tokens.accessTokenLifespanSeconds', 'write'],
      ['password.minScore', 'security'],
      ['posture.maxEnvironmentLaxity', 'security'],
    ]);
    expect(diff.class).toBe('security');
    expect(diff.effects).toEqual(['credential-path', 'posture-loosening']);
  });

  it('records a secret being set as a security change without its value', () => {
    const secret = 'smtp-password-value';
    const after = withPolicies({
      mail: { smtp: { ...TABLE_DEFAULTS.mail.smtp, password: secret } },
    });
    const diff = diffPolicies(TABLE_DEFAULTS, after);
    expect(diff.changes).toEqual([
      {
        path: 'mail.smtp.password',
        before: false,
        after: true,
        direction: 'neutral',
        class: 'security',
        effects: ['credential-path'],
        secret: true,
        environmentBound: true,
      },
    ]);
    expect(JSON.stringify(diff)).not.toContain(secret);
    // A write that leaves the secret out leaves it as it is.
    expect(
      diffPolicies(TABLE_DEFAULTS, TABLE_DEFAULTS, {
        setSecrets: ['mail.smtp.password'],
      }).changes
    ).toEqual([]);
  });

  it('records a secret given again as a security change, so the diff never confirms a guess', () => {
    const after = withPolicies({
      mail: { smtp: { ...TABLE_DEFAULTS.mail.smtp, password: 'p4ss' } },
    });
    expect(
      diffPolicies(TABLE_DEFAULTS, after, {
        setSecrets: ['mail.smtp.password'],
      })
    ).toMatchObject({
      changes: [
        {
          path: 'mail.smtp.password',
          before: true,
          after: true,
          class: 'security',
        },
      ],
      class: 'security',
    });
    // The stored document holds no secret, so `before` cannot carry one to
    // compare with; it is refused without the value.
    let caught: unknown;
    try {
      diffPolicies(after, after);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(PolicyValidationError);
    expect(
      JSON.stringify((caught as PolicyValidationError).issues)
    ).not.toContain('p4ss');
  });

  it('records a replaced and a cleared secret with what the secret store says was set', () => {
    const after = withPolicies({
      mail: {
        smtp: { ...TABLE_DEFAULTS.mail.smtp, password: 'new-password-value' },
      },
    });
    expect(
      diffPolicies(TABLE_DEFAULTS, after, {
        setSecrets: ['mail.smtp.password'],
      }).changes
    ).toEqual([
      expect.objectContaining({
        path: 'mail.smtp.password',
        before: true,
        after: true,
        class: 'security',
      }),
    ]);

    // null clears a secret.
    const cleared = diffPolicies(
      TABLE_DEFAULTS,
      withPolicies({ mail: { resend: { apiKey: null } } }),
      {
        setSecrets: ['mail.resend.apiKey'],
      }
    );
    expect(cleared.changes).toEqual([
      {
        path: 'mail.resend.apiKey',
        before: true,
        after: false,
        direction: 'neutral',
        class: 'security',
        effects: ['credential-path'],
        secret: true,
        environmentBound: true,
      },
    ]);
    // Clearing counts even when the caller does not say the secret was set.
    const unset = diffPolicies(
      TABLE_DEFAULTS,
      withPolicies({
        mail: { smtp: { ...TABLE_DEFAULTS.mail.smtp, password: null } },
      })
    );
    expect(unset.changes).toEqual([
      expect.objectContaining({
        path: 'mail.smtp.password',
        before: false,
        after: false,
      }),
    ]);
    expect(unset.class).toBe('security');
  });

  it('keeps a secret the write leaves out, and changes nothing when a representation is sent back', () => {
    const setSecrets = ['mail.smtp.password'];
    expect(
      diffPolicies(TABLE_DEFAULTS, TABLE_DEFAULTS, { setSecrets }).changes
    ).toEqual([]);
    const representation = toRealmPoliciesRepresentation(
      TABLE_DEFAULTS,
      setSecrets
    );
    expect(representation.mail.smtp.passwordSet).toBe(true);
    expect(
      diffPolicies(TABLE_DEFAULTS, representation, { setSecrets }).changes
    ).toEqual([]);
    // A flag that says otherwise sets and clears nothing either.
    const flipped = {
      ...representation,
      mail: {
        ...representation.mail,
        smtp: { ...representation.mail.smtp, passwordSet: false },
        resend: { apiKeySet: true },
      },
    };
    expect(
      diffPolicies(TABLE_DEFAULTS, flipped, { setSecrets }).changes
    ).toEqual([]);
    // The write drops the flag, so what it parses to holds none.
    expect(REALM_POLICY_REGISTRY.parse(flipped, 'input')).toEqual(
      REALM_POLICY_REGISTRY.parse(TABLE_DEFAULTS, 'input')
    );
  });

  it('refuses a path that is not a secret, without echoing it', () => {
    for (const options of [
      { setSecrets: ['hunter2-secret'] },
      { setSecrets: ['mail.fromAddress'] },
    ]) {
      let caught: unknown;
      try {
        diffPolicies(TABLE_DEFAULTS, TABLE_DEFAULTS, options);
      } catch (error) {
        caught = error;
      }
      expect((caught as Error).message).toMatch(/not a secret field/);
      expect((caught as Error).message).not.toMatch(/hunter2|fromAddress/);
    }
  });

  it('refuses a document with an unknown member, naming its path and not its value', () => {
    let caught: unknown;
    try {
      diffPolicies(TABLE_DEFAULTS, {
        password: {
          minLength: 15,
          minScore: 2,
          breachListSource: 'off',
          maxAgeDays: 'hunter2-hunter2',
        },
      });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(PolicyValidationError);
    const issues = (caught as PolicyValidationError).issues;
    expect(issues.map((issue) => issue.path)).toEqual(['password']);
    expect(JSON.stringify(issues)).toContain('maxAgeDays');
    expect(JSON.stringify(issues)).not.toContain('hunter2');
  });
});

describe('the bounds of the password failure ladder (#517, #1603)', () => {
  // Acceptance criterion of #1603: a value past the floor is refused, with the
  // setting's name; #517 bounds the longest wait at a day.
  it.each([
    ['maxAttempts', 6, 5],
    ['maxAttempts', 0, 1],
    ['lockoutSeconds', 899, 900],
    ['lockoutSeconds', 86_401, 86_400],
  ])(
    'refuses a %s of %i, naming the path, and takes %i',
    (name, past, bound) => {
      const refused = (() => {
        try {
          diffPolicyPatch(TABLE_DEFAULTS, { bruteForce: { [name]: past } });
        } catch (error) {
          return error;
        }
        return undefined;
      })();
      expect(refused).toBeInstanceOf(PolicyValidationError);
      expect(
        (refused as PolicyValidationError).issues.map((issue) => issue.path)
      ).toEqual([`bruteForce.${name}`]);
      expect(() =>
        parseRealmPolicies(withPolicies({ bruteForce: { [name]: past } }))
      ).toThrow(PolicyValidationError);
      expect(
        parseRealmPolicies(withPolicies({ bruteForce: { [name]: bound } }))
          .bruteForce
      ).toMatchObject({ [name]: bound });
    }
  );

  it('counts a move back toward the floor as a loosening, which needs a passkey', () => {
    const strict = withPolicies({
      bruteForce: { maxAttempts: 3, lockoutSeconds: 3600 },
    });
    for (const [name, value] of [
      ['maxAttempts', 5],
      ['lockoutSeconds', 900],
    ] as const) {
      expect(
        diffPolicyPatch(strict, { bruteForce: { [name]: value } }).changes
      ).toMatchObject([
        {
          path: `bruteForce.${name}`,
          direction: 'loosening',
          class: 'security',
        },
      ]);
    }
  });

  it('refuses to seed a realm from an environment that is out of the bounds', () => {
    expect(() =>
      defaultsFromEnv({ FAILED_LOGIN_LOCKOUT_DURATION: '899' })
    ).toThrow(PolicySeedError);
    expect(() => defaultsFromEnv({ FAILED_LOGIN_MAX_ATTEMPTS: '6' })).toThrow(
      PolicySeedError
    );
    expect(() =>
      defaultsFromEnv({ FAILED_LOGIN_LOCKOUT_DURATION: '86401' })
    ).toThrow(PolicySeedError);
    expect(
      defaultsFromEnv({ FAILED_LOGIN_LOCKOUT_DURATION: '86400' }).bruteForce
    ).toMatchObject({
      lockoutSeconds: 86_400,
    });
  });
});

describe('diffPolicyPatch (#517)', () => {
  it('diffs the merged document: a member left out keeps its value', () => {
    const diff = diffPolicyPatch(TABLE_DEFAULTS, { password: { minScore: 4 } });

    expect(diff.changes.map((change) => [change.path, change.class])).toEqual([
      ['password.minScore', 'write'],
    ]);
    expect(diff.class).toBe('write');
    expect(diff.document).toEqual(withPolicies({ password: { minScore: 4 } }));
  });

  it('judges a null by the default it gives, which may be a loosening', () => {
    const strict = withPolicies({
      registration: { cimd: { trustPolicy: 'allowlist' } },
    });

    const diff = diffPolicyPatch(strict, {
      registration: { cimd: { trustPolicy: null } },
    });

    expect(diff.changes).toEqual([
      expect.objectContaining({
        path: 'registration.cimd.trustPolicy',
        before: 'allowlist',
        after: 'accept-any-https',
        direction: 'loosening',
        class: 'security',
        effects: ['token-content'],
      }),
    ]);
  });

  it('counts a secret member as a change whatever it holds, and never reads it', () => {
    const sealed = { opaque: 'not a string the field would take' };

    const diff = diffPolicyPatch(
      TABLE_DEFAULTS,
      { mail: { smtp: { password: sealed }, resend: { apiKey: null } } },
      { setSecrets: ['mail.resend.apiKey'] }
    );

    expect(diff.changes).toEqual([
      expect.objectContaining({
        path: 'mail.smtp.password',
        before: false,
        after: true,
      }),
      expect.objectContaining({
        path: 'mail.resend.apiKey',
        before: true,
        after: false,
      }),
    ]);
    expect(diff.class).toBe('security');
    expect(JSON.stringify(diff)).not.toContain('opaque');
    expect(diff.document).toEqual(TABLE_DEFAULTS);
  });

  it('takes the representation back unchanged: its <name>Set flags change nothing', () => {
    const representation = toRealmPoliciesRepresentation(TABLE_DEFAULTS, [
      'mail.smtp.password',
    ]);

    const diff = diffPolicyPatch(TABLE_DEFAULTS, representation, {
      setSecrets: ['mail.smtp.password'],
    });

    expect(diff.changes).toEqual([]);
    expect(diff.class).toBe('write');
  });

  it('refuses a member the policies do not have, __proto__ and a patch that is no object', () => {
    expect(() =>
      diffPolicyPatch(TABLE_DEFAULTS, { password: { maxAgeDays: 30 } })
    ).toThrow(PolicyValidationError);
    expect(() =>
      diffPolicyPatch(
        TABLE_DEFAULTS,
        JSON.parse('{"password":{"__proto__":{"minScore":0}}}')
      )
    ).toThrow(PolicyValidationError);
    expect(() => diffPolicyPatch(TABLE_DEFAULTS, [])).toThrow(
      PolicyValidationError
    );
  });
});

describe('defaultsFromEnv', () => {
  // Acceptance criterion of #514.
  it('of an empty environment equals the defaults of the table', () => {
    expect(defaultsFromEnv({})).toEqual(TABLE_DEFAULTS);
  });

  it('reads raw environment strings as the environment writes them', () => {
    const policies = defaultsFromEnv({
      ACCESS_TOKEN_LIFESPAN: '300',
      REQUIRE_VERIFIED_ACCOUNT: 'false',
      BOT_CHALLENGE_REQUIRED_AT_SIGN_UP: '1',
      DEFAULT_DYNAMIC_REGISTRATION_SCOPES: 'openid, profile  email',
      CIMD_TRUSTED_DOMAINS: '',
      CIMD_TRUST_POLICY: 'allowlist',
      EMAIL_PROVIDER: 'smtp',
      EMAIL_FROM_ADDRESS: 'noreply@example.com',
      SMTP_PORT: '587',
      SMTP_HOST: '   ',
    });
    expect(policies.tokens.accessTokenLifespanSeconds).toBe(300);
    expect(policies.accounts.requireVerifiedAccount).toBe(false);
    expect(policies.botChallenge.requiredAtSignUp).toBe(true);
    expect(policies.registration.dynamicRegistrationAllowedScopes).toEqual([
      'openid',
      'profile',
      'email',
    ]);
    expect(policies.registration.cimd.trustedDomains).toEqual([]);
    expect(policies.registration.cimd.trustPolicy).toBe('allowlist');
    expect(policies.mail).toMatchObject({
      provider: 'smtp',
      fromAddress: 'noreply@example.com',
      smtp: { port: 587, host: null },
    });
  });

  it('reads numbers as the env schemas do, and a set listed with a repeat as the set', () => {
    const policies = defaultsFromEnv({
      ACCESS_TOKEN_LIFESPAN: '1e3',
      REFRESH_TOKEN_LIFESPAN: '0x10',
      FAILED_LOGIN_MAX_ATTEMPTS: '+5',
      DEFAULT_DYNAMIC_REGISTRATION_SCOPES: 'openid openid profile',
      CIMD_TRUSTED_DOMAINS: 'Example.com example.com *.Example.org',
    });
    expect(policies.tokens.accessTokenLifespanSeconds).toBe(1000);
    expect(policies.tokens.refreshTokenLifespanSeconds).toBe(16);
    expect(policies.bruteForce.maxAttempts).toBe(5);
    expect(policies.registration.dynamicRegistrationAllowedScopes).toEqual([
      'openid',
      'profile',
    ]);
    expect(policies.registration.cimd.trustedDomains).toEqual([
      'example.com',
      '*.example.org',
    ]);
  });

  it('takes values the env schema already parsed as they are', () => {
    const policies = defaultsFromEnv({
      ACCESS_TOKEN_LIFESPAN: 300,
      REQUIRE_VERIFIED_ACCOUNT: false,
      CIMD_TRUSTED_DOMAINS: ['example.com', '*.example.org'],
      SMTP_PORT: undefined,
    });
    expect(policies.tokens.accessTokenLifespanSeconds).toBe(300);
    expect(policies.accounts.requireVerifiedAccount).toBe(false);
    expect(policies.registration.cimd.trustedDomains).toEqual([
      'example.com',
      '*.example.org',
    ]);
    expect(policies.mail.smtp.port).toBeNull();
  });

  it('reads a deprecated key name as its current one, as the server does', () => {
    expect(
      defaultsFromEnv({ REQUIRE_EMAIL_VERIFIED: 'false' }).accounts
        .requireVerifiedAccount
    ).toBe(false);
    expect(
      defaultsFromEnv({
        REQUIRE_EMAIL_VERIFIED: 'false',
        REQUIRE_VERIFIED_ACCOUNT: 'false',
      }).accounts.requireVerifiedAccount
    ).toBe(false);
    expect(() =>
      defaultsFromEnv({
        REQUIRE_EMAIL_VERIFIED: 'false',
        REQUIRE_VERIFIED_ACCOUNT: 'true',
      })
    ).toThrow(/REQUIRE_EMAIL_VERIFIED/);
  });

  it('refuses a raw value the server refuses, which it would otherwise seed', () => {
    for (const env of [
      { REQUIRE_VERIFIED_ACCOUNT: '0' },
      { CIMD_ENABLED: '1' },
      { SMTP_SECURE: ' true ' },
      { ACCESS_TOKEN_LIFESPAN: '' },
      { CIMD_TRUST_POLICY: ' ' },
    ]) {
      expect(() => defaultsFromEnv(env), JSON.stringify(env)).toThrow(
        PolicySeedError
      );
    }
    // Blank is unset where the server reads it so, never the weakest score.
    expect(defaultsFromEnv({ PASSWORD_MIN_SCORE: '' }).password.minScore).toBe(
      2
    );
    expect(
      defaultsFromEnv({ REQUIRE_VERIFIED_ACCOUNT: ' ' }).accounts
        .requireVerifiedAccount
    ).toBe(true);
  });

  it('never seeds a secret into the document', () => {
    const policies = defaultsFromEnv({
      SMTP_PASSWORD: 'p4ss',
      RESEND_API_KEY: 're_key',
    });
    expect(JSON.stringify(policies)).not.toMatch(/p4ss|re_key/);
    expect(
      REALM_POLICY_REGISTRY.secretSeedsFromEnv({
        SMTP_PASSWORD: 'p4ss',
        RESEND_API_KEY: ' ',
      })
    ).toEqual(new Map([['mail.smtp.password', 'p4ss']]));
  });

  it('refuses a value its field refuses, naming the key and the field but not the value', () => {
    for (const env of [
      { PASSWORD_MIN_SCORE: '5' },
      { ACCESS_TOKEN_LIFESPAN: 'soon' },
      { DEFAULT_DYNAMIC_REGISTRATION_SCOPES: 'openid qauth:admin:read' },
      { DEFAULT_DYNAMIC_REGISTRATION_SCOPES: 'openid QAuth:Admin:Security' },
      { EMAIL_FROM_NAME: 'QAuth\r\nBcc: someone@example.com' },
      { CIMD_TRUSTED_DOMAINS: 'example.com/path' },
      { ACCESS_TOKEN_LIFESPAN: 'Infinity' },
    ]) {
      const [key, value] = Object.entries(env)[0] ?? [];
      let caught: unknown;
      try {
        defaultsFromEnv(env);
      } catch (error) {
        caught = error;
      }
      expect(caught, key).toBeInstanceOf(PolicySeedError);
      expect((caught as PolicySeedError).key).toBe(key);
      expect((caught as Error).message).not.toContain(value);
    }
  });

  it('leaves the fields that no key seeds at their defaults', () => {
    const policies = defaultsFromEnv({
      ADMIN_ACCESS_TOKEN_LIFESPAN: '900',
      MAX_ENVIRONMENT_LAXITY: 'development',
    });
    expect(policies.tokens.adminAccessTokenLifespanSeconds).toBe(600);
    expect(policies.posture.maxEnvironmentLaxity).toBe('production');
  });
});

/**
 * `CEREMONY_APP_ERROR_PAGE` seeds `ceremonyApp.errorPage` (#1118). The auth
 * server's boot reads the seeds from the environment its env schema parsed
 * (`defaultsFromEnv(env)` in `app.ts`) and from the raw one (the secret
 * seed's settings, `defaultsFromEnv(process.env)`), so each case runs on
 * both: the env schema passes the value through as written, and the field's
 * rule judges it.
 */
describe('CEREMONY_APP_ERROR_PAGE (#1118)', () => {
  const KEY = 'CEREMONY_APP_ERROR_PAGE';
  const serverParser = REALM_POLICY_ENV.parserOf(KEY);

  /** The page `raw` seeds, read raw and through the server's parser. */
  function seeded(raw: string | undefined): [unknown, unknown] {
    const env = raw === undefined ? {} : { [KEY]: raw };
    return [
      defaultsFromEnv(env).ceremonyApp.errorPage,
      defaultsFromEnv({ [KEY]: serverParser?.parse(raw) }).ceremonyApp
        .errorPage,
    ];
  }

  it('is read with the server’s own parser', () => {
    expect(serverParser).toBeDefined();
  });

  it('seeds a path under /ui/ as it is', () => {
    for (const page of ['/ui/error', '/ui/sign-in/error', '/ui/a.b_c~d-e']) {
      expect(seeded(page), page).toEqual([page, page]);
    }
  });

  it('seeds null, the auth server’s own pages, when unset or blank', () => {
    for (const raw of [undefined, '', ' ', '\t\n']) {
      expect(seeded(raw), JSON.stringify(raw)).toEqual([null, null]);
    }
  });

  it('refuses a value that is not a path under /ui/, naming the key and the field but not the value', () => {
    for (const value of [
      'https://example.com/x',
      '/ui/../x',
      '/other',
      '/ui/x?y',
      '//ui/x',
      '/ui/x#y',
      '/ui/%2e%2e',
      ' /ui/error',
      '/ui/error ',
      // A segment of 65 characters, one more than the rule takes.
      `/ui/${'a'.repeat(65)}`,
    ]) {
      for (const read of [value, serverParser?.parse(value)]) {
        let caught: unknown;
        try {
          defaultsFromEnv({ [KEY]: read });
        } catch (error) {
          caught = error;
        }
        expect(caught, value).toBeInstanceOf(PolicySeedError);
        expect((caught as PolicySeedError).key, value).toBe(KEY);
        expect((caught as PolicySeedError).path, value).toBe(
          'ceremonyApp.errorPage'
        );
        expect((caught as Error).message, value).toContain(KEY);
        expect((caught as Error).message, value).not.toContain(value.trim());
      }
    }
  });
});

describe('the notices a realm may switch off (#693)', () => {
  it('are the new-device and the recovery-codes-failed notices, both on by default', () => {
    expect(parseRealmPolicies({}).notices).toEqual({
      newDevice: true,
      newAgentGrant: true,
      recoveryCodesFailed: true,
    });
    expect(
      parseRealmPolicies({ notices: { newDevice: false } }).notices
    ).toEqual({
      newDevice: false,
      newAgentGrant: true,
      recoveryCodesFailed: true,
    });
  });

  // ADR-017 Decisions 5 and 7: these always go out.
  it('are no other: a policy that names a mandatory notice is refused', () => {
    for (const name of [
      'passwordChanged',
      'credentialDisabled',
      'credentialAdded',
      'credentialRemoved',
      'recoveryCodeUsed',
      'recoveryCodesRegenerated',
      'sendCeilingReached',
      'secondFactorFailed',
      'identifierChanged',
      'accountDeleted',
    ]) {
      expect(
        () => parseRealmPolicies({ notices: { [name]: false } }),
        name
      ).toThrow(PolicyValidationError);
    }
  });
});

describe('accounts.consoleUrl (#693)', () => {
  const read = (consoleUrl: unknown) =>
    parseRealmPolicies({ accounts: { consoleUrl } }).accounts;

  it('takes an https origin, an http origin on a loopback address, or none', () => {
    for (const value of [
      'https://account.example.com',
      'https://account.example.com:8443',
      'http://localhost:3400',
      'http://127.0.0.1:3400',
      'http://[::1]:3400',
      null,
    ]) {
      expect(read(value).consoleUrl, String(value)).toBe(value);
    }
  });

  it('refuses anything else, so a page of it is the value and a path', () => {
    for (const value of [
      '',
      'account.example.com',
      'http://account.example.com',
      'https://account.example.com/',
      'https://account.example.com/console',
      'https://account.example.com?x=1',
      'https://account.example.com#x',
      'https://user@account.example.com',
      'https://account.example.com\\@evil.example',
      'HTTPS://account.example.com',
      'https://Account.example.com',
      'https://account.example.com:443',
      ' https://account.example.com',
      'javascript:alert(1)',
      `https://${'a'.repeat(600)}.example.com`,
    ]) {
      expect(() => read(value), value).toThrow(PolicyValidationError);
    }
  });
});

describe('parseRealmPolicies', () => {
  it('fills a stored document that predates a field with its default', () => {
    expect(parseRealmPolicies({})).toEqual(TABLE_DEFAULTS);
    expect(
      parseRealmPolicies({ tokens: { accessTokenLifespanSeconds: 300 } }).tokens
    ).toEqual({
      ...TABLE_DEFAULTS.tokens,
      accessTokenLifespanSeconds: 300,
    });
  });

  it('refuses a secret value, which the document never holds', () => {
    expect(() =>
      parseRealmPolicies({ mail: { smtp: { password: 'p4ss' } } })
    ).toThrow(PolicyValidationError);
  });

  it('accepts a trusted domain of two labels or more, stored in lower case', () => {
    expect(
      parseRealmPolicies({
        registration: { cimd: { trustedDomains: DOMAINS.accepted } },
      }).registration.cimd.trustedDomains
    ).toEqual(DOMAINS.accepted.map((domain) => domain.toLowerCase()));
  });

  it('refuses a trusted domain that is a bare top-level domain, an IP literal or not a host', () => {
    for (const domain of DOMAINS.refused) {
      expect(
        () =>
          parseRealmPolicies({
            registration: { cimd: { trustedDomains: [domain] } },
          }),
        domain
      ).toThrow(PolicyValidationError);
    }
  });

  it('accepts a workload issuer entry with an https issuer, a path, an exact or prefix subject', () => {
    const issuers = [
      workloadIssuer({ issuer: 'https://ci.example.com' }),
      workloadIssuer({
        issuer: 'https://ci.example.com/oidc/realm-1',
        subject: 'repo:acme/*',
      }),
      workloadIssuer({
        subject: 'project_path:acme/infra:ref_type:branch:ref:main',
      }),
    ];
    expect(
      parseRealmPolicies({ admin: { workloadIssuers: issuers } }).admin
        .workloadIssuers
    ).toEqual(issuers);
  });

  it('refuses a workload issuer entry whose subject has a wildcard anywhere but at the end, alone, or after no tenant segment', () => {
    for (const subject of [
      '*',
      'repo:*:main',
      '*repo:acme',
      'repo:acme**',
      'repo:a*b*',
      '',
      'repo:acme*',
      'repo:acme/infra-*',
      ':*',
      'repo:*',
      'repo:/*',
      'repo::*',
      ':acme/*',
    ]) {
      expect(
        () =>
          parseRealmPolicies({
            admin: { workloadIssuers: [workloadIssuer({ subject })] },
          }),
        subject
      ).toThrow(PolicyValidationError);
    }
  });

  it('refuses a workload issuer entry with a member missing, unknown, or out of its grammar', () => {
    const withoutAccount: Record<string, unknown> = workloadIssuer();
    delete withoutAccount['serviceAccount'];
    for (const entry of [
      withoutAccount,
      { ...workloadIssuer(), repository: 'acme/infra' },
      workloadIssuer({ issuer: 'https://ci.exa\nmple.com' }),
      workloadIssuer({ issuer: 'https://ci.example.com\t' }),
      workloadIssuer({ audience: 'two words' }),
      workloadIssuer({ audience: '' }),
      workloadIssuer({ subject: 'repo:acme/infra\nmain' }),
      workloadIssuer({ serviceAccount: 'CI_Import' }),
      workloadIssuer({ serviceAccount: 'ci--import' }),
      'https://ci.example.com',
    ]) {
      expect(
        () => parseRealmPolicies({ admin: { workloadIssuers: [entry] } }),
        JSON.stringify(entry)
      ).toThrow(PolicyValidationError);
    }
  });

  it('refuses two workload issuer entries with the same issuer, audience and subject', () => {
    expect(() =>
      parseRealmPolicies({
        admin: {
          workloadIssuers: [
            workloadIssuer(),
            workloadIssuer({ serviceAccount: 'another-robot' }),
          ],
        },
      })
    ).toThrow(PolicyValidationError);
    expect(
      parseRealmPolicies({
        admin: {
          workloadIssuers: [
            workloadIssuer(),
            workloadIssuer({ subject: 'repo:acme/other:*' }),
          ],
        },
      }).admin.workloadIssuers
    ).toHaveLength(2);
  });

  it('bounds the token lifetimes: a day for an access token, 90 days for a refresh token', () => {
    const atBounds = parseRealmPolicies({
      tokens: {
        accessTokenLifespanSeconds: 86_400,
        developmentAccessTokenLifespanSeconds: 86_400,
        refreshTokenLifespanSeconds: 7_776_000,
      },
    }).tokens;
    expect(atBounds).toMatchObject({
      accessTokenLifespanSeconds: 86_400,
      developmentAccessTokenLifespanSeconds: 86_400,
      refreshTokenLifespanSeconds: 7_776_000,
    });
    // A row written by hand with a lifetime of years is refused, as any value
    // the schema refuses: the realm's requests fail rather than issue it.
    for (const tokens of [
      { accessTokenLifespanSeconds: 86_401 },
      { accessTokenLifespanSeconds: 315_360_000 },
      { developmentAccessTokenLifespanSeconds: 86_401 },
      { refreshTokenLifespanSeconds: 7_776_001 },
    ]) {
      expect(
        () => parseRealmPolicies({ tokens }),
        JSON.stringify(tokens)
      ).toThrow(PolicyValidationError);
    }
  });

  it('refuses values outside the bounds the issue sets', () => {
    for (const document of [
      { tokens: { adminAccessTokenLifespanSeconds: 901 } },
      { password: { minScore: -1 } },
      { mail: { verificationTokenExpirySeconds: 3599 } },
      { posture: { maxEnvironmentLaxity: 'test' } },
      ...[
        'http://ci.example.com',
        'https://',
        'https://user:pass@ci.example.com',
        'https://ci.example.com?audience=x',
        'https://ci.example.com#f',
        ...ISSUERS.refused,
      ].map((issuer) => ({
        admin: { workloadIssuers: [workloadIssuer({ issuer })] },
      })),
      { admin: { twoAdminMandatoryOperations: ['users'] } },
      {
        registration: {
          dynamicRegistrationAllowedScopes: ['openid', 'openid'],
        },
      },
    ]) {
      expect(
        () => parseRealmPolicies(document),
        JSON.stringify(document)
      ).toThrow(PolicyValidationError);
    }
  });
});

describe('the representation', () => {
  it('shows a secret only as <name>Set and never copies its value', () => {
    const document = withPolicies({
      mail: { smtp: { ...TABLE_DEFAULTS.mail.smtp, password: 'p4ss' } },
    });
    const representation = toRealmPoliciesRepresentation(document, [
      'mail.smtp.password',
    ]);
    expect(representation.mail.smtp).toEqual({
      host: null,
      port: null,
      secure: true,
      user: null,
      passwordSet: true,
    });
    expect(representation.mail.resend).toEqual({ apiKeySet: false });
    expect(JSON.stringify(representation)).not.toContain('p4ss');
    expect(representation.tokens).toEqual(TABLE_DEFAULTS.tokens);
  });

  it('never fills a missing member with its default, which could show a loosened realm as strict', () => {
    const loosened = toRealmPoliciesRepresentation(
      withPolicies({ accounts: { requireVerifiedAccount: false } })
    );
    const schema = REALM_POLICY_REGISTRY.schema('representation');
    expect(schema.parse(loosened)).toEqual(loosened);
    const withoutAccounts: Record<string, unknown> = { ...loosened };
    delete withoutAccounts['accounts'];
    expect(schema.safeParse(withoutAccounts).success).toBe(false);
    expect(
      schema.safeParse({
        ...loosened,
        bruteForce: { ...loosened.bruteForce, maxAttempts: undefined },
      }).success
    ).toBe(false);
  });

  it('refuses to flag a path that is not a secret field', () => {
    expect(() =>
      toRealmPoliciesRepresentation(TABLE_DEFAULTS, ['mail.fromAddress'])
    ).toThrow(/not a secret field/);
  });

  it('strips a member it does not name when it serialises', () => {
    const representation = toRealmPoliciesRepresentation(TABLE_DEFAULTS);
    const parsed = REALM_POLICY_REGISTRY.schema('representation').parse({
      ...representation,
      mail: {
        ...representation.mail,
        smtp: { ...representation.mail.smtp, password: 'p4ss' },
      },
    });
    expect(JSON.stringify(parsed)).not.toContain('p4ss');
  });
});

describe('toJsonSchema', () => {
  const properties = (schema: Record<string, unknown>, ...path: string[]) => {
    let node = schema;
    for (const segment of path) {
      node =
        (node['properties'] as Record<string, Record<string, unknown>>)[
          segment
        ] ?? {};
    }
    return node['properties'] as Record<string, Record<string, unknown>>;
  };

  // Acceptance criterion of #514.
  it('leaves a secret field out of the representation and shows it as ...Set', () => {
    const representation = toJsonSchema('representation');
    const smtp = properties(representation, 'mail', 'smtp');
    expect(smtp).not.toHaveProperty('password');
    expect(smtp['passwordSet']).toMatchObject({
      type: 'boolean',
      readOnly: true,
    });
    const resend = properties(representation, 'mail', 'resend');
    expect(resend).not.toHaveProperty('apiKey');
    expect(resend['apiKeySet']).toMatchObject({
      type: 'boolean',
      readOnly: true,
    });
    const mail = (representation['properties'] as Record<string, unknown>)[
      'mail'
    ];
    expect(JSON.stringify(mail)).not.toMatch(/"(password|apiKey)"/);
  });

  it('makes a secret field write-only in the input and leaves it out of the document', () => {
    const smtp = properties(toJsonSchema('input'), 'mail', 'smtp');
    expect(smtp['password']).toMatchObject({
      anyOf: [expect.objectContaining({ type: 'string' }), { type: 'null' }],
      writeOnly: true,
      description: expect.stringContaining('null clears it'),
    });
    // The representation's flag is accepted in a write, read-only.
    expect(smtp['passwordSet']).toMatchObject({
      type: 'boolean',
      readOnly: true,
    });
    const document = toJsonSchema('document');
    expect(properties(document, 'mail', 'smtp')).not.toHaveProperty('password');
    expect(properties(document, 'mail', 'smtp')).not.toHaveProperty(
      'passwordSet'
    );
  });

  it("carries each field's sentence, default and annotations", () => {
    const minScore = properties(toJsonSchema('document'), 'password')[
      'minScore'
    ];
    expect(minScore).toMatchObject({
      type: 'integer',
      minimum: 0,
      maximum: 4,
      default: 2,
      description: expect.stringMatching(/\.$/),
      'x-qauth-policy': {
        docs: 'https://docs.qauth.dev/reference/realm-policies/#password',
        seedEnv: 'PASSWORD_MIN_SCORE',
        direction: 'higher-is-stricter',
        securityWhen: 'loosening',
        effects: ['credential-path'],
        secret: false,
        environmentBound: false,
      },
    });
    const laxity = properties(toJsonSchema('document'), 'posture')[
      'maxEnvironmentLaxity'
    ];
    assert.isDefined(laxity);
    expect(laxity['x-qauth-policy']).toMatchObject({
      direction: 'ordered',
      order: ['development', 'staging', 'production'],
    });
    const scopes = properties(toJsonSchema('input'), 'registration')[
      'dynamicRegistrationAllowedScopes'
    ];
    assert.isDefined(scopes);
    expect(scopes['uniqueItems']).toBe(true);
  });

  it('refuses unknown members in the document and the input, and stays open in the representation', () => {
    expect(toJsonSchema('document')['additionalProperties']).toBe(false);
    expect(properties(toJsonSchema('input'), 'mail')).toBeDefined();
    expect(
      (
        toJsonSchema('input')['properties'] as Record<
          string,
          Record<string, unknown>
        >
      )['mail']?.['additionalProperties']
    ).toBe(false);
    expect(toJsonSchema('representation')).not.toHaveProperty(
      'additionalProperties'
    );
    expect(JSON.stringify(toJsonSchema('representation'))).not.toContain(
      '"additionalProperties":false'
    );
  });

  it('gives a pattern that accepts what the input accepts, for the trusted domains and the issuers', () => {
    const input = toJsonSchema('input');
    const cases = [
      [
        properties(input, 'registration', 'cimd')['trustedDomains'],
        DOMAINS,
        (value: string[]) => ({
          registration: { cimd: { trustedDomains: value } },
        }),
      ],
      [
        {
          items: properties(
            (properties(input, 'admin')['workloadIssuers']?.['items'] ??
              {}) as Record<string, unknown>
          )['issuer'],
        },
        ISSUERS,
        (value: string[]) => ({
          admin: {
            workloadIssuers: value.map((issuer) => workloadIssuer({ issuer })),
          },
        }),
      ],
    ] as const;
    for (const [property, samples, document] of cases) {
      assert.isDefined(property);
      const pattern = new RegExp(
        (property['items'] as { pattern: string }).pattern
      );
      for (const sample of [...samples.accepted, ...samples.refused]) {
        const accepted = REALM_POLICY_REGISTRY.schema('input').safeParse(
          document([sample])
        ).success;
        expect(pattern.test(sample), sample).toBe(accepted);
      }
    }
  });

  it('is plain JSON', () => {
    for (const view of ['document', 'input', 'representation'] as const) {
      const schema = toJsonSchema(view);
      expect(JSON.parse(JSON.stringify(schema))).toEqual(schema);
      expect(schema['$schema']).toBe(
        'https://json-schema.org/draft/2020-12/schema'
      );
    }
  });
});

describe('the TypeScript types', () => {
  it('leave a secret out of the document and show it as <name>Set in the representation', () => {
    expectTypeOf<RealmPolicies['mail']['smtp']>().not.toHaveProperty(
      'password'
    );
    expectTypeOf<RealmPolicies['mail']['smtp']>()
      .toHaveProperty('port')
      .toEqualTypeOf<number | null>();
    expectTypeOf<RealmPoliciesRepresentation['mail']['smtp']>()
      .toHaveProperty('passwordSet')
      .toEqualTypeOf<boolean>();
    expectTypeOf<
      RealmPoliciesRepresentation['mail']['resend']
    >().toEqualTypeOf<{
      apiKeySet: boolean;
    }>();
    expectTypeOf<
      RealmPolicies['registration']['dynamicRegistrationAllowedScopes']
    >().toEqualTypeOf<string[]>();
    expectTypeOf<
      RealmPolicies['posture']['maxEnvironmentLaxity']
    >().toEqualTypeOf<'development' | 'staging' | 'production'>();
  });
});

describe('registerPolicyGroup on the shared registry', () => {
  const lifetime = () =>
    policyField(z.number().int().positive(), {
      seedEnv: null,
      default: 60,
      direction: 'lower-is-stricter',
      securityWhen: 'loosening',
      effects: ['posture-loosening'],
      secret: false,
      environmentBound: false,
      doc: {
        summary: 'A setting for this test.',
        link: 'https://docs.qauth.dev/reference/',
      },
    });

  it('refuses a group that clashes with a built-in one in the shared registry', () => {
    expect(() =>
      registerPolicyGroup('tokens', { idTokenLifespanSeconds: lifetime() })
    ).toThrow(/already registered/);
    expect(() =>
      registerPolicyGroup('bruteforce', { delaySeconds: lifetime() })
    ).toThrow(/differs only in case from the registered group "bruteForce"/);
    expect(
      REALM_POLICY_REGISTRY.field('tokens.idTokenLifespanSeconds')
    ).toBeUndefined();
  });

  it('adds a valid group, which the other wrappers then read', async () => {
    // A fresh copy of the module, so the group stays out of the registry the
    // other tests read.
    vi.resetModules();
    const fresh = await import('./realm-policies');
    fresh.registerPolicyGroup('testOnlyGroup', { delaySeconds: lifetime() });
    expect(
      fresh.REALM_POLICY_REGISTRY.field('testOnlyGroup.delaySeconds')?.field
        .default
    ).toBe(60);
    expect(fresh.parseRealmPolicies({})).toEqual({
      ...TABLE_DEFAULTS,
      testOnlyGroup: { delaySeconds: 60 },
    });
    expect(
      fresh
        .diffPolicies({}, { testOnlyGroup: { delaySeconds: 120 } })
        .changes.map((change) => [change.path, change.class])
    ).toEqual([['testOnlyGroup.delaySeconds', 'security']]);
    expect(
      REALM_POLICY_REGISTRY.field('testOnlyGroup.delaySeconds')
    ).toBeUndefined();
  });
});

describe('the sign-in policy, the self-registration fields and the password minimum (#696)', () => {
  const change = (
    before: Record<string, unknown>,
    after: Record<string, unknown>
  ) =>
    diffPolicies(withPolicies(before as never), withPolicies(after as never))
      .changes;
  const signIn = (members: Record<string, unknown>) => ({
    signIn: { ...TABLE_DEFAULTS.signIn, ...members },
  });

  it('counts lowering the MFA policy as a loosening security change, and raising it as a write', () => {
    expect(
      change(signIn({ mfa: 'required' }), signIn({ mfa: 'optional' }))
    ).toEqual([
      expect.objectContaining({
        path: 'signIn.mfa',
        before: 'required',
        after: 'optional',
        direction: 'loosening',
        class: 'security',
        effects: ['credential-path'],
      }),
    ]);
    expect(
      change(
        signIn({ mfa: 'required' }),
        signIn({ mfa: 'required_for_admins' })
      )
    ).toEqual([
      expect.objectContaining({ direction: 'loosening', class: 'security' }),
    ]);
    expect(
      change(signIn({ mfa: 'off' }), signIn({ mfa: 'required_for_admins' }))
    ).toEqual([
      expect.objectContaining({
        direction: 'tightening',
        class: 'write',
        effects: [],
      }),
    ]);
  });

  it('counts allowing another method, passkey-first off and a longer step-up window as loosenings', () => {
    for (const [before, after] of [
      [
        signIn({ methods: ['passkey'] }),
        signIn({ methods: ['passkey', 'password'] }),
      ],
      [signIn({ passkeyFirst: true }), signIn({ passkeyFirst: false })],
      [
        signIn({ stepUp: { freshSignInSeconds: 60 } }),
        signIn({ stepUp: { freshSignInSeconds: 600 } }),
      ],
    ] as const) {
      expect(change(before, after), JSON.stringify(after)).toEqual([
        expect.objectContaining({ direction: 'loosening', class: 'security' }),
      ]);
    }
    expect(
      change(signIn({}), signIn({ methods: ['passkey', 'password'] }))
    ).toEqual([
      expect.objectContaining({ direction: 'tightening', class: 'write' }),
    ]);
  });

  it('refuses no method, a repeated one, an unknown one and a step-up window under a minute or past an hour', () => {
    for (const members of [
      { methods: [] },
      { methods: ['password', 'password'] },
      { methods: ['sms'] },
      { mfa: 'always' },
      { stepUp: { freshSignInSeconds: 3601 } },
      { stepUp: { freshSignInSeconds: 59 } },
      { stepUp: { freshSignInSeconds: 0 } },
    ]) {
      expect(
        () => parseRealmPolicies({ signIn: members }),
        JSON.stringify(members)
      ).toThrow(PolicyValidationError);
    }
  });

  it('counts switching dynamic registration on, and taking a host off the CIMD denylist, as loosenings', () => {
    const registration = (members: Record<string, unknown>) => ({
      registration: {
        ...TABLE_DEFAULTS.registration,
        ...members,
        cimd: {
          ...TABLE_DEFAULTS.registration.cimd,
          ...((members['cimd'] as object) ?? {}),
        },
      },
    });
    expect(
      change(
        registration({ dynamicRegistrationEnabled: false }),
        registration({ dynamicRegistrationEnabled: true })
      )
    ).toEqual([
      expect.objectContaining({
        path: 'registration.dynamicRegistrationEnabled',
        direction: 'loosening',
        class: 'security',
        effects: ['token-content'],
      }),
    ]);
    expect(
      change(
        registration({
          cimd: { deniedDomains: ['bad.example', '*.evil.example'] },
        }),
        registration({ cimd: { deniedDomains: ['bad.example'] } })
      )
    ).toEqual([
      expect.objectContaining({
        path: 'registration.cimd.deniedDomains',
        direction: 'loosening',
        class: 'security',
      }),
    ]);
    expect(
      change(
        registration({}),
        registration({ cimd: { deniedDomains: ['bad.example'] } })
      )
    ).toEqual([
      expect.objectContaining({ direction: 'tightening', class: 'write' }),
    ]);
  });

  it('stores a denied domain in lower case and refuses a bare top-level domain or an address', () => {
    expect(
      parseRealmPolicies({
        registration: { cimd: { deniedDomains: ['Bad.Example'] } },
      }).registration.cimd.deniedDomains
    ).toEqual(['bad.example']);
    for (const domain of ['com', '*.com', '10.0.0.1']) {
      expect(
        () =>
          parseRealmPolicies({
            registration: { cimd: { deniedDomains: [domain] } },
          }),
        domain
      ).toThrow(PolicyValidationError);
    }
  });

  it('refuses a password minimum below 8', () => {
    expect(() => parseRealmPolicies({ password: { minLength: 7 } })).toThrow(
      PolicyValidationError
    );
    expect(
      parseRealmPolicies({ password: { minLength: 8 } }).password.minLength
    ).toBe(8);
  });
});

describe('the user profile schema (#697)', () => {
  const department = {
    name: 'department',
    label: 'Department',
    help: null,
    type: 'choice',
    required: true,
    editor: 'admin',
    validators: [
      {
        kind: 'options',
        options: [
          { value: 'research', label: 'Research' },
          { value: 'ops', label: 'Operations' },
        ],
      },
    ],
  };
  const nickname = {
    name: 'nickname',
    label: 'Nickname',
    help: 'What we call you.',
    type: 'text',
    required: false,
    editor: 'user',
    validators: [{ kind: 'length', min: 1, max: 32 }],
  };

  it('stores its fields, and reads them back as written', () => {
    const policies = parseRealmPolicies({
      userProfile: { fields: [department, nickname] },
    });
    expect(policies.userProfile.fields).toEqual([department, nickname]);
  });

  it('counts every change, an added field, a removed one or a new editor, as an opaque write', () => {
    const before = withPolicies({ userProfile: { fields: [department] } });
    for (const fields of [
      [department, nickname],
      [],
      [{ ...department, editor: 'user' }],
    ]) {
      expect(
        diffPolicies(before, withPolicies({ userProfile: { fields } })).changes
      ).toEqual([
        expect.objectContaining({
          path: 'userProfile.fields',
          direction: 'neutral',
          class: 'write',
          effects: [],
        }),
      ]);
    }
  });

  it('refuses a field named after a claim the server sets, in any spelling', () => {
    for (const name of ['email', 'sub', 'emailVerified', 'authTime']) {
      expect(
        () =>
          parseRealmPolicies({
            userProfile: { fields: [{ ...nickname, name }] },
          }),
        name
      ).toThrow(PolicyValidationError);
    }
  });

  it('refuses a repeated name, a validator the type does not take and a pattern validator', () => {
    for (const fields of [
      [nickname, { ...nickname, label: 'Again' }],
      [
        {
          ...nickname,
          validators: [{ kind: 'dateRange', min: null, max: null }],
        },
      ],
      [{ ...nickname, validators: [{ kind: 'pattern', pattern: '(a+)+$' }] }],
      [{ ...department, validators: [] }],
      [{ ...nickname, editor: 'anyone' }],
    ]) {
      expect(
        () => parseRealmPolicies({ userProfile: { fields } }),
        JSON.stringify(fields)
      ).toThrow(PolicyValidationError);
    }
  });
});
