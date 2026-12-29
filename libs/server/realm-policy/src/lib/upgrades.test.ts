import { describe, expect, it } from 'vitest';

import { PolicyDefinitionError } from './field';
import { PROTECTED_OVERRIDE_MESSAGES } from './groups/localization';
import { createPolicyStore, type RealmPolicyStorage } from './policy-store';
import { defaultsFromEnv } from './realm-policies';
import {
  BRUTE_FORCE_FLOOR_UPGRADE,
  CEREMONY_APP_ERROR_PAGE_FILL_UPGRADE,
  DISPLAY_NAME_FIELD_UPGRADE,
  PASSWORD_LADDER_UPGRADE,
  type PolicySchemaUpgrade,
  PROTECTED_MESSAGES_UPGRADE,
  REALM_POLICY_UPGRADES,
  STEP_UP_WINDOW_FLOOR_UPGRADE,
  upgradePathsTo,
  WORKLOAD_ISSUER_ENTRIES_UPGRADE,
} from './upgrades';
import {
  compareSchemaVersions,
  FIRST_REALM_POLICY_SCHEMA_VERSION,
  REALM_POLICY_SCHEMA_VERSION,
} from './version';

/**
 * The upgrades of stored realm policies (#908): the order of schema versions,
 * the rules an upgrade list is held to, and the contract that QAuth's own
 * list reads every version a release stored.
 */

const identity = (document: Record<string, unknown>) => document;
const step = (from: string, to: string): PolicySchemaUpgrade => ({
  from,
  to,
  upgrade: identity,
});

describe('compareSchemaVersions', () => {
  it('puts a release candidate before its release, and a release before the next candidates', () => {
    const ordered = [
      '1-rc.0',
      '1-rc.1',
      '1-rc.2',
      '1-rc.10',
      '1',
      '2-rc.0',
      '2',
      '10-rc.3',
      '10',
    ];
    for (const [index, version] of ordered.entries()) {
      for (const [other, otherVersion] of ordered.entries()) {
        expect(Math.sign(compareSchemaVersions(version, otherVersion))).toBe(
          Math.sign(index - other)
        );
      }
    }
  });

  it('refuses what is not a policy schema version', () => {
    for (const value of ['v1', '1-rc', '1-rc.01', '01', '1.0', '']) {
      expect(() => compareSchemaVersions(value, '1')).toThrow(TypeError);
      expect(() => compareSchemaVersions('1', value)).toThrow(TypeError);
    }
  });
});

describe('upgradePathsTo', () => {
  it('gives each older version the upgrades that lead from it to the target, in order', () => {
    const first = step('1-rc.0', '1-rc.1');
    const second = step('1-rc.1', '1-rc.3');
    const third = step('1-rc.3', '1');

    const paths = upgradePathsTo([third, first, second], '1');

    expect([...paths.keys()].sort()).toEqual(['1-rc.0', '1-rc.1', '1-rc.3']);
    expect(paths.get('1-rc.0')?.map((entry) => entry.to)).toEqual([
      '1-rc.1',
      '1-rc.3',
      '1',
    ]);
    expect(paths.get('1-rc.3')?.map((entry) => entry.to)).toEqual(['1']);
    // A version no release stored, between two that were, has no path.
    expect(paths.get('1-rc.2')).toBeUndefined();
  });

  it('has nothing to do with no upgrades', () => {
    expect(upgradePathsTo([], '1-rc.0').size).toBe(0);
  });

  it('refuses an upgrade list a store could not read every version with', () => {
    const refused: [string, PolicySchemaUpgrade[], string][] = [
      ['a version that is not one', [step('v1', '1-rc.1')], '1-rc.1'],
      [
        'an upgrade to what is not a version',
        [step('1-rc.0', 'next')],
        '1-rc.1',
      ],
      ['an upgrade that stays', [step('1-rc.1', '1-rc.1')], '1-rc.1'],
      ['an upgrade that goes back', [step('1-rc.1', '1-rc.0')], '1-rc.1'],
      ['an upgrade past the target', [step('1-rc.0', '1-rc.2')], '1-rc.1'],
      [
        'two upgrades from one version',
        [step('1-rc.0', '1-rc.1'), step('1-rc.0', '1')],
        '1',
      ],
      ['a path that stops short', [step('1-rc.0', '1-rc.1')], '1-rc.2'],
      [
        'an upgrade with no function',
        [{ from: '1-rc.0', to: '1-rc.1' } as unknown as PolicySchemaUpgrade],
        '1-rc.1',
      ],
    ];
    for (const [, upgrades, target] of refused) {
      expect(() => upgradePathsTo(upgrades, target)).toThrow(
        PolicyDefinitionError
      );
    }
  });

  it('keeps a copy, so changing an upgrade later changes no path', () => {
    const upgrade = step('1-rc.0', '1-rc.1');
    const paths = upgradePathsTo([upgrade], '1-rc.1');

    (upgrade as { to: string }).to = '1-rc.0';

    expect(paths.get('1-rc.0')?.[0]?.to).toBe('1-rc.1');
    expect(Object.isFrozen(paths.get('1-rc.0'))).toBe(true);
  });
});

describe('REALM_POLICY_UPGRADES (contract, #908)', () => {
  it('leads from the first stored schema version to this release’s, one version at a time', () => {
    // A release that changes REALM_POLICY_SCHEMA_VERSION appends the upgrade
    // from the version before it (version.ts says what else it ships).
    // Without it, every realm a release stored is refused from then on.
    // The list is the history of the versions: each upgrade goes from the
    // one the upgrade before it gave, so no version a release stored is
    // left without a path.
    expect(FIRST_REALM_POLICY_SCHEMA_VERSION).toBe('1-rc.0');
    let version = FIRST_REALM_POLICY_SCHEMA_VERSION;
    for (const upgrade of REALM_POLICY_UPGRADES) {
      expect(upgrade.from).toBe(version);
      version = upgrade.to;
    }
    expect(version).toBe(REALM_POLICY_SCHEMA_VERSION);
    expect(
      upgradePathsTo(REALM_POLICY_UPGRADES, REALM_POLICY_SCHEMA_VERSION).size
    ).toBe(REALM_POLICY_UPGRADES.length);
  });

  it('is what a store over the default registry reads with', () => {
    const storage = {} as RealmPolicyStorage<never, never>;

    expect(() =>
      createPolicyStore({ storage, seeds: defaultsFromEnv({}) })
    ).not.toThrow();
    expect(Object.isFrozen(REALM_POLICY_UPGRADES)).toBe(true);
  });
});

/**
 * 1-rc.1 to 1-rc.2 (#1118): a stored `null` error page is dropped, so the
 * boot fills it once from `CEREMONY_APP_ERROR_PAGE`; anything else stays.
 */
describe('the one-time error page fill (1-rc.1 to 1-rc.2, #1118)', () => {
  const { upgrade } = CEREMONY_APP_ERROR_PAGE_FILL_UPGRADE;
  /** A 1-rc.1 document with `ceremonyApp`, and a group the step does not touch. */
  const documentWith = (ceremonyApp?: unknown): Record<string, unknown> => ({
    tokens: { accessTokenLifespanSeconds: 900 },
    ...(ceremonyApp === undefined ? {} : { ceremonyApp }),
  });

  it('goes from 1-rc.1 to 1-rc.2, the step of the list from 1-rc.1', () => {
    expect(CEREMONY_APP_ERROR_PAGE_FILL_UPGRADE).toMatchObject({
      from: '1-rc.1',
      to: '1-rc.2',
    });
    expect(REALM_POLICY_UPGRADES.find((entry) => entry.from === '1-rc.1')).toBe(
      CEREMONY_APP_ERROR_PAGE_FILL_UPGRADE
    );
  });

  it('drops a stored null, leaving the rest of the document', () => {
    expect(upgrade(documentWith({ errorPage: null }))).toEqual(
      documentWith({})
    );
  });

  it('keeps a stored path', () => {
    expect(upgrade(documentWith({ errorPage: '/ui/kept' }))).toEqual(
      documentWith({ errorPage: '/ui/kept' })
    );
  });

  it('leaves a document without the field, or without the group, unchanged', () => {
    expect(upgrade(documentWith({}))).toEqual(documentWith({}));
    expect(upgrade(documentWith())).toEqual(documentWith());
  });

  it('leaves a value the schema refuses as it is, so it is still refused', () => {
    for (const ceremonyApp of [
      { errorPage: 'https://example.com/x' },
      { errorPage: 0 },
      'x',
    ]) {
      expect(upgrade(documentWith(ceremonyApp))).toEqual(
        documentWith(ceremonyApp)
      );
    }
  });
});

/**
 * 1-rc.2 to 1-rc.3 (#526): a trusted workload issuer is an entry naming the
 * issuer, audience, subject and service account; a stored issuer URL names
 * none of them and is removed, never read as a looser entry.
 */
describe('the workload issuer entries (1-rc.2 to 1-rc.3, #526)', () => {
  const { upgrade } = WORKLOAD_ISSUER_ENTRIES_UPGRADE;
  const ENTRY = {
    issuer: 'https://ci.example.com',
    audience: 'https://auth.example.com',
    subject: 'repo:acme/infra:ref:refs/heads/main',
    serviceAccount: 'ci-realm-import',
  };
  /** A 1-rc.2 document with `admin`, and a group the step does not touch. */
  const documentWith = (admin?: unknown): Record<string, unknown> => ({
    tokens: { accessTokenLifespanSeconds: 900 },
    ...(admin === undefined ? {} : { admin }),
  });

  it('goes from 1-rc.2 to 1-rc.3, the step of the list from 1-rc.2', () => {
    expect(WORKLOAD_ISSUER_ENTRIES_UPGRADE).toMatchObject({
      from: '1-rc.2',
      to: '1-rc.3',
    });
    expect(REALM_POLICY_UPGRADES.find((entry) => entry.from === '1-rc.2')).toBe(
      WORKLOAD_ISSUER_ENTRIES_UPGRADE
    );
  });

  it('removes a stored issuer URL, leaving the rest of the group and the document', () => {
    const twoAdmin = { twoAdminMandatoryOperations: ['users.delete'] };
    expect(
      upgrade(
        documentWith({
          ...twoAdmin,
          workloadIssuers: [
            'https://ci.example.com',
            'https://ci.example.com/oidc',
          ],
        })
      )
    ).toEqual(documentWith({ ...twoAdmin, workloadIssuers: [] }));
  });

  it('keeps an entry that is not a URL, so an entry is read and one the schema refuses is still refused', () => {
    expect(
      upgrade(
        documentWith({ workloadIssuers: ['https://ci.example.com', ENTRY, 7] })
      )
    ).toEqual(documentWith({ workloadIssuers: [ENTRY, 7] }));
  });

  it('leaves a document without the field, or without the group, and a value that is no list, unchanged', () => {
    expect(upgrade(documentWith({}))).toEqual(documentWith({}));
    expect(upgrade(documentWith())).toEqual(documentWith());
    expect(
      upgrade(documentWith({ workloadIssuers: 'https://ci.example.com' }))
    ).toEqual(documentWith({ workloadIssuers: 'https://ci.example.com' }));
    expect(upgrade(documentWith('x'))).toEqual(documentWith('x'));
  });
});

describe('the brute-force floor (1-rc.3 to 1-rc.4, #696)', () => {
  const { upgrade } = BRUTE_FORCE_FLOOR_UPGRADE;
  /** A 1-rc.3 document with `bruteForce`, and a group the step does not touch. */
  const documentWith = (bruteForce?: unknown): Record<string, unknown> => ({
    tokens: { accessTokenLifespanSeconds: 900 },
    ...(bruteForce === undefined ? {} : { bruteForce }),
  });

  it('goes from 1-rc.3 to 1-rc.4', () => {
    expect(BRUTE_FORCE_FLOOR_UPGRADE).toMatchObject({
      from: '1-rc.3',
      to: '1-rc.4',
    });
  });

  it('reads a value past the floor as the floor, which is stricter', () => {
    expect(
      upgrade(
        documentWith({
          enabled: false,
          maxAttempts: 500,
          windowSeconds: 1,
          lockoutSeconds: 30,
        })
      )
    ).toEqual(
      documentWith({
        enabled: false,
        maxAttempts: 100,
        windowSeconds: 60,
        lockoutSeconds: 60,
      })
    );
  });

  it('keeps a value within the floor, the floor itself included', () => {
    const within = {
      enabled: true,
      maxAttempts: 100,
      windowSeconds: 60,
      lockoutSeconds: 86_400,
    };
    expect(upgrade(documentWith({ ...within }))).toEqual(documentWith(within));
    const defaults = {
      enabled: true,
      maxAttempts: 5,
      windowSeconds: 900,
      lockoutSeconds: 900,
    };
    expect(upgrade(documentWith({ ...defaults }))).toEqual(
      documentWith(defaults)
    );
  });

  it('leaves a document without the group, and a value that is no number, unchanged', () => {
    expect(upgrade(documentWith())).toEqual(documentWith());
    expect(upgrade(documentWith('x'))).toEqual(documentWith('x'));
    expect(
      upgrade(documentWith({ maxAttempts: '500', lockoutSeconds: null }))
    ).toEqual(documentWith({ maxAttempts: '500', lockoutSeconds: null }));
  });
});

describe('the least step-up window (1-rc.4 to 1-rc.5, #1504)', () => {
  const { upgrade } = STEP_UP_WINDOW_FLOOR_UPGRADE;
  /** A 1-rc.4 document whose `signIn` holds `stepUp`, and members the step does not touch. */
  const documentWith = (stepUp: unknown): Record<string, unknown> => ({
    tokens: { accessTokenLifespanSeconds: 900 },
    signIn: { methods: ['password'], stepUp },
  });

  it('goes from 1-rc.4 to 1-rc.5, the step of the list from 1-rc.4', () => {
    expect(STEP_UP_WINDOW_FLOOR_UPGRADE).toMatchObject({
      from: '1-rc.4',
      to: '1-rc.5',
    });
    expect(REALM_POLICY_UPGRADES.find(({ from }) => from === '1-rc.4')).toBe(
      STEP_UP_WINDOW_FLOOR_UPGRADE
    );
  });

  it.each([0, 30, 59])('reads a stored %i as 60', (freshSignInSeconds) => {
    expect(upgrade(documentWith({ freshSignInSeconds }))).toEqual(
      documentWith({ freshSignInSeconds: 60 })
    );
  });

  it.each([60, 120, 3600])('keeps a stored %i', (freshSignInSeconds) => {
    expect(upgrade(documentWith({ freshSignInSeconds }))).toEqual(
      documentWith({ freshSignInSeconds })
    );
  });

  it('leaves a document without the field, and a value that is no number, unchanged', () => {
    const without = { tokens: { accessTokenLifespanSeconds: 900 } };
    expect(upgrade({ ...without })).toEqual(without);
    for (const stepUp of [undefined, 'x', {}, { freshSignInSeconds: '30' }]) {
      expect(upgrade(documentWith(stepUp))).toEqual(documentWith(stepUp));
    }
  });
});

describe('the password failure ladder (1-rc.6 to 1-rc.7, #1603)', () => {
  const { upgrade } = PASSWORD_LADDER_UPGRADE;
  /** A 1-rc.6 document with `bruteForce`, and a group the step does not touch. */
  const documentWith = (bruteForce?: unknown): Record<string, unknown> => ({
    tokens: { accessTokenLifespanSeconds: 900 },
    ...(bruteForce === undefined ? {} : { bruteForce }),
  });

  it('goes from 1-rc.6 to 1-rc.7', () => {
    expect(PASSWORD_LADDER_UPGRADE).toMatchObject({
      from: '1-rc.6',
      to: '1-rc.7',
    });
  });

  it('removes the two fields that mean nothing on the ladder, whatever they hold', () => {
    for (const enabled of [true, false]) {
      expect(
        upgrade(
          documentWith({
            enabled,
            maxAttempts: 5,
            windowSeconds: 900,
            lockoutSeconds: 900,
          })
        )
      ).toEqual(documentWith({ maxAttempts: 5, lockoutSeconds: 900 }));
    }
  });

  it('reads a value past the floor as the floor, which is stricter', () => {
    expect(
      upgrade(documentWith({ maxAttempts: 100, lockoutSeconds: 60 }))
    ).toEqual(documentWith({ maxAttempts: 5, lockoutSeconds: 900 }));
  });

  it('keeps a value within the floor, which starts to work', () => {
    const strict = { maxAttempts: 3, lockoutSeconds: 86_400 };
    expect(upgrade(documentWith({ ...strict }))).toEqual(documentWith(strict));
  });

  it('leaves a document without the group, and a value that is no number, unchanged', () => {
    expect(upgrade(documentWith())).toEqual(documentWith());
    expect(upgrade(documentWith('x'))).toEqual(documentWith('x'));
    expect(
      upgrade(documentWith({ maxAttempts: '500', lockoutSeconds: null }))
    ).toEqual(documentWith({ maxAttempts: '500', lockoutSeconds: null }));
  });
});

describe('the display name of a new realm (1-rc.5 to 1-rc.6, #1094)', () => {
  const { upgrade } = DISPLAY_NAME_FIELD_UPGRADE;
  const tokens = { accessTokenLifespanSeconds: 900 };

  it('goes from 1-rc.5 to 1-rc.6, the step of the list from 1-rc.5', () => {
    expect(DISPLAY_NAME_FIELD_UPGRADE).toMatchObject({
      from: '1-rc.5',
      to: '1-rc.6',
    });
    expect(REALM_POLICY_UPGRADES.find(({ from }) => from === '1-rc.5')).toBe(
      DISPLAY_NAME_FIELD_UPGRADE
    );
  });

  it('writes down that a realm which stored no profile schema has none', () => {
    expect(upgrade({ tokens })).toEqual({
      tokens,
      userProfile: { fields: [] },
    });
    expect(upgrade({ tokens, userProfile: {} })).toEqual({
      tokens,
      userProfile: { fields: [] },
    });
  });

  it('keeps a stored schema, empty or not, and a value the schema refuses', () => {
    const nickname = { name: 'nickname', type: 'text' };
    for (const userProfile of [
      { fields: [] },
      { fields: [nickname] },
      { fields: null },
      'x',
    ]) {
      expect(upgrade({ tokens, userProfile })).toEqual({ tokens, userProfile });
    }
  });

  it('gives the field to a new realm alone, never to one from before it', async () => {
    const seeds = defaultsFromEnv({});
    expect(
      seeds.userProfile.fields.map(({ name, required, editor }) => [
        name,
        required,
        editor,
      ])
    )
      // Optional, and the person's own.
      .toEqual([['name', false, 'user']]);
    const record = {
      realmId: 'realm-a',
      realmName: 'master',
      version: 3,
      // What 0.3.1 stored: no `userProfile` group.
      schemaVersion: '1-rc.4',
      document: { tokens },
    };
    const store = createPolicyStore({
      storage: { read: async () => record } as unknown as RealmPolicyStorage<
        never,
        never
      >,
      seeds,
    });
    expect((await store.get('realm-a'))?.policies.userProfile.fields).toEqual(
      []
    );
  });
});

describe('the messages no override reaches (1-rc.7 to 1-rc.8, #1508)', () => {
  const { upgrade } = PROTECTED_MESSAGES_UPGRADE;
  const documentWith = (overrides: unknown): Record<string, unknown> => ({
    localization: { overrides },
  });

  it('goes from 1-rc.7 to 1-rc.8, the last step of the list', () => {
    expect(PROTECTED_MESSAGES_UPGRADE).toMatchObject({
      from: '1-rc.7',
      to: '1-rc.8',
    });
    expect(REALM_POLICY_UPGRADES.at(-1)).toBe(PROTECTED_MESSAGES_UPGRADE);
  });

  it('removes a stored text of one, and keeps every other', () => {
    expect(
      upgrade(
        documentWith({
          en: {
            'account.connected-apps.scope.agent-admin': 'Read your name',
            'account.connected-apps.removed': 'The app is gone.',
            'account.totp.remove.title': 'Continue?',
          },
          tr: { 'account.passkeys.remove.confirm': 'Tamam' },
          de: {},
        })
      )
    ).toEqual(
      documentWith({
        en: { 'account.connected-apps.removed': 'The app is gone.' },
        de: {},
      })
    );
  });

  it('leaves a document without overrides, and what is no map of texts, unchanged', () => {
    for (const document of [
      {},
      { localization: {} },
      documentWith('x'),
      documentWith({ en: 1 }),
    ]) {
      expect(upgrade(structuredClone(document))).toEqual(document);
    }
  });

  it('gives overrides the schema takes, for every message it newly refuses', () => {
    const stored = Object.fromEntries(
      PROTECTED_OVERRIDE_MESSAGES.filter(
        (name) => name.startsWith('account.') || name.startsWith('ui.')
      ).map((name) => [name, 'Text'])
    );
    const upgraded = upgrade(documentWith({ en: stored })) as {
      localization: { overrides: { en?: Record<string, string> } };
    };
    // What is left was refused under 1-rc.7 already, so no stored document holds it.
    expect(Object.keys(upgraded.localization.overrides.en ?? {})).toEqual([
      'account.connected-apps.unverified',
      'account.connected-apps.unverified-named',
      'account.connected-apps.unverified-nameless',
      'account.connected-apps.how',
      'account.connected-apps.shared-hosting',
      'account.connected-apps.declared-name',
      'account.connected-apps.client-id',
      'account.connected-apps.new-client',
    ]);
  });
});
