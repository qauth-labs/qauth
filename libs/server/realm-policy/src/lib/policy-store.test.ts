import { assert, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { compareDirection } from './direction';
import { PolicyDefinitionError, policyField } from './field';
import {
  createPolicyStore,
  PolicySchemaVersionError,
  PolicySecretStoreUnavailableError,
  PolicyVersionConflictError,
  type RealmPolicyChange,
  RealmPolicyNotFoundError,
  type RealmPolicyRecord,
  RealmPolicySeedRefusedError,
  type RealmPolicyStorage,
  type RealmPolicyWrite,
} from './policy-store';
import {
  defaultsFromEnv,
  REALM_POLICY_ENV,
  REALM_POLICY_REGISTRY,
  realmPolicyRules,
} from './realm-policies';
import { createPolicyRegistry, PolicyValidationError } from './registry';
import { createRealmSecretStore, type RealmSecretStore } from './secret-store';
import type { PolicySchemaUpgrade } from './upgrades';
import { REALM_POLICY_SCHEMA_VERSION } from './version';

/**
 * The policy store (#516) over an in-memory storage: reads join the stored
 * fields and the seeds, every write compares the counter and raises it, a
 * secret goes to the secret store and never into a stored document, and the
 * boot fills a realm with no policies and completes one that lacks fields,
 * once.
 */

/** A realm as the in-memory storage keeps it. */
interface MemoryRealm {
  id: string;
  name: string;
  isOperator?: boolean;
  version: number;
  schemaVersion: string | null;
  document: Record<string, unknown>;
  keptOnFill: Record<string, unknown>;
}

interface Tx {
  readonly id: number;
  readonly outer?: Tx;
}

/** An in-memory storage that records every write, with a hook to move a counter mid-update. */
function memoryStorage(realms: MemoryRealm[]) {
  const rows = new Map(realms.map((realm) => [realm.id, realm]));
  const writes: {
    realmId: string;
    write: RealmPolicyWrite;
    tx: Tx | undefined;
  }[] = [];
  const locks: { realmId: string; tx: Tx }[] = [];
  const transactions: (Tx | undefined)[] = [];
  let nextTx = 1;
  let beforeWrite: ((realmId: string) => void) | undefined;
  let afterList: (() => void) | undefined;

  const recordOf = (realm: MemoryRealm): RealmPolicyRecord =>
    structuredClone({
      realmId: realm.id,
      realmName: realm.name,
      isOperator: realm.isOperator === true,
      version: realm.version,
      schemaVersion: realm.schemaVersion,
      document: realm.document,
      keptOnFill: realm.version === 0 ? realm.keptOnFill : {},
    });

  const storage: RealmPolicyStorage<MemoryRealm, Tx> = {
    recordOf,
    async read(realmId) {
      const realm = rows.get(realmId);
      return realm === undefined ? undefined : recordOf(realm);
    },
    async list() {
      const listed = [...rows.values()].map(recordOf);
      afterList?.();
      return listed;
    },
    async readLocked(realmId, tx) {
      locks.push({ realmId, tx });
      const realm = rows.get(realmId);
      return realm === undefined ? undefined : recordOf(realm);
    },
    async write(realmId, write, tx) {
      writes.push({ realmId, write: structuredClone(write), tx });
      beforeWrite?.(realmId);
      const realm = rows.get(realmId);
      if (realm === undefined || realm.version !== write.expectedVersion)
        return undefined;
      realm.document = structuredClone(write.document);
      realm.schemaVersion = write.schemaVersion;
      realm.version = write.expectedVersion + 1;
      return recordOf(realm);
    },
    async transaction(work, outer) {
      transactions.push(outer);
      return work({ id: nextTx++, outer });
    },
  };
  return {
    storage,
    rows,
    writes,
    locks,
    transactions,
    onBeforeWrite(hook: (realmId: string) => void) {
      beforeWrite = hook;
    },
    /** Run `hook` once `list` has read the rows: a write another transaction commits after it. */
    onAfterList(hook: () => void) {
      afterList = hook;
    },
  };
}

/** A secret store that records what it is handed. */
function memorySecrets() {
  const puts: {
    realmId: string;
    path: string;
    value: string | null;
    tx: Tx | undefined;
  }[] = [];
  const secrets: RealmSecretStore<Tx> = {
    async put(realmId, path, value, tx) {
      puts.push({ realmId, path, value, tx });
    },
    async isSet() {
      return false;
    },
    async getForUse() {
      return undefined;
    },
  };
  return { secrets, puts };
}

const SEEDS = defaultsFromEnv({
  ACCESS_TOKEN_LIFESPAN: '600',
  PASSWORD_MIN_SCORE: '3',
});
const SECRET = 'smtp-password-that-must-never-be-stored';

/** The issues a refused update or check gives. */
async function refusedIssues(update: Promise<unknown>) {
  const refused = await update.then(
    () => undefined,
    (error: unknown) => error
  );
  expect(refused).toBeInstanceOf(PolicyValidationError);
  return (refused as PolicyValidationError).issues;
}

/** A realm that has its policies: the seeds, as a fill or a creation stores them. */
function realmWithPolicies(overrides: Partial<MemoryRealm> = {}): MemoryRealm {
  return {
    id: 'realm-a',
    name: 'master',
    version: 3,
    schemaVersion: REALM_POLICY_SCHEMA_VERSION,
    document: structuredClone(SEEDS) as unknown as Record<string, unknown>,
    keptOnFill: {},
    ...overrides,
  };
}

/** A realm created before migration 0046: no policies, and a ceiling an operator set. */
function realmWithoutPolicies(
  overrides: Partial<MemoryRealm> = {}
): MemoryRealm {
  return {
    id: 'realm-old',
    name: 'master',
    version: 0,
    schemaVersion: null,
    document: {},
    keptOnFill: { posture: { maxEnvironmentLaxity: 'development' } },
    ...overrides,
  };
}

function storeOver(realms: MemoryRealm[], secrets?: RealmSecretStore<Tx>) {
  const memory = memoryStorage(realms);
  const store = createPolicyStore({
    storage: memory.storage,
    seeds: SEEDS,
    secrets,
  });
  return { ...memory, store };
}

/** Every string anywhere in a value. */
function stringsIn(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.flatMap(stringsIn);
  if (typeof value === 'object' && value !== null) {
    return Object.entries(value).flatMap(([key, member]) => [
      key,
      ...stringsIn(member),
    ]);
  }
  return [];
}

describe('createPolicyStore — reading', () => {
  it('reads a realm with policies as its stored document, at its counter', async () => {
    const { store } = storeOver([realmWithPolicies()]);

    const snapshot = await store.get('realm-a');

    expect(snapshot).toEqual({
      realmId: 'realm-a',
      version: 3,
      hasPolicies: true,
      schemaVersion: REALM_POLICY_SCHEMA_VERSION,
      policies: SEEDS,
    });
    expect(snapshot?.policies.tokens.accessTokenLifespanSeconds).toBe(600);
  });

  it('answers undefined for a realm that does not exist', async () => {
    const { store } = storeOver([]);

    expect(await store.get('nowhere')).toBeUndefined();
  });

  it('reads a realm with no policies as its fill: the seeds and the row values the server read', async () => {
    const { store } = storeOver([realmWithoutPolicies()]);

    const snapshot = await store.get('realm-old');

    expect(snapshot?.version).toBe(0);
    expect(snapshot?.hasPolicies).toBe(false);
    expect(snapshot?.schemaVersion).toBe(REALM_POLICY_REGISTRY.version);
    expect(snapshot?.policies).toEqual({
      ...SEEDS,
      posture: { maxEnvironmentLaxity: 'development' },
    });
  });

  it('reads a field the stored document lacks, added by a later release, as its seed', async () => {
    const document = structuredClone(SEEDS) as unknown as Record<
      string,
      Record<string, unknown>
    >;
    delete document['password']?.['minScore'];
    const { store } = storeOver([realmWithPolicies({ document })]);

    expect((await store.get('realm-a'))?.policies.password.minScore).toBe(3);
  });

  it('reads a row the caller already loaded with no storage call', () => {
    const memory = memoryStorage([]);
    const read = vi.spyOn(memory.storage, 'read');
    const list = vi.spyOn(memory.storage, 'list');
    const store = createPolicyStore({ storage: memory.storage, seeds: SEEDS });

    const snapshot = store.ofRealm(realmWithPolicies({ version: 9 }));

    expect(snapshot.version).toBe(9);
    expect(snapshot.policies).toEqual(SEEDS);
    expect(read).not.toHaveBeenCalled();
    expect(list).not.toHaveBeenCalled();
  });

  it('checks a realm’s stored policies once, until what is stored changes', () => {
    const { store } = storeOver([]);
    const row = realmWithPolicies();
    const first = store.ofRealm(row);

    expect(store.ofRealm(structuredClone(row))).toBe(first);

    // The same counter over other policies, as after an update that rolled
    // back: never the snapshot of the first.
    const document = structuredClone(SEEDS) as unknown as Record<
      string,
      Record<string, unknown>
    >;
    document['tokens'] = {
      ...document['tokens'],
      accessTokenLifespanSeconds: 300,
    };
    const other = store.ofRealm({ ...row, document });
    expect(other.version).toBe(first.version);
    expect(other.policies.tokens.accessTokenLifespanSeconds).toBe(300);
    expect(store.ofRealm(row).policies.tokens.accessTokenLifespanSeconds).toBe(
      600
    );
  });

  it('refuses an update that makes the policies longer than their bound, and takes a shorter one', async () => {
    const options = Array.from({ length: 64 }, (_, at) => ({
      value: `o${at}`.padEnd(64, 'x'),
      label: 'x'.repeat(64),
    }));
    const patch = (count: number) => ({
      userProfile: { fields: fields(count) },
    });
    const fields = (count: number) =>
      Array.from({ length: count }, (_, at) => ({
        name: `field${at}`,
        label: 'A field',
        help: null,
        type: 'choice',
        required: false,
        editor: 'admin',
        validators: [{ kind: 'options', options }],
      }));
    const { store } = storeOver([realmWithPolicies()]);

    expect(
      await refusedIssues(
        store.update('realm-a', patch(64), { expectedVersion: 3 })
      )
    ).toEqual([expect.objectContaining({ path: '' })]);
    await expect(
      store.update('realm-a', patch(8), { expectedVersion: 3 })
    ).resolves.toMatchObject({
      version: 4,
    });
  });

  it('hands out frozen copies, so changing one changes neither the store nor the next read', async () => {
    const { store } = storeOver([realmWithPolicies()]);
    const first = await store.get('realm-a');
    const tokens = first?.policies.tokens as {
      accessTokenLifespanSeconds: number;
    };

    expect(Object.isFrozen(tokens)).toBe(true);
    expect(() => {
      tokens.accessTokenLifespanSeconds = 1;
    }).toThrow(TypeError);
    expect(
      (await store.get('realm-a'))?.policies.tokens.accessTokenLifespanSeconds
    ).toBe(600);
  });

  it('refuses a stored document that holds a secret value, naming the path and never the value', async () => {
    const document = structuredClone(SEEDS) as unknown as Record<
      string,
      Record<string, Record<string, unknown>>
    >;
    document['mail'] = {
      ...document['mail'],
      smtp: { ...document['mail']?.['smtp'], password: SECRET },
    };
    const { store } = storeOver([realmWithPolicies({ document })]);

    const refused = await store.get('realm-a').catch((error: unknown) => error);

    expect(refused).toBeInstanceOf(PolicyValidationError);
    expect((refused as PolicyValidationError).issues).toEqual([
      expect.objectContaining({ path: 'mail.smtp.password' }),
    ]);
    expect(JSON.stringify(refused)).not.toContain(SECRET);
    expect((refused as Error).message).not.toContain(SECRET);
  });

  it('refuses a stored value its field refuses', async () => {
    const document = structuredClone(SEEDS) as unknown as Record<
      string,
      Record<string, unknown>
    >;
    document['password'] = { ...document['password'], minScore: 9 };
    const { store } = storeOver([realmWithPolicies({ document })]);

    await expect(store.get('realm-a')).rejects.toBeInstanceOf(
      PolicyValidationError
    );
  });

  it('reads a document of a later schema version with this release’s schema, as a rolling upgrade has it', async () => {
    const { store } = storeOver([
      realmWithPolicies({ schemaVersion: '1-rc.99' }),
    ]);

    expect(await store.get('realm-a')).toMatchObject({
      version: 3,
      schemaVersion: '1-rc.99',
      policies: SEEDS,
    });
  });

  it('reads past members a later release stored, which this release does not know', async () => {
    const document = {
      ...structuredClone(SEEDS),
      sessions: { idleSeconds: 1800 },
      tokens: { ...structuredClone(SEEDS.tokens), idTokenLifespanSeconds: 300 },
    };
    const { store } = storeOver([realmWithPolicies({ document })]);

    expect((await store.get('realm-a'))?.policies).toEqual(SEEDS);
  });

  it('refuses seeds the schema refuses, when the store is created', () => {
    expect(() =>
      createPolicyStore({
        storage: memoryStorage([]).storage,
        seeds: { password: { minScore: 9 } },
      })
    ).toThrow(PolicyValidationError);
  });
});

describe('createPolicyStore — update', () => {
  it('applies a merge patch, stores the whole document and raises the counter', async () => {
    const { store, writes, rows } = storeOver([realmWithPolicies()]);

    const snapshot = await store.update(
      'realm-a',
      {
        tokens: { accessTokenLifespanSeconds: 300 },
        password: { minScore: 4 },
      },
      { expectedVersion: 3 }
    );

    expect(snapshot.version).toBe(4);
    expect(snapshot.policies.tokens.accessTokenLifespanSeconds).toBe(300);
    expect(snapshot.policies.password.minScore).toBe(4);
    expect(snapshot.policies.tokens.refreshTokenLifespanSeconds).toBe(
      SEEDS.tokens.refreshTokenLifespanSeconds
    );
    expect(writes).toHaveLength(1);
    expect(writes[0]?.write.expectedVersion).toBe(3);
    expect(writes[0]?.write.schemaVersion).toBe(REALM_POLICY_REGISTRY.version);
    expect(REALM_POLICY_REGISTRY.parse(writes[0]?.write.document)).toEqual(
      snapshot.policies
    );
    expect(rows.get('realm-a')?.version).toBe(4);
  });

  it('refuses a stale expected counter and changes nothing', async () => {
    const { store, writes, rows } = storeOver([realmWithPolicies()]);

    const refused = await store
      .update('realm-a', { password: { minScore: 4 } }, { expectedVersion: 2 })
      .catch((error: unknown) => error);

    expect(refused).toBeInstanceOf(PolicyVersionConflictError);
    expect(refused).toMatchObject({
      realmId: 'realm-a',
      expectedVersion: 2,
      currentVersion: 3,
    });
    expect(writes).toEqual([]);
    expect(rows.get('realm-a')?.version).toBe(3);
    expect(rows.get('realm-a')?.document).toEqual(SEEDS);
  });

  it('refuses when the counter moves between the read and the write, and sets no secret', async () => {
    const { secrets, puts } = memorySecrets();
    const memory = storeOver([realmWithPolicies()], secrets);
    memory.onBeforeWrite((realmId) => {
      const realm = memory.rows.get(realmId);
      if (realm) realm.version += 1;
    });

    await expect(
      memory.store.update(
        'realm-a',
        { mail: { smtp: { password: SECRET } } },
        { expectedVersion: 3 }
      )
    ).rejects.toMatchObject({
      name: 'PolicyVersionConflictError',
      currentVersion: undefined,
    });
    expect(puts).toEqual([]);
    expect(memory.rows.get('realm-a')?.document).toEqual(SEEDS);
  });

  it('refuses a realm that does not exist', async () => {
    const { store } = storeOver([]);

    await expect(
      store.update('nowhere', {}, { expectedVersion: 0 })
    ).rejects.toBeInstanceOf(RealmPolicyNotFoundError);
  });

  it('refuses a merged document the schema refuses, with its path, and changes nothing', async () => {
    const { store, writes } = storeOver([realmWithPolicies()]);

    const refused = await store
      .update('realm-a', { password: { minScore: 9 } }, { expectedVersion: 3 })
      .catch((error: unknown) => error);

    expect(refused).toBeInstanceOf(PolicyValidationError);
    expect((refused as PolicyValidationError).issues).toEqual([
      expect.objectContaining({ path: 'password.minScore' }),
    ]);
    expect(writes).toEqual([]);
  });

  it('refuses a member the schema does not have, and __proto__', async () => {
    const { store, writes } = storeOver([realmWithPolicies()]);

    await expect(
      store.update(
        'realm-a',
        { tokens: { lifetime: 5 } },
        { expectedVersion: 3 }
      )
    ).rejects.toBeInstanceOf(PolicyValidationError);
    await expect(
      store.update('realm-a', JSON.parse('{"__proto__": {"x": 1}}'), {
        expectedVersion: 3,
      })
    ).rejects.toMatchObject({ issues: [{ path: '__proto__' }] });
    await expect(
      store.update('realm-a', [], { expectedVersion: 3 })
    ).rejects.toBeInstanceOf(PolicyValidationError);
    expect(writes).toEqual([]);
  });

  it('gives a member the patch sets to null its default, as RFC 7396 removes it', async () => {
    const { store } = storeOver([
      realmWithPolicies({
        document: {
          ...structuredClone(SEEDS),
          registration: {
            ...structuredClone(SEEDS.registration),
            cimd: {
              enabled: false,
              trustPolicy: 'allowlist',
              trustedDomains: ['example.com'],
            },
          },
        },
      }),
    ]);

    const snapshot = await store.update(
      'realm-a',
      { registration: { cimd: { trustPolicy: null } } },
      { expectedVersion: 3 }
    );

    expect(snapshot.policies.registration.cimd).toEqual({
      enabled: false,
      trustPolicy: 'accept-any-https',
      trustedDomains: ['example.com'],
      // Missing from the stored document: its default.
      deniedDomains: [],
    });
  });

  it('takes the representation back, its <name>Set flags dropped', async () => {
    const { store, writes } = storeOver([realmWithPolicies()]);
    const representation = REALM_POLICY_REGISTRY.toRepresentation(SEEDS, []);

    const snapshot = await store.update('realm-a', representation, {
      expectedVersion: 3,
    });

    expect(snapshot.policies).toEqual(SEEDS);
    assert.isDefined(writes[0]);
    expect(stringsIn(writes[0].write.document)).not.toContain('passwordSet');
  });

  it('fills a realm with no policies and applies the patch, from counter 0 to 1', async () => {
    const { store, rows } = storeOver([realmWithoutPolicies()]);

    const snapshot = await store.update(
      'realm-old',
      { password: { minScore: 4 } },
      { expectedVersion: 0 }
    );

    expect(snapshot.version).toBe(1);
    expect(snapshot.policies).toEqual({
      ...SEEDS,
      password: { ...SEEDS.password, minScore: 4 },
      posture: { maxEnvironmentLaxity: 'development' },
    });
    expect(rows.get('realm-old')?.schemaVersion).toBe(
      REALM_POLICY_REGISTRY.version
    );
  });

  it('carries over the members a later release stored, which this release does not know', async () => {
    const document = {
      ...structuredClone(SEEDS),
      sessions: { idleSeconds: 1800 },
      tokens: { ...structuredClone(SEEDS.tokens), idTokenLifespanSeconds: 300 },
    };
    const { store, rows } = storeOver([realmWithPolicies({ document })]);

    await store.update(
      'realm-a',
      { password: { minScore: 4 } },
      { expectedVersion: 3 }
    );

    expect(rows.get('realm-a')?.document).toMatchObject({
      sessions: { idleSeconds: 1800 },
      tokens: { idTokenLifespanSeconds: 300 },
      password: { minScore: 4 },
    });
  });

  it('refuses to write policies that follow a later schema version, changing nothing', async () => {
    const { store, writes } = storeOver([
      realmWithPolicies({ schemaVersion: '1-rc.99' }),
    ]);

    const refused = await store
      .update('realm-a', { password: { minScore: 4 } }, { expectedVersion: 3 })
      .catch((error: unknown) => error);

    expect(refused).toBeInstanceOf(PolicySchemaVersionError);
    expect(refused).toMatchObject({
      storedVersion: '1-rc.99',
      reason: 'newer',
    });
    expect(writes).toEqual([]);
  });

  it('refuses a stored member named __proto__, which would drop its group on the next write', async () => {
    const document = JSON.parse(
      JSON.stringify(SEEDS).replace('"mail":{', '"mail":{"__proto__":{"x":1},')
    ) as Record<string, unknown>;
    const { store, writes } = storeOver([realmWithPolicies({ document })]);

    await expect(store.get('realm-a')).rejects.toMatchObject({
      issues: [{ path: 'mail.__proto__' }],
    });
    await expect(
      store.update('realm-a', {}, { expectedVersion: 3 })
    ).rejects.toBeInstanceOf(PolicyValidationError);
    expect(writes).toEqual([]);
  });

  it('writes in the transaction it is given, as a savepoint of it', async () => {
    const { secrets, puts } = memorySecrets();
    const { store, writes, transactions } = storeOver(
      [realmWithPolicies()],
      secrets
    );
    const outer: Tx = { id: 100 };

    await store.update(
      'realm-a',
      { mail: { smtp: { password: SECRET } } },
      { expectedVersion: 3, tx: outer }
    );

    expect(transactions).toEqual([outer]);
    expect(writes[0]?.tx?.outer).toBe(outer);
    assert.isDefined(puts[0]);
    expect(puts[0].tx).toBe(writes[0]?.tx);
  });

  it('refuses an expected counter that is not a whole number, 0 or more', async () => {
    const { store } = storeOver([realmWithPolicies()]);

    for (const expectedVersion of [-1, 2.5, Number.NaN]) {
      await expect(
        store.update('realm-a', {}, { expectedVersion })
      ).rejects.toThrow(TypeError);
    }
  });
});

describe('createPolicyStore — secrets never reach the stored document', () => {
  it('refuses a patch that sets or clears a secret while there is no secret store, writing nothing', async () => {
    const { store, writes } = storeOver([realmWithPolicies()]);

    for (const patch of [
      { mail: { smtp: { password: SECRET } } },
      { mail: { resend: { apiKey: null } } },
      { password: { minScore: 4 }, mail: { smtp: { password: SECRET } } },
    ]) {
      const refused = await store
        .update('realm-a', patch, { expectedVersion: 3 })
        .catch((error: unknown) => error);
      expect(refused).toBeInstanceOf(PolicySecretStoreUnavailableError);
      expect((refused as Error).message).not.toContain(SECRET);
    }
    expect(writes).toEqual([]);
  });

  it('hands a secret to the secret store and stores a document without it', async () => {
    const { secrets, puts } = memorySecrets();
    const { store, writes, rows } = storeOver([realmWithPolicies()], secrets);

    const snapshot = await store.update(
      'realm-a',
      {
        mail: {
          provider: 'smtp',
          // A whole smtp transport: the mail rule (#529) refuses one without
          // its host, port, user, password or sender.
          fromAddress: 'no-reply@example.com',
          smtp: {
            host: 'smtp.example.com',
            port: 587,
            user: 'mailer',
            password: SECRET,
          },
          resend: { apiKey: null },
        },
      },
      { expectedVersion: 3 }
    );

    expect(
      puts.map(({ realmId, path, value }) => ({ realmId, path, value }))
    ).toEqual([
      { realmId: 'realm-a', path: 'mail.smtp.password', value: SECRET },
      { realmId: 'realm-a', path: 'mail.resend.apiKey', value: null },
    ]);
    expect(snapshot.policies.mail.smtp.host).toBe('smtp.example.com');
    for (const stored of [
      writes[0]?.write.document,
      rows.get('realm-a')?.document,
    ]) {
      expect(stringsIn(stored)).not.toContain(SECRET);
      expect(JSON.stringify(stored)).not.toContain(SECRET);
      const mail = (stored as { mail: Record<string, Record<string, unknown>> })
        .mail;
      assert.isDefined(mail['smtp']);
      expect(Object.keys(mail['smtp'])).not.toContain('password');
      expect(Object.keys(mail['resend'] ?? {})).not.toContain('apiKey');
    }
    expect(JSON.stringify(snapshot)).not.toContain(SECRET);
  });

  it('refuses a secret value its field refuses without repeating it, writing nothing', async () => {
    const { secrets, puts } = memorySecrets();
    const { store, writes } = storeOver([realmWithPolicies()], secrets);

    for (const value of ['', 42, { nested: SECRET }, 'x'.repeat(1025)]) {
      const refused = await store
        .update(
          'realm-a',
          { mail: { smtp: { password: value } } },
          { expectedVersion: 3 }
        )
        .catch((error: unknown) => error);
      expect(refused).toBeInstanceOf(PolicyValidationError);
      expect((refused as PolicyValidationError).issues).toEqual([
        { path: 'mail.smtp.password', message: expect.any(String) },
      ]);
      expect(JSON.stringify(refused)).not.toContain(SECRET);
    }
    expect(writes).toEqual([]);
    expect(puts).toEqual([]);
  });

  it('refuses seeds that hold a secret when the store is created, before any write', async () => {
    const memory = memoryStorage([realmWithoutPolicies()]);
    const seeds = {
      ...structuredClone(SEEDS),
      mail: { ...structuredClone(SEEDS.mail) },
    };
    (seeds.mail.smtp as Record<string, unknown>)['password'] = SECRET;

    expect(() => createPolicyStore({ storage: memory.storage, seeds })).toThrow(
      PolicyValidationError
    );
    expect(memory.writes).toEqual([]);
  });
});

describe('createPolicyStore — seedRealms', () => {
  it('fills a realm with no policies with the seeds and the row values the server read', async () => {
    const { store, rows } = storeOver([realmWithoutPolicies()]);

    const report = await store.seedRealms();

    expect(report).toEqual({
      filled: [
        {
          realmId: 'realm-old',
          realmName: 'master',
          keptFromRow: [
            { path: 'posture.maxEnvironmentLaxity', differsFromSeed: true },
          ],
        },
      ],
      completed: [],
      upgraded: [],
      skipped: [],
    });
    expect(rows.get('realm-old')).toMatchObject({
      version: 1,
      schemaVersion: REALM_POLICY_REGISTRY.version,
      document: { ...SEEDS, posture: { maxEnvironmentLaxity: 'development' } },
    });
  });

  it('reports each field the fill kept from the row, and whether it differs from the seed', async () => {
    // The seed lists the scopes in another order: a set field's list is the
    // same whatever its order and repeats.
    const { store } = storeOver([
      realmWithoutPolicies({
        keptOnFill: {
          posture: { maxEnvironmentLaxity: 'production' },
          registration: {
            dynamicRegistrationAllowedScopes: [
              'offline_access',
              'email',
              'profile',
              'openid',
              'email',
            ],
          },
        },
      }),
      realmWithoutPolicies({
        id: 'realm-tenant',
        name: 'tenant',
        keptOnFill: {
          registration: { dynamicRegistrationAllowedScopes: ['openid'] },
        },
      }),
    ]);

    const { filled } = await store.seedRealms();

    expect(filled).toEqual([
      {
        realmId: 'realm-old',
        realmName: 'master',
        keptFromRow: [
          {
            path: 'registration.dynamicRegistrationAllowedScopes',
            differsFromSeed: false,
          },
          { path: 'posture.maxEnvironmentLaxity', differsFromSeed: false },
        ],
      },
      {
        realmId: 'realm-tenant',
        realmName: 'tenant',
        keptFromRow: [
          {
            path: 'registration.dynamicRegistrationAllowedScopes',
            differsFromSeed: true,
          },
        ],
      },
    ]);
  });

  it('computes a fill from the row read locked, in its transaction, not from the list', async () => {
    // A plain write of the row (a previous release's node) commits after the
    // list: the trigger keeps the counter at 0, so only the locked read sees
    // it, and the operator's tightened ceiling survives the fill.
    const memory = memoryStorage([realmWithoutPolicies()]);
    memory.onAfterList(() => {
      const realm = memory.rows.get('realm-old');
      if (realm)
        realm.keptOnFill = { posture: { maxEnvironmentLaxity: 'production' } };
    });
    const store = createPolicyStore({ storage: memory.storage, seeds: SEEDS });

    await store.seedRealms();

    expect(memory.locks).toEqual([
      { realmId: 'realm-old', tx: memory.writes[0]?.tx },
    ]);
    expect(memory.rows.get('realm-old')?.document).toMatchObject({
      posture: { maxEnvironmentLaxity: 'production' },
    });
  });

  it('writes no realm that has its policies: a later change of the environment changes nothing', async () => {
    const memory = memoryStorage([realmWithPolicies()]);
    const store = createPolicyStore({
      storage: memory.storage,
      seeds: defaultsFromEnv({
        ACCESS_TOKEN_LIFESPAN: '60',
        PASSWORD_MIN_SCORE: '0',
      }),
    });

    expect(await store.seedRealms()).toEqual({
      filled: [],
      completed: [],
      upgraded: [],
      skipped: [],
    });
    expect(memory.writes).toEqual([]);
    expect(memory.locks).toEqual([]);
    expect(memory.rows.get('realm-a')?.document).toEqual(SEEDS);
  });

  it('completes a realm that lacks fields of this release from the seeds, once', async () => {
    const document = structuredClone(SEEDS) as unknown as Record<
      string,
      Record<string, unknown>
    >;
    delete document['password'];
    delete document['tokens']?.['developmentAccessTokenLifespanSeconds'];
    const { store, rows, writes } = storeOver([
      realmWithPolicies({ document }),
    ]);

    const report = await store.seedRealms();

    expect(report.completed).toEqual([
      {
        realmId: 'realm-a',
        realmName: 'master',
        paths: [
          'tokens.developmentAccessTokenLifespanSeconds',
          'password.minLength',
          'password.minScore',
          'password.breachListSource',
        ],
      },
    ]);
    expect(rows.get('realm-a')).toMatchObject({ version: 4, document: SEEDS });
    expect(await store.seedRealms()).toEqual({
      filled: [],
      completed: [],
      upgraded: [],
      skipped: [],
    });
    expect(writes).toHaveLength(1);
  });

  it('drops the repeats of a list the row kept, which an earlier release copied as written', async () => {
    const { store, rows } = storeOver([
      realmWithoutPolicies({
        keptOnFill: {
          registration: {
            dynamicRegistrationAllowedScopes: ['openid', 'email', 'openid'],
          },
        },
      }),
    ]);

    expect((await store.seedRealms()).filled).toHaveLength(1);
    expect(rows.get('realm-old')?.document).toMatchObject({
      registration: { dynamicRegistrationAllowedScopes: ['openid', 'email'] },
    });
  });

  it('leaves a realm whose policies follow a later schema version as it is, and says so', async () => {
    const document = structuredClone(SEEDS) as unknown as Record<
      string,
      Record<string, unknown>
    >;
    delete document['password'];
    const { store, writes } = storeOver([
      realmWithPolicies({ document, schemaVersion: '1-rc.99' }),
    ]);

    expect(await store.seedRealms()).toEqual({
      filled: [],
      completed: [],
      upgraded: [],
      skipped: [
        {
          realmId: 'realm-a',
          realmName: 'master',
          schemaVersion: '1-rc.99',
          reason: 'newer',
        },
      ],
    });
    expect(writes).toEqual([]);
  });

  it('passes over a realm of a later schema version that lacks no field of this release', async () => {
    const { store, writes } = storeOver([
      realmWithPolicies({ schemaVersion: '1-rc.99' }),
    ]);

    expect(await store.seedRealms()).toEqual({
      filled: [],
      completed: [],
      upgraded: [],
      skipped: [],
    });
    expect(writes).toEqual([]);
  });

  it('does not read a realm that has every field, so a stored value it refuses does not stop the boot', async () => {
    const document = structuredClone(SEEDS) as unknown as Record<
      string,
      Record<string, unknown>
    >;
    document['password'] = { ...document['password'], minScore: 9 };
    const { store } = storeOver([realmWithPolicies({ document })]);

    expect(await store.seedRealms()).toEqual({
      filled: [],
      completed: [],
      upgraded: [],
      skipped: [],
    });
  });

  it('reports nothing for a realm another writer got to first', async () => {
    const memory = storeOver([realmWithoutPolicies()]);
    memory.onBeforeWrite((realmId) => {
      const realm = memory.rows.get(realmId);
      if (realm) realm.version = 1;
    });

    expect(await memory.store.seedRealms()).toEqual({
      filled: [],
      completed: [],
      upgraded: [],
      skipped: [],
    });
  });

  it('refuses the boot when a fill is not a valid document, naming the realm and path only', async () => {
    const { store, writes } = storeOver([
      realmWithoutPolicies({
        name: 'legacy',
        keptOnFill: {
          registration: { dynamicRegistrationAllowedScopes: ['bad scope'] },
        },
      }),
    ]);

    const refused = await store.seedRealms().catch((error: unknown) => error);

    expect(refused).toBeInstanceOf(RealmPolicySeedRefusedError);
    expect(refused).toMatchObject({ realmName: 'legacy' });
    expect((refused as Error).message).toContain(
      'registration.dynamicRegistrationAllowedScopes'
    );
    expect((refused as Error).message).not.toContain('bad scope');
    expect(writes).toEqual([]);
  });

  it('runs in the transaction it is given', async () => {
    const { store, transactions, writes } = storeOver([realmWithoutPolicies()]);
    const outer: Tx = { id: 7 };

    await store.seedRealms(outer);

    expect(transactions).toEqual([outer]);
    expect(writes[0]?.tx?.outer).toBe(outer);
  });

  it('completes a group another area registers after a realm got its policies', async () => {
    const registry = createPolicyRegistry({ env: REALM_POLICY_ENV });
    registry.registerPolicyGroup('password', {
      minScore: policyField(z.number().int().min(0).max(4), {
        seedEnv: 'PASSWORD_MIN_SCORE',
        default: 2,
        direction: 'higher-is-stricter',
        securityWhen: 'loosening',
        effects: ['credential-path'],
        secret: false,
        environmentBound: false,
        doc: { summary: 'The lowest score.', link: 'https://docs.qauth.dev/' },
      }),
    });
    const stored = {
      id: 'r',
      name: 'r',
      version: 2,
      schemaVersion: REALM_POLICY_SCHEMA_VERSION,
      keptOnFill: {},
    };
    const memory = memoryStorage([
      { ...stored, document: { password: { minScore: 1 } } },
    ]);
    const before = createPolicyStore({
      storage: memory.storage,
      seeds: registry.defaultsFromEnv({}),
      registry,
    });
    expect(await before.seedRealms()).toEqual({
      filled: [],
      completed: [],
      upgraded: [],
      skipped: [],
    });

    registry.registerPolicyGroup('sessions', {
      idleSeconds: policyField(z.number().int().positive(), {
        seedEnv: 'SESSION_IDLE_TIMEOUT_TEST',
        default: 1800,
        direction: 'lower-is-stricter',
        securityWhen: 'loosening',
        effects: ['posture-loosening'],
        secret: false,
        environmentBound: false,
        doc: { summary: 'Idle.', link: 'https://docs.qauth.dev/' },
      }),
    });
    const after = createPolicyStore({
      storage: memory.storage,
      seeds: registry.defaultsFromEnv({
        SESSION_IDLE_TIMEOUT_TEST: '600',
        PASSWORD_MIN_SCORE: '4',
      }),
      registry,
    });

    expect((await after.seedRealms()).completed).toEqual([
      { realmId: 'r', realmName: 'r', paths: ['sessions.idleSeconds'] },
    ]);
    // The new group from the environment, the field the realm had as it was.
    expect(memory.rows.get('r')?.document).toEqual({
      password: { minScore: 1 },
      sessions: { idleSeconds: 600 },
    });
  });
});

/** A field of the test registries of #908, whose annotations do not matter here. */
function testField<S extends z.ZodType>(
  schema: S,
  seedEnv: string,
  fallback: z.output<S>,
  direction: 'lower-is-stricter' | 'higher-is-stricter'
) {
  return policyField(schema, {
    seedEnv,
    default: fallback,
    direction,
    securityWhen: 'loosening',
    effects: ['posture-loosening'],
    secret: false,
    environmentBound: false,
    doc: { summary: 'A test field.', link: 'https://docs.qauth.dev/' },
  });
}

/** The schema an earlier release stored under: `1-rc.0`, or the same fields under `version`. */
function previousRegistry(version = '1-rc.0') {
  const registry = createPolicyRegistry({ version });
  registry.registerPolicyGroup('password', {
    minScore: testField(
      z.number().int().min(0).max(4),
      'PASSWORD_MIN_SCORE',
      2,
      'higher-is-stricter'
    ),
  });
  registry.registerPolicyGroup('tokens', {
    accessTokenLifespanSeconds: testField(
      z.number().int().positive().max(86_400),
      'ACCESS_TOKEN_LIFESPAN',
      900,
      'lower-is-stricter'
    ),
  });
  return registry;
}

/**
 * The schema of the release that changes the version to `1-rc.1`: it renames
 * `password.minScore` to `password.minimumScore`, whose default is looser
 * than a realm may have stored; narrows the access token lifetime to an hour;
 * and adds `sessions.idleSeconds`.
 */
function nextRegistry(version = '1-rc.1') {
  const registry = createPolicyRegistry({ version });
  registry.registerPolicyGroup('password', {
    minimumScore: testField(
      z.number().int().min(0).max(4),
      'PASSWORD_MIN_SCORE',
      0,
      'higher-is-stricter'
    ),
  });
  registry.registerPolicyGroup('tokens', {
    accessTokenLifespanSeconds: testField(
      z.number().int().positive().max(3600),
      'ACCESS_TOKEN_LIFESPAN',
      900,
      'lower-is-stricter'
    ),
  });
  registry.registerPolicyGroup('sessions', {
    idleSeconds: testField(
      z.number().int().positive(),
      'SESSION_IDLE_TEST',
      1800,
      'lower-is-stricter'
    ),
  });
  return registry;
}

/** The fields `1-rc.1` reads from where `1-rc.0` stored them. */
const STORED_AT: Readonly<Record<string, string>> = {
  'password.minimumScore': 'password.minScore',
  'tokens.accessTokenLifespanSeconds': 'tokens.accessTokenLifespanSeconds',
};

/** The upgrade the `1-rc.1` release ships: the rename, and the lifetime at most an hour. */
const TO_RC1: PolicySchemaUpgrade = {
  from: '1-rc.0',
  to: '1-rc.1',
  upgrade(document) {
    const password = document['password'] as
      | Record<string, unknown>
      | undefined;
    if (password !== undefined && Object.hasOwn(password, 'minScore')) {
      password['minimumScore'] = password['minScore'];
      delete password['minScore'];
    }
    const tokens = document['tokens'] as Record<string, unknown> | undefined;
    const lifespan = tokens?.['accessTokenLifespanSeconds'];
    if (tokens !== undefined && typeof lifespan === 'number') {
      tokens['accessTokenLifespanSeconds'] = Math.min(lifespan, 3600);
    }
    return document;
  },
};

/** A realm whose policies `1-rc.0` stored: a stricter score than 1-rc.1's seed, a lifetime above its limit, and a member it does not know. */
function realmOfPreviousVersion(
  overrides: Partial<MemoryRealm> = {}
): MemoryRealm {
  return realmWithPolicies({
    schemaVersion: '1-rc.0',
    document: {
      password: { minScore: 4 },
      tokens: { accessTokenLifespanSeconds: 7200 },
      brand: { color: 'teal' },
    },
    ...overrides,
  });
}

function nextStoreOver(
  realms: MemoryRealm[],
  upgrades: readonly PolicySchemaUpgrade[] = [TO_RC1]
) {
  const memory = memoryStorage(realms);
  const registry = nextRegistry();
  const store = createPolicyStore({
    storage: memory.storage,
    seeds: registry.defaultsFromEnv({}),
    registry,
    upgrades,
  });
  return { ...memory, store, registry };
}

/** The value at a dotted path. */
function at(document: unknown, path: string): unknown {
  return path
    .split('.')
    .reduce<unknown>(
      (node, name) => (node as Record<string, unknown> | undefined)?.[name],
      document
    );
}

/**
 * Each field 1-rc.1 reads from a stored one, the value it reads against the
 * stored value: the same, or tighter by its direction, never looser.
 */
function looserThanStored(
  registry: ReturnType<typeof nextRegistry>,
  stored: unknown,
  read: unknown
): string[] {
  return Object.entries(STORED_AT).flatMap(([path, storedPath]) => {
    const before = at(stored, storedPath);
    const after = at(read, path);
    const field = registry.field(path);
    if (field === undefined) return [path];
    if (JSON.stringify(before) === JSON.stringify(after)) return [];
    return compareDirection(field.field.direction, before, after) ===
      'loosening'
      ? [path]
      : [];
  });
}

describe('createPolicyStore — a document of an older schema version (#908)', () => {
  it('reads it through its upgrade: a renamed field keeps its value, a narrowed one reads no looser', async () => {
    const realm = realmOfPreviousVersion();
    const { store, registry, writes } = nextStoreOver([realm]);

    const snapshot = await store.get('realm-a');

    expect(snapshot).toEqual({
      realmId: 'realm-a',
      version: 3,
      hasPolicies: true,
      schemaVersion: '1-rc.1',
      policies: {
        // Read with the new schema alone, this would be its seed, 0.
        password: { minimumScore: 4 },
        // 7200 is above the new limit: an hour, shorter, so stricter.
        tokens: { accessTokenLifespanSeconds: 3600 },
        sessions: { idleSeconds: 1800 },
      },
    });
    expect(
      looserThanStored(registry, realm.document, snapshot?.policies)
    ).toEqual([]);
    expect(store.ofRealm(realm)).toEqual(snapshot);
    expect(writes).toEqual([]);
  });

  it('is refused, never read with the new schema, when no upgrade reaches its version', async () => {
    const { store, writes } = nextStoreOver([realmOfPreviousVersion()], []);

    const refused = await store.get('realm-a').catch((error: unknown) => error);

    expect(refused).toBeInstanceOf(PolicyValidationError);
    expect(refused).toMatchObject({
      issues: [
        {
          path: '',
          message:
            'follow schema version 1-rc.0, which no upgrade to 1-rc.1 reaches',
        },
      ],
    });
    const update = await store
      .update('realm-a', {}, { expectedVersion: 3 })
      .catch((error: unknown) => error);
    expect(update).toBeInstanceOf(PolicySchemaVersionError);
    expect(update).toMatchObject({
      storedVersion: '1-rc.0',
      reason: 'no-upgrade',
    });
    expect(writes).toEqual([]);
  });

  it('is updated as it reads upgraded, and stored under the new version', async () => {
    const realm = realmOfPreviousVersion();
    const stored = structuredClone(realm.document);
    const { store, rows, registry } = nextStoreOver([realm]);

    const snapshot = await store.update(
      'realm-a',
      { sessions: { idleSeconds: 900 } },
      { expectedVersion: 3 }
    );

    expect(snapshot).toMatchObject({ version: 4, schemaVersion: '1-rc.1' });
    expect(rows.get('realm-a')).toMatchObject({
      version: 4,
      schemaVersion: '1-rc.1',
    });
    // The renamed member is gone, the one this release does not know carried over.
    expect(rows.get('realm-a')?.document).toEqual({
      password: { minimumScore: 4 },
      tokens: { accessTokenLifespanSeconds: 3600 },
      sessions: { idleSeconds: 900 },
      brand: { color: 'teal' },
    });
    expect(
      looserThanStored(registry, stored, rows.get('realm-a')?.document)
    ).toEqual([]);
    // Read back, it is a document of this release's version.
    expect((await store.get('realm-a'))?.policies).toEqual(snapshot.policies);
  });

  it('is upgraded at boot once, the fields the upgrade does not give taken from the seeds', async () => {
    const realm = realmOfPreviousVersion();
    const stored = structuredClone(realm.document);
    const { store, rows, writes, registry } = nextStoreOver([realm]);

    expect(await store.seedRealms()).toEqual({
      filled: [],
      completed: [],
      upgraded: [
        {
          realmId: 'realm-a',
          realmName: 'master',
          from: '1-rc.0',
          paths: ['sessions.idleSeconds'],
        },
      ],
      skipped: [],
    });
    expect(rows.get('realm-a')).toMatchObject({
      version: 4,
      schemaVersion: '1-rc.1',
      document: {
        password: { minimumScore: 4 },
        tokens: { accessTokenLifespanSeconds: 3600 },
        sessions: { idleSeconds: 1800 },
        brand: { color: 'teal' },
      },
    });
    expect(
      looserThanStored(registry, stored, rows.get('realm-a')?.document)
    ).toEqual([]);
    expect(await store.seedRealms()).toEqual({
      filled: [],
      completed: [],
      upgraded: [],
      skipped: [],
    });
    expect(writes).toHaveLength(1);
  });

  it('of 1-rc.3 reads a brute-force value past the floor as the ladder’s own, and the boot stores it (#696, #1603)', async () => {
    const document = {
      bruteForce: {
        enabled: true,
        maxAttempts: 1000,
        windowSeconds: 900,
        lockoutSeconds: 1,
      },
    };
    const memory = memoryStorage([
      realmWithPolicies({ schemaVersion: '1-rc.3', document }),
    ]);
    const store = createPolicyStore({
      storage: memory.storage,
      seeds: defaultsFromEnv({}),
    });

    expect((await store.get('realm-a'))?.policies.bruteForce).toEqual({
      maxAttempts: 5,
      lockoutSeconds: 900,
    });
    await store.seedRealms();
    const row = memory.rows.get('realm-a');
    expect(row?.schemaVersion).toBe(REALM_POLICY_SCHEMA_VERSION);
    expect(row?.document['bruteForce']).toEqual({
      maxAttempts: 5,
      lockoutSeconds: 900,
    });
  });

  it('of 1-rc.6 keeps the thresholds a realm saved, without the two that rule nothing, and takes an update (#1603)', async () => {
    const document = structuredClone(defaultsFromEnv({})) as unknown as Record<
      string,
      unknown
    >;
    document['bruteForce'] = {
      enabled: false,
      maxAttempts: 3,
      windowSeconds: 600,
      lockoutSeconds: 3_600,
    };
    const memory = memoryStorage([
      realmWithPolicies({ schemaVersion: '1-rc.6', document }),
    ]);
    const store = createPolicyStore({
      storage: memory.storage,
      seeds: defaultsFromEnv({}),
    });

    expect((await store.get('realm-a'))?.policies.bruteForce).toEqual({
      maxAttempts: 3,
      lockoutSeconds: 3_600,
    });
    await store.update(
      'realm-a',
      { bruteForce: { maxAttempts: 4 } },
      { expectedVersion: 3 }
    );
    const row = memory.rows.get('realm-a');
    expect(row?.schemaVersion).toBe(REALM_POLICY_SCHEMA_VERSION);
    expect(row?.document['bruteForce']).toEqual({
      maxAttempts: 4,
      lockoutSeconds: 3_600,
    });
  });

  it('of 1-rc.4 reads a step-up window under a minute as a minute, and takes an update (#1504)', async () => {
    const document = structuredClone(defaultsFromEnv({})) as unknown as Record<
      string,
      unknown
    >;
    document['signIn'] = {
      ...(document['signIn'] as object),
      stepUp: { freshSignInSeconds: 0 },
    };
    const memory = memoryStorage([
      realmWithPolicies({ schemaVersion: '1-rc.4', document }),
    ]);
    const store = createPolicyStore({
      storage: memory.storage,
      seeds: defaultsFromEnv({}),
    });

    // The realm is read, not refused: a refused document would stop its sign-ins.
    expect((await store.get('realm-a'))?.policies.signIn.stepUp).toEqual({
      freshSignInSeconds: 60,
    });
    const updated = await store.update(
      'realm-a',
      { signIn: { passkeyFirst: false } },
      { expectedVersion: 3 }
    );
    expect(updated.policies.signIn).toMatchObject({
      passkeyFirst: false,
      stepUp: { freshSignInSeconds: 60 },
    });
    expect(memory.rows.get('realm-a')).toMatchObject({
      schemaVersion: REALM_POLICY_SCHEMA_VERSION,
      document: { signIn: { stepUp: { freshSignInSeconds: 60 } } },
    });
  });

  it('is upgraded at boot when it lacks no field, which the boot used to pass over', async () => {
    // A version change that changes no field: the document is complete
    // under both versions, and is written under the new one all the same.
    const relabelled = previousRegistry('1-rc.1');
    const document = {
      password: { minScore: 3 },
      tokens: { accessTokenLifespanSeconds: 600 },
    };
    const memory = memoryStorage([
      realmWithPolicies({ schemaVersion: '1-rc.0', document }),
    ]);
    const store = createPolicyStore({
      storage: memory.storage,
      seeds: relabelled.defaultsFromEnv({}),
      registry: relabelled,
      upgrades: [{ from: '1-rc.0', to: '1-rc.1', upgrade: (stored) => stored }],
    });

    expect((await store.seedRealms()).upgraded).toEqual([
      { realmId: 'realm-a', realmName: 'master', from: '1-rc.0', paths: [] },
    ]);
    expect(memory.rows.get('realm-a')).toMatchObject({
      version: 4,
      schemaVersion: '1-rc.1',
      document,
    });
  });

  it('is left as it is at boot when no upgrade reaches its version, and the boot goes on', async () => {
    const { store, writes } = nextStoreOver(
      [realmOfPreviousVersion(), realmWithoutPolicies()],
      []
    );

    const report = await store.seedRealms();

    expect(report.skipped).toEqual([
      {
        realmId: 'realm-a',
        realmName: 'master',
        schemaVersion: '1-rc.0',
        reason: 'no-upgrade',
      },
    ]);
    expect(report.filled).toMatchObject([{ realmId: 'realm-old' }]);
    expect(writes.map((write) => write.realmId)).toEqual(['realm-old']);
  });

  it('refuses the boot when the upgraded document is not valid, naming the realm and path only', async () => {
    const { store, writes } = nextStoreOver(
      [realmOfPreviousVersion({ name: 'legacy' })],
      [
        {
          ...TO_RC1,
          upgrade: (document) => ({
            ...TO_RC1.upgrade(document),
            password: { minimumScore: 9 },
          }),
        },
      ]
    );

    const refused = await store.seedRealms().catch((error: unknown) => error);

    expect(refused).toBeInstanceOf(RealmPolicySeedRefusedError);
    expect(refused).toMatchObject({
      realmName: 'legacy',
      issues: [{ path: 'password.minimumScore' }],
    });
    expect(writes).toEqual([]);
  });

  it('is refused, naming the step, when an upgrade fails or gives no document', async () => {
    const failing: readonly PolicySchemaUpgrade[][] = [
      [
        {
          ...TO_RC1,
          upgrade: () => {
            throw new TypeError(
              "Cannot read properties of undefined (reading 'minScore')"
            );
          },
        },
      ],
      [
        {
          ...TO_RC1,
          upgrade: () => null as unknown as Record<string, unknown>,
        },
      ],
    ];
    for (const upgrades of failing) {
      const { store, writes } = nextStoreOver(
        [realmOfPreviousVersion({ name: 'legacy' })],
        upgrades
      );
      const issue = {
        path: '',
        message:
          'the upgrade from schema version 1-rc.0 to 1-rc.1 gave no policy document',
      };

      await expect(store.get('realm-a')).rejects.toMatchObject({
        name: 'PolicyValidationError',
        issues: [issue],
      });
      const refused = await store.seedRealms().catch((error: unknown) => error);
      expect(refused).toBeInstanceOf(RealmPolicySeedRefusedError);
      expect(refused).toMatchObject({ realmName: 'legacy', issues: [issue] });
      expect(writes).toEqual([]);
    }
  });

  it('reports nothing for a realm another writer upgraded first', async () => {
    const memory = nextStoreOver([realmOfPreviousVersion()]);
    memory.onBeforeWrite((realmId) => {
      const realm = memory.rows.get(realmId);
      if (realm) realm.version = 4;
    });

    expect((await memory.store.seedRealms()).upgraded).toEqual([]);
  });

  it('applies the upgrades from its version on, in order, each to what the one before gave', async () => {
    const seen: unknown[] = [];
    const first = vi.fn((document: Record<string, unknown>) => {
      seen.push(structuredClone(document));
      return TO_RC1.upgrade(document);
    });
    const second = vi.fn((document: Record<string, unknown>) => {
      seen.push(structuredClone(document));
      return { ...document, sessions: { idleSeconds: 600 } };
    });
    const registry = nextRegistry('1-rc.2');
    const memory = memoryStorage([
      realmOfPreviousVersion(),
      realmWithPolicies({
        id: 'realm-b',
        schemaVersion: '1-rc.1',
        document: {
          password: { minimumScore: 1 },
          tokens: { accessTokenLifespanSeconds: 60 },
        },
      }),
    ]);
    const store = createPolicyStore({
      storage: memory.storage,
      seeds: registry.defaultsFromEnv({}),
      registry,
      upgrades: [
        { from: '1-rc.1', to: '1-rc.2', upgrade: second },
        { ...TO_RC1, upgrade: first },
      ],
    });

    expect((await store.get('realm-a'))?.policies).toEqual({
      password: { minimumScore: 4 },
      tokens: { accessTokenLifespanSeconds: 3600 },
      sessions: { idleSeconds: 600 },
    });
    expect(seen).toEqual([
      {
        password: { minScore: 4 },
        tokens: { accessTokenLifespanSeconds: 7200 },
        brand: { color: 'teal' },
      },
      {
        password: { minimumScore: 4 },
        tokens: { accessTokenLifespanSeconds: 3600 },
        brand: { color: 'teal' },
      },
    ]);
    first.mockClear();
    second.mockClear();

    expect((await store.get('realm-b'))?.schemaVersion).toBe('1-rc.2');
    expect(first).not.toHaveBeenCalled();
    expect(second).toHaveBeenCalledTimes(1);
  });

  it('hands the upgrade a copy, so a read changes no row the caller loaded', () => {
    const realm = realmOfPreviousVersion();
    const registry = nextRegistry();
    const storage = memoryStorage([]).storage;
    // A storage that hands out the row's own objects, as nothing obliges it not to.
    const store = createPolicyStore({
      storage: {
        ...storage,
        recordOf: (row: MemoryRealm) => ({
          realmId: row.id,
          realmName: row.name,
          isOperator: false,
          version: row.version,
          schemaVersion: row.schemaVersion,
          document: row.document,
          keptOnFill: {},
        }),
      },
      seeds: registry.defaultsFromEnv({}),
      registry,
      upgrades: [TO_RC1],
    });

    store.ofRealm(realm);

    expect(realm.document).toEqual({
      password: { minScore: 4 },
      tokens: { accessTokenLifespanSeconds: 7200 },
      brand: { color: 'teal' },
    });
  });

  it('refuses, when the store is created, upgrades that do not lead to the registry’s version', () => {
    const registry = nextRegistry();
    const storage = memoryStorage([]).storage;
    const create = (upgrades: readonly PolicySchemaUpgrade[]) => () =>
      createPolicyStore({
        storage,
        seeds: registry.defaultsFromEnv({}),
        registry,
        upgrades,
      });

    expect(create([{ ...TO_RC1, to: '1-rc.2' }])).toThrow(
      PolicyDefinitionError
    );
    expect(create([{ ...TO_RC1, from: '1-rc.1' }])).toThrow(
      PolicyDefinitionError
    );
    expect(create([{ ...TO_RC1, from: '1-rc.0', to: '1-rc.0' }])).toThrow(
      PolicyDefinitionError
    );
    expect(create([TO_RC1])).not.toThrow();
  });

  it('reads the previous version’s own documents unchanged with the previous registry', async () => {
    // The 1-rc.0 release, for comparison: its documents need no upgrade.
    const registry = previousRegistry();
    const memory = memoryStorage([realmOfPreviousVersion()]);
    const store = createPolicyStore({
      storage: memory.storage,
      seeds: registry.defaultsFromEnv({}),
      registry,
    });

    expect((await store.get('realm-a'))?.policies).toEqual({
      password: { minScore: 4 },
      tokens: { accessTokenLifespanSeconds: 7200 },
    });
  });
});

/**
 * A working secret store over memory (#529): values encrypted by a stand-in
 * cipher in the signer's format, so `isSet` and `getForUse` answer what
 * `put` stored.
 */
function workingSecrets() {
  const rows = new Map<string, { ciphertext: string; keyId: string } | null>();
  const keyOf = (realmId: string, path: string) => `${realmId} ${path}`;
  const flip = (bytes: Buffer) => Buffer.from(bytes.map((byte) => byte ^ 0x5a));
  const secrets = createRealmSecretStore<Tx>({
    storage: {
      async read(realmId, path) {
        const key = keyOf(realmId, path);
        return rows.has(key)
          ? { ciphertext: rows.get(key)?.ciphertext ?? null }
          : undefined;
      },
      async write(realmId, path, value) {
        rows.set(keyOf(realmId, path), value);
      },
      async insertIfAbsent(realmId, path, value) {
        if (rows.has(keyOf(realmId, path))) return false;
        rows.set(keyOf(realmId, path), value);
        return true;
      },
    },
    cipher: {
      encrypt: async ({ plaintext }) =>
        `v1.kid-1.${'A'.repeat(16)}.${flip(Buffer.from(plaintext)).toString('base64url')}`,
      decrypt: async ({ ciphertext }) =>
        flip(Buffer.from(ciphertext.split('.')[3] ?? '', 'base64url')).toString(
          'utf8'
        ),
    },
  });
  return { secrets, rows };
}

/** A whole smtp transport but its password. */
const SMTP_TRANSPORT = {
  provider: 'smtp',
  fromAddress: 'no-reply@example.com',
  smtp: { host: 'smtp.example.com', port: 587, user: 'mailer' },
} as const;

describe('createPolicyStore — the mail transport rule on every update (#529)', () => {
  /** The issues of a refused update, or a failure when it was not refused. */
  it('refuses smtp without a password, writing nothing', async () => {
    const { secrets } = workingSecrets();
    const { store, writes } = storeOver([realmWithPolicies()], secrets);

    const issues = await refusedIssues(
      store.update('realm-a', { mail: SMTP_TRANSPORT }, { expectedVersion: 3 })
    );

    expect(issues).toEqual([
      {
        path: 'mail.smtp.password',
        message: 'must be set when mail.provider is smtp',
      },
    ]);
    expect(writes).toEqual([]);
    expect(await secrets.isSet('realm-a', 'mail.smtp.password')).toBe(false);
  });

  it('refuses smtp without its host, port, user or sender, naming each path', async () => {
    const { secrets } = workingSecrets();
    const { store, writes } = storeOver([realmWithPolicies()], secrets);

    const issues = await refusedIssues(
      store.update(
        'realm-a',
        { mail: { provider: 'smtp', smtp: { password: SECRET } } },
        { expectedVersion: 3 }
      )
    );

    expect(issues.map((issue) => issue.path)).toEqual([
      'mail.fromAddress',
      'mail.smtp.host',
      'mail.smtp.port',
      'mail.smtp.user',
    ]);
    expect(JSON.stringify(issues)).not.toContain(SECRET);
    expect(writes).toEqual([]);
    // The password of the refused update was never stored either.
    expect(await secrets.isSet('realm-a', 'mail.smtp.password')).toBe(false);
  });

  it('accepts smtp with the password the same update sets', async () => {
    const { secrets, rows } = workingSecrets();
    const { store } = storeOver([realmWithPolicies()], secrets);

    const snapshot = await store.update(
      'realm-a',
      {
        mail: {
          ...SMTP_TRANSPORT,
          smtp: { ...SMTP_TRANSPORT.smtp, password: SECRET },
        },
      },
      { expectedVersion: 3 }
    );

    expect(snapshot.policies.mail.provider).toBe('smtp');
    expect(await secrets.getForUse('realm-a', 'mail.smtp.password')).toBe(
      SECRET
    );
    expect(JSON.stringify([...rows])).not.toContain(SECRET);
  });

  it('accepts a later update while the stored password stays set, and refuses one that clears it', async () => {
    const { secrets } = workingSecrets();
    const { store } = storeOver([realmWithPolicies()], secrets);
    await store.update(
      'realm-a',
      {
        mail: {
          ...SMTP_TRANSPORT,
          smtp: { ...SMTP_TRANSPORT.smtp, password: SECRET },
        },
      },
      { expectedVersion: 3 }
    );

    // Another group, then another mail field: the password is still set.
    await store.update(
      'realm-a',
      { tokens: { accessTokenLifespanSeconds: 300 } },
      { expectedVersion: 4 }
    );
    await store.update(
      'realm-a',
      { mail: { fromName: 'Example' } },
      { expectedVersion: 5 }
    );

    const issues = await refusedIssues(
      store.update(
        'realm-a',
        { mail: { smtp: { password: null } } },
        { expectedVersion: 6 }
      )
    );
    expect(issues).toEqual([
      {
        path: 'mail.smtp.password',
        message: 'must be set when mail.provider is smtp',
      },
    ]);
    expect(await secrets.getForUse('realm-a', 'mail.smtp.password')).toBe(
      SECRET
    );

    // Back to mock, the password may go.
    await store.update(
      'realm-a',
      { mail: { provider: 'mock', smtp: { password: null } } },
      { expectedVersion: 6 }
    );
    expect(await secrets.isSet('realm-a', 'mail.smtp.password')).toBe(false);
  });

  it('refuses resend without an API key and accepts it with one', async () => {
    const { secrets } = workingSecrets();
    const { store } = storeOver([realmWithPolicies()], secrets);
    const resend = {
      provider: 'resend',
      fromAddress: 'no-reply@example.com',
    } as const;

    expect(
      await refusedIssues(
        store.update('realm-a', { mail: resend }, { expectedVersion: 3 })
      )
    ).toEqual([
      {
        path: 'mail.resend.apiKey',
        message: 'must be set when mail.provider is resend',
      },
    ]);

    await store.update(
      'realm-a',
      { mail: { ...resend, resend: { apiKey: 're_key' } } },
      { expectedVersion: 3 }
    );
    expect(await secrets.isSet('realm-a', 'mail.resend.apiKey')).toBe(true);
  });

  /** A realm whose stored transport is smtp, with `password` stored or not. */
  async function smtpRealmWith(password: boolean) {
    const { secrets } = workingSecrets();
    const memory = storeOver(
      [
        realmWithPolicies({
          document: {
            ...(structuredClone(SEEDS) as unknown as Record<string, unknown>),
            mail: {
              ...structuredClone(SEEDS.mail),
              ...SMTP_TRANSPORT,
              smtp: { ...SEEDS.mail.smtp, ...SMTP_TRANSPORT.smtp },
            },
          },
        }),
      ],
      secrets
    );
    if (password) {
      await memory.store.update(
        'realm-a',
        { mail: { smtp: { password: SECRET } } },
        { expectedVersion: 3 }
      );
    }
    return { ...memory, secrets, version: password ? 4 : 3 };
  }

  it('refuses a change of the smtp server that keeps the stored password, and takes one that gives it again', async () => {
    const { store, secrets, version } = await smtpRealmWith(true);

    expect(
      await refusedIssues(
        store.update(
          'realm-a',
          { mail: { smtp: { host: 'smtp.elsewhere.example' } } },
          { expectedVersion: version }
        )
      )
    ).toEqual([
      {
        path: 'mail.smtp.password',
        message: 'must be given again when mail.smtp.host changes',
      },
    ]);
    expect(
      await refusedIssues(
        store.update(
          'realm-a',
          { mail: { smtp: { port: 2525, secure: false } } },
          { expectedVersion: version }
        )
      )
    ).toEqual([
      {
        path: 'mail.smtp.password',
        message:
          'must be given again when mail.smtp.port, mail.smtp.secure change',
      },
    ]);
    expect(await store.get('realm-a')).toMatchObject({
      version,
      policies: { mail: { smtp: { host: 'smtp.example.com', port: 587 } } },
    });

    const snapshot = await store.update(
      'realm-a',
      {
        mail: {
          smtp: {
            host: 'smtp.elsewhere.example',
            password: 'another-password',
          },
        },
      },
      { expectedVersion: version }
    );
    expect(snapshot.policies.mail.smtp.host).toBe('smtp.elsewhere.example');
    expect(await secrets.getForUse('realm-a', 'mail.smtp.password')).toBe(
      'another-password'
    );
  });

  it('refuses a move to smtp that keeps a password stored for an earlier smtp transport', async () => {
    const { store, secrets, version } = await smtpRealmWith(true);
    await store.update(
      'realm-a',
      { mail: { provider: 'mock' } },
      { expectedVersion: version }
    );
    expect(await secrets.isSet('realm-a', 'mail.smtp.password')).toBe(true);

    expect(
      await refusedIssues(
        store.update(
          'realm-a',
          { mail: { provider: 'smtp' } },
          { expectedVersion: version + 1 }
        )
      )
    ).toEqual([
      {
        path: 'mail.smtp.password',
        message: 'must be given again when mail.provider changes',
      },
    ]);
    await store.update(
      'realm-a',
      { mail: { provider: 'smtp', smtp: { password: SECRET } } },
      { expectedVersion: version + 1 }
    );
  });

  it('leaves a gap the realm had alone: an update of another group, or one that brings no new gap, is taken', async () => {
    // Filled from an environment with no SMTP_PASSWORD: smtp, and no password.
    const { store, version } = await smtpRealmWith(false);

    await store.update(
      'realm-a',
      { password: { minScore: 4 } },
      { expectedVersion: version }
    );
    await store.update(
      'realm-a',
      { mail: { fromName: 'Example' } },
      { expectedVersion: version + 1 }
    );
    // A change of the server is taken too: no stored password can follow it.
    await store.update(
      'realm-a',
      { mail: { smtp: { host: 'smtp.elsewhere.example' } } },
      { expectedVersion: version + 2 }
    );
    // And a new gap is refused.
    expect(
      await refusedIssues(
        store.update(
          'realm-a',
          { mail: { smtp: { user: null } } },
          { expectedVersion: version + 3 }
        )
      )
    ).toEqual([
      {
        path: 'mail.smtp.user',
        message: 'is required when mail.provider is smtp',
      },
    ]);
  });

  it.each([
    ['a loopback address', '127.0.0.1'],
    ['a private address', '10.0.0.25'],
    ['a cloud metadata address', '169.254.169.254'],
    ['localhost', 'localhost'],
    ['a unique-local address', '[fd12:3456::25]'],
  ])('refuses %s as the smtp host a realm names', async (_kind, host) => {
    const { secrets } = workingSecrets();
    const { store, writes } = storeOver([realmWithPolicies()], secrets);

    const issues = await refusedIssues(
      store.update(
        'realm-a',
        {
          mail: {
            ...SMTP_TRANSPORT,
            smtp: { ...SMTP_TRANSPORT.smtp, host, password: SECRET },
          },
        },
        { expectedVersion: 3 }
      )
    );

    expect(issues.map((issue) => issue.path)).toEqual(['mail.smtp.host']);
    expect(issues[0]?.message).toMatch(
      /^must (be a public host|not be a cloud metadata address)/
    );
    expect(writes).toEqual([]);
  });

  it('takes a host the operator lists, but never a cloud metadata address', async () => {
    const { secrets } = workingSecrets();
    const memory = memoryStorage([realmWithPolicies()]);
    const store = createPolicyStore({
      storage: memory.storage,
      seeds: SEEDS,
      secrets,
      rules: realmPolicyRules({
        allowedSmtpHosts: ['LocalHost', '169.254.169.254'],
      }),
    });
    const transport = (host: string) => ({
      mail: {
        ...SMTP_TRANSPORT,
        smtp: { ...SMTP_TRANSPORT.smtp, host, password: SECRET },
      },
    });

    await store.update('realm-a', transport('localhost'), {
      expectedVersion: 3,
    });
    expect(
      await refusedIssues(
        store.update('realm-a', transport('169.254.169.254'), {
          expectedVersion: 4,
        })
      )
    ).toEqual([
      {
        path: 'mail.smtp.host',
        message: 'must not be a cloud metadata address',
      },
    ]);
    // Another host than the listed one is still refused.
    expect(
      (
        await refusedIssues(
          store.update('realm-a', transport('127.0.0.1'), {
            expectedVersion: 4,
          })
        )
      ).map((issue) => issue.path)
    ).toEqual(['mail.smtp.host']);
  });

  it('checks the host only when an update brings it in', async () => {
    // A realm the environment filled with a local relay: its other mail fields
    // still change; the connection checks the host each time it sends.
    const { secrets } = workingSecrets();
    const { store } = storeOver(
      [
        realmWithPolicies({
          document: {
            ...(structuredClone(SEEDS) as unknown as Record<string, unknown>),
            mail: {
              ...structuredClone(SEEDS.mail),
              ...SMTP_TRANSPORT,
              smtp: {
                ...SEEDS.mail.smtp,
                ...SMTP_TRANSPORT.smtp,
                host: 'localhost',
              },
            },
          },
        }),
      ],
      secrets
    );
    await store.update(
      'realm-a',
      { mail: { fromName: 'Example', smtp: { password: SECRET } } },
      { expectedVersion: 3 }
    );
  });

  it('fails closed on a server without a secret store: it cannot tell a secret unset', async () => {
    const { store, writes } = storeOver([realmWithPolicies()]);

    await expect(
      store.update('realm-a', { mail: SMTP_TRANSPORT }, { expectedVersion: 3 })
    ).rejects.toThrow(PolicySecretStoreUnavailableError);
    // An update of another group of a realm that sends through smtp asks the
    // same question, and is refused the same way, not with a missing password.
    const smtpRealm = realmWithPolicies({
      document: {
        ...(structuredClone(SEEDS) as unknown as Record<string, unknown>),
        mail: {
          ...structuredClone(SEEDS.mail),
          ...SMTP_TRANSPORT,
          smtp: { ...SEEDS.mail.smtp, ...SMTP_TRANSPORT.smtp },
        },
      },
    });
    const other = storeOver([smtpRealm]);
    await expect(
      other.store.update(
        'realm-a',
        { mail: { fromName: 'Example' } },
        { expectedVersion: 3 }
      )
    ).rejects.toThrow(PolicySecretStoreUnavailableError);
    expect([...writes, ...other.writes]).toEqual([]);
    // An update that changes nothing of mail asks nothing (review of #937).
    await other.store.update(
      'realm-a',
      { tokens: { accessTokenLifespanSeconds: 300 } },
      { expectedVersion: 3 }
    );
    // Mock asks nothing.
    await store.update(
      'realm-a',
      { mail: { provider: 'mock' } },
      { expectedVersion: 3 }
    );
  });

  it('runs no rule for another registry unless given one', async () => {
    const registry = createPolicyRegistry({ version: '1-rc.0' });
    registry.registerPolicyGroup('sample', {
      size: policyField(z.number().int(), {
        seedEnv: null,
        default: 1,
        direction: 'lower-is-stricter',
        securityWhen: 'never',
        effects: [],
        secret: false,
        environmentBound: false,
        doc: {
          summary: 'A size.',
          link: 'https://docs.qauth.dev/reference/realm-policies/',
        },
      }),
    });
    const rule = vi.fn(() => [
      { path: 'sample.size', message: 'is never right' },
    ]);
    const realm = realmWithPolicies({
      schemaVersion: '1-rc.0',
      document: { sample: { size: 1 } },
    });

    const plain = createPolicyStore({
      storage: memoryStorage([structuredClone(realm)]).storage,
      seeds: {},
      registry,
    });
    await plain.update(
      'realm-a',
      { sample: { size: 2 } },
      { expectedVersion: 3 }
    );

    const ruled = createPolicyStore({
      storage: memoryStorage([structuredClone(realm)]).storage,
      seeds: {},
      registry,
      rules: [rule],
    });
    expect(
      await refusedIssues(
        ruled.update('realm-a', { sample: { size: 2 } }, { expectedVersion: 3 })
      )
    ).toEqual([{ path: 'sample.size', message: 'is never right' }]);
    expect(rule).toHaveBeenCalledWith(
      { sample: { size: 2 } },
      expect.objectContaining({ isSet: expect.any(Function) })
    );
  });
});

describe('createPolicyStore — the representation (#529)', () => {
  it('shows passwordSet: true and never the password', async () => {
    const { secrets } = workingSecrets();
    const { store } = storeOver([realmWithPolicies()], secrets);
    await store.update(
      'realm-a',
      {
        mail: {
          ...SMTP_TRANSPORT,
          smtp: { ...SMTP_TRANSPORT.smtp, password: SECRET },
        },
      },
      { expectedVersion: 3 }
    );

    const representation = await store.representation('realm-a');

    const mail = representation?.policies['mail'] as Record<
      string,
      Record<string, unknown>
    >;
    expect(mail['smtp']).toEqual({
      host: 'smtp.example.com',
      port: 587,
      secure: true,
      user: 'mailer',
      passwordSet: true,
    });
    expect(mail['resend']).toEqual({ apiKeySet: false });
    expect(representation?.version).toBe(4);
    expect(stringsIn(representation)).not.toContain(SECRET);
    expect(JSON.stringify(representation)).not.toContain(SECRET);
  });

  it('refuses to guess without a secret store, and gives nothing for an unknown realm', async () => {
    const { store } = storeOver([realmWithPolicies()]);
    await expect(store.representation('realm-a')).rejects.toThrow(
      PolicySecretStoreUnavailableError
    );

    const { secrets } = workingSecrets();
    const withStore = storeOver([realmWithPolicies()], secrets);
    const mail = (await withStore.store.representation('realm-a'))?.policies[
      'mail'
    ] as Record<string, Record<string, unknown>>;
    expect(mail['smtp']?.['passwordSet']).toBe(false);
    expect(mail['resend']).toEqual({ apiKeySet: false });
    expect(
      await withStore.store.representation('no-such-realm')
    ).toBeUndefined();
  });
});

describe('createPolicyStore — the brute-force bounds of 1-rc.1 (#517)', () => {
  /** A realm whose 1-rc.0 policies hold the given brute-force values. */
  function realmOfRc0(bruteForce: Record<string, unknown>): MemoryRealm {
    const document = structuredClone(SEEDS) as unknown as Record<
      string,
      unknown
    >;
    document['bruteForce'] = {
      ...(document['bruteForce'] as object),
      ...bruteForce,
    };
    return realmWithPolicies({ schemaVersion: '1-rc.0', document });
  }

  it('reads a lockout 1-rc.0 stored above a day as a day, and the boot stores it so', async () => {
    const { store, rows } = storeOver([
      realmOfRc0({ lockoutSeconds: 172_800, windowSeconds: 90_000 }),
    ]);

    const snapshot = await store.get('realm-a');
    expect(snapshot?.schemaVersion).toBe(REALM_POLICY_SCHEMA_VERSION);
    expect(snapshot?.policies.bruteForce).toEqual({
      maxAttempts: 5,
      lockoutSeconds: 86_400,
    });

    const report = await store.seedRealms();
    // Through 1-rc.1 to this release's version: 1-rc.2 fills the stored
    // `null` error page from the seeds (#1118).
    expect(report.upgraded).toEqual([
      {
        realmId: 'realm-a',
        realmName: 'master',
        from: '1-rc.0',
        paths: ['ceremonyApp.errorPage'],
      },
    ]);
    const row = rows.get('realm-a');
    expect(row?.schemaVersion).toBe(REALM_POLICY_SCHEMA_VERSION);
    expect(row?.document['bruteForce']).toEqual({
      maxAttempts: 5,
      lockoutSeconds: 86_400,
    });
  });

  it('leaves a value within the bound as stored, and one the schema refuses refused', async () => {
    const within = storeOver([
      realmOfRc0({ lockoutSeconds: 1_800, windowSeconds: 86_400 }),
    ]);
    expect(
      (await within.store.get('realm-a'))?.policies.bruteForce
    ).toMatchObject({
      lockoutSeconds: 1_800,
    });

    const refused = storeOver([realmOfRc0({ lockoutSeconds: 'a day' })]);
    await expect(refused.store.get('realm-a')).rejects.toBeInstanceOf(
      PolicyValidationError
    );
  });

  it('refuses an update that sets more than a day, naming the path, writing nothing', async () => {
    const { store, writes } = storeOver([realmWithPolicies()]);

    const refusal = await store
      .update(
        'realm-a',
        { bruteForce: { lockoutSeconds: 86_401 } },
        { expectedVersion: 3 }
      )
      .catch((error: unknown) => error);

    expect(refusal).toBeInstanceOf(PolicyValidationError);
    expect(
      (refusal as PolicyValidationError).issues.map((issue) => issue.path)
    ).toEqual(['bruteForce.lockoutSeconds']);
    expect(writes).toHaveLength(0);
  });
});

describe('createPolicyStore — the one-time error page fill of 1-rc.2 (#1118)', () => {
  /** The seeds of a node whose environment sets `CEREMONY_APP_ERROR_PAGE` to `page`. */
  const seedsWith = (page?: string) =>
    defaultsFromEnv(
      page === undefined ? {} : { CEREMONY_APP_ERROR_PAGE: page }
    );

  /** A realm whose 1-rc.1 policies hold `errorPage`, or lack the field when it is `undefined`. */
  function realmOfRc1(errorPage: string | null | undefined): MemoryRealm {
    const document = structuredClone(SEEDS) as unknown as Record<
      string,
      unknown
    >;
    document['ceremonyApp'] = errorPage === undefined ? {} : { errorPage };
    return realmWithPolicies({ schemaVersion: '1-rc.1', document });
  }

  function storeWith(realm: MemoryRealm, page?: string) {
    const memory = memoryStorage([realm]);
    const store = createPolicyStore({
      storage: memory.storage,
      seeds: seedsWith(page),
    });
    return { ...memory, store };
  }

  it("fills a stored null from the key, once, and then keeps the row's value", async () => {
    const { store, rows } = storeWith(realmOfRc1(null), '/ui/error');

    expect((await store.get('realm-a'))?.policies.ceremonyApp.errorPage).toBe(
      '/ui/error'
    );
    expect((await store.seedRealms()).upgraded).toEqual([
      {
        realmId: 'realm-a',
        realmName: 'master',
        from: '1-rc.1',
        paths: ['ceremonyApp.errorPage'],
      },
    ]);
    const row = rows.get('realm-a');
    expect(row?.schemaVersion).toBe(REALM_POLICY_SCHEMA_VERSION);
    expect(row?.document['ceremonyApp']).toEqual({ errorPage: '/ui/error' });

    // A later boot, with another value, finds the realm complete at this
    // release's version, and leaves it as it is.
    const later = createPolicyStore({
      storage: memoryStorage([row as MemoryRealm]).storage,
      seeds: seedsWith('/ui/another-error'),
    });
    expect(await later.seedRealms()).toEqual({
      filled: [],
      completed: [],
      upgraded: [],
      skipped: [],
    });
    expect((await later.get('realm-a'))?.policies.ceremonyApp.errorPage).toBe(
      '/ui/error'
    );
  });

  it('stores null again when the key is unset', async () => {
    const { store, rows } = storeWith(realmOfRc1(null));

    await store.seedRealms();

    expect(rows.get('realm-a')?.document['ceremonyApp']).toEqual({
      errorPage: null,
    });
    expect(rows.get('realm-a')?.schemaVersion).toBe(
      REALM_POLICY_SCHEMA_VERSION
    );
  });

  it('keeps a stored path, whatever the key says', async () => {
    const { store, rows } = storeWith(realmOfRc1('/ui/kept'), '/ui/error');

    expect((await store.get('realm-a'))?.policies.ceremonyApp.errorPage).toBe(
      '/ui/kept'
    );
    expect((await store.seedRealms()).upgraded).toEqual([
      { realmId: 'realm-a', realmName: 'master', from: '1-rc.1', paths: [] },
    ]);
    expect(rows.get('realm-a')?.document['ceremonyApp']).toEqual({
      errorPage: '/ui/kept',
    });
  });

  it('fills a document that lacks the field, as any field a later release added', async () => {
    const { store, rows } = storeWith(realmOfRc1(undefined), '/ui/error');

    await store.seedRealms();

    expect(rows.get('realm-a')?.document['ceremonyApp']).toEqual({
      errorPage: '/ui/error',
    });
  });
});

describe('createPolicyStore — the workload issuer entries of 1-rc.3 (#526)', () => {
  const ENTRY = {
    issuer: 'https://ci.example.com',
    audience: 'qauth-admin',
    subject: 'repo:acme/infra:*',
    serviceAccount: 'ci-realm-import',
  };

  /** A realm whose 1-rc.2 policies list `workloadIssuers`. */
  function realmOfRc2(workloadIssuers: unknown[]): MemoryRealm {
    const document = structuredClone(SEEDS) as unknown as Record<
      string,
      unknown
    >;
    document['admin'] = {
      twoAdminMandatoryOperations: ['users.delete'],
      workloadIssuers,
    };
    return realmWithPolicies({ schemaVersion: '1-rc.2', document });
  }

  it('reads a stored issuer URL as no entry, and stores the realm so at the boot', async () => {
    const memory = memoryStorage([realmOfRc2(['https://ci.example.com'])]);
    const store = createPolicyStore({
      storage: memory.storage,
      seeds: defaultsFromEnv({}),
    });

    expect((await store.get('realm-a'))?.policies.admin).toEqual({
      twoAdminMandatoryOperations: ['users.delete'],
      workloadIssuers: [],
    });
    expect((await store.seedRealms()).upgraded).toEqual([
      // No field takes its seed: the list is emptied, not removed.
      { realmId: 'realm-a', realmName: 'master', from: '1-rc.2', paths: [] },
    ]);
    const row = memory.rows.get('realm-a');
    expect(row?.schemaVersion).toBe(REALM_POLICY_SCHEMA_VERSION);
    expect(row?.document['admin']).toEqual({
      twoAdminMandatoryOperations: ['users.delete'],
      workloadIssuers: [],
    });
  });

  it('takes an entry once it is written under 1-rc.3', async () => {
    const memory = memoryStorage([realmOfRc2([])]);
    const store = createPolicyStore({
      storage: memory.storage,
      seeds: defaultsFromEnv({}),
    });
    await store.seedRealms();
    const current = await store.get('realm-a');

    await store.update(
      'realm-a',
      { admin: { workloadIssuers: [ENTRY] } },
      { expectedVersion: current?.version ?? 0 }
    );

    expect(
      (await store.get('realm-a'))?.policies.admin.workloadIssuers
    ).toEqual([ENTRY]);
  });
});

describe('createPolicyStore — the update guard (#517)', () => {
  const SMTP_PATCH = {
    mail: {
      provider: 'smtp',
      fromAddress: 'no-reply@example.com',
      smtp: {
        host: 'smtp.example.com',
        port: 587,
        user: 'mailer',
        password: SECRET,
      },
    },
    password: { minScore: 1 },
  };

  it('hands the guard the change in the update’s transaction, before anything is written', async () => {
    const { secrets, puts } = memorySecrets();
    const { store, writes } = storeOver([realmWithPolicies()], secrets);
    const seen: { change: RealmPolicyChange; written: number; put: number }[] =
      [];

    await store.update('realm-a', SMTP_PATCH, {
      expectedVersion: 3,
      guard: (change) => {
        seen.push({ change, written: writes.length, put: puts.length });
      },
    });

    expect(seen).toHaveLength(1);
    const [first] = seen;
    assert.isDefined(first);
    const { change, written, put } = first;
    expect([written, put]).toEqual([0, 0]);
    expect(change.realmId).toBe('realm-a');
    expect(change.version).toBe(3);
    expect(change.before['password']).toMatchObject({ minScore: 3 });
    expect(change.after['password']).toMatchObject({ minScore: 1 });
    expect(
      change.diff.changes.map((entry) => [entry.path, entry.class])
    ).toEqual([
      ['password.minScore', 'security'],
      ['mail.provider', 'security'],
      ['mail.fromAddress', 'security'],
      ['mail.smtp.host', 'security'],
      ['mail.smtp.port', 'security'],
      ['mail.smtp.user', 'security'],
      ['mail.smtp.password', 'security'],
    ]);
    expect(change.diff.changes.at(-1)).toMatchObject({
      before: false,
      after: true,
      secret: true,
    });
    expect(stringsIn(change)).not.toContain(SECRET);
    expect(Object.isFrozen(change.diff)).toBe(true);
    expect(Object.isFrozen(change.after)).toBe(true);
  });

  it('writes nothing, and sets no secret, when the guard throws', async () => {
    const { secrets, puts } = memorySecrets();
    const { store, writes, rows } = storeOver([realmWithPolicies()], secrets);
    const refusal = new Error(
      'the change needs more than the request was authorized for'
    );

    await expect(
      store.update('realm-a', SMTP_PATCH, {
        expectedVersion: 3,
        guard: async () => {
          throw refusal;
        },
      })
    ).rejects.toBe(refusal);

    expect(writes).toHaveLength(0);
    expect(puts).toHaveLength(0);
    expect(rows.get('realm-a')?.version).toBe(3);
  });

  it('is not called for an update the schema refuses', async () => {
    const { store } = storeOver([realmWithPolicies()]);
    const guard = vi.fn();

    await expect(
      store.update(
        'realm-a',
        { password: { minScore: 9 } },
        { expectedVersion: 3, guard }
      )
    ).rejects.toBeInstanceOf(PolicyValidationError);
    expect(guard).not.toHaveBeenCalled();
  });
});

describe('createPolicyStore — check, the update without its write (#589)', () => {
  it('refuses what the update refuses, with the same issues, and writes nothing', async () => {
    const { secrets } = workingSecrets();
    const { store, writes, locks } = storeOver([realmWithPolicies()], secrets);
    // The update's answers, from a store of its own.
    const reference = storeOver(
      [realmWithPolicies()],
      workingSecrets().secrets
    ).store;

    for (const patch of [
      { mail: SMTP_TRANSPORT },
      { mail: { provider: 'smtp', smtp: { password: SECRET } } },
      { password: { minScore: 9 } },
      { tokens: { lifetime: 5 } },
    ]) {
      const byUpdate = await reference
        .update('realm-a', patch, { expectedVersion: 3 })
        .catch((error: unknown) => error);
      const byCheck = await store
        .check('realm-a', patch)
        .catch((error: unknown) => error);
      expect(byCheck, JSON.stringify(patch)).toBeInstanceOf(
        PolicyValidationError
      );
      expect((byCheck as PolicyValidationError).issues).toEqual(
        (byUpdate as PolicyValidationError).issues
      );
    }
    await expect(store.check('realm-a', [])).rejects.toBeInstanceOf(
      PolicyValidationError
    );
    await expect(store.check('nowhere', {})).rejects.toBeInstanceOf(
      RealmPolicyNotFoundError
    );
    expect(writes).toEqual([]);
    expect(locks).toEqual([]);
    expect(await secrets.isSet('realm-a', 'mail.smtp.password')).toBe(false);
  });

  it('takes what the update takes, writing nothing', async () => {
    const { store, writes, rows } = storeOver([realmWithPolicies()]);
    const before = structuredClone(rows.get('realm-a'));

    await expect(
      store.check('realm-a', { tokens: { accessTokenLifespanSeconds: 300 } })
    ).resolves.toBeUndefined();
    await expect(store.check('realm-a', {})).resolves.toBeUndefined();
    expect(writes).toEqual([]);
    expect(rows.get('realm-a')).toEqual(before);
  });

  it('judges a secret member by whether it sets or clears the secret, never reading the value', async () => {
    const { secrets, rows: secretRows } = workingSecrets();
    const { store, writes } = storeOver([realmWithPolicies()], secrets);
    const smtp = (password: unknown) => ({
      mail: { ...SMTP_TRANSPORT, smtp: { ...SMTP_TRANSPORT.smtp, password } },
    });

    // A value still sealed, which the update would refuse unopened, sets it.
    await expect(
      store.check('realm-a', smtp({ sealed: 'v1.kid.x.y' }))
    ).resolves.toBeUndefined();
    await expect(store.check('realm-a', smtp(SECRET))).resolves.toBeUndefined();
    // Cleared, smtp has no password.
    await expect(store.check('realm-a', smtp(null))).rejects.toMatchObject({
      issues: [
        {
          path: 'mail.smtp.password',
          message: 'must be set when mail.provider is smtp',
        },
      ],
    });
    expect(writes).toEqual([]);
    expect(secretRows.size).toBe(0);
  });

  it('refuses a secret member while there is no secret store, as the update does', async () => {
    const { store } = storeOver([realmWithPolicies()]);

    await expect(
      store.check('realm-a', {
        mail: { smtp: { password: { sealed: 'v1.kid.x.y' } } },
      })
    ).rejects.toBeInstanceOf(PolicySecretStoreUnavailableError);
  });

  it('refuses policies of a later schema version, as the update does', async () => {
    const { store } = storeOver([
      realmWithPolicies({ schemaVersion: '1-rc.99' }),
    ]);

    await expect(store.check('realm-a', {})).rejects.toMatchObject({
      name: expect.any(String),
      storedVersion: '1-rc.99',
      reason: 'newer',
    });
    await expect(store.check('realm-a', {})).rejects.toBeInstanceOf(
      PolicySchemaVersionError
    );
  });

  it('reads in the transaction it is given', async () => {
    const { store, transactions } = storeOver([realmWithPolicies()]);
    const outer: Tx = { id: 200 };

    await store.check('realm-a', {}, { tx: outer });

    expect(transactions).toEqual([outer]);
  });
});

describe('the passkeys of the operator realm (#1504)', () => {
  const without = { signIn: { methods: ['password', 'upstream'] } };
  const lockedOut = [
    {
      path: 'signIn.methods',
      message: expect.stringMatching(/^must keep passkey/),
    },
  ];

  it('are not taken away: its admins sign in and approve with nothing else', async () => {
    const { store, writes } = storeOver([
      realmWithPolicies({ isOperator: true }),
    ]);

    expect(
      await refusedIssues(
        store.update('realm-a', without, { expectedVersion: 3 })
      )
    ).toEqual(lockedOut);
    // The admin API's preview refuses what the save would.
    expect(await refusedIssues(store.check('realm-a', without))).toEqual(
      lockedOut
    );
    expect(writes).toEqual([]);

    // Any other method may go.
    const updated = await store.update(
      'realm-a',
      { signIn: { methods: ['passkey'] } },
      { expectedVersion: 3 }
    );
    expect(updated.policies.signIn.methods).toEqual(['passkey']);
  });

  it('are another realm’s to turn off: the operator realm’s admins can turn them on again', async () => {
    const { store } = storeOver([realmWithPolicies()]);
    const updated = await store.update('realm-a', without, {
      expectedVersion: 3,
    });
    expect(updated.policies.signIn.methods).toEqual(['password', 'upstream']);
  });

  it('do not keep a realm that lacks them from its other settings', async () => {
    const document = structuredClone(SEEDS) as unknown as Record<
      string,
      unknown
    >;
    document['signIn'] = {
      ...structuredClone(SEEDS.signIn),
      methods: ['password'],
    };
    const { store } = storeOver([
      realmWithPolicies({ isOperator: true, document }),
    ]);
    const updated = await store.update(
      'realm-a',
      { signIn: { passkeyFirst: false } },
      { expectedVersion: 3 }
    );
    expect(updated.policies.signIn).toMatchObject({
      methods: ['password'],
      passkeyFirst: false,
    });
  });
});
