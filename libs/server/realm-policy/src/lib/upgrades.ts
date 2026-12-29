import {
  MAX_FAILED_LOGIN_ATTEMPTS,
  MIN_FAILED_LOGIN_LOCKOUT_SECONDS,
} from '@qauth-labs/server-config';

import { PolicyDefinitionError } from './field';
import { STEP_UP_FRESH_SIGN_IN_MIN_SECONDS } from './groups/sign-in';
import { compareSchemaVersions, isPolicySchemaVersion } from './version';

/**
 * The upgrades of stored realm policies (#908): how a document an earlier
 * release stored under an older schema version reads under a later one.
 *
 * The realm row keeps its policies under the schema version they were written
 * in (`policy_schema_version`), and a release that changes the version
 * (`REALM_POLICY_SCHEMA_VERSION`) does not rewrite them. So it ships an
 * upgrade from the version before it, and the policy store applies the
 * upgrades from a document's version to its own when it reads one: the
 * document reads as it would had this release written it, and the next write
 * (the boot's `seedRealms`, or an update) stores it under this release's
 * version. A document of an older version the upgrades do not reach is
 * refused: read with the new schema, a renamed field would read as its seed,
 * which may be looser than what the realm stored.
 */

/** One version change of the realm policy schema, and how a document of the old version reads under the new one. */
export interface PolicySchemaUpgrade {
  /** The version of the documents it reads. */
  readonly from: string;
  /** The version of the documents it gives: the next one, later than `from`. */
  readonly to: string;
  /**
   * The document of version `to` that `document`, of version `from`, stands
   * for. It gets a copy, which it may change and return.
   *
   * Never looser than stored: a renamed field keeps its value, a narrowed one
   * takes the nearest value the new schema accepts that is as strict or
   * stricter, a removed one is removed. A member it does not know (a group a
   * later release registered within `from`) is left as it is, and so is a
   * field it does not change; a field it does not set takes its seed, as in
   * any stored document. A stored document holds no secret field, so an
   * upgrade cannot move one.
   */
  readonly upgrade: (
    document: Record<string, unknown>
  ) => Record<string, unknown>;
}

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' &&
  value !== null &&
  !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype ||
    Object.getPrototypeOf(value) === null);

/** The brute-force fields 1-rc.1 bounds, and their bounds: a day, whatever a later version says. */
const BRUTE_FORCE_BOUNDS: readonly (readonly [string, number])[] = [
  ['windowSeconds', 86_400],
  ['lockoutSeconds', 86_400],
];

/**
 * 1-rc.0 to 1-rc.1 (#517): `bruteForce.windowSeconds` and
 * `bruteForce.lockoutSeconds` are at most a day. A stored number above the
 * bound reads as the bound. Higher is stricter for both, so no value the new
 * schema accepts is as strict as the stored one: this is the one upgrade that
 * loosens, named in the release note (`version.ts`, rule 2). Any other value
 * is left as it is, so one the schema refuses is still refused.
 */
export const BRUTE_FORCE_BOUND_UPGRADE: PolicySchemaUpgrade = Object.freeze({
  from: '1-rc.0',
  to: '1-rc.1',
  upgrade(document: Record<string, unknown>): Record<string, unknown> {
    const group = document['bruteForce'];
    if (!isPlainObject(group)) return document;
    for (const [name, bound] of BRUTE_FORCE_BOUNDS) {
      const value = group[name];
      if (typeof value === 'number' && Number.isFinite(value) && value > bound)
        group[name] = bound;
    }
    return document;
  },
});

/**
 * 1-rc.1 to 1-rc.2 (#1118): the one-time fill of the ceremony app's error
 * page. QAuth 0.2.4 added `ceremonyApp.errorPage` with no seed key, so its
 * first boot stored `null` in every realm, and `CEREMONY_APP_ERROR_PAGE`,
 * which 0.2.5 adds, would never reach a realm that ran 0.2.4. A stored
 * `null` is dropped here, so the field reads as missing and takes its seed:
 * the key's value when the environment sets it, `null` again when not. The
 * boot's `seedRealms` writes the result under 1-rc.2, once per realm; from
 * then on the realm row owns the field, and the key reaches it no more.
 *
 * A realm whose `null` an admin set on purpose takes the key's value too,
 * once, when the key is set. The field is not ordered and no change of it
 * is a security operation, so this loosens nothing. A stored path, and a
 * value the schema refuses, are left as they are: the path stays, and the
 * refused value is still refused.
 */
export const CEREMONY_APP_ERROR_PAGE_FILL_UPGRADE: PolicySchemaUpgrade =
  Object.freeze({
    from: '1-rc.1',
    to: '1-rc.2',
    upgrade(document: Record<string, unknown>): Record<string, unknown> {
      const group = document['ceremonyApp'];
      if (
        isPlainObject(group) &&
        Object.hasOwn(group, 'errorPage') &&
        group['errorPage'] === null
      ) {
        delete group['errorPage'];
      }
      return document;
    },
  });

/**
 * 1-rc.2 to 1-rc.3 (#526): an entry of `admin.workloadIssuers` is no longer
 * an issuer URL but an object naming the issuer, the audience and the
 * subject a CI workload token must carry, and the service account it acts
 * as. A URL alone names none of those, and nothing read the field before
 * 1-rc.3, so a stored URL entry is removed rather than carried over: fewer
 * entries is stricter, and a realm that listed an issuer trusts none until
 * an admin writes its entries. A value that is not a list, and an entry that
 * is not a string, are left as they are, so one the schema refuses is still
 * refused.
 */
export const WORKLOAD_ISSUER_ENTRIES_UPGRADE: PolicySchemaUpgrade =
  Object.freeze({
    from: '1-rc.2',
    to: '1-rc.3',
    upgrade(document: Record<string, unknown>): Record<string, unknown> {
      const group = document['admin'];
      if (!isPlainObject(group)) return document;
      const issuers = group['workloadIssuers'];
      if (Array.isArray(issuers)) {
        group['workloadIssuers'] = issuers.filter(
          (entry) => typeof entry !== 'string'
        );
      }
      return document;
    },
  });

/**
 * A brute-force floor, field by field: the strict end a stored value is raised
 * or lowered to. Higher is stricter for the window and the lockout, lower for
 * the attempts.
 */
type BruteForceFloor = readonly (readonly [
  string,
  'at-least' | 'at-most',
  number,
])[];

/** Move each stored number of `group` that is past `floor` to it, and leave any other value. */
function raiseToFloor(
  group: Record<string, unknown>,
  floor: BruteForceFloor
): void {
  for (const [name, side, bound] of floor) {
    const value = group[name];
    if (typeof value !== 'number' || !Number.isFinite(value)) continue;
    if (side === 'at-least' ? value < bound : value > bound)
      group[name] = bound;
  }
}

/** The floor 1-rc.4 sets. */
const BRUTE_FORCE_FLOOR: BruteForceFloor = [
  ['maxAttempts', 'at-most', 100],
  ['windowSeconds', 'at-least', 60],
  ['lockoutSeconds', 'at-least', 60],
];

/**
 * 1-rc.3 to 1-rc.4 (#696): the brute-force floor of ADR-020 §3. At most 100
 * attempts, a window and a lockout of at least 60 seconds. A stored value
 * past the floor reads as the floor, which is stricter: fewer attempts, a
 * longer window, a longer lockout. A previous release's node reads the result
 * as it reads any stricter value, so the change may roll. Any other value is
 * left as it is, so one the schema refuses is still refused.
 */
export const BRUTE_FORCE_FLOOR_UPGRADE: PolicySchemaUpgrade = Object.freeze({
  from: '1-rc.3',
  to: '1-rc.4',
  upgrade(document: Record<string, unknown>): Record<string, unknown> {
    const group = document['bruteForce'];
    if (isPlainObject(group)) raiseToFloor(group, BRUTE_FORCE_FLOOR);
    return document;
  },
});

/**
 * 1-rc.4 to 1-rc.5 (#1504): `signIn.stepUp.freshSignInSeconds` is at least 60.
 * A stored number under it reads as 60. Lower is stricter, so no value the new
 * schema accepts is as strict as the stored one, and this loosens it, named in
 * the release note (`version.ts`, rule 2). Nothing read the field before
 * 1-rc.5: every sign-in counted as fresh for 120 seconds, so no step-up gets
 * looser than it was. Any other value is left as it is, so one the schema
 * refuses is still refused.
 */
export const STEP_UP_WINDOW_FLOOR_UPGRADE: PolicySchemaUpgrade = Object.freeze({
  from: '1-rc.4',
  to: '1-rc.5',
  upgrade(document: Record<string, unknown>): Record<string, unknown> {
    const group = document['signIn'];
    const stepUp = isPlainObject(group) ? group['stepUp'] : undefined;
    if (!isPlainObject(stepUp)) return document;
    const value = stepUp['freshSignInSeconds'];
    if (
      typeof value === 'number' &&
      Number.isFinite(value) &&
      value < STEP_UP_FRESH_SIGN_IN_MIN_SECONDS
    ) {
      stepUp['freshSignInSeconds'] = STEP_UP_FRESH_SIGN_IN_MIN_SECONDS;
    }
    return document;
  },
});

/**
 * 1-rc.5 to 1-rc.6 (#1094): a new realm's user profile schema starts with the
 * person's display name, which the person edits. A realm that stored no schema
 * had none, so it is written down as it was: with no field. Left to take the
 * new default, an upgrade would add a page to the realm's sign-ups and let
 * people change the name its admins had given them. A stored schema, empty or
 * not, and a value the schema refuses are left as they are.
 */
export const DISPLAY_NAME_FIELD_UPGRADE: PolicySchemaUpgrade = Object.freeze({
  from: '1-rc.5',
  to: '1-rc.6',
  upgrade(document: Record<string, unknown>): Record<string, unknown> {
    const group = document['userProfile'];
    if (group === undefined) document['userProfile'] = { fields: [] };
    else if (isPlainObject(group) && !Object.hasOwn(group, 'fields'))
      group['fields'] = [];
    return document;
  },
});

/** The floor 1-rc.7 sets: the password failure ladder's own numbers. */
const PASSWORD_LADDER_FLOOR: BruteForceFloor = [
  ['maxAttempts', 'at-most', MAX_FAILED_LOGIN_ATTEMPTS],
  ['lockoutSeconds', 'at-least', MIN_FAILED_LOGIN_LOCKOUT_SECONDS],
];

/**
 * 1-rc.6 to 1-rc.7 (#1603, ADR-017 Decision 7): the `bruteForce` group rules
 * the sign-in engine's password ladder, which nothing turns off and which
 * counts wrong passwords in a row. So `bruteForce.enabled` and
 * `bruteForce.windowSeconds`, which mean nothing on it, are removed, and the
 * two that are left get its own numbers as their floor: at most 5 attempts and
 * a longest wait of at least 900 seconds. A stored value past the floor reads
 * as the floor, which is stricter, and what every sign-in of the realm met
 * before. Any other value is left as it is, so one the schema refuses is still
 * refused.
 */
export const PASSWORD_LADDER_UPGRADE: PolicySchemaUpgrade = Object.freeze({
  from: '1-rc.6',
  to: '1-rc.7',
  upgrade(document: Record<string, unknown>): Record<string, unknown> {
    const group = document['bruteForce'];
    if (!isPlainObject(group)) return document;
    delete group['enabled'];
    delete group['windowSeconds'];
    raiseToFloor(group, PASSWORD_LADDER_FLOOR);
    return document;
  },
});

/** The messages 1-rc.8 takes from the overrides: each key, and every key under it. */
const NEWLY_PROTECTED_MESSAGES: readonly string[] = [
  'account.connected-apps.scope',
  'account.connected-apps.scopes',
  'account.connected-apps.remove',
  'account.action.confirm',
  'account.deletion',
  'account.linked-sign-ins.what',
  'account.linked-sign-ins.remove',
  'account.linked-sign-ins.wallet.remove',
  'account.passkeys.remove',
  'account.recovery-codes.regenerate',
  'account.security-log.report',
  'account.sessions.everywhere',
  'account.totp.remove',
  'ui.confirm-dialog',
];

/**
 * 1-rc.7 to 1-rc.8 (#1508): an override reaches no message that says what a
 * connected app may do, or that asks the person to confirm a security change
 * (`groups/localization.ts`). A stored override of one is removed, so the page
 * shows QAuth's own words; a locale left with none is removed with it. A
 * member that is no such key, and a value the schema refuses, are left as they
 * are. A previous release's node reads the result as it reads any overrides,
 * so the change may roll.
 */
export const PROTECTED_MESSAGES_UPGRADE: PolicySchemaUpgrade = Object.freeze({
  from: '1-rc.7',
  to: '1-rc.8',
  upgrade(document: Record<string, unknown>): Record<string, unknown> {
    const group = document['localization'];
    const overrides = isPlainObject(group) ? group['overrides'] : undefined;
    if (!isPlainObject(overrides)) return document;
    for (const [locale, messages] of Object.entries(overrides)) {
      if (!isPlainObject(messages)) continue;
      const taken = Object.keys(messages).filter((key) =>
        NEWLY_PROTECTED_MESSAGES.some(
          (name) => key === name || key.startsWith(`${name}.`)
        )
      );
      for (const key of taken) delete messages[key];
      if (taken.length > 0 && Object.keys(messages).length === 0)
        delete overrides[locale];
    }
    return document;
  },
});

/**
 * The upgrades of QAuth's realm policy registry, one per version change,
 * oldest first, from {@link FIRST_REALM_POLICY_SCHEMA_VERSION}. The release
 * that changes `REALM_POLICY_SCHEMA_VERSION` appends its upgrade here, and the
 * contract test holds it to that.
 */
export const REALM_POLICY_UPGRADES: readonly PolicySchemaUpgrade[] =
  Object.freeze([
    BRUTE_FORCE_BOUND_UPGRADE,
    CEREMONY_APP_ERROR_PAGE_FILL_UPGRADE,
    WORKLOAD_ISSUER_ENTRIES_UPGRADE,
    BRUTE_FORCE_FLOOR_UPGRADE,
    STEP_UP_WINDOW_FLOOR_UPGRADE,
    DISPLAY_NAME_FIELD_UPGRADE,
    PASSWORD_LADDER_UPGRADE,
    PROTECTED_MESSAGES_UPGRADE,
  ]);

/**
 * The upgrades that lead from each older version to `target`, in the order
 * they apply: what the policy store reads a stored document with.
 *
 * @throws PolicyDefinitionError when an upgrade names a version that is not
 *   one, goes back or nowhere, goes past `target`, shares its `from` with
 *   another, or leads to a version from which no upgrade reaches `target`
 */
export function upgradePathsTo(
  upgrades: readonly PolicySchemaUpgrade[],
  target: string
): ReadonlyMap<string, readonly PolicySchemaUpgrade[]> {
  const byFrom = new Map<string, PolicySchemaUpgrade>();
  for (const upgrade of upgrades) {
    const { from, to } = upgrade;
    if (!isPolicySchemaVersion(from) || !isPolicySchemaVersion(to)) {
      throw new PolicyDefinitionError(
        `An upgrade of the realm policies goes from and to policy schema versions, not "${String(from)}" and "${String(to)}"`
      );
    }
    if (typeof upgrade.upgrade !== 'function') {
      throw new PolicyDefinitionError(
        `The upgrade from ${from} has no upgrade function`
      );
    }
    if (compareSchemaVersions(from, to) >= 0) {
      throw new PolicyDefinitionError(
        `The upgrade from ${from} to ${to} does not go forward`
      );
    }
    if (compareSchemaVersions(to, target) > 0) {
      throw new PolicyDefinitionError(
        `The upgrade from ${from} to ${to} goes past the registry's version, ${target}`
      );
    }
    if (byFrom.has(from)) {
      throw new PolicyDefinitionError(
        `Two upgrades of the realm policies go from ${from}`
      );
    }
    byFrom.set(from, Object.freeze({ ...upgrade }));
  }

  const paths = new Map<string, readonly PolicySchemaUpgrade[]>();
  for (const from of byFrom.keys()) {
    const steps: PolicySchemaUpgrade[] = [];
    let version = from;
    // Every step goes forward and no further than `target`, so the walk ends.
    while (version !== target) {
      const step = byFrom.get(version);
      if (step === undefined) {
        throw new PolicyDefinitionError(
          `The upgrades of the realm policies lead from ${from} to ${version}, and none from there to ${target}`
        );
      }
      steps.push(step);
      version = step.to;
    }
    paths.set(from, Object.freeze(steps));
  }
  return paths;
}
