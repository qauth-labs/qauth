/**
 * TEST SUPPORT: the realm policies as the fake operator realm holds them, for
 * the console's settings screens (#678, #680, #695): one policy document per
 * realm, made from the defaults the generated settings metadata gives every
 * setting (`@qauth-labs/shared-admin-settings`), merged with a JSON Merge
 * Patch (RFC 7396) as the admin API's `realms.policies.update` merges one,
 * and each change judged as its preview judges it: which way it moves, by the
 * setting's direction, and whether it is a security change, by its
 * `securityWhen`.
 *
 * A secret (`mail.smtp.password`) is held as whether it is set alone: the
 * representation shows `<name>Set`, and a patch sets it only with a value
 * `secrets.seal` sealed for that member of `realms.policies.update` in the
 * realm (`{ sealed }`), or clears it with `null`. Never its value.
 *
 * The rules are the admin API's, kept to what a screen shows: a refusal names
 * the code the API answers. The JSON is imported by its path, with an import
 * attribute, so Node's type stripping runs this file too (`checks/serve.mts`).
 * Erasable TypeScript only. Never shipped.
 */
import realmPolicySettings from '@qauth-labs/shared-admin-settings/src/lib/realm-policy-settings.json' with { type: 'json' };

/** One setting of the metadata, the members the fake reads. */
interface FakeSetting {
  readonly path: string;
  readonly default: unknown;
  readonly secret: boolean;
  readonly direction: string;
  readonly order?: readonly string[];
  readonly securityWhen: string;
  readonly effects: readonly string[];
}

/** Which way one change moves. */
export type FakeChangeDirection = 'tightening' | 'loosening' | 'neutral';

/** One change of a patch, as the admin API's preview lists it. */
export interface FakePolicyChange {
  readonly path: string;
  readonly before: unknown;
  readonly after: unknown;
  readonly direction: FakeChangeDirection;
  readonly class: 'write' | 'security';
  readonly effects: readonly string[];
  readonly secret: boolean;
}

/** What a patch does to a realm's policies, or why the admin API refuses it. */
export type FakePolicyDiff =
  | {
      readonly kind: 'diff';
      readonly changes: readonly FakePolicyChange[];
      /** The strictest class of the patch: `security` when any change is one. */
      readonly class: 'write' | 'security';
      /** Apply the patch. */
      apply(): void;
    }
  | {
      readonly kind: 'refused';
      readonly status: number;
      readonly code: string;
    };

export interface FakeRealmPolicies {
  /** The realm's policies as the admin API represents them: every setting, each secret as `<name>Set`. */
  representation(realmId: string): Record<string, unknown>;
  /** The stored value at a setting's dotted path. */
  valueOf(realmId: string, path: string): unknown;
  /** Store `value` at a setting's dotted path, as the realm's seed does. */
  seed(realmId: string, path: string, value: unknown): void;
  /** What `patch` would change on the realm, judged as the preview judges it. */
  diff(realmId: string, patch: unknown): FakePolicyDiff;
  /**
   * Seal `value` for `member` of `operation` in the realm, as `secrets.seal` does: an opaque
   * value that opens only in a request of that operation, at that member, on that realm.
   */
  seal(realmId: string, operation: string, member: string): string;
}

const SETTINGS: readonly FakeSetting[] = (
  realmPolicySettings as { readonly settings: readonly FakeSetting[] }
).settings;

const BY_PATH: ReadonlyMap<string, FakeSetting> = new Map(
  SETTINGS.map((setting) => [setting.path, setting])
);

/** Every group a setting sits in, by its dotted path: `mail`, `mail.smtp`. */
const GROUPS: ReadonlySet<string> = new Set(
  SETTINGS.flatMap((setting) => {
    const segments = setting.path.split('.');
    return segments
      .slice(1)
      .map((_, index) => segments.slice(0, index + 1).join('.'));
  })
);

/** The operation and the members a value sealed for a realm policy secret names. */
const POLICY_UPDATE = 'realms.policies.update';

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** `value` as JSON with each object's keys in order, so `{a, b}` and `{b, a}` compare equal. */
function canonical(value: unknown): string {
  return JSON.stringify(value ?? null, (_key, member: unknown) =>
    isPlainObject(member)
      ? Object.fromEntries(
          Object.entries(member).sort(([a], [b]) =>
            a < b ? -1 : a > b ? 1 : 0
          )
        )
      : member
  );
}

const isNumber = (value: unknown): value is number =>
  typeof value === 'number' && Number.isFinite(value);

/** A list's entries, by their canonical JSON, or `undefined` for no list. */
const entriesOf = (value: unknown): Set<string> | undefined =>
  Array.isArray(value) ? new Set(value.map(canonical)) : undefined;

const isSubsetOf = (a: ReadonlySet<string>, b: ReadonlySet<string>): boolean =>
  [...a].every((entry) => b.has(entry));

/**
 * The direction of a change from `before` to `after` under `setting`'s direction, as the admin
 * API's `compareDirection` places it: fail closed, so a change it cannot place (a number to or
 * from `null`, a value of the wrong type) loosens.
 */
function directionOf(
  setting: FakeSetting,
  before: unknown,
  after: unknown
): FakeChangeDirection {
  switch (setting.direction) {
    case 'opaque':
      return 'neutral';
    case 'lower-is-stricter':
    case 'higher-is-stricter': {
      if (!isNumber(before) || !isNumber(after) || before === after)
        return 'loosening';
      const lower = after < before;
      return lower === (setting.direction === 'lower-is-stricter')
        ? 'tightening'
        : 'loosening';
    }
    case 'true-is-stricter':
    case 'false-is-stricter': {
      if (
        typeof before !== 'boolean' ||
        typeof after !== 'boolean' ||
        before === after
      ) {
        return 'loosening';
      }
      return after === (setting.direction === 'true-is-stricter')
        ? 'tightening'
        : 'loosening';
    }
    case 'ordered': {
      const order = setting.order ?? [];
      const from = order.indexOf(before as string);
      const to = order.indexOf(after as string);
      if (from === -1 || to === -1 || from === to) return 'loosening';
      return to > from ? 'tightening' : 'loosening';
    }
    case 'subset-is-stricter':
    case 'superset-is-stricter': {
      const a = entriesOf(before);
      const b = entriesOf(after);
      if (a === undefined || b === undefined) return 'loosening';
      const tightens =
        setting.direction === 'subset-is-stricter'
          ? isSubsetOf(b, a)
          : isSubsetOf(a, b);
      return tightens ? 'tightening' : 'loosening';
    }
    default:
      return 'loosening';
  }
}

/** The class of one change, as the admin API's `changeClassOf` gives it. */
function classOf(
  setting: FakeSetting,
  direction: FakeChangeDirection
): 'write' | 'security' {
  if (setting.securityWhen === 'never') return 'write';
  if (setting.securityWhen === 'loosening')
    return direction === 'tightening' ? 'write' : 'security';
  return 'security';
}

function valueAt(document: unknown, path: string): unknown {
  let node = document;
  for (const segment of path.split('.')) {
    if (!isPlainObject(node) || !Object.hasOwn(node, segment)) return undefined;
    node = node[segment];
  }
  return node;
}

function setAt(
  document: Record<string, unknown>,
  path: string,
  value: unknown
): void {
  const segments = path.split('.');
  let node = document;
  for (const segment of segments.slice(0, -1)) {
    if (!isPlainObject(node[segment])) node[segment] = {};
    node = node[segment] as Record<string, unknown>;
  }
  node[segments[segments.length - 1] as string] = value;
}

/** RFC 7396 JSON Merge Patch of `target` with `patch`: a copy. */
function mergePatch(target: unknown, patch: unknown): unknown {
  if (!isPlainObject(patch)) return structuredClone(patch);
  const result: Record<string, unknown> = isPlainObject(target)
    ? structuredClone(target)
    : {};
  for (const [name, value] of Object.entries(patch)) {
    if (value === null) delete result[name];
    else result[name] = mergePatch(result[name], value);
  }
  return result;
}

/** A document with every setting at its default, secrets left out. */
function defaults(): Record<string, unknown> {
  const document: Record<string, unknown> = {};
  for (const setting of SETTINGS) {
    if (!setting.secret)
      setAt(document, setting.path, structuredClone(setting.default));
  }
  return document;
}

/** A member of the patch outside the realm policies' groups and settings; `undefined` when none. */
function unknownMember(
  patch: Record<string, unknown>,
  prefix = ''
): string | undefined {
  for (const [name, value] of Object.entries(patch)) {
    const path = prefix === '' ? name : `${prefix}.${name}`;
    if (name === '__proto__') return path;
    if (BY_PATH.has(path)) continue;
    if (GROUPS.has(path) && isPlainObject(value)) {
      const inner = unknownMember(value, path);
      if (inner !== undefined) return inner;
      continue;
    }
    return path;
  }
  return undefined;
}

/** A brand colour: `#` and six lower-case hex digits. */
const BRAND_COLOR = /^#[0-9a-f]{6}$/;

/** The WCAG 2.2 contrast ratio of two brand colours. */
function contrast(a: string, b: string): number {
  const luminance = (hex: string) =>
    [1, 3, 5]
      .map((offset) => Number.parseInt(hex.slice(offset, offset + 2), 16) / 255)
      .map((channel) =>
        channel <= 0.04045
          ? channel / 12.92
          : ((channel + 0.055) / 1.055) ** 2.4
      )
      .reduce(
        (sum, channel, index) =>
          sum + channel * ([0.2126, 0.7152, 0.0722][index] ?? 0),
        0
      );
  const [lighter, darker] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return ((lighter ?? 0) + 0.05) / ((darker ?? 0) + 0.05);
}

/** The sign-in methods a realm may allow. */
const SIGN_IN_METHODS: ReadonlySet<string> = new Set([
  'password',
  'passkey',
  'wallet',
  'upstream',
]);

/** A CIMD domain entry, in lower case: a host of two labels or more, or `*.` and one. */
const DOMAIN =
  /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?![0-9]+$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** A scope dynamic registration may grant: no space, quote or backslash, never `qauth:`. */
const OPEN_SCOPE = /^(?![qQ][aA][uU][tT][hH]:)[\x21\x23-\x5B\x5D-\x7E]{1,255}$/;

/** A localization override's key. */
const OVERRIDE_KEY = /^(?:ceremony|account|ui)(?:\.[a-z0-9][a-z0-9-]*){1,8}$/;

/** A profile field's name (#697): lower camelCase, a letter first. */
const PROFILE_FIELD_NAME = /^[a-z][a-zA-Z0-9]{0,63}$/;

/** The claims the server sets itself, folded as the admin API compares them (#697). */
const SERVER_SET_CLAIMS: ReadonlySet<string> = new Set(
  [
    'iss',
    'sub',
    'aud',
    'exp',
    'iat',
    'nbf',
    'jti',
    'sid',
    'act',
    'cnf',
    'client_id',
    'client_name',
    'scope',
    'token_use',
    'amr',
    'acr',
    'auth_time',
    'nonce',
    'azp',
    'at_hash',
    'c_hash',
    'email',
    'email_verified',
    'tree_id',
  ].map((claim) => claim.replaceAll('_', ''))
);

/**
 * Whether the merged document passes the few rules of the policy schema a screen meets: the
 * operations of the two-admin set, the bounds of the lifetimes and the retention, a brand colour
 * pair and its contrast, an https footer link, an override's key. `known` names the security
 * operations the two-admin set may hold.
 */
function valid(
  document: Record<string, unknown>,
  known: ReadonlySet<string>
): boolean {
  const mandatory = valueAt(document, 'admin.twoAdminMandatoryOperations');
  if (
    !Array.isArray(mandatory) ||
    !mandatory.every((entry) => known.has(entry as string))
  ) {
    return false;
  }
  const integer = (
    path: string,
    min: number,
    max: number,
    nullable = false
  ) => {
    const value = valueAt(document, path);
    if (nullable && value === null) return true;
    return (
      Number.isInteger(value) &&
      (value as number) >= min &&
      (value as number) <= max
    );
  };
  const bounds: [string, number, number, boolean?][] = [
    ['tokens.accessTokenLifespanSeconds', 1, 86_400],
    ['tokens.developmentAccessTokenLifespanSeconds', 1, 86_400],
    ['tokens.refreshTokenLifespanSeconds', 1, 7_776_000],
    ['tokens.adminAccessTokenLifespanSeconds', 1, 900],
    ['sessions.maxLifespanSeconds', 1, Number.MAX_SAFE_INTEGER, true],
    ['sessions.idleTimeoutSeconds', 1, Number.MAX_SAFE_INTEGER, true],
    ['retention.userEventDays', 1, 36_500],
    ['retention.adminEventDays', 90, 36_500],
    ['mail.smtp.port', 1, 65_535, true],
    // #696: the password minimum, the brute-force floor and the step-up window.
    ['password.minLength', 8, 64],
    ['password.minScore', 0, 4],
    ['bruteForce.maxAttempts', 1, 5],
    ['bruteForce.lockoutSeconds', 900, 86_400],
    ['botChallenge.difficulty', 1, 32],
    ['signIn.stepUp.freshSignInSeconds', 60, 3_600],
  ];
  if (
    !bounds.every(([path, min, max, nullable]) =>
      integer(path, min, max, nullable)
    )
  ) {
    return false;
  }
  const methods = valueAt(document, 'signIn.methods');
  if (
    !Array.isArray(methods) ||
    methods.length === 0 ||
    new Set(methods).size !== methods.length ||
    !methods.every((method) => SIGN_IN_METHODS.has(method as string))
  ) {
    return false;
  }
  for (const path of [
    'registration.cimd.trustedDomains',
    'registration.cimd.deniedDomains',
  ]) {
    const domains = valueAt(document, path);
    if (!Array.isArray(domains) || domains.length > 100) return false;
    if (
      !domains.every((entry) => typeof entry === 'string' && DOMAIN.test(entry))
    )
      return false;
  }
  const scopes = valueAt(
    document,
    'registration.dynamicRegistrationAllowedScopes'
  );
  if (!Array.isArray(scopes) || scopes.length > 100) return false;
  if (
    !scopes.every(
      (entry) => typeof entry === 'string' && OPEN_SCOPE.test(entry)
    )
  )
    return false;
  for (const mode of ['light', 'dark']) {
    const pair = valueAt(document, `brand.colors.${mode}`);
    if (pair === null) continue;
    if (!isPlainObject(pair) || Object.keys(pair).length !== 2) return false;
    const { primary, background } = pair;
    if (typeof primary !== 'string' || !BRAND_COLOR.test(primary)) return false;
    if (typeof background !== 'string' || !BRAND_COLOR.test(background))
      return false;
    if (contrast(primary, background) < 4.5) return false;
  }
  for (const link of ['terms', 'privacy', 'help']) {
    const value = valueAt(document, `brand.links.${link}`);
    if (
      value !== null &&
      (typeof value !== 'string' || !value.startsWith('https://'))
    ) {
      return false;
    }
  }
  const overrides = valueAt(document, 'localization.overrides');
  if (!isPlainObject(overrides)) return false;
  for (const messages of Object.values(overrides)) {
    if (!isPlainObject(messages)) return false;
    for (const [key, text] of Object.entries(messages)) {
      if (!OVERRIDE_KEY.test(key) || typeof text !== 'string' || text === '')
        return false;
    }
  }
  // #697: the profile schema's fields, each with a name of its own that no server-set claim takes.
  const fields = valueAt(document, 'userProfile.fields');
  if (!Array.isArray(fields) || fields.length > 64) return false;
  const names = new Set<string>();
  for (const field of fields) {
    if (!isPlainObject(field)) return false;
    const { name, editor } = field;
    if (typeof name !== 'string' || !PROFILE_FIELD_NAME.test(name))
      return false;
    if (SERVER_SET_CLAIMS.has(name.toLowerCase().replaceAll('_', '')))
      return false;
    if (names.has(name.toLowerCase())) return false;
    names.add(name.toLowerCase());
    if (editor !== 'user' && editor !== 'admin') return false;
  }
  return true;
}

export interface FakeRealmPoliciesOptions {
  readonly realmIds: readonly string[];
  /** The security operations a realm's two-admin set may name. */
  readonly securityOperations: readonly string[];
}

/** Every realm's policies at their defaults, until a realm's seed or a patch changes them. */
export function createFakeRealmPolicies(
  options: FakeRealmPoliciesOptions
): FakeRealmPolicies {
  const documents = new Map<string, Record<string, unknown>>(
    options.realmIds.map((realmId) => [realmId, defaults()])
  );
  const secrets = new Map<string, Set<string>>(
    options.realmIds.map((realmId) => [realmId, new Set()])
  );
  const known = new Set(options.securityOperations);
  /** The values `seal` issued, with the realm, operation and member each opens for. */
  const sealed = new Map<string, string>();

  const documentOf = (realmId: string): Record<string, unknown> => {
    let document = documents.get(realmId);
    if (document === undefined) {
      document = defaults();
      documents.set(realmId, document);
    }
    return document;
  };
  const secretsOf = (realmId: string): Set<string> => {
    let set = secrets.get(realmId);
    if (set === undefined) {
      set = new Set();
      secrets.set(realmId, set);
    }
    return set;
  };

  function representation(realmId: string): Record<string, unknown> {
    const document = structuredClone(documentOf(realmId));
    const set = secretsOf(realmId);
    for (const setting of SETTINGS) {
      if (setting.secret)
        setAt(document, `${setting.path}Set`, set.has(setting.path));
    }
    return document;
  }

  function diff(realmId: string, patch: unknown): FakePolicyDiff {
    if (!isPlainObject(patch))
      return { kind: 'refused', status: 400, code: 'invalid_request' };
    if (unknownMember(patch) !== undefined) {
      return { kind: 'refused', status: 422, code: 'invalid_policy' };
    }
    // The secrets the patch sets or clears come off a copy before the merge.
    const rest = structuredClone(patch);
    const secretsAfter = new Map<string, boolean>();
    for (const setting of SETTINGS) {
      if (!setting.secret) continue;
      const value = valueAt(rest, setting.path);
      if (value === undefined) continue;
      if (value !== null) {
        const opens = isPlainObject(value)
          ? sealed.get(String(value['sealed']))
          : undefined;
        const member = `/${setting.path.replaceAll('.', '/')}`;
        if (opens !== `${realmId} ${POLICY_UPDATE} ${member}`) {
          return { kind: 'refused', status: 422, code: 'invalid_sealed_value' };
        }
      }
      secretsAfter.set(setting.path, value !== null);
      const segments = setting.path.split('.');
      const parent = valueAt(rest, segments.slice(0, -1).join('.'));
      if (isPlainObject(parent))
        delete parent[segments[segments.length - 1] as string];
    }
    const before = documentOf(realmId);
    const after = mergePatch(before, rest) as Record<string, unknown>;
    // `null` gives a setting its default.
    for (const setting of SETTINGS) {
      if (!setting.secret && valueAt(after, setting.path) === undefined) {
        setAt(after, setting.path, structuredClone(setting.default));
      }
    }
    if (!valid(after, known))
      return { kind: 'refused', status: 422, code: 'invalid_policy' };
    const setBefore = secretsOf(realmId);
    const changes: FakePolicyChange[] = [];
    for (const setting of SETTINGS) {
      let change: Omit<FakePolicyChange, 'class' | 'effects'>;
      if (setting.secret) {
        const set = secretsAfter.get(setting.path);
        if (set === undefined) continue;
        change = {
          path: setting.path,
          before: setBefore.has(setting.path),
          after: set,
          direction: 'neutral',
          secret: true,
        };
      } else {
        const a = valueAt(before, setting.path);
        const b = valueAt(after, setting.path);
        const unordered =
          setting.direction === 'subset-is-stricter' ||
          setting.direction === 'superset-is-stricter';
        const same = unordered
          ? canonical([...(entriesOf(a) ?? [])].sort()) ===
            canonical([...(entriesOf(b) ?? [])].sort())
          : canonical(a) === canonical(b);
        if (same) continue;
        change = {
          path: setting.path,
          before: structuredClone(a),
          after: structuredClone(b),
          direction: directionOf(setting, a, b),
          secret: false,
        };
      }
      const changeClass = classOf(setting, change.direction);
      changes.push({
        ...change,
        class: changeClass,
        effects: changeClass === 'security' ? [...setting.effects] : [],
      });
    }
    return {
      kind: 'diff',
      changes,
      class: changes.some((change) => change.class === 'security')
        ? 'security'
        : 'write',
      apply() {
        documents.set(realmId, after);
        for (const [path, set] of secretsAfter) {
          if (set) setBefore.add(path);
          else setBefore.delete(path);
        }
      },
    };
  }

  return {
    representation,
    valueOf: (realmId, path) =>
      structuredClone(valueAt(documentOf(realmId), path)),
    seed: (realmId, path, value) =>
      setAt(documentOf(realmId), path, structuredClone(value)),
    diff,
    seal(realmId, operation, member) {
      const value = `v1.fake-sealed-${crypto.randomUUID()}`;
      sealed.set(value, `${realmId} ${operation} ${member}`);
      return value;
    },
  };
}
