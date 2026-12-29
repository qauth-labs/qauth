/**
 * What the script does with an export before it is committed, and how it tells
 * whether two exports are of the same realm (#1344).
 */

const KEY_PROVIDER = 'org.keycloak.keys.KeyProvider';
/**
 * The settings of a key provider that say how a key is used. Any other one may
 * hold the key, under a name that differs from one kind of key to the next.
 */
const PLAIN_SETTINGS = [
  'active',
  'algorithm',
  'enabled',
  'keySize',
  'keyUse',
  'priority',
];

type Members = Readonly<Record<string, unknown>>;

const isObject = (value: unknown): value is Members =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * `realm` with each of its own keys replaced by a text that names it. They are
 * keys of a realm nobody runs, but a repository is no place for a private key,
 * and nothing reads them: every scanner of secrets would stop here.
 */
export function withoutKeys(realm: unknown): Members {
  if (!isObject(realm) || !isObject(realm['components'])) {
    throw new Error('the export holds no components: is it of a realm?');
  }
  const providers = realm['components'][KEY_PROVIDER];
  if (!Array.isArray(providers) || providers.length === 0) {
    throw new Error(
      `the export holds no ${KEY_PROVIDER}, so its keys are somewhere else`
    );
  }
  const replaced = providers.map((provider) => {
    if (!isObject(provider) || !isObject(provider['config'])) return provider;
    const config = Object.fromEntries(
      Object.entries(provider['config']).map(([setting, value]) => [
        setting,
        PLAIN_SETTINGS.includes(setting)
          ? value
          : [`fixture-only-${String(provider['name'])}-${setting}`],
      ])
    );
    return { ...provider, config };
  });
  return {
    ...realm,
    components: { ...realm['components'], [KEY_PROVIDER]: replaced },
  };
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** When Keycloak made something, and the texts that hold a hash with its salt. */
const OWN_MEMBERS = ['createdTimestamp', 'createdDate', 'secretData'];

/** `value` without what Keycloak makes anew in each realm, and with its lists in one order. */
function comparable(value: unknown, member?: string): unknown {
  if (member !== undefined && OWN_MEMBERS.includes(member))
    return `<${member}>`;
  if (typeof value === 'string') return UUID.test(value) ? '<id>' : value;
  if (Array.isArray(value)) {
    // Keycloak keeps most lists as sets, and writes them as they come.
    return value
      .map((entry) => [entry, JSON.stringify(comparable(entry))] as const)
      .sort(([, a], [, b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([entry]) => comparable(entry));
  }
  if (!isObject(value)) return value;
  return Object.fromEntries(
    Object.entries(value)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([name, entry]) => [
        UUID.test(name) ? '<id>' : name,
        comparable(entry, name),
      ])
  );
}

/** The name an entry of a list goes by, to say where a difference is. */
function nameOf(entry: unknown, index: number): string {
  if (!isObject(entry)) return String(index);
  const name = ['clientId', 'username', 'alias', 'name', 'providerId'].find(
    (member) => typeof entry[member] === 'string'
  );
  return name === undefined ? String(index) : JSON.stringify(entry[name]);
}

function* differencesOf(
  before: unknown,
  after: unknown,
  path: string
): Generator<string> {
  if (JSON.stringify(before) === JSON.stringify(after)) return;
  if (isObject(before) && isObject(after)) {
    for (const name of new Set([
      ...Object.keys(before),
      ...Object.keys(after),
    ])) {
      const where = path === '' ? name : `${path}.${name}`;
      const [was, is] = [before[name], after[name]];
      if (was === undefined) yield `+ ${where}`;
      else if (is === undefined) yield `- ${where}`;
      else yield* differencesOf(was, is, where);
    }
    return;
  }
  if (Array.isArray(before) && Array.isArray(after)) {
    const named = (list: readonly unknown[]) =>
      new Map(
        list.map((entry, index) => [nameOf(entry, index), entry] as const)
      );
    const [was, is] = [named(before), named(after)];
    // Two entries of one name cannot be told apart.
    if (was.size === before.length && is.size === after.length) {
      yield* differencesOf(
        Object.fromEntries(was),
        Object.fromEntries(is),
        path
      );
      return;
    }
  }
  yield `~ ${path}`;
}

/**
 * Where the export `after` is not the export `before`, apart from what
 * Keycloak makes anew in each realm: ids, times, salts and hashes.
 */
export const structureDifferences = (
  before: unknown,
  after: unknown
): string[] => [...differencesOf(comparable(before), comparable(after), '')];
