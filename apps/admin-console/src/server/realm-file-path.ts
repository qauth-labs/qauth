/**
 * Where the realm file screens are (#707), and what their addresses ask:
 * plain names and functions, which the pages' code takes too, as
 * `user-export-path.ts` and `brand-logo-path.ts` are.
 *
 * - `/realm-file`: the Export screen.
 * - `/realm-file/download`: the realm's file itself, a download the Export
 *   screen links to (`realm-file.ts`).
 * - `/realm-file/import`: the Review diff and import screen; with
 *   `?source=sandbox`, the promotion of the realm's paired sandbox (ADR-019
 *   Decision 11), which the Sandbox/Live switch opens. `prune=true` plans the
 *   deletions too, and each `select=<path>` names an environment-bound value
 *   of the sandbox the admin selected to promote.
 * - `POST /actions/realm-import`: the dry run and the apply of an import.
 */

/** The Export screen. */
export const REALM_FILE_PATH = '/realm-file';

/** The Review diff and import screen. */
export const REALM_FILE_IMPORT_PATH = '/realm-file/import';

/** The realm's file, as a download. */
export const REALM_FILE_DOWNLOAD_PATH = '/realm-file/download';

/** The dry run and the apply of an import: a `POST` of JSON from the console's own pages. */
export const REALM_IMPORT_ACTION_PATH = '/actions/realm-import';

/** The source of a promotion, as the import screen's address and the admin API name it. */
export const PROMOTION_SOURCE = 'sandbox';

/** The most environment-bound values one promotion selects, as the admin API takes them. */
export const MAX_SELECTED_PATHS = 500;

/** The longest path a selection names, as the admin API takes it. */
export const MAX_SELECTED_PATH_LENGTH = 4096;

/** What the import screen's address asks. */
export interface ImportQuery {
  /** Whether the screen promotes the realm's paired sandbox, rather than takes a file. */
  readonly promotion: boolean;
  /** Whether the plan deletes what the realm has and the source leaves out. Never by default. */
  readonly prune: boolean;
  /**
   * The environment-bound values of the sandbox the admin selected to promote, one by one, in
   * the order they were given, each once. None until the admin selects one: every value that
   * describes the sandbox's environment is withheld by default.
   */
  readonly select: readonly string[];
  /**
   * Whether the address selected values or asked for a prune that the screen left out, because
   * the request did not come from the console's own pages.
   */
  readonly dropped: boolean;
}

/**
 * What `search`, the import screen's query, asks; a value the admin API would refuse is left out.
 *
 * The selection and the prune are taken only from a request of the console's own pages
 * (`fromOwnPage`: `Sec-Fetch-Site: same-origin`), the form that selects them one by one: a link
 * from another page, or an address pasted, opens the screen with nothing selected and no prune,
 * so no one else's link chooses for the admin which of the sandbox's environment values move.
 */
export function importQueryOf(
  search: URLSearchParams,
  { fromOwnPage }: { readonly fromOwnPage: boolean }
): ImportQuery {
  const promotion = search.get('source') === PROMOTION_SOURCE;
  const asked =
    search.get('prune') === 'true' || (promotion && search.has('select'));
  if (!fromOwnPage)
    return { promotion, prune: false, select: [], dropped: asked };
  const select: string[] = [];
  if (promotion) {
    for (const path of search.getAll('select')) {
      if (select.length >= MAX_SELECTED_PATHS) break;
      if (!path.startsWith('/') || path.length > MAX_SELECTED_PATH_LENGTH)
        continue;
      if (!select.includes(path)) select.push(path);
    }
  }
  return {
    promotion,
    prune: search.get('prune') === 'true',
    select,
    dropped: false,
  };
}

/** A realm, as the environment switch reads it. */
export interface PairedRealm {
  readonly id: string;
  readonly name: string;
  /** The live realm this realm is the sandbox of, or `null`. */
  readonly sandboxOf: string | null;
}

/** A live realm and its paired sandbox, and which of the two the pages act on. */
export interface EnvironmentPair<Realm extends PairedRealm = PairedRealm> {
  readonly live: Realm;
  readonly sandbox: Realm;
  readonly current: 'live' | 'sandbox';
}

/**
 * The live realm and its paired sandbox of the realm `selected`, among the realms the admin may
 * pick (`realms`), or `null` when it has no pair there: a realm-local admin sees their own realm
 * alone, and only an operator-realm admin promotes (ADR-019 Decision 11).
 */
export function environmentPairOf<Realm extends PairedRealm>(view: {
  readonly operator: boolean;
  readonly selected: Realm;
  readonly realms: readonly Realm[];
}): EnvironmentPair<Realm> | null {
  if (!view.operator) return null;
  const { selected, realms } = view;
  if (selected.sandboxOf !== null) {
    const live = realms.find((realm) => realm.id === selected.sandboxOf);
    return live === undefined
      ? null
      : { live, sandbox: selected, current: 'sandbox' };
  }
  const sandbox = realms.find((realm) => realm.sandboxOf === selected.id);
  return sandbox === undefined
    ? null
    : { live: selected, sandbox, current: 'live' };
}

/** The import screen of the live realm `liveRealmId`, promoting its sandbox, with what is selected. */
export function promotionHref(
  liveRealmId: string,
  options: {
    readonly prune?: boolean;
    readonly select?: readonly string[];
  } = {}
): string {
  const query = new URLSearchParams({
    realm: liveRealmId,
    source: PROMOTION_SOURCE,
  });
  if (options.prune === true) query.set('prune', 'true');
  for (const path of options.select ?? []) query.append('select', path);
  return `${REALM_FILE_IMPORT_PATH}?${query.toString()}`;
}

/** The screens a secret of the realm's policies is set on, by its group: `mail.smtp.password` on Email. */
const SECRET_SCREENS: Readonly<Record<string, string>> = {
  mail: '/settings/email',
};

/** The client secret of an identity provider, by its alias (#714): it is set on the provider's page. */
const PROVIDER_SECRET_PATTERN =
  /^identityProviders\.([a-z0-9][a-z0-9_]{0,57})\.client_secret$/;

/**
 * The screen where the secret at `path` (a policy path, such as `mail.smtp.password`, or
 * `identityProviders.<alias>.client_secret`) is set, or `undefined` when no screen of the console
 * sets it: an import never sets a secret, so the realm gets it there (`secretsToSet`).
 */
export function secretScreenOf(path: string): string | undefined {
  const alias = PROVIDER_SECRET_PATTERN.exec(path)?.[1];
  if (alias !== undefined) return `/identity-providers/oidc_${alias}`;
  const group = path.split('.')[0] ?? '';
  return Object.hasOwn(SECRET_SCREENS, group)
    ? SECRET_SCREENS[group]
    : undefined;
}

/** The file name a download of the realm `name`'s file suggests: `<name>.realm.json`, its name made portable. */
export function realmFileName(name: string): string {
  if (/^\.*$/.test(name)) return 'realm.realm.json';
  return `${Array.from(name, (char) => (/^[A-Za-z0-9._-]$/.test(char) ? char : '_')).join('')}.realm.json`;
}
