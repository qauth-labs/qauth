import { z } from 'zod';

import {
  isQauthOwnScope,
  PROTECTED_RESOURCE_FALLBACK_LOCALE,
  PROTECTED_RESOURCE_LIMITS,
  protectedResourceClientsSchema,
  protectedResourceScopeTextSchema,
  SCOPE_VALUE_PATTERN,
} from './protected-resource';

/**
 * THE SCOPE CATALOG OF A REALM (ADR-020 §3, issue #702): the scopes a realm
 * knows, each with its consent text by BCP 47 locale (English always among
 * them, the fallback), whether the realm flags it as sensitive, and the
 * clients it is open to: every client of the realm (`any_client`) or the
 * listed `client_id`s.
 *
 * The catalog narrows; it never widens. A client gets a scope of the catalog
 * only when its own `scopes` list holds it AND the catalog opens it to the
 * client, so a client the scope is not open to gets none of it, whatever its
 * own list holds, and no client gets a scope its own list does not hold. A
 * scope the catalog does not hold keeps the client's own list as its only
 * rule, as before the catalog.
 *
 * The system scopes, {@link SYSTEM_SCOPES}, are QAuth's own: every realm's
 * catalog holds them, none can be deleted, and they keep their meaning. They
 * are open to every client whose own list holds them, under the agent scope
 * cap for `agent:*` (ADR-007 §2), and none is sensitive; only their consent
 * text may be edited.
 *
 * Scopes are matched exactly: there are no parameterized scopes (ADR-020 §3).
 * Fine-grained rights use RAR (`authorization_details`), not a scope that
 * carries a value. A name with `*`, `{` or `}` is refused, so no entry reads
 * as a pattern.
 *
 * The admin API, the realm file and the table's CHECKs apply these rules, so
 * none of them takes what another refuses.
 */

/** The bounds of a catalog entry: those of a protected resource's scope. */
export const SCOPE_CATALOG_LIMITS = Object.freeze({
  /** The longest scope value the consent step shows. */
  scopeMaxLength: PROTECTED_RESOURCE_LIMITS.scopeMaxLength,
  /** The most locales one scope's text is given in. */
  locales: PROTECTED_RESOURCE_LIMITS.locales,
  /** The longest consent text, as the consent step bounds a scope's `text`. */
  textMaxLength: PROTECTED_RESOURCE_LIMITS.textMaxLength,
  /** The most clients one scope is open to by name. */
  clients: PROTECTED_RESOURCE_LIMITS.clients,
  /** The longest `client_id`, as the client table stores it. */
  clientIdMaxLength: PROTECTED_RESOURCE_LIMITS.clientIdMaxLength,
});

/** The locale every catalog text is given in, and the one shown when no other matches. */
export const SCOPE_CATALOG_FALLBACK_LOCALE = PROTECTED_RESOURCE_FALLBACK_LOCALE;

/** A system scope: its value and the English consent text every realm starts with. */
export interface SystemScope {
  readonly scope: string;
  readonly text: Readonly<Record<string, string>>;
}

/**
 * The system scopes, in the order the catalog lists them: the OpenID Connect
 * scopes, `offline_access`, and the agent modes (ADR-007 §2). Migration 0114
 * seeds every realm with these texts, and the trigger
 * `realms_seed_system_scopes` every realm created after it; a test holds the
 * two equal. A realm whose row is missing still has the scope, with this
 * text.
 */
export const SYSTEM_SCOPES: readonly SystemScope[] = Object.freeze(
  [
    { scope: 'openid', text: { en: 'Verify your identity' } },
    { scope: 'profile', text: { en: 'View your basic profile information' } },
    { scope: 'email', text: { en: 'View your email address' } },
    {
      scope: 'offline_access',
      text: { en: 'Keep you signed in when you are not using the app' },
    },
    {
      scope: 'agent:readonly',
      text: { en: 'Read your data, without changing it' },
    },
    { scope: 'agent:admin', text: { en: 'Change your settings and data' } },
    { scope: 'agent:exec', text: { en: 'Take actions on your behalf' } },
  ].map((entry) =>
    Object.freeze({
      scope: entry.scope,
      text: Object.freeze({ ...entry.text }),
    })
  )
);

const SYSTEM_SCOPE_VALUES: ReadonlySet<string> = new Set(
  SYSTEM_SCOPES.map(({ scope }) => scope)
);

/** Whether `scope` is a system scope, matched exactly (RFC 6749 §3.3: scopes are case-sensitive). */
export function isSystemScope(scope: string): boolean {
  return SYSTEM_SCOPE_VALUES.has(scope);
}

/** The system scope `scope`, or `undefined`. */
export function systemScope(scope: string): SystemScope | undefined {
  return SYSTEM_SCOPES.find((entry) => entry.scope === scope);
}

/** A character that would make a scope read as a pattern or a template. */
const PATTERN_CHARACTERS = /[*{}]/;

/**
 * What is wrong with `scope` as the name of a scope an operator adds to the
 * catalog, or `undefined`: RFC 6749 §3.3's alphabet without `<` and `>`, at
 * most {@link SCOPE_CATALOG_LIMITS.scopeMaxLength} characters, no `*`, `{` or
 * `}` (no parameterized scopes), and none of QAuth's own scopes in any case
 * (`openid`, `profile`, `email`, `offline_access`, `agent:*`, `qauth:*`): the
 * system scopes are in every catalog already, and the reserved `qauth:`
 * namespace never is.
 */
export function catalogScopeNameProblem(scope: string): string | undefined {
  if (scope.length === 0) return 'is empty';
  if (scope.length > SCOPE_CATALOG_LIMITS.scopeMaxLength) {
    return `is longer than ${SCOPE_CATALOG_LIMITS.scopeMaxLength} characters`;
  }
  if (!SCOPE_VALUE_PATTERN.test(scope)) {
    return 'is not a scope value: printable ASCII with no space, ", <, > or \\ (RFC 6749 §3.3)';
  }
  if (PATTERN_CHARACTERS.test(scope)) {
    return 'holds *, { or }: a scope is matched exactly, and there are no parameterized scopes (use RAR, authorization_details, for fine-grained rights)';
  }
  if (isQauthOwnScope(scope)) {
    return 'is one of QAuth’s own scopes (openid, profile, email, offline_access, agent:*, qauth:*): the system scopes are in every catalog already, and the qauth: namespace never is';
  }
  return undefined;
}

/** The name of a scope an operator adds ({@link catalogScopeNameProblem}). */
export const catalogScopeNameSchema = z.string().superRefine((value, ctx) => {
  const problem = catalogScopeNameProblem(value);
  if (problem !== undefined) {
    ctx.addIssue({ code: 'custom', message: `"${value}" ${problem}` });
  }
});

/** One scope's consent text by locale: at least English, each one a display value. */
export const catalogScopeTextSchema = protectedResourceScopeTextSchema;

/**
 * Who a scope is open to: `any_client`, every client of the realm whose own
 * list holds it, or the `client_id`s listed, one at least, each once.
 */
export const catalogScopeClientsSchema = protectedResourceClientsSchema;

/** Who a scope is open to, as {@link catalogScopeClientsSchema} takes it. */
export type CatalogScopeClients = z.infer<typeof catalogScopeClientsSchema>;

/**
 * Whether a system scope's entry keeps the meaning it has: not sensitive and
 * open to every client. Only its consent text may differ from the seed.
 */
export function keepsSystemMeaning(entry: {
  readonly sensitive?: boolean;
  readonly clients?: CatalogScopeClients;
}): boolean {
  return (
    entry.sensitive !== true &&
    (entry.clients === undefined || entry.clients === 'any_client')
  );
}
