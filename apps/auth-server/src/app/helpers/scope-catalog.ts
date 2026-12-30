import {
  consentTextFor,
  isReservedQauthScope,
  SYSTEM_SCOPES,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import { isShowableConsentText } from './consent-text';
import { AGENT_SCOPE_PREFIX } from './scope-modes';

/**
 * THE SCOPE CATALOG OF A REALM (ADR-020 §3, issue #702).
 *
 * A realm's catalog (`realm_scopes`) holds the scopes it knows, each with its
 * consent text by BCP 47 locale (English always among them), whether the
 * realm flags it as sensitive, and the clients it is open to: every client of
 * the realm (`anyClient`) or the listed `client_id`s.
 *
 * The catalog narrows; it never widens. A client gets a scope of the catalog
 * only when its own `scopes` list holds it AND the catalog opens it to the
 * client ({@link catalogOpens}), on every path that grants a scope: the
 * authorization request, the consent step, the device grant, the code,
 * refresh and device-code grants, client_credentials, token exchange and the
 * JWT bearer grant. So a client the scope is not open to gets none of it,
 * whatever its own list holds, and an admin who may change a client's list
 * (`qauth:admin:write`) cannot give it a scope the catalog keeps from it. A
 * scope the catalog does not hold keeps the client's own list as its only
 * rule, as before the catalog. A scope a registered protected resource
 * defines (#1087) follows the resource's own rule, and shows the resource's
 * text; when the catalog holds it too, the catalog narrows that rule as well
 * (`catalogOpens` on the ceiling `withCatalogCeiling` gives), so the client
 * gets it only when both open it to the client.
 *
 * The system scopes (`openid`, `profile`, `email`, `offline_access` and the
 * agent modes) are in every catalog, open to every client whose own list
 * holds them (the agent scope cap still applies, ADR-007 §2), never
 * sensitive. Only their text is the realm's: a realm whose row is missing
 * shows the text QAuth ships ({@link SYSTEM_SCOPES}).
 *
 * The catalog also gives discovery's `scopes_supported`
 * ({@link scopesSupportedOf}) and the consent step's texts
 * ({@link catalogScopeDisplay}). Scopes are matched exactly: there are no
 * parameterized scopes.
 */

/** A scope of the catalog, as the rules read it. */
export interface CatalogScope {
  readonly scope: string;
  /** The consent text by BCP 47 locale; English is always among them. */
  readonly text: Readonly<Record<string, string>>;
  readonly sensitive: boolean;
  /** Whether every client of the realm may get it (when its own list holds it). */
  readonly anyClient: boolean;
  /** The `client_id`s that may, when {@link anyClient} is false. */
  readonly clientIds: readonly string[];
  /** Whether it is one of QAuth's own scopes, which keep their meaning. */
  readonly system: boolean;
}

/** A realm's catalog, by scope value. */
export type ScopeCatalog = ReadonlyMap<string, CatalogScope>;

/** The catalog of a realm that holds only the system scopes, with the texts QAuth ships. */
export const SYSTEM_SCOPE_CATALOG: ScopeCatalog = catalogOf([]);

/**
 * The catalog `rows` describe, with every system scope a row is missing for
 * at its shipped text. A system scope's row keeps only its text: it is open
 * to every client and never sensitive, whatever a row written by hand says.
 */
export function catalogOf(rows: readonly CatalogScope[]): ScopeCatalog {
  const catalog = new Map<string, CatalogScope>();
  for (const entry of SYSTEM_SCOPES) {
    catalog.set(entry.scope, {
      scope: entry.scope,
      text: entry.text,
      sensitive: false,
      anyClient: true,
      clientIds: [],
      system: true,
    });
  }
  for (const row of rows) {
    if (isReservedQauthScope(row.scope)) continue;
    const system = catalog.get(row.scope)?.system === true;
    catalog.set(
      row.scope,
      system
        ? {
            scope: row.scope,
            text: row.text,
            sensitive: false,
            anyClient: true,
            clientIds: [],
            system,
          }
        : {
            scope: row.scope,
            text: row.text,
            sensitive: row.sensitive === true,
            anyClient: row.anyClient === true,
            clientIds: row.anyClient === true ? [] : [...row.clientIds],
            system: false,
          }
    );
  }
  return catalog;
}

/**
 * The realm's scope catalog, read in `tx` when given. Every path that grants
 * scopes reads it first, as it reads the registered protected resources.
 */
export async function scopeCatalogOf(
  fastify: Pick<FastifyInstance, 'repositories'>,
  realmId: string,
  tx?: Parameters<
    FastifyInstance['repositories']['realmScopes']['listByRealm']
  >[1]
): Promise<ScopeCatalog> {
  return catalogOf(
    await fastify.repositories.realmScopes.listByRealm(realmId, tx)
  );
}

/**
 * Whether the catalog lets the client `clientId` have `scope`: a scope the
 * catalog does not hold (the client's own list decides it), a system scope,
 * or one open to every client or to this one. Matched exactly.
 */
export function catalogOpens(
  scope: string,
  clientId: string,
  catalog: ScopeCatalog
): boolean {
  const entry = catalog.get(scope);
  if (entry === undefined) return true;
  return entry.system || entry.anyClient || entry.clientIds.includes(clientId);
}

/** `scopes` without those the catalog does not open to the client, in their order. */
export function scopesTheCatalogOpens(
  scopes: readonly string[],
  clientId: string,
  catalog: ScopeCatalog
): string[] {
  return scopes.filter((scope) => catalogOpens(scope, clientId, catalog));
}

/**
 * The client with its own scope list narrowed by the catalog: the list every
 * grant rule reads as the client's ceiling (`grantRequestedScopes`,
 * `validateScopes`, `scopeCeilingAt`), so none of them grants a scope the
 * catalog keeps from the client. It also carries the catalog's word on a
 * scope a registered protected resource defines (`catalogOpens`), which the
 * resource's rule grants without the client's own list: the catalog narrows
 * that grant too, never widens it. Its other members are the client's own.
 */
export function withCatalogCeiling<
  T extends { readonly clientId: string; readonly scopes: readonly string[] },
>(
  client: T,
  catalog: ScopeCatalog
): T & { scopes: string[]; catalogOpens: (scope: string) => boolean } {
  return {
    ...client,
    scopes: scopesTheCatalogOpens(client.scopes, client.clientId, catalog),
    catalogOpens: (scope: string) =>
      catalogOpens(scope, client.clientId, catalog),
  };
}

/**
 * What the consent step shows for `scope` from the catalog: its text in the
 * first of `locales` it holds (by exact tag, then by language), else English,
 * and whether the realm flags it as sensitive. `undefined` for a scope the
 * catalog does not hold. A text the consent step could not show (a row
 * written by hand) is left out, and the step shows the scope's value.
 */
export function catalogScopeDisplay(
  scope: string,
  catalog: ScopeCatalog,
  locales: readonly string[]
):
  | { readonly text: string | undefined; readonly sensitive: boolean }
  | undefined {
  const entry = catalog.get(scope);
  if (entry === undefined) return undefined;
  const text = consentTextFor(entry.text, locales);
  return {
    text: text !== undefined && isShowableConsentText(text) ? text : undefined,
    sensitive: entry.sensitive,
  };
}

/**
 * Discovery's `scopes_supported` (RFC 8414 §2, OpenID Connect Discovery 1.0
 * §3) from the realm's catalog, by scope value: the system scopes, then every
 * scope of the catalog open to any client. A scope open only to listed
 * clients is not offered to anyone who reads the document, so its name is
 * not published there. Left out too: the agent modes, which only an agent
 * client under its cap is granted (ADR-007 §2) and which discovery never
 * listed, and any scope of the reserved `qauth:` namespace, which the catalog
 * never holds. The seeded catalog gives `openid`, `profile`, `email` and
 * `offline_access`, the list discovery gave before the catalog.
 */
export function scopesSupportedOf(catalog: ScopeCatalog): string[] {
  const system = SYSTEM_SCOPES.map(({ scope }) => scope).filter((scope) =>
    catalog.has(scope)
  );
  const custom = [...catalog.values()]
    .filter((entry) => !entry.system && entry.anyClient)
    .map(({ scope }) => scope)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return [...system, ...custom].filter(
    (scope) =>
      !scope.startsWith(AGENT_SCOPE_PREFIX) && !isReservedQauthScope(scope)
  );
}
