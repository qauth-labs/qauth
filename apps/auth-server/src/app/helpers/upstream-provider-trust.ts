import { createHash } from 'node:crypto';

import type {
  RealmAuthMethodPlugin,
  RealmUpstreamProvider,
} from '@qauth-labs/fastify-plugin-db';
import {
  UPSTREAM_OIDC_TYPE_PATTERN,
  type UpstreamOidcTrust,
  upstreamOidcTrust,
} from '@qauth-labs/fastify-plugin-federation';
import type { FastifyInstance } from 'fastify';

import {
  type AuthMethodPluginRuntime,
  authMethodPluginStateMismatch,
} from './auth-method-plugins';
import type { EventTransaction } from './user-events';

/**
 * WHAT A LINK TO AN UPSTREAM PROVIDER STANDS ON (#714).
 *
 * A linked credential is keyed by the realm, the provider's type and its
 * subject (#639). Whoever answers as the provider names the subject, so the
 * link is only as good as what the provider trusted when it proved the
 * identity: its issuer and, for endpoints set by hand, its key set and token
 * endpoint. The admin API ends the links when it changes one of those or
 * deletes the provider. The issuer kept with a credential catches a changed
 * issuer; it catches neither a key set changed under the same issuer nor a
 * provider deleted and created again.
 *
 * A sign-in in progress could still write a link afterwards, on an identity
 * the provider proved before the change: in the same request, or minutes
 * later, once the person chose what to do with it or signed in to the account
 * it joins. So each proof carries the digest of the trust it stands on
 * ({@link upstreamProviderTrustOf}), and whoever writes a credential holds the
 * trust first ({@link holdUpstreamProviderTrust}): it takes the lock the
 * admin's change takes, and reads the provider again. The user import (#1343)
 * takes neither: it links by the operator's file, under the issuer the
 * provider has, and no provider proved anything to it.
 */

/** The digest of what `parts` say, base64url: one value to compare, and to keep in a record. */
const digestOf = (parts: readonly unknown[]): string =>
  createHash('sha256')
    .update(JSON.stringify(parts), 'utf8')
    .digest('base64url');

/**
 * The trust of a generic OpenID Connect provider: its row, its issuer and,
 * set by hand, its key set and token endpoint. The row's id is in it, so a
 * provider deleted and created again under its alias is another one.
 */
export function upstreamProviderTrustOf(
  row: Pick<RealmUpstreamProvider, 'id' | 'config'>
): string {
  const { issuer, endpoints } = upstreamOidcTrust(
    row.config as unknown as UpstreamOidcTrust
  );
  return digestOf([
    'oidc',
    row.id,
    issuer,
    endpoints?.jwks ?? null,
    endpoints?.token ?? null,
  ]);
}

/**
 * The trust of an AuthMethod plugin's provider: the realm's state of the
 * plugin, by when it was first configured. What its config trusts is the
 * plugin's own to know, so only its deletion ends its links.
 */
export function pluginProviderTrustOf(
  state: Pick<
    RealmAuthMethodPlugin,
    'pluginId' | 'pluginPackage' | 'pluginType' | 'createdAt'
  >
): string {
  return digestOf([
    'plugin',
    state.pluginId,
    state.pluginPackage,
    state.pluginType,
    state.createdAt,
  ]);
}

/** What {@link holdUpstreamProviderTrust} needs of the server. */
export type UpstreamTrustServer = Pick<
  FastifyInstance,
  'repositories' | 'authMethodPlugins' | 'log'
>;

/**
 * Hold the trust of the realm's provider of `type` until `tx` ends, and say
 * whether it is still `trust` and the provider still on: a person may keep a
 * proved identity for minutes before it is linked, and an admin may turn a
 * compromised provider off meanwhile. Call it before `tx` locks any row, and write no
 * credential of the provider when it answers `false`.
 *
 * `trust` is `undefined` for an identity a server from before #714 kept: it
 * carries none, and is taken while the provider is on.
 */
export async function holdUpstreamProviderTrust(
  fastify: UpstreamTrustServer,
  realmId: string,
  type: string,
  trust: string | undefined,
  tx: EventTransaction
): Promise<boolean> {
  await fastify.repositories.realmUpstreamProviders.lockTrust(
    realmId,
    type,
    'use',
    tx
  );
  let now: string | undefined;
  if (UPSTREAM_OIDC_TYPE_PATTERN.test(type)) {
    const row = await fastify.repositories.realmUpstreamProviders.find(
      realmId,
      type,
      tx
    );
    now = row?.enabled === true ? upstreamProviderTrustOf(row) : undefined;
  } else {
    // A process that loads no plugin (`authMethodPlugins` unset) has none.
    const plugin = (
      fastify.authMethodPlugins as AuthMethodPluginRuntime | undefined
    )?.ofType(type);
    const state =
      plugin === undefined
        ? undefined
        : await fastify.repositories.realmAuthMethodPlugins.find(
            realmId,
            plugin.id,
            tx
          );
    now =
      plugin === undefined ||
      state?.enabled !== true ||
      authMethodPluginStateMismatch(plugin, state) !== null
        ? undefined
        : pluginProviderTrustOf(state);
  }
  const holds = now !== undefined && (trust === undefined || trust === now);
  if (!holds) {
    fastify.log.warn(
      { realmId, upstreamProvider: type },
      'an upstream identity was not linked: its provider was turned off, or what it trusts changed, since it proved it'
    );
  }
  return holds;
}
