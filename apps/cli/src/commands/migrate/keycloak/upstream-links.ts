import type { KeycloakRealm, KeycloakUser } from './export-model';
import type { Finding } from './report';
import { filled } from './values';

/**
 * The links of a person to the realm's identity providers as the
 * `upstream_links` of `db:import-users` (#1343). QAuth knows a person at an
 * upstream OpenID Connect provider by the provider's issuer and their `sub`
 * there, so a link carries over when what Keycloak kept is that `sub`.
 */

/** A link as a record holds it. */
export interface UpstreamLink {
  readonly alias: string;
  readonly subject: string;
  readonly issuer?: string;
}

/**
 * The alias a provider of Keycloak has in QAuth, whose type is `oidc_<alias>`:
 * the same one when QAuth takes it, and otherwise in lower case with `_` for
 * every other character. `undefined` when that gives none.
 */
export function upstreamAliasOf(alias: string): string | undefined {
  const name = alias.toLowerCase().replace(/[^a-z0-9_]+/g, '_');
  return /^[a-z0-9][a-z0-9_]{0,57}$/.test(name) ? name : undefined;
}

/**
 * The providers whose `userId` of a linked person is the `sub` of the
 * provider's ID token, by their `providerId`. For the rest Keycloak keeps
 * another id of the person: the one of the provider's own API, or the name of a
 * SAML assertion.
 */
const SUBJECT_PROVIDERS: ReadonlySet<string> = new Set([
  'oidc',
  'keycloak-oidc',
  'google',
  'linkedin-openid-connect',
  'gitlab',
]);

/** The issuer of a provider whose configuration in Keycloak names none. */
const KNOWN_ISSUERS: ReadonlyMap<string, string> = new Map([
  ['google', 'https://accounts.google.com'],
]);

/** The longest `sub` a record holds. */
const SUBJECT_MAX_LENGTH = 255;

const BEFORE_THE_IMPORT =
  'The realm needs the provider, with this alias and the same issuer, before the import: without it the import leaves the link out and says so.';

/** What became of a link, for the line that counts the people who have it. */
const LINKS = Object.freeze({
  same: {
    status: 'mapped',
    detail: `They go on signing in with this provider, to the same account. ${BEFORE_THE_IMPORT}`,
  },
  renamed: {
    status: 'changed',
    detail: `They go on signing in with this provider, to the same account. QAuth takes an alias of lower-case letters, digits and \`_\`, so it has the one the target says. ${BEFORE_THE_IMPORT}`,
  },
  'not in the export': {
    status: 'needs-operator',
    detail:
      'The export does not hold this provider, so nothing says whom it knows these people as. The links do not carry over.',
  },
  'no alias': {
    status: 'needs-operator',
    detail:
      'QAuth takes an alias of lower-case letters, digits and `_`, at most 58 characters, a letter or a digit first, and two providers of this realm may not come to one. Rename the provider in Keycloak and convert a new export. Until then the links do not carry over.',
  },
  'no subject': {
    status: 'unsupported',
    detail:
      'QAuth knows a person at a provider by the `sub` of their ID token. For this kind of provider Keycloak keeps another id, so the links do not carry over.',
  },
  unreadable: {
    status: 'needs-operator',
    detail:
      'The export does not say whom the provider knows these people as, or not in a way QAuth takes. The links do not carry over.',
  },
} as const satisfies Readonly<Record<string, Finding>>);

/** What became of one link of a person. */
export interface ConvertedLink {
  /** Keycloak's alias of the provider. */
  readonly provider: string;
  readonly finding: Finding;
  /** Of which kind the finding is, since a person may have links of several. */
  readonly kind: keyof typeof LINKS;
  /** Absent when the link does not carry over. */
  readonly link?: UpstreamLink;
}

/** How the links of the people of `realm` carry over. */
export function convertLinksOf(realm: KeycloakRealm): (user: KeycloakUser) => ConvertedLink[] {
  const providers = new Map(
    (realm.identityProviders ?? []).map((provider) => [provider.alias, provider])
  );
  const names = [...providers.keys()].map(upstreamAliasOf);

  const convert = (provider: string, userId: string | undefined) => {
    const found = providers.get(provider);
    if (found === undefined) return { kind: 'not in the export' } as const;
    const providerId = filled(found.providerId) ?? '';
    if (!SUBJECT_PROVIDERS.has(providerId)) return { kind: 'no subject' } as const;
    const alias = upstreamAliasOf(provider);
    // With one alias for two, a person of one could be let in as a person of the other.
    if (alias === undefined || names.filter((name) => name === alias).length > 1) {
      return { kind: 'no alias' } as const;
    }
    if (userId === undefined || userId.length > SUBJECT_MAX_LENGTH) {
      return { kind: 'unreadable' } as const;
    }
    const issuer = filled(found.config?.['issuer']) ?? KNOWN_ISSUERS.get(providerId);
    return {
      kind: alias === provider ? 'same' : 'renamed',
      link: { alias, subject: userId, ...(issuer === undefined ? {} : { issuer }) },
    } as const;
  };

  return (user) =>
    (user.federatedIdentities ?? []).map(({ identityProvider, userId }) => {
      const provider = identityProvider ?? '';
      const converted = convert(provider, filled(userId));
      return { provider, finding: LINKS[converted.kind], ...converted };
    });
}
