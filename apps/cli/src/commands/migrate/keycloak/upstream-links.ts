import type {
  KeycloakIdentityProviderMapper,
  KeycloakRealm,
  KeycloakUser,
} from './export-model';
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
 * The alias in QAuth of each provider of `realm`, by its alias in Keycloak. One
 * that can have none, or that would share it with another, is left out: with
 * one alias for two, a person of one could be let in as a person of the other.
 */
export function upstreamAliasesOf(
  realm: KeycloakRealm
): ReadonlyMap<string, string> {
  const aliases = (realm.identityProviders ?? []).flatMap(({ alias }) => {
    const name = upstreamAliasOf(alias);
    return name === undefined ? [] : [[alias, name] as const];
  });
  const names = aliases.map(([, name]) => name);
  return new Map(
    aliases.filter(
      ([, name]) => names.indexOf(name) === names.lastIndexOf(name)
    )
  );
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

/** The issuer of a provider whose configuration in Keycloak names none, since Keycloak knows its address itself. */
const KNOWN_ISSUERS: ReadonlyMap<string, string> = new Map([
  ['google', 'https://accounts.google.com'],
  ['linkedin-openid-connect', 'https://www.linkedin.com/oauth'],
  ['gitlab', 'https://gitlab.com'],
]);

/**
 * The providers that a plugin of QAuth signs people in with, by their
 * `providerId`: the same name is the plugin's type.
 */
export const PLUGIN_PROVIDERS: ReadonlySet<string> = new Set([
  'apple',
  'github',
  'google',
  'microsoft',
]);

/**
 * The issuer a provider of the realm file needs for the links people have to a
 * provider of the type `providerId`, when Keycloak knows it itself.
 */
export const knownIssuerOf = (providerId: string): string | undefined =>
  KNOWN_ISSUERS.get(providerId);

/** The issuers a provider's setting names: Keycloak reads it as a list with commas. */
export const issuersOf = (setting: string | null | undefined): string[] => [
  ...new Set(
    (setting ?? '').split(',').flatMap((issuer) => filled(issuer)?.trim() ?? [])
  ),
];

/**
 * Whether `mapper` writes the id under which Keycloak keeps a person's link,
 * in place of their `sub` (`UsernameTemplateMapper`, whose target is the user
 * name unless it says so).
 */
export const writesSubject = (
  mapper: KeycloakIdentityProviderMapper
): boolean =>
  mapper.identityProviderMapper === 'oidc-username-idp-mapper' &&
  mapper.config?.['target'] === 'BROKER_ID';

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
  'no issuer': {
    status: 'needs-operator',
    detail: `They go on signing in with this provider, to the same account, under the alias the target says. The export names no issuer for it, so the import cannot check that the realm's provider is the same one. Check it yourself: at another, the same \`sub\` may be somebody else. ${BEFORE_THE_IMPORT}`,
  },
  'several issuers': {
    status: 'needs-operator',
    detail:
      'Keycloak takes the sign-ins of more than one issuer for this provider, and the export does not say which of them knows these people. Leave the one they sign in with in the provider’s settings and convert a new export. Until then the links do not carry over.',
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
  'another id': {
    status: 'needs-operator',
    detail:
      'A mapper of this provider has Keycloak know these people by another text than their `sub` (`BROKER_ID`). QAuth knows a person by the `sub` alone, and at the provider that text may be the `sub` of somebody else. So the links do not carry over.',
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
export function convertLinksOf(
  realm: KeycloakRealm
): (user: KeycloakUser) => ConvertedLink[] {
  const providers = new Map(
    (realm.identityProviders ?? []).map((provider) => [
      provider.alias,
      provider,
    ])
  );
  const aliases = upstreamAliasesOf(realm);
  const withOtherIds = new Set(
    (realm.identityProviderMappers ?? [])
      .filter(writesSubject)
      .map(({ identityProviderAlias }) => identityProviderAlias)
  );

  const convert = (provider: string, userId: string | undefined) => {
    const found = providers.get(provider);
    if (found === undefined) return { kind: 'not in the export' } as const;
    const providerId = filled(found.providerId) ?? '';
    if (!SUBJECT_PROVIDERS.has(providerId))
      return { kind: 'no subject' } as const;
    if (withOtherIds.has(provider)) return { kind: 'another id' } as const;
    const alias = aliases.get(provider);
    if (alias === undefined) return { kind: 'no alias' } as const;
    if (userId === undefined || userId.length > SUBJECT_MAX_LENGTH) {
      return { kind: 'unreadable' } as const;
    }
    const [named, ...others] = issuersOf(found.config?.['issuer']);
    if (others.length > 0) return { kind: 'several issuers' } as const;
    const issuer = named ?? KNOWN_ISSUERS.get(providerId);
    if (issuer === undefined)
      return { kind: 'no issuer', link: { alias, subject: userId } } as const;
    return {
      kind: alias === provider ? 'same' : 'renamed',
      link: { alias, subject: userId, issuer },
    } as const;
  };

  return (user) =>
    (user.federatedIdentities ?? []).map(({ identityProvider, userId }) => {
      const provider = identityProvider ?? '';
      const converted = convert(provider, filled(userId));
      return { provider, finding: LINKS[converted.kind], ...converted };
    });
}
