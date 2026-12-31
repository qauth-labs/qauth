import { z } from 'zod';

/**
 * The Keycloak representations the converter uses (#1337), as `kc.sh export`
 * and the admin console's partial export of Keycloak 24 to 26 write them
 * (`org.keycloak.representations.idm`).
 *
 * Each model names only the members the converter reads. Every object is
 * loose: a member it does not name is kept, and the report accounts for it. A
 * member it names must have Keycloak's type, or the file is refused. An
 * issue names the member and the type, never the value, which may be a secret.
 */

/** What Keycloak writes in place of a secret in a partial export (`ComponentRepresentation.SECRET_VALUE`). */
export const SECRET_MASK = '**********';

const text = () => z.string().nullish();
const flag = () => z.boolean().nullish();
const integer = () => z.number().int().nullish();
const texts = () => z.array(z.string()).nullish();

/**
 * A map of strings (`Map<String, String>`), such as `smtpServer`. Keycloak
 * writes strings; a file edited by hand may hold a number or a boolean, which
 * Keycloak's own import reads as its text.
 */
const textMap = () =>
  z
    .record(
      z.string(),
      z
        .union([z.string(), z.number(), z.boolean()])
        .nullable()
        .transform((value) => (value === null ? null : String(value)))
    )
    .nullish();

/** A map of lists of strings (`MultivaluedHashMap`), such as a component's `config`. */
const multiMap = () =>
  z.record(z.string(), z.array(z.string().nullable()).nullable()).nullish();

/** `ProtocolMapperRepresentation`. */
const protocolMapperModel = z.looseObject({
  name: text(),
  protocolMapper: text(),
  config: textMap(),
});

/** `ClientScopeRepresentation`. */
const clientScopeModel = z.looseObject({
  name: z.string(),
  protocol: text(),
  attributes: textMap(),
  protocolMappers: z.array(protocolMapperModel).nullish(),
});

/** `AuthenticationExecutionExportRepresentation`: a step of a flow, or a flow within it. */
const executionModel = z.looseObject({
  authenticator: text(),
  flowAlias: text(),
  requirement: text(),
});

/** The roles of each client, by its `clientId`: `Map<String, List<String>>`. */
const clientRoles = () =>
  z.record(z.string(), z.array(z.string()).nullable()).nullish();

/** `RoleRepresentation`. A composite names the roles within it. */
const roleModel = z.looseObject({
  name: z.string(),
  description: text(),
  composites: z
    .looseObject({ realm: texts(), client: clientRoles() })
    .nullish(),
  attributes: multiMap(),
});

/** `ClientRepresentation`. */
export const clientModel = z.looseObject({
  id: text(),
  clientId: z.string().min(1),
  name: text(),
  description: text(),
  rootUrl: text(),
  enabled: flag(),
  clientAuthenticatorType: text(),
  secret: text(),
  registrationAccessToken: text(),
  redirectUris: texts(),
  bearerOnly: flag(),
  consentRequired: flag(),
  standardFlowEnabled: flag(),
  implicitFlowEnabled: flag(),
  directAccessGrantsEnabled: flag(),
  serviceAccountsEnabled: flag(),
  authorizationServicesEnabled: flag(),
  publicClient: flag(),
  frontchannelLogout: flag(),
  fullScopeAllowed: flag(),
  protocol: text(),
  attributes: textMap(),
  protocolMappers: z.array(protocolMapperModel).nullish(),
  defaultClientScopes: texts(),
  optionalClientScopes: texts(),
});

/** `GroupRepresentation`: a tree. */
export interface KeycloakGroup {
  readonly name: string;
  readonly description?: string | null | undefined;
  /** As the default groups and a user name it: a `/` within a name is not always escaped. */
  readonly path?: string | null | undefined;
  readonly attributes?: Readonly<
    Record<string, readonly (string | null)[] | null>
  > | null;
  readonly realmRoles?: readonly string[] | null | undefined;
  readonly clientRoles?:
    | Readonly<Record<string, readonly string[] | null>>
    | null
    | undefined;
  readonly subGroups?: readonly KeycloakGroup[] | null | undefined;
}

const groupModel: z.ZodType<KeycloakGroup> = z.lazy(() =>
  z.looseObject({
    name: z.string(),
    description: text(),
    path: text(),
    attributes: multiMap(),
    realmRoles: texts(),
    clientRoles: clientRoles(),
    subGroups: z.array(groupModel).nullish(),
  })
);

/**
 * `CredentialRepresentation`. Keycloak keeps what matters of it in two JSON
 * texts, which `password-hash.ts` and `totp-secret.ts` read.
 */
const credentialModel = z.looseObject({
  type: text(),
  credentialData: text(),
  secretData: text(),
});

/** `UserRepresentation`, as far as `users.ts` reads it. */
const userModel = z.looseObject({
  id: text(),
  email: text(),
  emailVerified: flag(),
  firstName: text(),
  lastName: text(),
  enabled: flag(),
  /** The directory, or other user store, that holds the person. */
  federationLink: text(),
  /** Who the person is at the realm's identity providers. */
  federatedIdentities: z
    .array(z.looseObject({ identityProvider: text(), userId: text() }))
    .nullish(),
  requiredActions: texts(),
  credentials: z.array(credentialModel).nullish(),
  serviceAccountClientId: text(),
  realmRoles: texts(),
  clientRoles: clientRoles(),
  groups: texts(),
  attributes: z.record(z.string(), z.unknown()).nullish(),
});

/** `ComponentExportRepresentation`: a key provider, a user federation provider and the like. */
const componentModel = z.looseObject({
  name: text(),
  providerId: text(),
  config: multiMap(),
  // The mappers of a directory, each a component of the same shape.
  subComponents: z
    .record(
      z.string(),
      z.array(z.looseObject({ config: multiMap() })).nullable()
    )
    .nullish(),
});

/**
 * `IdentityProviderRepresentation`. `hideOnLogin` came with Keycloak 26: 24
 * and 25 write `hideOnLoginPage` in `config`.
 */
const identityProviderModel = z.looseObject({
  alias: z.string(),
  displayName: text(),
  providerId: text(),
  enabled: flag(),
  trustEmail: flag(),
  linkOnly: flag(),
  hideOnLogin: flag(),
  firstBrokerLoginFlowAlias: text(),
  postBrokerLoginFlowAlias: text(),
  config: textMap(),
});

/** `IdentityProviderMapperRepresentation`. */
const identityProviderMapperModel = z.looseObject({
  name: text(),
  identityProviderAlias: text(),
  identityProviderMapper: text(),
  config: textMap(),
});

const scopeMappingModel = z.looseObject({
  client: text(),
  clientScope: text(),
  roles: texts(),
});

/** `RealmRepresentation`. */
export const realmModel = z.looseObject({
  realm: z.string().min(1),
  keycloakVersion: text(),

  // The settings `policies` holds.
  accessTokenLifespan: integer(),
  ssoSessionMaxLifespan: integer(),
  registrationAllowed: flag(),
  verifyEmail: flag(),
  bruteForceProtected: flag(),
  failureFactor: integer(),
  maxDeltaTimeSeconds: integer(),
  maxFailureWaitSeconds: integer(),
  passwordPolicy: text(),
  smtpServer: textMap(),
  browserFlow: text(),
  /** The flow of a first sign-in with an identity provider that names none. */
  firstBrokerLoginFlow: text(),

  clients: z.array(clientModel).nullish(),

  // The languages of the consent texts.
  internationalizationEnabled: flag(),
  defaultLocale: text(),

  // What the report lists by name.
  attributes: textMap(),
  adminPermissionsClient: z.looseObject({ clientId: text() }).nullish(),
  roles: z
    .looseObject({
      realm: z.array(roleModel).nullish(),
      client: z.record(z.string(), z.array(roleModel)).nullish(),
    })
    .nullish(),
  /** The role that stands for the default ones: only its name, since `roles` holds the rest. */
  defaultRole: z.looseObject({ name: text() }).nullish(),
  groups: z.array(groupModel).nullish(),
  defaultGroups: texts(),
  users: z.array(userModel).nullish(),
  federatedUsers: z.array(z.looseObject({})).nullish(),
  scopeMappings: z.array(scopeMappingModel).nullish(),
  clientScopeMappings: z
    .record(z.string(), z.array(scopeMappingModel))
    .nullish(),
  clientScopes: z.array(clientScopeModel).nullish(),
  identityProviders: z.array(identityProviderModel).nullish(),
  identityProviderMappers: z.array(identityProviderMapperModel).nullish(),
  components: z.record(z.string(), z.array(componentModel)).nullish(),
  organizations: z
    .array(z.looseObject({ name: text(), alias: text() }))
    .nullish(),
  authenticationFlows: z
    .array(
      z.looseObject({
        alias: z.string(),
        builtIn: flag(),
        topLevel: flag(),
        authenticationExecutions: z.array(executionModel).nullish(),
      })
    )
    .nullish(),
  authenticatorConfig: z.array(z.looseObject({ alias: text() })).nullish(),
  requiredActions: z
    .array(
      z.looseObject({ alias: text(), enabled: flag(), defaultAction: flag() })
    )
    .nullish(),
  clientProfiles: z
    .looseObject({ profiles: z.array(z.unknown()).nullish() })
    .nullish(),
  clientPolicies: z
    .looseObject({ policies: z.array(z.unknown()).nullish() })
    .nullish(),
});

/**
 * A users file of a directory export (`<realm>-users-<n>.json` and
 * `<realm>-federated-users-<n>.json`): the realm's name and one page of users.
 */
export const usersFileModel = z.looseObject({
  realm: z.string(),
  users: z.array(userModel).nullish(),
  federatedUsers: z.array(z.looseObject({})).nullish(),
});

export type KeycloakRealm = z.output<typeof realmModel>;
export type KeycloakClient = z.output<typeof clientModel>;
export type KeycloakUser = z.output<typeof userModel>;
export type KeycloakCredential = z.output<typeof credentialModel>;
export type KeycloakClientScope = z.output<typeof clientScopeModel>;
export type KeycloakProtocolMapper = z.output<typeof protocolMapperModel>;
export type KeycloakIdentityProvider = z.output<typeof identityProviderModel>;
export type KeycloakIdentityProviderMapper = z.output<
  typeof identityProviderMapperModel
>;
export type KeycloakRole = z.output<typeof roleModel>;
