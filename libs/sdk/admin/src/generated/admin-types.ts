/**
 * The types of the QAuth Admin API v1-rc.0, generated from
 * `apps/docs-site/public/openapi-admin.json` by
 * `pnpm exec nx run admin:generate`. Do not edit it by hand: the tests fail
 * while it differs from what the generator writes.
 */

export interface AdminRealmRoleCreateRequestInput {
  name: string;
  description?: string;
  /** The client_id of a client of the realm the operator manages, for a client role; left out for a realm role. A client the realm does not hold, or one no realm file names (a developer’s, a self-registered or CIMD client, the system client, a service account’s), is 422. */
  client_id?: string;
}

export interface AdminRealmRolePatchInput {
  name?: string;
  description?: string | null;
}

export interface AdminGroupCreateRequestInput {
  name: string;
  description?: string;
  attributes?: {
    [key: string]: string;
  };
  default?: boolean;
}

export interface AdminGroupPatchInput {
  name?: string;
  description?: string | null;
  attributes?: {
    [key: string]: string;
  } | null;
  default?: boolean;
}

/** The value of the account's attribute, a field of the realm's user profile schema, as the claim. */
export interface AdminTokenMapperAttributeInput {
  type: 'attribute';
  /** Where the value goes: a list of 1 to 4 member names, each 1 to 128 printable ASCII characters with no space, quote, angle bracket, backslash or backquote. ["roles"] writes the claim roles; ["resource_access", "orders-app", "roles"] the member roles of the member orders-app of the claim resource_access. Its first name is never a claim the server sets itself (the reserved claims of the token mappers reference page), compared without case, _ or -. */
  claim: string[];
  /** The tokens the mapper writes to, each once: access_token, id_token, userinfo (the userinfo response). */
  tokens: Array<'access_token' | 'id_token' | 'userinfo'>;
  /** A field of the realm's user profile schema, in lower camelCase (^[a-z][a-zA-Z0-9]{0,63}$): its value, as the field's editor set it, is the claim. Never email. */
  attribute: string;
  /** How the value is changed before it is written: trim, lowercase, uppercase, or first, the first item of a list. Left out: as it is. */
  transform?: 'trim' | 'lowercase' | 'uppercase' | 'first';
}

/** The names of the account's realm roles, or of its roles of one client, held directly or through a group, as a list in name order. */
export interface AdminTokenMapperRoleInput {
  type: 'role';
  /** Where the value goes: a list of 1 to 4 member names, each 1 to 128 printable ASCII characters with no space, quote, angle bracket, backslash or backquote. ["roles"] writes the claim roles; ["resource_access", "orders-app", "roles"] the member roles of the member orders-app of the claim resource_access. Its first name is never a claim the server sets itself (the reserved claims of the token mappers reference page), compared without case, _ or -. */
  claim: string[];
  /** The tokens the mapper writes to, each once: access_token, id_token, userinfo (the userinfo response). */
  tokens: Array<'access_token' | 'id_token' | 'userinfo'>;
  /** The client_id whose client roles are written. Left out: the realm roles. */
  client?: string;
}

/** The names of the account's groups, as a list in name order. */
export interface AdminTokenMapperGroupInput {
  type: 'group';
  /** Where the value goes: a list of 1 to 4 member names, each 1 to 128 printable ASCII characters with no space, quote, angle bracket, backslash or backquote. ["roles"] writes the claim roles; ["resource_access", "orders-app", "roles"] the member roles of the member orders-app of the claim resource_access. Its first name is never a claim the server sets itself (the reserved claims of the token mappers reference page), compared without case, _ or -. */
  claim: string[];
  /** The tokens the mapper writes to, each once: access_token, id_token, userinfo (the userinfo response). */
  tokens: Array<'access_token' | 'id_token' | 'userinfo'>;
}

/** One JSON value, the same in every token. */
export interface AdminTokenMapperConstantInput {
  type: 'constant';
  /** Where the value goes: a list of 1 to 4 member names, each 1 to 128 printable ASCII characters with no space, quote, angle bracket, backslash or backquote. ["roles"] writes the claim roles; ["resource_access", "orders-app", "roles"] the member roles of the member orders-app of the claim resource_access. Its first name is never a claim the server sets itself (the reserved claims of the token mappers reference page), compared without case, _ or -. */
  claim: string[];
  /** The tokens the mapper writes to, each once: access_token, id_token, userinfo (the userinfo response). */
  tokens: Array<'access_token' | 'id_token' | 'userinfo'>;
  /** One JSON value, the same in every token: a string, a number, a boolean, a list or an object, at most 1024 characters as JSON and nesting at most 4 lists or objects. null is not a value. */
  value: unknown;
}

/** A resource the realm registered and approved, added to the access token's aud. */
export interface AdminTokenMapperAudienceInput {
  type: 'audience';
  /** The resource indicator (RFC 8707) of a resource the realm registered and approved: it is added to the access token's aud. Never a QAuth API's audience. */
  resource: string;
}

/** The mapper, a document of the mapper language, never code: attribute, role, group, constant or audience (the token mappers reference page). */
export type AdminTokenMapperDefinitionInput =
  | AdminTokenMapperAttributeInput
  | AdminTokenMapperRoleInput
  | AdminTokenMapperGroupInput
  | AdminTokenMapperConstantInput
  | AdminTokenMapperAudienceInput;

/** The mapper, a document of the mapper language, never code: a claim of the provider copied into an attribute of the account at each sign-in through it. A provider's mapper of one of name, givenName, familyName, picture, locale takes the place of the default one. */
export interface AdminUpstreamProviderMapperDefinitionInput {
  /** Where the value is in the claims the provider sends: a list of 1 to 4 member names, each 1 to 128 printable ASCII characters with no space, quote, angle bracket, backslash or backquote. ["department"] reads the claim department; ["org", "unit"] the member unit of the claim org. */
  claim: string[];
  /** The attribute the value is written to: a field of the realm's user profile schema, in lower camelCase (^[a-z][a-zA-Z0-9]{0,63}$). Never an identifier such as sub or email, a role, a group or a verified flag, in any case or spelling of _ and -. */
  attribute: string;
  /** How the value is changed before it is written: trim, lowercase, uppercase, or first, the first item of a list. Left out: as it is. */
  transform?: 'trim' | 'lowercase' | 'uppercase' | 'first';
}

/** The icon of the provider’s button: a built-in one, or a PNG to upload. */
export type AdminUpstreamProviderIconChangeInput =
  | {
      /** A built-in icon, by name. */
      builtin:
        | 'briefcase'
        | 'building'
        | 'globe'
        | 'graduation-cap'
        | 'key'
        | 'landmark'
        | 'shield'
        | 'users';
    }
  | {
      /** An icon to upload: a PNG of at most 65536 bytes and 512 by 512 pixels, as base64. The server re-encodes it and stores only the re-encoded image. */
      image: string;
    };

export interface AdminUpstreamProviderOidcSettingsInput {
  /** The provider’s issuer identifier: an absolute https URL with no query and no fragment, exactly as the provider writes it. */
  issuer: string;
  /** The client id QAuth is registered under at the provider. */
  client_id: string;
  /** How QAuth authenticates at the provider’s token endpoint: with a client secret (client_secret_basic, client_secret_post), or with an assertion the signer signs with the realm’s key for this provider (private_key_jwt). */
  token_endpoint_auth_method:
    | 'client_secret_basic'
    | 'client_secret_post'
    | 'private_key_jwt';
  token_endpoint_auth_signing_alg?: 'RS256' | 'ES256' | 'EdDSA' | null;
  /** The scopes to ask for, openid among them; openid, email and profile by default. */
  scopes?: string[];
  /** The provider’s endpoints, set by hand, for a provider with no discovery document or on an address only the deployment’s egress allowlist opens. Left out, QAuth reads them from the issuer’s discovery document. */
  endpoints?: {
    authorization: string;
    token: string;
    jwks: string;
    userinfo?: string | null;
    /** The provider sends iss in its authorization response (RFC 9207): a response without it is refused; false by default. */
    issParameterSupported?: boolean;
  } | null;
  /** How the provider sends its authorization response back; query by default. */
  responseMode?: 'query' | 'form_post';
  /** The algorithms an ID token may be signed with; RS256, PS256, ES256 and EdDSA by default. */
  idTokenSigningAlgorithms?: Array<
    | 'RS256'
    | 'RS384'
    | 'RS512'
    | 'PS256'
    | 'PS384'
    | 'PS512'
    | 'ES256'
    | 'ES384'
    | 'ES512'
    | 'EdDSA'
  >;
  /** Whether to read the userinfo endpoint after the code exchange; false by default. */
  fetchUserinfo?: boolean;
}

export interface AdminUpstreamProviderOidcPatchInput {
  issuer?: string | null;
  client_id?: string | null;
  token_endpoint_auth_method?:
    | 'client_secret_basic'
    | 'client_secret_post'
    | 'private_key_jwt'
    | null;
  token_endpoint_auth_signing_alg?: 'RS256' | 'ES256' | 'EdDSA' | null;
  scopes?: string[] | null;
  /** The provider’s endpoints, set by hand, for a provider with no discovery document or on an address only the deployment’s egress allowlist opens. Left out, QAuth reads them from the issuer’s discovery document. null returns the provider to discovery. */
  endpoints?: {
    authorization?: string | null;
    token?: string | null;
    jwks?: string | null;
    userinfo?: string | null;
    issParameterSupported?: boolean | null;
  } | null;
  responseMode?: 'query' | 'form_post' | null;
  idTokenSigningAlgorithms?: Array<
    | 'RS256'
    | 'RS384'
    | 'RS512'
    | 'PS256'
    | 'PS384'
    | 'PS512'
    | 'ES256'
    | 'ES384'
    | 'ES512'
    | 'EdDSA'
  > | null;
  fetchUserinfo?: boolean | null;
}

export interface AdminUpstreamProviderCreateRequestInput {
  /** The provider's alias, unique in the realm: 1 to 58 lower-case letters, digits and _. It is the routing id: an authorization request names the provider with qauth_upstream, and its type, oidc_ and the alias, is part of its redirect URI and the source of what it sends. It never changes. */
  alias: string;
  /** The name on the provider's button, after "Sign in with": 1 to 64 characters of one line, with no white space around it. */
  displayName: string;
  icon?: AdminUpstreamProviderIconChangeInput | null;
  /** Its place among the realm’s providers, lowest first; last by default. */
  order?: number;
  /** Leave it out of the sign-in page. An authorization request still reaches it with qauth_upstream. */
  hidden?: boolean;
  /** Whether anyone can sign in through it. */
  enabled?: boolean;
  /** The verified switch (ADR-020 §3): an account created through the provider counts as verified, and an email address the provider says is verified is stored as verified. Off, neither is, and an address stored as verified before is asserted no more while it stays off. */
  marksVerified?: boolean;
  oidc: AdminUpstreamProviderOidcSettingsInput;
  /** A secret, sealed with secrets.seal for this member of this operation in the realm: never the value itself. */
  clientSecret?: {
    /** The value, encrypted by secrets.seal for this member of this operation in the realm. */
    sealed: string;
  };
}

export interface AdminUpstreamProviderPatchInput {
  /** The name on its button. null returns a plugin’s to the plugin’s own name; a generic provider has none to return to (422). */
  displayName?: string | null;
  /** The icon on its button, replaced whole; null removes it. */
  icon?: AdminUpstreamProviderIconChangeInput | null;
  /** The provider’s place among the realm’s, lowest first. Among equals the OpenID Connect ones come first, each kind by its type. */
  order?: number;
  /** Leave it out of the sign-in page. An authorization request still reaches it with qauth_upstream. */
  hidden?: boolean;
  /** The verified switch: whether an account created through the provider from now on counts as verified, and the email address the provider says is verified with it. An account that exists keeps its state. */
  marksVerified?: boolean;
  oidc?: AdminUpstreamProviderOidcPatchInput;
  /** A secret, sealed with secrets.seal for this member of this operation in the realm: never the value itself. */
  clientSecret?: {
    /** The value, encrypted by secrets.seal for this member of this operation in the realm. */
    sealed: string;
  };
  /** Unlink every account linked to the provider with this change. Needed to change what a provider with linked accounts trusts: its issuer, its key set or token endpoint set by hand, or whether its endpoints are set by hand; refused with any other change. */
  unlinkCredentials?: true;
}

/** A built-in role by name, or a custom role of the realm by id. */
export type AdminRoleReferenceInput =
  | {
      builtIn: 'viewer' | 'editor' | 'security-admin' | 'account-closer';
    }
  | {
      customRoleId: string;
    };

export interface AdminAccountCreateRequestInput {
  role: AdminRoleReferenceInput;
  /** The realm the grant covers: the realm of the path when absent. An account of the operator realm may hold a grant on another realm; an account of any other realm, on its own realm only. A custom role is granted on its own realm only. */
  targetRealmId?: string;
  /** Grant the role on every realm, in place of targetRealmId: for an account of the operator realm, with a built-in role. */
  everyRealm?: true;
  /** Minutes until the enrolment link expires, 1 to 1440. Default: 60. */
  expiresInMinutes?: number;
}

export interface AdminGrantCreateRequestInput {
  role: AdminRoleReferenceInput;
  /** The realm the grant covers: the realm of the path when absent. An account of the operator realm may hold a grant on another realm; an account of any other realm, on its own realm only. A custom role is granted on its own realm only. */
  targetRealmId?: string;
  /** Grant the role on every realm, in place of targetRealmId: for an account of the operator realm, with a built-in role. */
  everyRealm?: true;
}

export interface AdminCredentialsUpdateRequestInput {
  /** The ids of the credentials to remove. */
  remove?: string[];
  /** Issue a new one-time enrolment link, which replaces any earlier one, used or not: its person enrols a new passkey through it. */
  enrolment?: {
    /** Minutes until the enrolment link expires, 1 to 1440. Default: 60. */
    expiresInMinutes?: number;
  };
}

export interface AdminRoleCreateRequestInput {
  /** Lower-case ASCII letters and digits in words joined by single hyphens, starting with a letter; never a built-in role name. */
  name: string;
  /** Permission ids of the catalog; an unknown or retired one is refused. */
  permissions: string[];
}

export interface AdminRolePatchInput {
  /** Replaces the permissions whole. */
  permissions?: string[];
  /** true disables the role, so its grants give nothing; false enables it again. */
  disabled?: boolean;
}

export interface AdminServiceAccountCreateRequestInput {
  /** Unique in the operator realm: lower-case ASCII letters and digits in words joined by single hyphens, starting with a letter. */
  name: string;
  /** The OAuth client_id its client is registered under, unused in the realm. */
  client_id: string;
  /** Its public keys. A key with a private member is refused. */
  jwks?: {
    keys: Array<{
      [key: string]: unknown;
    }>;
  };
  /** An https URL its public keys are fetched from, in place of jwks; at most 1,000 characters, which an approver is shown in full. */
  jwksUri?: string;
}

/** No body, or an empty object. */
export type AdminAgentRevocationRequestInput = Record<string, never> | null;

export interface AdminBrandLogoUploadInput {
  /** The logo, a PNG of at most 262144 bytes and 2048 by 2048 pixels, as base64. The server re-encodes it and stores only the re-encoded image. */
  image: string;
}

/** No body, or an empty object. */
export type AdminBrandLogoDeleteRequestInput = Record<string, never> | null;

export interface AdminClientLogoUploadInput {
  /** The logo, a PNG of at most 262144 bytes and 1024 by 1024 pixels, as base64. The server re-encodes it and stores only the re-encoded image. */
  image: string;
}

/** No body, or an empty object. */
export type AdminClientLogoDeleteRequestInput = Record<string, never> | null;

/** A promotion (ADR-019 Decision 11): the realm file of the realm's paired sandbox, as realms.export answers it, stands for the file. No secret is read from the sandbox, so none is copied. */
export interface AdminRealmImportSourceInput {
  /** sandbox: promote the configuration of the realm's paired sandbox realm (ADR-019 Decision 11). */
  type: 'sandbox';
  /** The sandbox realm: the paired sandbox of the realm the import targets, as realms.get shows it in sandbox. Any other realm, and a realm with no sandbox, is refused (422). The caller needs realms.export on it (403 otherwise). */
  realmId: string;
  /** The environment-bound values of the sandbox to promote, by the path the plan's withheld list gives each, such as /policies/posture/maxEnvironmentLaxity or /clients/web/redirect_uris/http:~1~1localhost~1callback. Every other one is withheld, and the live realm keeps its own value. A path that is not one of them is refused (422). Left out: none is promoted. */
  select?: string[];
}

/** Exactly one of file and source: the realm file, or the sandbox to promote. */
export interface AdminRealmImportRequestInput {
  /** dry-run: answer the plan and apply nothing. An import is applied at /imports/apply, with the digest of the plan this answers. */
  mode: 'dry-run';
  /** Whether an item the realm has and the file leaves out is deleted. Left out: false, and nothing is deleted. */
  prune?: boolean;
  /** The realm file, as JSON: format urn:qauth:realm-file:v1-rc.0, whose JSON Schema is https://docs.qauth.dev/schemas/realm-file-v1-rc.0.json. A file the format refuses is answered 422, naming each member at fault. */
  file?: {
    [key: string]: unknown;
  };
  source?: AdminRealmImportSourceInput;
}

/** Exactly one of file and source: the realm file, or the sandbox to promote. */
export interface AdminRealmImportApplyRequestInput {
  /** apply: apply the plan of the file whose digest planDigest names. */
  mode: 'apply';
  /** Whether an item the realm has and the file leaves out is deleted. Left out: false, and nothing is deleted. */
  prune?: boolean;
  /** The digest of the plan the dry run answered for the same file or source and prune flag (AdminImportPlan's digest). The import applies only that plan: when the plan of the file, or of the sandbox, against the realm as it stands has another digest, it answers 409 plan_changed and applies nothing. */
  planDigest: string;
  /** The realm file, as JSON: format urn:qauth:realm-file:v1-rc.0, whose JSON Schema is https://docs.qauth.dev/schemas/realm-file-v1-rc.0.json. A file the format refuses is answered 422, naming each member at fault. */
  file?: {
    [key: string]: unknown;
  };
  source?: AdminRealmImportSourceInput;
}

/** update_password: choose a new password, after a code mailed to the account’s address when the password is its only factor. setup_mfa: set up an authenticator app (TOTP), unless the account holds a usable one or a passkey. setup_passkey: register a passkey, with no skip, unless the account holds one. complete_profile: check and fill in the fields of the realm’s user profile schema that the person edits; refused 409 while the schema has no such field. */
export type AdminRequiredActionNameInput =
  | 'update_password'
  | 'setup_mfa'
  | 'setup_passkey'
  | 'complete_profile';

export interface AdminTokenMapperCreateRequestInput {
  /** The client_id of the client of the realm the mapper is attached to: it applies to every token of the client that names an account. Exactly one of client_id and scope. */
  client_id?: string;
  /** The scope of the realm’s catalog the mapper is attached to: it applies only to a token the scope is granted to, of any client. Exactly one of client_id and scope. */
  scope?: string;
  /** What an admin calls the mapper: 1 to 100 characters of one line, with no white space around it, unique among the mappers of its client or its scope. Never in a token. */
  name: string;
  definition: AdminTokenMapperDefinitionInput;
}

export interface AdminTokenMapperPatchInput {
  client_id?: string | null;
  scope?: string | null;
  name?: string | null;
  definition?: AdminTokenMapperDefinitionInput | null;
}

export interface AdminTokenMapperDryRunRequestInput {
  /** The account of the realm the mapper is run for: its attributes, roles and groups are read as a token’s would be. */
  userId: string;
  definition: AdminTokenMapperDefinitionInput;
}

/** No body, or an empty object. */
export type AdminTokenMapperDeleteRequestInput = Record<string, never> | null;

export interface AdminPluginKeyImportRequestInput {
  /** The provider's id of the key, kept as its kid, such as the Key ID Apple shows for a Sign in with Apple key. */
  kid: string;
  /** The private key, unencrypted PKCS#8 or SEC 1 PEM (the contents of the .p8 file Apple issues), sealed by secrets.seal for plugins.keys.import, the member /privateKey and the params { plugin }. */
  privateKey: {
    /** The value, encrypted by secrets.seal for this member of this operation in the realm. */
    sealed: string;
  };
}

export interface AdminPluginKeyActivationRequestInput {
  /** The plugin's next key, which signs its client assertions from now on. */
  kid: string;
}

export interface AdminRealmCreateRequestInput {
  /** The realm's name, unique across the deployment's realms. */
  name: string;
  /** The realm’s issuer: an https URL (plain http on localhost only) with no user name, password, trailing slash, query or fragment. Its host becomes the realm’s issuer host, which is permanent and unique across every realm, never an IP literal or a wildcard. */
  issuer: string;
}

export interface AdminSandboxRealmCreateRequestInput {
  /** The realm's name, unique across the deployment's realms. */
  name: string;
  /** The realm’s issuer: an https URL (plain http on localhost only) with no user name, password, trailing slash, query or fragment. Its host becomes the realm’s issuer host, which is permanent and unique across every realm, never an IP literal or a wildcard. */
  issuer: string;
}

export interface AdminOperatorRealmSplitRequestInput {
  /** The realm's name, unique across the deployment's realms. */
  name: string;
  /** The realm’s issuer: an https URL (plain http on localhost only) with no user name, password, trailing slash, query or fragment. Its host becomes the realm’s issuer host, which is permanent and unique across every realm, never an IP literal or a wildcard. */
  issuer: string;
  /** Minutes until the first admin's enrolment URL expires, 1 to 1440. Default: 60. */
  enrolmentExpiresInMinutes?: number;
}

export interface AdminRealmHostAddRequestInput {
  /** A host name or an IP literal, with no user name, path or wildcard. It is stored in lower case, an IDN as its A-label, and without a port: a port, when given, is dropped. */
  host: string;
}

export interface AdminUserCreateRequestInput {
  firstName?: string;
  lastName?: string;
  /** The account's contact address. The set-up link is mailed to it, and to no other address; it is stored lower case. No account is matched or merged by it. Absent for an account with no address, such as one that will sign in with a passkey alone: no mail is sent. */
  email?: string;
}

/** A JSON Merge Patch (RFC 7396) of the fixed profile attributes and the profile values an admin edits: a member sets the name or the value, null clears it, and an absent member keeps it. */
export interface AdminUserPatchInput {
  firstName?: string | null;
  lastName?: string | null;
  /** The account's profile values (#697), by field name: a member sets the value of a field of the realm's user profile schema whose editor is admin, null or an empty string empties it, and an absent member keeps it. A field the schema does not hold, one the person edits, or a value the field's type or validators refuse, refuses the whole patch (422). A member whose name is no field name at all (the pattern) makes the body malformed (400). */
  profile?: {
    [key: string]: string | null;
  };
}

export type AdminUserLinkCopyRequestInput = {
  /** How long the link works, in minutes: 5 to 1440, 60 when absent. */
  expiresInMinutes?: number;
} | null;

export interface AdminUserIdentifierUpdateRequestInput {
  /** The new address: for an account with a password, the address it signs in with; for an account with none, its contact address. */
  email: string;
}

export interface AdminResourceServerCreateRequestInput {
  resource: string;
  scopes: Array<{
    scope: string;
    text: {
      [key: string]: string;
    };
    sensitive?: boolean;
  }>;
  clients: 'any_client' | string[];
  /** RS256: the resource’s access tokens are signed with the realm’s active RS256 token_signing key, for a resource server that verifies RSA signatures only. ML-DSA-44, ML-DSA-65 or ML-DSA-87: a plain ML-DSA JWS with no classical signature, signed with the realm’s active ml_dsa_token_signing key of the set, for a resource server that verifies ML-DSA. Refused (422) while the realm holds no active key of the algorithm. null: the realm’s own algorithm. */
  accessTokenSigningAlg?:
    | 'RS256'
    | 'ML-DSA-44'
    | 'ML-DSA-65'
    | 'ML-DSA-87'
    | null;
  /** The name the developer portal and the admin console show for the resource server (#605); left out or null, none. */
  name?: string | null;
}

export interface AdminResourceServerPatchInput {
  resource?: string | null;
  scopes?: Array<{
    scope: string;
    text: {
      [key: string]: string;
    };
    sensitive?: boolean;
  }> | null;
  clients?: 'any_client' | string[] | null;
  /** RS256: the resource’s access tokens are signed with the realm’s active RS256 token_signing key, for a resource server that verifies RSA signatures only. ML-DSA-44, ML-DSA-65 or ML-DSA-87: a plain ML-DSA JWS with no classical signature, signed with the realm’s active ml_dsa_token_signing key of the set, for a resource server that verifies ML-DSA. Refused (422) while the realm holds no active key of the algorithm. null: the realm’s own algorithm. */
  accessTokenSigningAlg?:
    | 'RS256'
    | 'ML-DSA-44'
    | 'ML-DSA-65'
    | 'ML-DSA-87'
    | null;
  /** The name the resource server goes by (#605); null removes it. */
  name?: string | null;
  /** approved puts the resource server in force; rejected and disabled take it out, and so does pending (#605). The developer who registered it is told by mail when a change approves or rejects it. null is refused (422). */
  status?: 'pending' | 'approved' | 'rejected' | 'disabled' | null;
}

/** No body, or an empty object. */
export type AdminResourceServerDeleteRequestInput = Record<
  string,
  never
> | null;

export interface AdminScopeCreateRequestInput {
  scope: string;
  text: {
    [key: string]: string;
  };
  /** Whether the realm flags the scope as sensitive: the consent step marks it. Left out, false. */
  sensitive?: boolean;
  clients: 'any_client' | string[];
}

export interface AdminScopePatchInput {
  scope?: string | null;
  text?: {
    [key: string]: string;
  } | null;
  /** Whether the realm flags the scope as sensitive: the consent step marks it. Left out, false. */
  sensitive?: boolean | null;
  clients?: 'any_client' | string[] | null;
}

/** No body, or an empty object. */
export type AdminScopeDeleteRequestInput = Record<string, never> | null;

export interface InspectTokenRequestInput {
  /** The JWT to inspect, as it was issued. It is read and dropped: never logged, stored or answered. */
  token: string;
}

/** The bound of the sign-out; no body or an empty object signs everyone out. */
export type AdminRealmSessionsRevokeAllRequestInput = {
  /** End only the sessions, refresh tokens and codes used at or after this time. Without it, every one. */
  activeSince?: string;
} | null;

export interface AdminUpstreamProviderOrderInput {
  /** Every provider of the realm once, by its type, in the new order. */
  providers: string[];
}

export interface AdminUpstreamProviderMapperCreateRequestInput {
  /** What an admin calls the mapper: 1 to 100 characters of one line, with no white space around it, unique among the mappers of its provider. */
  name: string;
  definition: AdminUpstreamProviderMapperDefinitionInput;
}

export interface AdminUpstreamProviderMapperPatchInput {
  name?: string | null;
  definition?: AdminUpstreamProviderMapperDefinitionInput | null;
}

/** No body, or an empty object. */
export type AdminUpstreamProviderMapperDeleteRequestInput = Record<
  string,
  never
> | null;

export interface AdminUserIdJagSubjectLinkRequestInput {
  /** The enterprise identity provider's issuer identifier, as ID_JAG_TRUSTED_ISSUERS lists it; a trailing slash is the same issuer. One the list does not hold is refused (422), whether ID_JAG_ENABLED is on or not. */
  issuer: string;
  /** The subject: the `sub` the identity provider names the person by in an ID-JAG, matched exactly. No control character. */
  subject: string;
}

/** No body, or an empty object. */
export type AdminUserIdJagSubjectUnlinkRequestInput = Record<
  string,
  never
> | null;

export interface AdminIdJagSubjectImportLinkInput {
  /** The account of the realm the subject is linked to. */
  userId: string;
  /** The enterprise identity provider's issuer identifier, as ID_JAG_TRUSTED_ISSUERS lists it; a trailing slash is the same issuer. One the list does not hold is refused (422), whether ID_JAG_ENABLED is on or not. */
  issuer: string;
  /** The subject: the `sub` the identity provider names the person by in an ID-JAG, matched exactly. No control character. */
  subject: string;
}

export interface AdminIdJagSubjectImportRequestInput {
  /** dry-run: answer the plan and link nothing. An import is applied at /id-jag-subjects/imports/apply, with the digest of the plan this answers. */
  mode: 'dry-run';
  /** The links, 40 at most: each is one line of the approval, which shows every link whole. */
  links: AdminIdJagSubjectImportLinkInput[];
}

export interface AdminIdJagSubjectImportApplyRequestInput {
  /** apply: make the links of the plan whose digest planDigest names. */
  mode: 'apply';
  /** The digest of the plan the dry run answered for the same links (AdminIdJagSubjectImportPlan's digest). When the plan of the links against the realm as it stands has another digest, the answer is 409 plan_changed and nothing is linked. */
  planDigest: string;
  /** The links, 40 at most: each is one line of the approval, which shows every link whole. */
  links: AdminIdJagSubjectImportLinkInput[];
}

export interface AdminUserRequiredActionAddRequestInput {
  action: AdminRequiredActionNameInput;
}

export interface AdminRequiredActionJobCreateRequestInput {
  action: AdminRequiredActionNameInput;
}

export type AdminAccountVerificationRequestInput = Record<string, never>;

/** No body, or an empty object. */
export type AdminAccountDeletionRequestInput = Record<string, never> | null;

export interface AdminWebhookSubscriptionCreateRequestInput {
  /** The destination every delivery is POSTed to: an absolute https URL with no user name, password or fragment, whose host resolves only to public addresses unless the deployment egress allowlist opens it for the realm. */
  url: string;
  description?: string | null;
  /** all, every type of the categories, or the event types sent, each by its identifier (urn:qauth:event:<name>:<version>), each registered and of a listed category. webhook.test is never listed: webhooks.test sends it. */
  eventTypes?: 'all' | string[];
  /** The event categories sent: user, the events of what people and clients do, and admin, the changes admins make, each diff masked. */
  categories: Array<'user' | 'admin'>;
  enabled?: boolean;
}

export interface AdminWebhookSubscriptionPatchInput {
  url?: string | null;
  description?: string | null;
  eventTypes?: 'all' | string[] | null;
  categories?: Array<'user' | 'admin'> | null;
  enabled?: boolean | null;
}

export type AdminWebhookSecretRotationRequestInput = {
  /** How long the old secret keeps signing beside the new one, in seconds: 86400 (24 hours) when left out, at most 604800 (7 days); 0 stops it now, as after a leak. A signer node reads a subscription’s keys again within a minute, so the change reaches every delivery within that minute. */
  overlapSeconds?: number;
} | null;

/** No body, or an empty object. */
export type AdminWebhookSubscriptionDeleteRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminWebhookTestRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminWebhookRedeliverRequestInput = Record<string, never> | null;

export interface AdminRealmPolicyPatchInput {
  tokens?: {
    /** How long an access token for a staging or production client is valid, in seconds, at most 86400 (a day). null gives it its default; the merged value is checked against the policy schema (422). */
    accessTokenLifespanSeconds?: unknown;
    /** How long an access token for a development client is valid, in seconds, at most 86400 (a day); no staging or production client receives it. null gives it its default; the merged value is checked against the policy schema (422). */
    developmentAccessTokenLifespanSeconds?: unknown;
    /** How long a refresh token is valid, in seconds, at most 7776000 (90 days), from its issue; a browser-based client's rotated token (a public client with an `https` redirect URI) never outlives the one it replaces, so its family ends with its first (RFC 10017). null gives it its default; the merged value is checked against the policy schema (422). */
    refreshTokenLifespanSeconds?: unknown;
    /** How long an access token for the admin API is valid, in seconds, at most 900, so a token whose audience is the admin API never lives longer, whatever the other lifetimes say (ADR-019 Decision 7: admin tokens are short-lived). null gives it its default; the merged value is checked against the policy schema (422). */
    adminAccessTokenLifespanSeconds?: unknown;
  };
  sessions?: {
    /** The longest a browser session of the realm lasts, in seconds, counted from sign-in, or null for the deployment’s `SESSION_COOKIE_TTL`. null gives it its default; the merged value is checked against the policy schema (422). */
    maxLifespanSeconds?: unknown;
    /** How long a browser session of the realm lasts without being used, in seconds, or null for no idle limit. null gives it its default; the merged value is checked against the policy schema (422). */
    idleTimeoutSeconds?: unknown;
  };
  accounts?: {
    /** Whether a sign-in verifies an unverified account before it completes: it mails a code after the password, and refuses the account with the answer a wrong password gets where no mail can reach it; with this off, the account signs in unverified. null gives it its default; the merged value is checked against the policy schema (422). */
    requireVerifiedAccount?: unknown;
    /** Whether a person may create a new account through the hosted sign-in, from an unknown upstream identity (#639) or with `prompt=create` (#640, for a client whose `hosted_flows` name `register`). null gives it its default; the merged value is checked against the policy schema (422). */
    allowSignUp?: unknown;
    /** Whether a person may change the address their account signs in with through the account API, after a fresh sign-in and a code mailed to the new address; off, only an admin changes it, and a contact address stays the person's to change. null gives it its default; the merged value is checked against the policy schema (422). */
    allowIdentifierChange?: unknown;
    /** Whether a person may delete their own account through the account API, after a fresh sign-in with their strongest factor and a typed confirmation; off, only an admin deletes it, as is always so for an account that administers the realm. null gives it its default; the merged value is checked against the policy schema (422). */
    allowSelfDeletion?: unknown;
    /** How many days, 0 to 30, a passkey or authenticator app bound after a sign-in that proved only the password stays new: the password alone may remove it, and it does not count as the account's strongest factor for a reset or a change; 0 means no window. null gives it its default; the merged value is checked against the policy schema (422). */
    newFactorWindowDays?: unknown;
    /** The origin the realm’s account console is served at, such as `https://account.example.com`: the security notices QAuth mails then link to the person’s security log; none leaves that link out. null gives it its default; the merged value is checked against the policy schema (422). */
    consoleUrl?: unknown;
  };
  signIn?: {
    /** The sign-in methods the realm allows, at least one of password, passkey, wallet and upstream; one left out is neither offered nor accepted, and an account with no other method cannot sign in. null gives it its default; the merged value is checked against the policy schema (422). */
    methods?: unknown;
    /** Whether a sign-in must prove a second factor after the first: off, optional (the person may add one), required, or required of realm admins only; the sign-in engine reads it every round. null gives it its default; the merged value is checked against the policy schema (422). */
    mfa?: unknown;
    /** Whether the hosted sign-in asks for a passkey first, with the address and password beside it, while passkeys are allowed; when off, it starts at the address, with the passkey beside it. null gives it its default; the merged value is checked against the policy schema (422). */
    passkeyFirst?: unknown;
    stepUp?: {
      /** How many seconds, 60 to 3600, a sign-in counts as fresh when a dangerous scope or `prompt=login` asks for one; an older one is sent to sign in again. null gives it its default; the merged value is checked against the policy schema (422). */
      freshSignInSeconds?: unknown;
    };
  };
  password?: {
    /** The fewest characters (Unicode code points, after NFC normalisation) a new password may have, from 8 to 64; below 15 is a recorded deviation from NIST SP 800-63B-4 while a password can be the only factor. null gives it its default; the merged value is checked against the policy schema (422). */
    minLength?: unknown;
    /** The lowest zxcvbn strength score, from 0 to 4, a new password may have. null gives it its default; the merged value is checked against the policy schema (422). */
    minScore?: unknown;
    /** Which breach list new and presented passwords are checked against: off (the default), a list the operator supplies, or a k-anonymity range lookup through the egress client that sends only the first five hex characters of the password's SHA-1; a failed check never blocks a sign-in. null gives it its default; the merged value is checked against the policy schema (422). */
    breachListSource?: unknown;
  };
  bruteForce?: {
    /** How many wrong passwords in a row an address has before each further attempt waits, from 1 to 5 (the floor), whether or not an account has the address. null gives it its default; the merged value is checked against the policy schema (422). */
    maxAttempts?: unknown;
    /** The longest an attempt waits after repeated wrong passwords, in seconds, from 900 (the floor) to 86400 (a day): the wait starts at 1 second and doubles with each further one, for the owner of an account too when someone else guesses at it. null gives it its default; the merged value is checked against the policy schema (422). */
    lockoutSeconds?: unknown;
  };
  botChallenge?: {
    /** Whether every `prompt=create` registration passes the bot challenge before its address is asked for, whatever the client; it then needs JavaScript, and a client that cannot serve the challenge cannot register. null gives it its default; the merged value is checked against the policy schema (422). */
    requiredAtSignUp?: unknown;
    /** How many leading zero bits the built-in proof of work asks for; each one doubles the work of the page that solves it, and 18 takes a browser a second or two. null gives it its default; the merged value is checked against the policy schema (422). */
    difficulty?: unknown;
  };
  passkeys?: {
    /** Whether the hosted sign-in offers to add a passkey after a password sign-in, to a verified account whose only factor is that password, while passkeys are on (`WEBAUTHN_ENABLED`); a passkey an app asks for (`qauth_action=setup_passkey`) is not affected. null gives it its default; the merged value is checked against the policy schema (422). */
    offerAfterSignIn?: unknown;
  };
  ceremonyApp?: {
    /** The path on the realm origin, under `/ui/`, of the ceremony app’s page for the endings that leave no interaction to show (a provider callback whose sign-in has ended, a logout, an account ceremony no app started), or null to keep the auth server’s own pages. null gives it its default; the merged value is checked against the policy schema (422). */
    errorPage?: unknown;
  };
  registration?: {
    /** Whether a client may register itself at `POST /oauth/register` (RFC 7591 dynamic client registration); off, the endpoint refuses every registration and discovery no longer names it. null gives it its default; the merged value is checked against the policy schema (422). */
    dynamicRegistrationEnabled?: unknown;
    /** The scopes a dynamically registered client may hold; a scope outside the list is dropped from the registration, and no scope of the reserved qauth: namespace can be listed. null gives it its default; the merged value is checked against the policy schema (422). */
    dynamicRegistrationAllowedScopes?: unknown;
    cimd?: {
      /** Whether an HTTPS URL is accepted as a client_id, its metadata fetched from that URL (Client ID Metadata Documents). null gives it its default; the merged value is checked against the policy schema (422). */
      enabled?: unknown;
      /** Which hosts a metadata-document client_id may have: any HTTPS host, or only the trusted domains. null gives it its default; the merged value is checked against the policy schema (422). */
      trustPolicy?: unknown;
      /** The hosts the allowlist policy accepts, stored in lower case; an entry `*.example.com` accepts every subdomain of `example.com` but not `example.com` itself. null gives it its default; the merged value is checked against the policy schema (422). */
      trustedDomains?: unknown;
      /** The hosts a metadata-document client_id may never have, whatever the trust policy and the allowlist say, stored in lower case; an entry `*.example.com` denies every subdomain of `example.com` but not `example.com` itself. null gives it its default; the merged value is checked against the policy schema (422). */
      deniedDomains?: unknown;
    };
  };
  resourceServers?: {
    /** Whether a resource server a developer registers through the developer API waits for an admin to approve it before any token names it; off, it is in force as it is registered. null gives it its default; the merged value is checked against the policy schema (422). */
    approvalRequired?: unknown;
  };
  mail?: {
    /** Which transport sends the realm mail: mock (delivers nothing), resend or smtp. null gives it its default; the merged value is checked against the policy schema (422). */
    provider?: unknown;
    /** The address the realm mail is sent from. null gives it its default; the merged value is checked against the policy schema (422). */
    fromAddress?: unknown;
    /** The sender name the realm mail shows. null gives it its default; the merged value is checked against the policy schema (422). */
    fromName?: unknown;
    smtp?: {
      /** The SMTP server the smtp transport connects to. null gives it its default; the merged value is checked against the policy schema (422). */
      host?: unknown;
      /** The port of the SMTP server. null gives it its default; the merged value is checked against the policy schema (422). */
      port?: unknown;
      /** Whether the SMTP connection uses TLS from its start. null gives it its default; the merged value is checked against the policy schema (422). */
      secure?: unknown;
      /** The user name the smtp transport signs in with. null gives it its default; the merged value is checked against the policy schema (422). */
      user?: unknown;
      /** The password the smtp transport signs in with. A value sealed with secrets.seal for realms.policies.update and this member sets it, null clears it, leaving it out keeps it. */
      password?: {
        /** The value, encrypted by secrets.seal for this member of this operation in the realm. */
        sealed: string;
      } | null;
      /** Whether mail.smtp.password is set, as the representation shows it; it sets and clears nothing. */
      passwordSet?: boolean;
    };
    resend?: {
      /** The API key the resend transport sends with. A value sealed with secrets.seal for realms.policies.update and this member sets it, null clears it, leaving it out keeps it. */
      apiKey?: {
        /** The value, encrypted by secrets.seal for this member of this operation in the realm. */
        sealed: string;
      } | null;
      /** Whether mail.resend.apiKey is set, as the representation shows it; it sets and clears nothing. */
      apiKeySet?: boolean;
    };
    /** Has no effect now, because the server mails no verification link and a sign-in proves an address with an emailed code; it set how long a link was valid, in seconds, at least one hour. null gives it its default; the merged value is checked against the policy schema (422). */
    verificationTokenExpirySeconds?: unknown;
    /** Has no effect now, because the server mails no verification link; it set whether a new link made the earlier ones invalid. null gives it its default; the merged value is checked against the policy schema (422). */
    invalidateExistingTokensOnResend?: unknown;
  };
  notices?: {
    /** Whether a person is told by email when their account is signed in to from a browser it had not been used in before; off, only their security log says so. null gives it its default; the merged value is checked against the policy schema (422). */
    newDevice?: unknown;
    /** Whether a person is told by email when an AI agent is given access to their account, while `AUTHORITY_TREE_ENABLED` is on; off, only their security log says so. null gives it its default; the merged value is checked against the policy schema (422). */
    newAgentGrant?: unknown;
    /** Whether a person is told by email, at most once a day, when 100 wrong recovery codes in a row were tried on their account; off, only their security log and the operator’s alert say so. null gives it its default; the merged value is checked against the policy schema (422). */
    recoveryCodesFailed?: unknown;
  };
  posture?: {
    /** The laxest environment profile a client of the realm may get; a client set to a laxer one gets this one. null gives it its default; the merged value is checked against the policy schema (422). */
    maxEnvironmentLaxity?: unknown;
  };
  retention?: {
    /** How many days the realm keeps its user events, from 1 to 36500, before the retention job deletes them, once every enabled delivery destination has finished them. null gives it its default; the merged value is checked against the policy schema (422). */
    userEventDays?: unknown;
    /** How many days the realm keeps its admin events, never fewer than 90 and at most 36500, before the retention job deletes the oldest of them. null gives it its default; the merged value is checked against the policy schema (422). */
    adminEventDays?: unknown;
  };
  brand?: {
    colors?: {
      /** The primary and background colours of the sign-in pages in light mode, set together and at least 4.5:1 apart (WCAG 2.2 AA), or null for the ceremony app’s own. null gives it its default; the merged value is checked against the policy schema (422). */
      light?: unknown;
      /** The primary and background colours of the sign-in pages in dark mode, set together and at least 4.5:1 apart (WCAG 2.2 AA), or null for the ceremony app’s own. null gives it its default; the merged value is checked against the policy schema (422). */
      dark?: unknown;
    };
    /** The font of the sign-in pages, from the safe list the ceremony app serves from the realm origin; `system` loads none and uses the platform’s interface font. null gives it its default; the merged value is checked against the policy schema (422). */
    font?: unknown;
    /** Whether the sign-in pages follow the system’s dark mode and offer a switch; off keeps them light. null gives it its default; the merged value is checked against the policy schema (422). */
    darkMode?: unknown;
    links?: {
      /** The https link to the terms of service the sign-in pages show in their footer. null gives it its default; the merged value is checked against the policy schema (422). */
      terms?: unknown;
      /** The https link to the privacy notice the sign-in pages show in their footer. null gives it its default; the merged value is checked against the policy schema (422). */
      privacy?: unknown;
      /** The https link to help the sign-in pages show in their footer. null gives it its default; the merged value is checked against the policy schema (422). */
      help?: unknown;
    };
    /** The realm’s own service name, sign-in heading and footer notice, by locale, which the sign-in pages and the realm mail show in place of QAuth’s. null gives it its default; the merged value is checked against the policy schema (422). */
    strings?: unknown;
  };
  localization?: {
    /** The realm’s own text for messages of its sign-in pages and account console, by locale and message key, shown in place of QAuth’s. null gives it its default; the merged value is checked against the policy schema (422). */
    overrides?: unknown;
  };
  userProfile?: {
    /** The fields a realm’s accounts have beyond their identifiers, each with its type, its validators, whether it is required and whether the person or an admin edits it. null gives it its default; the merged value is checked against the policy schema (422). */
    fields?: unknown;
  };
  admin?: {
    /** The admin operations that need a second admin approval in this realm, by operation id. null gives it its default; the merged value is checked against the policy schema (422). */
    twoAdminMandatoryOperations?: unknown;
    /** The CI issuers whose workload tokens the operator realm exchanges for a service account admin token, with the audience, subject and service account of each. null gives it its default; the merged value is checked against the policy schema (422). */
    workloadIssuers?: unknown;
  };
}

/** No body, or an empty object. */
export type AdminRealmDisableRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminRealmEnableRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminRealmDeleteRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminRealmHostRemoveRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminUserDisableRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminUserEnableRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminUserLinkSendRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminUserPasskeyDeleteRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminUserTotpDeleteRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminUserLinkedAccountDeleteRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminUserRecoveryCodesDeleteRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminUserSessionDeleteRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminUserSessionsRevokeAllRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminUserConsentDeleteRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminUserRequiredActionDeleteRequestInput = Record<
  string,
  never
> | null;

export interface AdminClientPatchInput {
  name?: string | null;
  description?: string | null;
  redirectUris?: string[] | null;
  postLogoutRedirectUris?: string[] | null;
  backchannelLogoutUri?: string | null;
  backchannelLogoutSessionRequired?: boolean | null;
  scopes?: string[] | null;
  clientCredentialsScopes?: string[] | null;
  grantTypes?: Array<
    | 'authorization_code'
    | 'refresh_token'
    | 'client_credentials'
    | 'urn:ietf:params:oauth:grant-type:jwt-bearer'
    | 'urn:ietf:params:oauth:grant-type:token-exchange'
    | 'urn:ietf:params:oauth:grant-type:device_code'
  > | null;
  responseTypes?: Array<'code'> | null;
  tokenEndpointAuthMethod?:
    | 'client_secret_post'
    | 'client_secret_basic'
    | 'private_key_jwt'
    | 'none'
    | null;
  jwks?: {
    keys: Array<{
      [key: string]: unknown;
    }>;
  } | null;
  jwksUri?: string | null;
  requirePkce?: boolean | null;
  dpopBoundAccessTokens?: boolean | null;
  environment?: 'development' | 'staging' | 'production' | null;
  isAgent?: boolean | null;
  maxAgentMode?: 'readonly' | 'admin' | 'exec' | null;
  verifiedDomain?: string | null;
  firstPartyProfile?: 'web_redirect' | 'native_backend' | null;
  firstPartyPolicy?: {
    flows?: Array<'login' | 'register' | 'reset'> | null;
    emailCodeAfterPassword?: boolean | null;
    pkceRequired?: boolean | null;
  } | null;
  firstPartyReason?: string | null;
  accessTokenLifespanSeconds?: number | null;
  refreshTokenLifespanSeconds?: number | null;
  introspectionRateLimit?: number | null;
  idTokenSignedResponseAlg?:
    | 'RS256'
    | 'ES384'
    | 'EdDSA'
    | 'ML-DSA-44'
    | 'ML-DSA-65'
    | 'ML-DSA-87'
    | null;
  signInPolicy?: {
    methods?: Array<'password' | 'passkey' | 'wallet' | 'upstream'> | null;
    mfa?: 'off' | 'optional' | 'required' | 'required_for_admins' | null;
    passkeyFirst?: boolean | null;
    stepUp?: {
      freshSignInSeconds?: number | null;
    } | null;
  } | null;
}

export interface AdminClientCreateRequestInput {
  name: string;
  description?: string;
  redirectUris?: string[];
  postLogoutRedirectUris?: string[];
  backchannelLogoutUri?: string;
  backchannelLogoutSessionRequired?: boolean;
  scopes?: string[];
  clientCredentialsScopes?: string[];
  grantTypes: Array<
    | 'authorization_code'
    | 'refresh_token'
    | 'client_credentials'
    | 'urn:ietf:params:oauth:grant-type:jwt-bearer'
    | 'urn:ietf:params:oauth:grant-type:token-exchange'
    | 'urn:ietf:params:oauth:grant-type:device_code'
  >;
  responseTypes?: Array<'code'>;
  tokenEndpointAuthMethod:
    | 'client_secret_post'
    | 'client_secret_basic'
    | 'private_key_jwt'
    | 'none';
  jwks?: {
    keys: Array<{
      [key: string]: unknown;
    }>;
  };
  jwksUri?: string;
  requirePkce?: boolean;
  dpopBoundAccessTokens?: boolean;
  environment?: 'development' | 'staging' | 'production';
  isAgent?: boolean;
  maxAgentMode?: 'readonly' | 'admin' | 'exec';
  verifiedDomain?: string;
  firstPartyProfile?: 'web_redirect' | 'native_backend';
  firstPartyPolicy?: {
    flows?: Array<'login' | 'register' | 'reset'>;
    emailCodeAfterPassword?: boolean;
    pkceRequired?: boolean;
  };
  firstPartyReason?: string;
  accessTokenLifespanSeconds?: number;
  refreshTokenLifespanSeconds?: number;
  introspectionRateLimit?: number;
  idTokenSignedResponseAlg?:
    | 'RS256'
    | 'ES384'
    | 'EdDSA'
    | 'ML-DSA-44'
    | 'ML-DSA-65'
    | 'ML-DSA-87';
  signInPolicy?: {
    methods?: Array<'password' | 'passkey' | 'wallet' | 'upstream'> | null;
    mfa?: 'off' | 'optional' | 'required' | 'required_for_admins' | null;
    passkeyFirst?: boolean | null;
    stepUp?: {
      freshSignInSeconds?: number | null;
    } | null;
  };
}

/** No body, or an empty object. */
export type AdminClientDeleteRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminClientEnableRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminClientDisableRequestInput = Record<string, never> | null;

export type AdminClientSecretCreateRequestInput = {
  /** A name for the secret, such as the deployment that uses it: 1 to 64 characters, no control or invisible formatting character (Unicode Cc and Cf, such as a bidirectional override). Defaults to `Secret` and the day it is added (UTC), as `Secret 2026-12-14`. */
  label?: string;
} | null;

/** No body, or an empty object. */
export type AdminClientSecretDeleteRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminClientRefreshFamilyDeleteRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminClientSessionDeleteRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminClientSessionsRevokeAllRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminUpstreamProviderEnableRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminUpstreamProviderDisableRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminUpstreamProviderTestRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminUpstreamProviderDeleteRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminRealmRoleDeleteRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminAccountRoleAssignRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminAccountRoleRemoveRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminGroupDeleteRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminGroupRoleAssignRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminGroupRoleRemoveRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminGroupMemberAddRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminGroupMemberRemoveRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminClientServiceAccountRoleAssignRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminClientServiceAccountRoleRemoveRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminAccountDeleteRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminGrantDeleteRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminRoleDeleteRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminServiceAccountDeleteRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminServiceAccountDisableRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminServiceAccountEnableRequestInput = Record<
  string,
  never
> | null;

/** No body, or an empty object. */
export type AdminKeyRotateRequestInput = Record<string, never> | null;

/** No body, or an empty object. */
export type AdminKeyRetireRequestInput = Record<string, never> | null;

/** RFC 9457 problem details. Branch on `code`, never on `title` or `detail`. `trace_id` is the id the server logged the request under. `errors` lists each field the request got wrong. `reasons` lists why a new password was refused (`weak_password`). `max_age` says how fresh the next sign-in must be (`insufficient_user_authentication`). */
export interface Problem {
  /** The problem type: `https://docs.qauth.dev/reference/problem-types/#` followed by the type's slug. */
  type: string;
  title: string;
  status: number;
  detail?: string;
  instance?: string;
  code:
    | 'bad_request'
    | 'validation_error'
    | 'invalid_request'
    | 'invalid_scope'
    | 'invalid_grant'
    | 'invalid_target'
    | 'invalid_authorization_details'
    | 'actor_unauthorized'
    | 'unauthorized_client'
    | 'unsupported_grant_type'
    | 'invalid_client_metadata'
    | 'invalid_redirect_uri'
    | 'use_dpop_nonce'
    | 'invalid_cursor'
    | 'invalid_verification_token'
    | 'invalid_csrf_token'
    | 'invalid_answer'
    | 'invalid_current_password'
    | 'invalid_code'
    | 'unauthorized'
    | 'access_token_expired'
    | 'invalid_access_token'
    | 'invalid_credentials'
    | 'invalid_client'
    | 'invalid_dpop_proof'
    | 'insufficient_user_authentication'
    | 'forbidden'
    | 'approval_required'
    | 'delegated_token_refused'
    | 'disabled_by_realm'
    | 'not_found'
    | 'method_not_allowed'
    | 'conflict'
    | 'approval_unavailable'
    | 'plan_changed'
    | 'already_exists'
    | 'email_already_verified'
    | 'verification_token_used'
    | 'last_credential'
    | 'second_factor_required'
    | 'active_agents'
    | 'verification_token_expired'
    | 'cursor_expired'
    | 'interaction_expired'
    | 'already_shown'
    | 'request_timeout'
    | 'precondition_failed'
    | 'content_too_large'
    | 'uri_too_long'
    | 'unsupported_media_type'
    | 'misdirected_request'
    | 'unprocessable_content'
    | 'weak_password'
    | 'sandbox_ceiling'
    | 'precondition_required'
    | 'too_many_requests'
    | 'request_header_fields_too_large'
    | 'internal_error'
    | 'service_unavailable'
    | (string & {});
  trace_id: string;
  errors?: Array<{
    pointer: string;
    message: string;
    /** Why the field was refused, for a program: sent for a value the realm’s user profile schema refuses. A later release may add reasons, and send one for other fields. */
    reason?:
      | 'required'
      | 'unknown'
      | 'read_only'
      | 'too_short'
      | 'too_long'
      | 'invalid_format'
      | 'not_allowed'
      | (string & {});
  }>;
  /** For `weak_password`: why the new password was refused, in the order checked. A later release may add reasons. */
  reasons?: Array<
    | 'too_short'
    | 'too_long'
    | 'blocklisted'
    | 'too_weak'
    | 'breached'
    | (string & {})
  >;
  /** For `insufficient_user_authentication`: the `max_age` of the challenge (RFC 9470 §3), in seconds. Send the person to the authorization endpoint with it, then repeat the call. */
  max_age?: number;
  [key: string]: unknown;
}

export interface AdminUserCredential {
  id: string;
  /** Its provider type: password, webauthn (a passkey), totp, an upstream or wallet type, or `oidc_<issuer>` for an enterprise ID-JAG subject linked to the account. The set may grow. */
  type: string;
  /** Whether it is the primary identity: the credential that created the account. */
  primary: boolean;
  disabled: boolean;
  /** A password credential's address, or an enterprise ID-JAG subject's `sub`; null for any other type. */
  identifier: string | null;
  /** The format of a password hash an import took over and no sign-in has replaced yet: `pbkdf2-sha1`, `pbkdf2-sha256` or `pbkdf2-sha512`. null for any other credential. The first sign-in replaces the hash with Argon2id; `db:import-users --retire-imported-hashes` retires the ones that are left, and those people reset their password. The set may grow. */
  importedHashFormat: string | null;
  createdAt: string;
}

export interface AdminUserInvitation {
  /** The contact address of an account with no password: the only address its set-up link goes to. null for an account whose contact address is its password's, or that has none. No account is matched or merged by it. */
  address: string | null;
  /** How the live link went out: mailed to the contact address (users.create, users.links.send, users.identifiers.update), or returned once to the admin who asked (users.links.copy). */
  delivery: 'mail' | 'copy';
  createdAt: string;
  /** From then on, the link is refused. */
  expiresAt: string;
  /** When the link was used; null while it is not. */
  usedAt: string | null;
}

export interface AdminUserRecoveryCodes {
  issuedAt: string;
  /** How many of its codes are unused. */
  unused: number;
}

export interface AdminUser {
  id: string;
  /** Whether the account may sign in. A disabled account obtains nothing, and what it was issued before it was disabled stays refused after it is enabled again. */
  enabled: boolean;
  firstName: string | null;
  lastName: string | null;
  /** Whether it is a service account's account (#522): no admin edits or switches it. */
  serviceAccount: boolean;
  /** When an operator verified the account (users.verify); null when none has. */
  operatorVerifiedAt: string | null;
  createdAt: string;
  updatedAt: string;
  lastSignInAt: string | null;
  /** By id. */
  credentials: AdminUserCredential[];
  /** The account's one live set-up or reset link: the invitation of an account an admin created with a contact address (users.create), or a link an admin sent or copied since (users.links.send, users.links.copy); null for an account that has none. */
  invitation: AdminUserInvitation | null;
}

export interface AdminUserAttribute {
  key: string;
  value: string;
  /** What wrote it: an upstream provider, a wallet presentation, the account itself. */
  source: string;
  verified: boolean;
  expiresAt: string | null;
}

export interface AdminUserProfileField {
  name: string;
  label: string;
  help: string | null;
  type: 'text' | 'date' | 'choice';
  required: boolean;
  editor: 'user' | 'admin';
  validators: Array<
    | {
        kind: 'length';
        min: number;
        max: number;
      }
    | {
        kind: 'email';
      }
    | {
        kind: 'url';
      }
    | {
        kind: 'dateRange';
        min: string | null;
        max: string | null;
      }
    | {
        kind: 'options';
        options: Array<{
          value: string;
          label: string;
        }>;
      }
  >;
  /** The account’s value; null for none. */
  value: string | null;
  /** Who last edited the value: self_reported for the person, admin_reported for an admin, imported for a value db:import-users brought from another provider that nobody has edited since; null with no value. */
  source: 'self_reported' | 'admin_reported' | 'imported' | null;
}

export interface AdminUserDetail {
  id: string;
  /** Whether the account may sign in. A disabled account obtains nothing, and what it was issued before it was disabled stays refused after it is enabled again. */
  enabled: boolean;
  firstName: string | null;
  lastName: string | null;
  /** Whether it is a service account's account (#522): no admin edits or switches it. */
  serviceAccount: boolean;
  /** When an operator verified the account (users.verify); null when none has. */
  operatorVerifiedAt: string | null;
  createdAt: string;
  updatedAt: string;
  lastSignInAt: string | null;
  /** By id. */
  credentials: AdminUserCredential[];
  /** The account's one live set-up or reset link: the invitation of an account an admin created with a contact address (users.create), or a link an admin sent or copied since (users.links.send, users.links.copy); null for an account that has none. */
  invitation: AdminUserInvitation | null;
  /** The set of recovery codes the account holds; null for none. */
  recoveryCodes: AdminUserRecoveryCodes | null;
  /** By key, then source. */
  attributes: AdminUserAttribute[];
  /** The realm's user profile schema (the userProfile policy group), in its order, each field with the account's value. An admin edits the fields whose editor is admin, through users.update; the person edits the others. */
  profile: AdminUserProfileField[];
}

export interface AdminClientFirstPartyPolicy {
  flows: Array<'login' | 'register' | 'reset'>;
  emailCodeAfterPassword: boolean;
  pkceRequired: boolean;
}

export interface AdminClientStepUpPolicy {
  /** How many seconds a sign-in counts as fresh when this client asks for a dangerous scope or for a new sign-in; null for the realm’s value. */
  freshSignInSeconds: number | null;
}

export interface AdminClientSignInPolicy {
  /** The only methods that sign a person in to this client, each one the realm allows; null for every method the realm allows. */
  methods: Array<'password' | 'passkey' | 'wallet' | 'upstream'> | null;
  /** Who needs a second factor to sign in to this client; null for the realm’s value. */
  mfa: 'off' | 'optional' | 'required' | 'required_for_admins' | null;
  /** Whether a sign-in to this client starts at a passkey, while passkeys may sign in to it; null for the realm’s value. */
  passkeyFirst: boolean | null;
  stepUp: AdminClientStepUpPolicy;
}

export interface AdminClient {
  /** The id the admin API names the client by. */
  id: string;
  /** The OAuth client_id. For a client registered from a Client ID Metadata Document, the URL of that document. */
  client_id: string;
  name: string;
  description: string | null;
  /** The developer account that owns the client, or null: an operator registered it, an admin did, it registered itself, or its owner was deleted. Read-only. */
  developerId: string | null;
  /** Whether an operator provisioned the client (the seed manifest, the system client, the admin API): only such a client takes a verified domain, and its authorization errors are redirected. Read-only. */
  provisionedByOperator: boolean;
  /** Whether the client registered itself (RFC 7591). Read-only. */
  dynamicallyRegistered: boolean;
  /** The Client ID Metadata Document the client’s settings come from, or null. A client with one is read-only here: its document is where it is changed (ADR-012 Decision 3). Read-only. */
  metadataDocument: string | null;
  /** The owner’s switch. clients.enable turns it on for a client no developer owns. Read-only here. */
  enabled: boolean;
  /** Whether an operator suspended the client: it obtains no token until clients.enable lifts the suspension. Read-only here. */
  suspended: boolean;
  suspendedAt: string | null;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  backchannelLogoutUri: string | null;
  /** Who set the back-channel logout URI: client, its own registration or document; admin, an operator or an admin, whose URI the deployment egress allowlist may let reach a private address. Read-only. */
  backchannelLogoutUriSource: 'client' | 'admin' | null;
  backchannelLogoutSessionRequired: boolean;
  scopes: string[];
  /** The scopes the client_credentials grant may issue, out of scopes; null for any of them. */
  clientCredentialsScopes: string[] | null;
  grantTypes: Array<
    | 'authorization_code'
    | 'refresh_token'
    | 'client_credentials'
    | 'urn:ietf:params:oauth:grant-type:jwt-bearer'
    | 'urn:ietf:params:oauth:grant-type:token-exchange'
    | 'urn:ietf:params:oauth:grant-type:device_code'
  >;
  responseTypes: Array<'code'>;
  tokenEndpointAuthMethod:
    | 'client_secret_post'
    | 'client_secret_basic'
    | 'private_key_jwt'
    | 'none';
  /** The public keys of a private_key_jwt client, inline; public members only. */
  jwks: {
    keys: Array<{
      [key: string]: unknown;
    }>;
  } | null;
  jwksUri: string | null;
  requirePkce: boolean;
  /** Whether every access token of the client is bound to a DPoP key (RFC 9449). */
  dpopBoundAccessTokens: boolean;
  /** The environment the client declares (ADR-008); the realm’s ceiling may make it stricter. */
  environment: 'development' | 'staging' | 'production';
  isAgent: boolean;
  maxAgentMode: 'readonly' | 'admin' | 'exec' | null;
  /** The domain an operator verified for the client (ADR-019 Decision 6), which every screen that names the client shows first. */
  verifiedDomain: string | null;
  /** The first-party profile an operator set (ADR-017 Decision 2), or null when the client is not first party. */
  firstPartyProfile: 'web_redirect' | 'native_backend' | null;
  /** A native_backend client’s policy; null for any other. */
  firstPartyPolicy: AdminClientFirstPartyPolicy | null;
  /** The written reason for the first-party profile, exactly with one. */
  firstPartyReason: string | null;
  /** The client’s own access token lifetime, never longer than the realm’s; null for the realm’s. The token endpoint takes the shorter of the two. */
  accessTokenLifespanSeconds: number | null;
  /** The client’s own refresh token lifetime, never longer than the realm’s; null for the realm’s. */
  refreshTokenLifespanSeconds: number | null;
  /** The client’s own introspection budget: the most token introspection requests it may make per window of the deployment’s INTROSPECT_RATE_WINDOW, counted for the client whatever address it calls from; null for the deployment’s INTROSPECT_CLIENT_RATE_LIMIT. */
  introspectionRateLimit: number | null;
  /** OpenID Connect id_token_signed_response_alg: the algorithm the client’s ID tokens, and the logout tokens it is sent, are signed with, one the realm signs ID tokens with now; null for the realm’s own. An ML-DSA value gives a plain ML-DSA JWS (RFC 9964) with no classical signature. A token request the realm can no longer sign it for fails (server_error): no token of another algorithm is issued in its place. */
  idTokenSignedResponseAlg:
    | 'RS256'
    | 'ES384'
    | 'EdDSA'
    | 'ML-DSA-44'
    | 'ML-DSA-65'
    | 'ML-DSA-87'
    | null;
  /** The client’s own sign-in policy, never looser than the realm’s; null when it sets none. Every sign-in to the client is held to the stricter of the two, whatever the realm’s becomes later. */
  signInPolicy: AdminClientSignInPolicy | null;
  createdAt: string;
  updatedAt: string;
  /** When the client last obtained a token. Not part of the ETag. */
  lastUsedAt: string | null;
}

export interface AdminRealmRole {
  /** The id the admin API names the role by. */
  id: string;
  /** The role’s name: unique among the realm roles of the realm, or among the roles of its client. A mapper (#703) carries it into a token as a claim value. */
  name: string;
  /** What the role is for, shown to admins; never in a token. */
  description: string | null;
  /** The client_id of a client role’s client, a client of the realm; null for a realm role. It never changes: deleting the client deletes its roles. */
  client_id: string | null;
  /** Raised by one with every change: its ETag. */
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface AdminRealmRoleReference {
  id: string;
  name: string;
  /** The client_id of a client role’s client; null for a realm role. */
  client_id: string | null;
}

export interface AdminGroup {
  /** The id the admin API names the group by. */
  id: string;
  /** The group’s name, unique in the realm. */
  name: string;
  /** What the group is for, shown to admins; never in a token. */
  description: string | null;
  /** Each a name and one string, at most 20. A mapper (#703) may carry one into the tokens of the group’s members. */
  attributes: {
    [key: string]: string;
  };
  /** Whether every account created in the realm joins the group as it is created: by sign-up, an upstream or wallet sign-in, an admin’s invitation or an import. Accounts that exist already do not, nor does a service account’s, whose roles an operator grants it alone. */
  default: boolean;
  /** The roles the group carries, which every member holds: realm roles first, then client roles by client_id, each by name. */
  roles: AdminRealmRoleReference[];
  /** Raised by one with every change of the group: its name, description, attributes, default flag, and the roles it carries (a role it carries deleted too); not by a change of its members. Its ETag. */
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface AdminGroupMember {
  /** The account’s id. */
  userId: string;
  /** When it joined the group. */
  addedAt: string;
}

export interface AdminHeldRole {
  id: string;
  name: string;
  /** The client_id of a client role’s client; null for a realm role. */
  client_id: string | null;
  /** Whether the account holds it directly. */
  direct: boolean;
  /** The ids of the account’s groups that carry it, in id order. */
  groups: string[];
}

export interface AdminAccountAccess {
  /** The groups the account belongs to, by name. */
  groups: Array<{
    id: string;
    name: string;
    attributes: {
      [key: string]: string;
    };
  }>;
  /** Every role the account holds, directly or through a group, once each: realm roles first, then client roles by client_id, each by name. What a mapper (#703) builds its claims from. */
  roles: AdminHeldRole[];
}

export interface AdminChange {
  /** The dotted path of the field, such as password.minScore. */
  path: string;
  /** The stored value; for a secret field, set or not set, never a value. */
  before: unknown;
  /** The value the save would store; for a secret field, set or not set, never a value. */
  after: unknown;
  /** Whether the change tightens, loosens or neither; a change whose direction is unknown counts as loosening. */
  direction: 'tightening' | 'loosening' | 'neutral';
  /** security when this change needs qauth:admin:security and an approval. */
  class: 'write' | 'security';
  /** The effects that make this change a security change; empty for a write. */
  effects: Array<
    | 'credential-path'
    | 'token-content'
    | 'issue-for-other'
    | 'administration'
    | 'import'
    | 'federation-operator'
    | 'key-custody'
    | 'realm-lifecycle'
    | 'authority-tree-power'
    | 'posture-loosening'
    | 'bulk-revocation'
  >;
  /** The admin permissions this change needs. */
  permissions: string[];
  /** The admin scopes this change needs. */
  scopes: Array<
    'qauth:admin:read' | 'qauth:admin:write' | 'qauth:admin:security'
  >;
  /** Whether the field is a secret, shown only as set or not set. */
  secret: boolean;
  /** Whether the value describes the environment the realm runs in, which a sandbox promotion leaves out unless it is selected (ADR-019 Decision 11). */
  environmentBound: boolean;
}

export interface AdminChangePreview {
  /** The ETag of the resource as the preview read it: the save names it in If-Match, and is refused with 412 once the resource has moved on. */
  etag: string;
  /** The strictest class of the save: security when any change is, or the save cannot be classified. */
  class: 'write' | 'security';
  /** Every effect of the save’s security changes. */
  effects: Array<
    | 'credential-path'
    | 'token-content'
    | 'issue-for-other'
    | 'administration'
    | 'import'
    | 'federation-operator'
    | 'key-custody'
    | 'realm-lifecycle'
    | 'authority-tree-power'
    | 'posture-loosening'
    | 'bulk-revocation'
  >;
  /** Every admin permission the save needs, reading what it answers included. */
  permissions: string[];
  /** Every admin scope the save needs. */
  scopes: Array<
    'qauth:admin:read' | 'qauth:admin:write' | 'qauth:admin:security'
  >;
  /** Whether the save runs only with an approval: exactly when it is a security save. */
  approvalRequired: boolean;
  /** Whether a second admin’s approval is recommended or mandatory for the save; null when it needs no approval. */
  twoAdmin: 'recommended' | 'mandatory' | null;
  /** How many admins other than the caller hold the right to approve the save on the realm: those a second admin’s approval could come from: every admin with a grant on the realm, and, for a caller of the operator realm, every admin with a grant on every realm, which no other realm sees. 0 when the caller is the only one; null when the save needs no approval. Today an approval takes the caller’s own step-up alone, and a second admin’s is recommended. */
  eligibleApprovers: number | null;
  /** Every field the save changes, in the order of the schema; empty when none. */
  changes: AdminChange[];
  /** For a save that lowers what an agent client may do (isAgent, maxAgentMode): how many live nodes of Authority Trees it ends at once, those that hold a mode above the one the client keeps, each with everything it started (ADR-015 Decision 2). Counted as the preview was made. Left out for every other save, which ends none. */
  endingAgentNodes?: number;
}

/** The value of the account's attribute, a field of the realm's user profile schema, as the claim. */
export interface AdminTokenMapperAttribute {
  type: 'attribute';
  /** Where the value goes: a list of 1 to 4 member names, each 1 to 128 printable ASCII characters with no space, quote, angle bracket, backslash or backquote. ["roles"] writes the claim roles; ["resource_access", "orders-app", "roles"] the member roles of the member orders-app of the claim resource_access. Its first name is never a claim the server sets itself (the reserved claims of the token mappers reference page), compared without case, _ or -. */
  claim: string[];
  /** The tokens the mapper writes to, each once: access_token, id_token, userinfo (the userinfo response). */
  tokens: Array<'access_token' | 'id_token' | 'userinfo'>;
  /** A field of the realm's user profile schema, in lower camelCase (^[a-z][a-zA-Z0-9]{0,63}$): its value, as the field's editor set it, is the claim. Never email. */
  attribute: string;
  /** How the value is changed before it is written: trim, lowercase, uppercase, or first, the first item of a list. Left out: as it is. */
  transform?: 'trim' | 'lowercase' | 'uppercase' | 'first';
}

/** The names of the account's realm roles, or of its roles of one client, held directly or through a group, as a list in name order. */
export interface AdminTokenMapperRole {
  type: 'role';
  /** Where the value goes: a list of 1 to 4 member names, each 1 to 128 printable ASCII characters with no space, quote, angle bracket, backslash or backquote. ["roles"] writes the claim roles; ["resource_access", "orders-app", "roles"] the member roles of the member orders-app of the claim resource_access. Its first name is never a claim the server sets itself (the reserved claims of the token mappers reference page), compared without case, _ or -. */
  claim: string[];
  /** The tokens the mapper writes to, each once: access_token, id_token, userinfo (the userinfo response). */
  tokens: Array<'access_token' | 'id_token' | 'userinfo'>;
  /** The client_id whose client roles are written. Left out: the realm roles. */
  client?: string;
}

/** The names of the account's groups, as a list in name order. */
export interface AdminTokenMapperGroup {
  type: 'group';
  /** Where the value goes: a list of 1 to 4 member names, each 1 to 128 printable ASCII characters with no space, quote, angle bracket, backslash or backquote. ["roles"] writes the claim roles; ["resource_access", "orders-app", "roles"] the member roles of the member orders-app of the claim resource_access. Its first name is never a claim the server sets itself (the reserved claims of the token mappers reference page), compared without case, _ or -. */
  claim: string[];
  /** The tokens the mapper writes to, each once: access_token, id_token, userinfo (the userinfo response). */
  tokens: Array<'access_token' | 'id_token' | 'userinfo'>;
}

/** One JSON value, the same in every token. */
export interface AdminTokenMapperConstant {
  type: 'constant';
  /** Where the value goes: a list of 1 to 4 member names, each 1 to 128 printable ASCII characters with no space, quote, angle bracket, backslash or backquote. ["roles"] writes the claim roles; ["resource_access", "orders-app", "roles"] the member roles of the member orders-app of the claim resource_access. Its first name is never a claim the server sets itself (the reserved claims of the token mappers reference page), compared without case, _ or -. */
  claim: string[];
  /** The tokens the mapper writes to, each once: access_token, id_token, userinfo (the userinfo response). */
  tokens: Array<'access_token' | 'id_token' | 'userinfo'>;
  /** One JSON value, the same in every token: a string, a number, a boolean, a list or an object, at most 1024 characters as JSON and nesting at most 4 lists or objects. null is not a value. */
  value: unknown;
}

/** A resource the realm registered and approved, added to the access token's aud. */
export interface AdminTokenMapperAudience {
  type: 'audience';
  /** The resource indicator (RFC 8707) of a resource the realm registered and approved: it is added to the access token's aud. Never a QAuth API's audience. */
  resource: string;
}

/** The mapper, a document of the mapper language, never code: attribute, role, group, constant or audience (the token mappers reference page). */
export type AdminTokenMapperDefinition =
  | AdminTokenMapperAttribute
  | AdminTokenMapperRole
  | AdminTokenMapperGroup
  | AdminTokenMapperConstant
  | AdminTokenMapperAudience;

export interface AdminTokenMapper {
  /** The id the admin API names the mapper by. */
  id: string;
  /** The client_id of the client the mapper is attached to: it applies to every token of the client that names an account. null for a scope's mapper. */
  client_id: string | null;
  /** The scope of the realm's catalog the mapper is attached to: it applies only to a token that scope was granted to, of any client. null for a client's mapper. */
  scope: string | null;
  /** What an admin calls the mapper, unique among the mappers of its client or its scope. */
  name: string;
  definition: AdminTokenMapperDefinition;
  /** Raised by one with every change: the mapper’s ETag. */
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface AdminTokenMapperDryRun {
  /** The claims the mapper adds to the account's access tokens: empty when it writes none there, or the account has no value for it. */
  accessToken: {
    [key: string]: unknown;
  };
  /** The claims the mapper adds to the account's ID tokens. */
  idToken: {
    [key: string]: unknown;
  };
  /** The claims the mapper adds to the userinfo response. */
  userinfo: {
    [key: string]: unknown;
  };
  /** The resource an audience mapper names, when the realm registered and approved it. Empty for any other mapper. An access token gets it in its aud only when its request named no resource, the resource is open to the client, signs with the realm’s algorithm and defines none of the token’s scopes: the dry run names no client, so it does not apply that fit. */
  audiences: string[];
}

/** The mapper, a document of the mapper language, never code: a claim of the provider copied into an attribute of the account at each sign-in through it. A provider's mapper of one of name, givenName, familyName, picture, locale takes the place of the default one. */
export interface AdminUpstreamProviderMapperDefinition {
  /** Where the value is in the claims the provider sends: a list of 1 to 4 member names, each 1 to 128 printable ASCII characters with no space, quote, angle bracket, backslash or backquote. ["department"] reads the claim department; ["org", "unit"] the member unit of the claim org. */
  claim: string[];
  /** The attribute the value is written to: a field of the realm's user profile schema, in lower camelCase (^[a-z][a-zA-Z0-9]{0,63}$). Never an identifier such as sub or email, a role, a group or a verified flag, in any case or spelling of _ and -. */
  attribute: string;
  /** How the value is changed before it is written: trim, lowercase, uppercase, or first, the first item of a list. Left out: as it is. */
  transform?: 'trim' | 'lowercase' | 'uppercase' | 'first';
}

export interface AdminUpstreamProviderMapper {
  /** The id the admin API names the mapper by. */
  id: string;
  /** The type of the provider the mapper belongs to, which is also the source its values are stored under. Never changes. */
  provider: string;
  /** What an admin calls the mapper, unique among the mappers of its provider. */
  name: string;
  definition: AdminUpstreamProviderMapperDefinition;
  /** Raised by one with every change: the mapper’s ETag. */
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface AdminUpstreamProviderIcon {
  /** builtin: one of the built-in icons. uploaded: a PNG an admin uploaded. */
  kind: 'builtin' | 'uploaded';
  /** The built-in icon’s name; null for an uploaded one. */
  name: string | null;
  /** The lower-case hex SHA-256 of the PNG; null for a built-in icon this server does not know. */
  sha256: string | null;
  /** Where the realm serves it, on its own origin; null while the realm has no issuer. */
  url: string | null;
}

export interface AdminUpstreamProviderEndpoints {
  authorization: string;
  token: string;
  jwks: string;
  userinfo: string | null;
  /** The provider sends iss in its authorization response (RFC 9207): a response without it is refused. */
  issParameterSupported: boolean;
}

export interface AdminUpstreamProviderOidc {
  /** The provider’s issuer identifier, compared byte for byte. */
  issuer: string;
  /** The client id QAuth is registered under at the provider. */
  client_id: string;
  /** How QAuth authenticates at the provider’s token endpoint. */
  token_endpoint_auth_method:
    | 'client_secret_basic'
    | 'client_secret_post'
    | 'private_key_jwt';
  /** The algorithm of the client assertions of private_key_jwt; null otherwise. */
  token_endpoint_auth_signing_alg: 'RS256' | 'ES256' | 'EdDSA' | null;
  /** Whether a client secret is stored. Its value is never shown. A provider that authenticates with one and holds none signs nobody in and cannot be turned on. */
  clientSecretSet: boolean;
  /** The scopes QAuth asks the provider for. */
  scopes: string[];
  /** The provider’s endpoints, set by hand; null when QAuth reads them from the issuer’s discovery document. */
  endpoints: AdminUpstreamProviderEndpoints | null;
  /** How the provider sends its authorization response back. */
  responseMode: 'query' | 'form_post';
  /** The algorithms an ID token may be signed with. */
  idTokenSigningAlgorithms: Array<
    | 'RS256'
    | 'RS384'
    | 'RS512'
    | 'PS256'
    | 'PS384'
    | 'PS512'
    | 'ES256'
    | 'ES384'
    | 'ES512'
    | 'EdDSA'
  >;
  /** Whether QAuth reads the provider’s userinfo endpoint after the code exchange. */
  fetchUserinfo: boolean;
}

export interface AdminUpstreamProvider {
  /** The provider’s type, which names it in this API, in qauth_upstream and in its redirect URI: oidc_ and its alias, or the type of the plugin’s AuthMethod. Never changes. */
  provider: string;
  /** oidc: a generic OpenID Connect provider. plugin: an installed AuthMethod plugin the realm has configured. */
  kind: 'oidc' | 'plugin';
  /** The alias of a generic provider; null for a plugin. */
  alias: string | null;
  /** The plugin’s name, by which plugins.get and plugins.update read and set its config; null for a generic provider. */
  plugin: string | null;
  /** The name on its button. A plugin’s own name until an admin sets one. */
  displayName: string;
  /** The icon on its button, or null. */
  icon: AdminUpstreamProviderIcon | null;
  /** Its place among the realm’s providers, lowest first. The sign-in page lists the first 16 that are on and not hidden. */
  order: number;
  /** Left out of the sign-in page. An authorization request still reaches it with qauth_upstream. */
  hidden: boolean;
  /** Whether anyone can sign in through it. */
  enabled: boolean;
  /** The verified switch (ADR-020 §3): an account created through the provider counts as verified, and an email address the provider says is verified is stored as verified. Off, neither is. */
  marksVerified: boolean;
  /** The settings of a generic provider. null for a plugin, and for a row whose stored settings this server cannot read: an update that sets every required one replaces them. */
  oidc: AdminUpstreamProviderOidc | null;
  /** The redirect URI to register at the provider. null for a plugin that is no OpenID Connect provider, whose own documentation names it, and while the realm has no issuer. */
  redirectUri: string | null;
  /** Raised by one with every change. The ETag names it together with createdAt, so one deleted and created again has another. A plugin’s is the version of the realm’s state of it, which its config shares. */
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface AdminUpstreamProviderDetail {
  /** The provider’s type, which names it in this API, in qauth_upstream and in its redirect URI: oidc_ and its alias, or the type of the plugin’s AuthMethod. Never changes. */
  provider: string;
  /** oidc: a generic OpenID Connect provider. plugin: an installed AuthMethod plugin the realm has configured. */
  kind: 'oidc' | 'plugin';
  /** The alias of a generic provider; null for a plugin. */
  alias: string | null;
  /** The plugin’s name, by which plugins.get and plugins.update read and set its config; null for a generic provider. */
  plugin: string | null;
  /** The name on its button. A plugin’s own name until an admin sets one. */
  displayName: string;
  /** The icon on its button, or null. */
  icon: AdminUpstreamProviderIcon | null;
  /** Its place among the realm’s providers, lowest first. The sign-in page lists the first 16 that are on and not hidden. */
  order: number;
  /** Left out of the sign-in page. An authorization request still reaches it with qauth_upstream. */
  hidden: boolean;
  /** Whether anyone can sign in through it. */
  enabled: boolean;
  /** The verified switch (ADR-020 §3): an account created through the provider counts as verified, and an email address the provider says is verified is stored as verified. Off, neither is. */
  marksVerified: boolean;
  /** The settings of a generic provider. null for a plugin, and for a row whose stored settings this server cannot read: an update that sets every required one replaces them. */
  oidc: AdminUpstreamProviderOidc | null;
  /** The redirect URI to register at the provider. null for a plugin that is no OpenID Connect provider, whose own documentation names it, and while the realm has no issuer. */
  redirectUri: string | null;
  /** Raised by one with every change. The ETag names it together with createdAt, so one deleted and created again has another. A plugin’s is the version of the realm’s state of it, which its config shares. */
  version: number;
  createdAt: string;
  updatedAt: string;
  /** How many accounts are linked to the provider. They sign in through it, and a change of what it trusts, or its deletion, ends each link. */
  linkedCredentials: number;
}

export interface AdminResourceServerScope {
  /** The scope value a client asks for. */
  scope: string;
  /** The consent text the consent step shows for the scope, by BCP 47 locale; en is always among them, and shown when no other locale matches. */
  text: {
    [key: string]: string;
  };
  /** Whether the realm flags the scope as sensitive: the consent step marks it. */
  sensitive: boolean;
}

export interface AdminResourceServer {
  /** The id the admin API names the resource server by. */
  id: string;
  /** The resource indicator (RFC 8707): an absolute URI, matched exactly against the resource of an authorization request. It never changes: a new indicator is a new resource server. */
  resource: string;
  /** The scopes the resource defines. Each is granted only when the authorization request names this resource, to a client the resource is open to, and with the user’s consent. */
  scopes: AdminResourceServerScope[];
  /** Who may ask for the scopes: any_client, every client of the realm (CIMD and dynamically registered ones included), or the client_ids listed. */
  clients: 'any_client' | string[];
  /** The algorithm the resource’s access tokens are signed with in place of the realm’s own: RS256, with the realm’s active RS256 token_signing key, for a resource server that verifies RSA signatures only; or ML-DSA-44, ML-DSA-65 or ML-DSA-87, a plain ML-DSA JWS (RFC 9964) with no classical signature, with the realm’s active ml_dsa_token_signing key of the set, for a resource server that verifies ML-DSA. null: the realm’s own algorithm, that of its classical key (EdDSA, or ES384 on a realm whose key is P-384). A token request that names this resource beside an audience of another algorithm is refused (invalid_target), and one for it while the realm holds no active key of the algorithm fails (server_error): no token of another algorithm is issued in its place. */
  accessTokenSigningAlg:
    | 'RS256'
    | 'ML-DSA-44'
    | 'ML-DSA-65'
    | 'ML-DSA-87'
    | null;
  /** The name the developer portal and the admin console show for the resource server; null when none was given. */
  name: string | null;
  /** The id of the account of the developer who registered the resource server through the developer API, which may read, change and delete it there; null for one an operator registered, or once that account is deleted. */
  owner: string | null;
  /** Where the registration stands: pending, waiting for an admin (a developer registered it while the realm asks for approval), approved, rejected or disabled. Only an approved resource server is in force: any other binds no scope, and a request that names it is refused (invalid_target). An admin approves, rejects or disables one with resourceServers.update; the developer is told by mail when it is approved or rejected. */
  status: 'pending' | 'approved' | 'rejected' | 'disabled';
  /** Raised by one with every change: the resource server’s ETag. */
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface AdminImportChange {
  /** The section of the realm file: policies, clients, resources, scopes, roles, groups, mappers or identityProviders. */
  section: string;
  /** The item's natural key, such as a client's client_id, a role's name (a client role's as <client_id>/<name>), a group's name, a token mapper's attachment and name (client:<client_id>/<name> or scope:<scope>/<name>) or an identity provider's alias; null for the policies, whose fields are matched by their path. */
  key: string | null;
  /** The dotted path of the field within the item, such as password.minScore, redirect_uris or, for a mapper of an identity provider, mappers.<name>; empty when the change creates or deletes the whole item. */
  path: string;
  /** create for an item the realm lacks, update for a field of one it has, delete for an item it has and the file leaves out, which only a pruning import deletes. A mapper of an identity provider is created and deleted with the list of its entry, whether or not the import prunes. */
  op: 'create' | 'update' | 'delete';
  /** The value the realm holds, as stored; null for an item it lacks. A secret field shows set or not set, never a value. */
  before: unknown;
  /** The value the import would store; null for an item it deletes. A secret field shows set or not set, never a value. */
  after: unknown;
  /** Whether the change tightens, loosens or neither; a change whose direction is unknown counts as loosening. */
  direction: 'tightening' | 'loosening' | 'neutral';
  /** security when the single operation the change equals is a security operation (ADR-019 Decision 11). */
  class: 'write' | 'security';
  /** The effects that make the change a security change; empty for a write. */
  effects: Array<
    | 'credential-path'
    | 'token-content'
    | 'issue-for-other'
    | 'administration'
    | 'import'
    | 'federation-operator'
    | 'key-custody'
    | 'realm-lifecycle'
    | 'authority-tree-power'
    | 'posture-loosening'
    | 'bulk-revocation'
  >;
  /** The admin permissions the change needs. */
  permissions: string[];
  /** The admin scopes the change needs. */
  scopes: Array<
    'qauth:admin:read' | 'qauth:admin:write' | 'qauth:admin:security'
  >;
  /** Whether the field is a secret, shown only as set or not set. */
  secret: boolean;
  /** Whether the value describes the environment the realm runs in, which a sandbox promotion leaves out unless it is selected (ADR-019 Decision 11). */
  environmentBound: boolean;
  /** Whether the change leaves the realm needing a secret it does not hold: one secretsToSet names, or the client secret of a client that authenticates with one. An identity provider without its client secret signs nobody in until upstreamProviders.update sets it. */
  needsSecret: boolean;
  /** Whether the change promotes an environment-bound value of the sandbox that the admin selected (source.select): it is promoted although it describes the sandbox's environment. Always false outside a promotion. */
  selected: boolean;
}

export interface AdminImportPlan {
  /** The realm the import targets. */
  realmId: string;
  /** Where the configuration the plan imports comes from. */
  source: {
    /** file: the request's realm file. sandbox: a promotion, the realm file of the live realm's paired sandbox, as realms.export answers it (ADR-019 Decision 11). */
    type: 'file' | 'sandbox';
    /** The sandbox realm a promotion reads; null for a file. */
    realmId: string | null;
    /** The environment-bound values of the sandbox the admin selected to promote, by path, as the request's source.select names them; empty for a file. */
    select: string[];
  };
  /** The realm's policies_version the plan was made against: the realm's ETag, without its quotes. */
  baseVersion: number;
  /** Whether items the realm has and the file leaves out are deleted. */
  prune: boolean;
  /** The SHA-256 digest, base64url, of the RFC 8785 form of the realm id, the base version, the prune flag and the changes as the plan shows them, a URL credential masked: the approval of the import binds to it, and the apply refuses a plan whose digest differs. */
  digest: string;
  /** The strictest class of the changes: security when any change is; write when none is, or when there is no change. */
  class: 'write' | 'security';
  /** Every effect of the security changes. */
  effects: Array<
    | 'credential-path'
    | 'token-content'
    | 'issue-for-other'
    | 'administration'
    | 'import'
    | 'federation-operator'
    | 'key-custody'
    | 'realm-lifecycle'
    | 'authority-tree-power'
    | 'posture-loosening'
    | 'bulk-revocation'
  >;
  /** Every admin permission the changes need; empty when there is no change. */
  permissions: string[];
  /** Every admin scope the changes need. */
  scopes: Array<
    'qauth:admin:read' | 'qauth:admin:write' | 'qauth:admin:security'
  >;
  /** Whether applying the plan needs an approval: exactly when it is security. */
  approvalRequired: boolean;
  /** The secret fields the file's choices need and the realm lacks, by path, such as mail.smtp.password or identityProviders.<alias>.client_secret: set on the realm itself, never by an import. */
  secretsToSet: string[];
  /** What the import does not stop on but says, such as a file written for a realm of another name, how many accounts an identity provider it deletes is linked to, or how many live agent nodes end with the clients it deletes or gives a lower agent mode. */
  warnings: string[];
  /** Every change, section by section in the order of the realm file, each section in its own order; empty when the import would change nothing. onlyInRealm says whether the realm has more than the file. */
  changes: AdminImportChange[];
  /** The items the realm has and the file leaves out, in the sections the file has: exactly those the same import would delete with prune true, by section in the order of the realm file and then by key. The import changes none of them and the digest does not cover them. Empty when the import prunes, since each is then a change. A role or a mapper of a client that is listed is not listed itself, nor is a mapper of such a scope. An item no realm file describes is never listed: a client a developer owns, one that registered itself, a CIMD client, the system client, the client of a service account, a client no operator provisioned, a resource server a developer registered, and an identity provider whose stored settings this release cannot read. Nor is a system scope, which no import removes. A promotion lists no item whose deletion it would withhold because it describes the environment. */
  onlyInRealm: Array<{
    /** The section of the realm file, as a change's. */
    section: string;
    /** The item's natural key in that section, as a change's; the user name and password of a URL in it show as ***. */
    key: string;
  }>;
  /** The environment-bound values of the sandbox that differ from the live realm's and that the promotion holds back because they were not selected, each with its path and why: the live realm keeps its own value for each, and a pruning promotion deletes nothing a withheld path names. Empty for a file. */
  withheld: Array<{
    /** The promotion path of the value: a JSON Pointer into the realm file, a client named by its client_id and a redirect URI by itself, such as /policies/posture/maxEnvironmentLaxity, /clients/web/environment or /clients/web/redirect_uris/http:~1~1localhost~1callback. source.select names it to promote it. */
    path: string;
    /** Why the value describes the environment. */
    reason: string;
  }>;
}

export interface AdminScope {
  /** The id the admin API names the scope by. */
  id: string;
  /** The scope value a client asks for, matched exactly: there are no parameterized scopes. It never changes: another value is another scope. */
  scope: string;
  /** The consent text the consent step shows for the scope, by BCP 47 locale; en is always among them, and shown when no other locale matches. */
  text: {
    [key: string]: string;
  };
  /** Whether the realm flags the scope as sensitive: the consent step marks it. A system scope never is. */
  sensitive: boolean;
  /** The clients the scope is open to: any_client, every client of the realm, or the client_ids listed. A client gets the scope only when its own scopes list holds it too: the catalog narrows a client’s list, never widens it. A system scope is open to any_client. */
  clients: 'any_client' | string[];
  /** Whether it is one of QAuth’s own scopes (openid, profile, email, offline_access, agent:readonly, agent:admin, agent:exec): every catalog holds them, none can be deleted, and only their consent text changes. */
  system: boolean;
  /** Raised by one with every change: the scope’s ETag. */
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface AdminWebhookSubscription {
  /** The id the admin API names the subscription by. Each delivery's webhook-id header is the event's id, not this one. */
  id: string;
  /** The destination, an https URL with no user name or password, which every delivery is POSTed to. */
  url: string;
  /** What the subscription is for, as an admin wrote it; null when none was. */
  description: string | null;
  /** The event types sent, by their identifier (urn:qauth:event:…), or all: every type of the categories below. webhook.test is sent only by webhooks.test, whatever this says. */
  eventTypes: 'all' | string[];
  /** The event categories sent: user, the events of what people and clients do, and admin, the changes admins make, each diff masked. An event is sent when its category is listed and eventTypes admits its type. */
  categories: Array<'user' | 'admin'>;
  /** Whether events are sent. A disabled subscription receives nothing. */
  enabled: boolean;
  /** Why the subscription is disabled, as a snake_case code: disabled_by_admin, or consecutive_failures when the sender disabled it after WEBHOOK_DISABLE_AFTER_FAILURES events in a row (10 by default) failed for good, and recorded webhook.subscription_disabled. The set may grow. null while it is enabled. */
  disabledReason: string | null;
  /** While a rotation’s overlap runs, when the secret it replaced stops signing: until then each delivery carries a signature by each secret, so the receiver can switch without a gap. null when one secret signs. */
  previousSecretExpiresAt: string | null;
  /** The delivery failures the sender counted: only the destination’s own (a status other than 2xx, a refused address, a redirect, no answer in time, a network failure, an answer over 64 KiB), not the failures QAuth knows to be its own. */
  failures: {
    /** The events whose delivery failed for good, after every attempt, since the last one that was delivered. */
    consecutive: number;
    /** Every event whose delivery failed for good. */
    total: number;
    /** When the last delivery failed for good; null when none has. */
    lastFailureAt: string | null;
  };
  /** The admin account that created the subscription; null once that account is deleted. */
  createdBy: string | null;
  /** Raised by one with every admin change, a rotation included, and when the sender disables it: the subscription’s ETag. */
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface AdminWebhookSubscriptionWithSecret {
  /** The id the admin API names the subscription by. Each delivery's webhook-id header is the event's id, not this one. */
  id: string;
  /** The destination, an https URL with no user name or password, which every delivery is POSTed to. */
  url: string;
  /** What the subscription is for, as an admin wrote it; null when none was. */
  description: string | null;
  /** The event types sent, by their identifier (urn:qauth:event:…), or all: every type of the categories below. webhook.test is sent only by webhooks.test, whatever this says. */
  eventTypes: 'all' | string[];
  /** The event categories sent: user, the events of what people and clients do, and admin, the changes admins make, each diff masked. An event is sent when its category is listed and eventTypes admits its type. */
  categories: Array<'user' | 'admin'>;
  /** Whether events are sent. A disabled subscription receives nothing. */
  enabled: boolean;
  /** Why the subscription is disabled, as a snake_case code: disabled_by_admin, or consecutive_failures when the sender disabled it after WEBHOOK_DISABLE_AFTER_FAILURES events in a row (10 by default) failed for good, and recorded webhook.subscription_disabled. The set may grow. null while it is enabled. */
  disabledReason: string | null;
  /** While a rotation’s overlap runs, when the secret it replaced stops signing: until then each delivery carries a signature by each secret, so the receiver can switch without a gap. null when one secret signs. */
  previousSecretExpiresAt: string | null;
  /** The delivery failures the sender counted: only the destination’s own (a status other than 2xx, a refused address, a redirect, no answer in time, a network failure, an answer over 64 KiB), not the failures QAuth knows to be its own. */
  failures: {
    /** The events whose delivery failed for good, after every attempt, since the last one that was delivered. */
    consecutive: number;
    /** Every event whose delivery failed for good. */
    total: number;
    /** When the last delivery failed for good; null when none has. */
    lastFailureAt: string | null;
  };
  /** The admin account that created the subscription; null once that account is deleted. */
  createdBy: string | null;
  /** Raised by one with every admin change, a rotation included, and when the sender disables it: the subscription’s ETag. */
  version: number;
  createdAt: string;
  updatedAt: string;
  /** The new signing secret in the Standard Webhooks form, whsec_ and the base64 of its 32 bytes: answered here once and never again. The receiver verifies each delivery’s webhook-signature with it. */
  secret: string;
}

export interface AdminWebhookLastDelivery {
  /** pending while attempts remain, delivered, or failed for good. */
  status: 'pending' | 'delivered' | 'failed';
  /** The HTTP status the destination answered its latest attempt with; null when it did not answer, or no attempt ran yet. */
  statusCode: number | null;
  /** Why its latest attempt failed, as a snake_case word, as in the delivery history; null when it did not fail, or no attempt ran yet. */
  errorClass: string | null;
  /** When it last changed: queued, attempted or finished. */
  updatedAt: string;
}

export interface AdminWebhookSubscriptionRead {
  /** The id the admin API names the subscription by. Each delivery's webhook-id header is the event's id, not this one. */
  id: string;
  /** The destination, an https URL with no user name or password, which every delivery is POSTed to. */
  url: string;
  /** What the subscription is for, as an admin wrote it; null when none was. */
  description: string | null;
  /** The event types sent, by their identifier (urn:qauth:event:…), or all: every type of the categories below. webhook.test is sent only by webhooks.test, whatever this says. */
  eventTypes: 'all' | string[];
  /** The event categories sent: user, the events of what people and clients do, and admin, the changes admins make, each diff masked. An event is sent when its category is listed and eventTypes admits its type. */
  categories: Array<'user' | 'admin'>;
  /** Whether events are sent. A disabled subscription receives nothing. */
  enabled: boolean;
  /** Why the subscription is disabled, as a snake_case code: disabled_by_admin, or consecutive_failures when the sender disabled it after WEBHOOK_DISABLE_AFTER_FAILURES events in a row (10 by default) failed for good, and recorded webhook.subscription_disabled. The set may grow. null while it is enabled. */
  disabledReason: string | null;
  /** While a rotation’s overlap runs, when the secret it replaced stops signing: until then each delivery carries a signature by each secret, so the receiver can switch without a gap. null when one secret signs. */
  previousSecretExpiresAt: string | null;
  /** The delivery failures the sender counted: only the destination’s own (a status other than 2xx, a refused address, a redirect, no answer in time, a network failure, an answer over 64 KiB), not the failures QAuth knows to be its own. */
  failures: {
    /** The events whose delivery failed for good, after every attempt, since the last one that was delivered. */
    consecutive: number;
    /** Every event whose delivery failed for good. */
    total: number;
    /** When the last delivery failed for good; null when none has. */
    lastFailureAt: string | null;
  };
  /** The admin account that created the subscription; null once that account is deleted. */
  createdBy: string | null;
  /** Raised by one with every admin change, a rotation included, and when the sender disables it: the subscription’s ETag. */
  version: number;
  createdAt: string;
  updatedAt: string;
  /** Where the newest delivery to the subscription stands; null when nothing was sent to it, or its events are deleted. It is no part of the ETag. */
  lastDelivery: AdminWebhookLastDelivery | null;
}

export interface AdminWebhookDeliveryAttempt {
  /** The attempt’s number in its run: 1 for the first. A redelivery starts a new run at 1; the list keeps the order the attempts ran in. */
  attempt: number;
  /** delivered; retry, failed and tried again later; or failed, failed for good, after the last attempt or on a refusal no retry changes. */
  result: 'delivered' | 'retry' | 'failed';
  /** The HTTP status the destination answered; null when it did not answer. */
  statusCode: number | null;
  /** Why the attempt failed, as a snake_case word, such as http_status, destination_blocked (the destination’s address was refused when this attempt resolved it, and nothing was sent), redirect, destination_timeout or network; null when it was delivered. The set may grow. */
  errorClass: string | null;
  /** At most the first 256 characters of the destination’s answer, its control characters turned into spaces; never the whole answer. null when it answered nothing. */
  responseExcerpt: string | null;
  startedAt: string;
  finishedAt: string;
}

export interface AdminWebhookDelivery {
  /** The delivery: what a redelivery names. */
  id: string;
  /** The event sent: the webhook-id header of every attempt, and the body’s id. The event API reads it. */
  eventId: string;
  /** The event’s type, by its identifier (urn:qauth:event:…): webhook.test for a test event. */
  eventType: string;
  /** pending while attempts remain, delivered, or failed for good. Only a finished delivery is sent again. */
  status: 'pending' | 'delivered' | 'failed';
  /** The attempts of its current run, the one in progress included. */
  attemptCount: number;
  /** While it is pending, when its next attempt is due; null once it finished. */
  nextAttemptAt: string | null;
  /** When it was delivered or failed for good; null while it is pending. */
  finishedAt: string | null;
  createdAt: string;
  updatedAt: string;
  /** Its latest 50 attempts, oldest first: each with its time, result, status code, error class and the start of the answer. */
  attempts: AdminWebhookDeliveryAttempt[];
}

export interface AdminGrant {
  id: string;
  role:
    | {
        builtIn: string;
      }
    | {
        customRoleId: string;
        name: string | null;
        /** A disabled role gives nothing while it is. */
        disabled: boolean;
      };
  /** The realm it covers; null when it covers every realm. */
  targetRealmId: string | null;
  createdAt: string;
}

export interface AdminAccount {
  id: string;
  realmId: string;
  kind: 'person' | 'service_account';
  enabled: boolean;
  createdAt: string;
  /** Its credentials, by id and type; never their data. */
  credentials: Array<{
    id: string;
    type: string;
  }>;
  /** Its grants not revoked, oldest first. */
  grants: AdminGrant[];
  /** From when it may approve another admin's request on the realm of the path: 7 days after the latest of its creation, any grant of it and any change of its credentials (the two-admin rule). null when it approves nothing there: a disabled account, a service account, or one no grant on that realm gives approvals.approve. An operator admin whose grants cover other realms approves on those from the same time. */
  approvesFrom: string | null;
}

export interface AdminEnrolmentLink {
  /** The enrolment link, at the realm’s issuer, its token in the fragment. Give it to the person it is for; no event, log or other answer carries it. */
  url: string;
  expiresAt: string;
}

export interface AdminAccountCreated {
  admin: AdminAccount;
  enrolment: AdminEnrolmentLink;
}

export interface AdminCredentialsUpdated {
  admin: AdminAccount;
  enrolment?: AdminEnrolmentLink;
}

export interface AdminRole {
  id: string;
  name: string;
  permissions: string[];
  disabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface AdminServiceAccount {
  id: string;
  name: string;
  /** Its account, which admin grants are given to. */
  userId: string;
  /** The OAuth client_id of its client. */
  client_id: string;
  enabled: boolean;
  createdAt: string;
}

export interface AdminAccountPage {
  items: AdminAccount[];
  nextCursor: string | null;
}

export interface AdminRolePage {
  items: AdminRole[];
  nextCursor: string | null;
}

export interface AdminServiceAccountPage {
  items: AdminServiceAccount[];
  nextCursor: string | null;
}

/** A client, named by the client display rules: what the server verified comes first (kind, and the verifiedDomain of a cimd or admin_registered client); declaredName is only what the client says of itself, stripped and capped, and is never shown as its identity. */
export interface AdminUserClient {
  kind: 'cimd' | 'admin_registered' | 'federation' | 'unverified';
  verifiedDomain?: {
    host: string;
    registrableDomain: string;
    sharedHosting: boolean;
  };
  declaredName?: string;
  newClient: boolean;
  /** The client's public OAuth client_id: a URL for a client whose metadata document the server fetched. */
  client_id: string;
}

export interface AdminUserSessionClient {
  kind: 'cimd' | 'admin_registered' | 'federation' | 'unverified';
  verifiedDomain?: {
    host: string;
    registrableDomain: string;
    sharedHosting: boolean;
  };
  declaredName?: string;
  newClient: boolean;
  /** The client's public OAuth client_id: a URL for a client whose metadata document the server fetched. */
  client_id: string;
  /** When the session first signed the account in to the client. */
  firstSeenAt: string;
}

export interface AdminUserSession {
  /** The session: the sid its ID tokens carry. */
  sessionId: string;
  /** browser: a browser's sign-in, held by its session cookie. registration and reset: the logout-only session a registration or a password reset left, which no browser holds and which signs nothing in; it exists so its clients can be told by back-channel logout when it ends. app_sign_in: the logout-only session of a sign-in at the authorization challenge endpoint, where a native app's backend signed the account in; no browser holds it either, and it signs nothing else in. It exists for the same logout, and a refresh family its code started ends with it. */
  kind: 'browser' | 'registration' | 'reset' | 'app_sign_in';
  /** When the account authenticated (auth_time). */
  signedInAt: string;
  createdAt: string;
  /** When the session was last used, as stored: a use is written at most once per SESSION_LAST_SEEN_INTERVAL. */
  lastSeenAt: string;
  /** When the session ends at the latest. */
  expiresAt: string;
  /** How the account authenticated: the amr its ID tokens carry. */
  methods: string[];
  /** The assurance level the sign-in reached; null when none was asked for. */
  assuranceLevel: 'substantial' | 'high' | null;
  /** The client address of the sign-in. */
  ipAddress: string | null;
  /** The User-Agent of the sign-in. */
  userAgent: string | null;
  /** The clients the session signed the account in to, oldest first. */
  clients: AdminUserSessionClient[];
}

export interface AdminUserConsent {
  id: string;
  client: AdminUserClient;
  /** The scopes the account granted the client. */
  scopes: string[];
  /** The scopes granted for each resource (RFC 8707) the consent named, by resource URI. */
  resourceScopes: {
    [key: string]: string[];
  };
  /** When the consent was last given: a new grant to the same client moves it, and keeps its place in the list. */
  grantedAt: string;
}

export interface AdminUserLinkedAccount {
  /** The credential of the link, which users.linkedAccounts.delete names. */
  id: string;
  /** upstream: an identity at an upstream OpenID Connect provider or an AuthMethod plugin. wallet: a wallet binding. */
  kind: 'upstream' | 'wallet';
  /** The provider's type, such as oidc_example. */
  provider: string;
  /** The provider's name, as the sign-in page shows it; null for a wallet, and for a provider the realm no longer holds. */
  providerName: string | null;
  /** Whether it is the account's primary identity: the one that created it. */
  primary: boolean;
  disabled: boolean;
  /** When the account was linked. */
  createdAt: string;
}

export interface AdminUserSessionsRevocation {
  /** How many sessions it ended. Every refresh token and unredeemed authorization code of the account was revoked with them. */
  endedSessions: number;
}

/** One account's data: its profile and attributes, its credentials, its invitation and its recovery codes as users.get shows them, its active consents and its linked accounts. It holds no secret value: no password hash, no one-time password secret, no key, no recovery code and no link. */
export interface AdminUserExport {
  /** The format of this document, a release candidate until QAuth 1.0.0. */
  format: 'qauth-user-export/1-rc.0';
  exportedAt: string;
  realmId: string;
  account: AdminUserDetail;
  /** Newest first. */
  consents: AdminUserConsent[];
  /** By id. */
  linkedAccounts: AdminUserLinkedAccount[];
}

export interface AdminAgentAvatar {
  /** Its width, in pixels. */
  width: number;
  /** Its height, in pixels. */
  height: number;
  /** The lower-case hex SHA-256 of the stored image. */
  sha256: string;
}

export interface AdminUserAgent {
  /** What agents.revoke names. */
  id: string;
  /** The agent's name in the realm. */
  handle: string;
  /** The name its owner gave it, as display text. */
  displayName: string;
  /** What its owner says it does, as display text; null for none. */
  description: string | null;
  /** Its picture, which agents.avatar.get answers; null for none. */
  avatar: AdminAgentAvatar | null;
  /** Who may see its profile. An admin sees the agent either way. */
  profileVisibility: 'public' | 'private';
  /** Whether a new Authority Tree may root in it. */
  active: boolean;
  rootCeiling: {
    scopes: string[];
    rights: {
      [key: string]: {
        locations: string[];
        actions: string[];
      };
    };
  };
  /** How many live Authority Trees root in it. */
  liveSessions: number;
  createdAt: string;
  updatedAt: string;
}

export interface AdminAgent {
  /** What agents.revoke names. */
  id: string;
  /** The agent's name in the realm. */
  handle: string;
  /** The name its owner gave it, as display text. */
  displayName: string;
  /** What its owner says it does, as display text; null for none. */
  description: string | null;
  /** Its picture, which agents.avatar.get answers; null for none. */
  avatar: AdminAgentAvatar | null;
  /** Who may see its profile. An admin sees the agent either way. */
  profileVisibility: 'public' | 'private';
  /** Whether a new Authority Tree may root in it. */
  active: boolean;
  rootCeiling: {
    scopes: string[];
    rights: {
      [key: string]: {
        locations: string[];
        actions: string[];
      };
    };
  };
  /** How many live Authority Trees root in it. */
  liveSessions: number;
  createdAt: string;
  updatedAt: string;
  /** The account that owns it. */
  ownerUserId: string;
  /** Its public name on each platform that gave it one, by platform. */
  platformNames: Array<{
    /** The name of the platform's credential adapter. */
    platform: string;
    /** What the platform publicly calls the identity the agent acts as there, as display text. */
    name: string;
  }>;
  /** How many nodes of its live Authority Trees hold a token that works. */
  liveNodes: number;
  /** What the caller may do to the agent. */
  caller: {
    /** Whether the caller's role on the realm and their token let them run agents.revoke, which still needs its approval. */
    mayRevoke: boolean;
  };
}

/** The agent type that started the session: a client, named by the client display rules. */
export interface AdminAgentType {
  kind: 'cimd' | 'admin_registered' | 'federation' | 'unverified';
  verifiedDomain?: {
    host: string;
    registrableDomain: string;
    sharedHosting: boolean;
  };
  declaredName?: string;
  newClient: boolean;
  /** The client's public OAuth client_id: a URL for a client whose metadata document the server fetched. */
  client_id: string;
  /** The client, as clients.get names it; null once it is deleted. */
  id: string | null;
}

/** A live session of an agent. It says nothing of what a node of it holds: not its key, its scopes or its purpose, nor the id the agent gave its own session. Those are for the person it acts for alone. */
export interface AdminAgentSession {
  /** The tree_id of the Authority Tree the session is. */
  treeId: string;
  agentType: AdminAgentType;
  startedAt: string;
  /** How many of its nodes hold a token that works. An ID-JAG is no node that works, and is not counted. */
  liveNodes: number;
  /** The refresh token that keeps it going; null when it has none that works, so it ends with its last token. */
  refreshFamily: {
    /** When it gets no new token any more, whatever it does; null when nothing sets such an end. */
    endsAt: string | null;
  } | null;
}

export interface AdminAgentAvatarImage {
  /** Its width, in pixels. */
  width: number;
  /** Its height, in pixels. */
  height: number;
  /** The lower-case hex SHA-256 of the stored image. */
  sha256: string;
  mediaType: 'image/png';
  /** The stored PNG, as base64. */
  image: string;
}

export interface AdminAgentRevocation {
  /** How many Authority Trees ended: every one that rooted in the agent and was live, and one whose refresh token had only just expired or was past the longest lifetime the realm gives a sign-in, which liveSessions does not count. */
  endedSessions: number;
  /** How many nodes they had that had not ended, also where the last token of one had expired. */
  endedNodes: number;
  /** Until when a resource server that checks a token by its signature alone may take one that ended; null when none of them was still valid. */
  lastTokenExpiresAt: string | null;
}

export interface AdminBrandLogo {
  /** The colour scheme the logo is for, as the Interaction API’s Brand.logo names it. */
  scheme: 'light' | 'dark';
  /** The media type of the stored image: always image/png, as the server re-encodes it. */
  mediaType: 'image/png';
  /** Its width, in pixels. */
  width: number;
  /** Its height, in pixels. */
  height: number;
  /** The stored image’s length, in bytes. */
  size: number;
  /** The lower-case hex SHA-256 of the stored image. */
  sha256: string;
  /** When it was stored. */
  updatedAt: string;
}

export interface AdminBrandLogos {
  /** The logo for light mode, or null. */
  light: AdminBrandLogo | null;
  /** The logo for dark mode, or null. */
  dark: AdminBrandLogo | null;
}

export interface AdminBrandLogoImage {
  /** The colour scheme the logo is for, as the Interaction API’s Brand.logo names it. */
  scheme: 'light' | 'dark';
  /** The media type of the stored image: always image/png, as the server re-encodes it. */
  mediaType: 'image/png';
  /** Its width, in pixels. */
  width: number;
  /** Its height, in pixels. */
  height: number;
  /** The stored image’s length, in bytes. */
  size: number;
  /** The lower-case hex SHA-256 of the stored image. */
  sha256: string;
  /** When it was stored. */
  updatedAt: string;
  /** The stored PNG, as base64. */
  image: string;
}

export interface AdminClientLogo {
  /** The media type of the stored image: always image/png, as the server re-encodes it. */
  mediaType: 'image/png';
  /** Its width, in pixels. */
  width: number;
  /** Its height, in pixels. */
  height: number;
  /** The stored image’s length, in bytes. */
  size: number;
  /** The lower-case hex SHA-256 of the stored image. */
  sha256: string;
  /** The path the realm’s origin serves the image at, unauthenticated: it holds the SHA-256, so another logo has another path. */
  path: string;
  /** When it was stored. */
  updatedAt: string;
}

export interface AdminClientLogoImage {
  /** The media type of the stored image: always image/png, as the server re-encodes it. */
  mediaType: 'image/png';
  /** Its width, in pixels. */
  width: number;
  /** Its height, in pixels. */
  height: number;
  /** The stored image’s length, in bytes. */
  size: number;
  /** The lower-case hex SHA-256 of the stored image. */
  sha256: string;
  /** The path the realm’s origin serves the image at, unauthenticated: it holds the SHA-256, so another logo has another path. */
  path: string;
  /** When it was stored. */
  updatedAt: string;
  /** The stored PNG, as base64. */
  image: string;
}

export interface AdminRegisteredClient {
  /** The id the admin API names the client by. */
  id: string;
  /** The OAuth client_id. For a client registered from a Client ID Metadata Document, the URL of that document. */
  client_id: string;
  name: string;
  description: string | null;
  /** The developer account that owns the client, or null: an operator registered it, an admin did, it registered itself, or its owner was deleted. Read-only. */
  developerId: string | null;
  /** Whether an operator provisioned the client (the seed manifest, the system client, the admin API): only such a client takes a verified domain, and its authorization errors are redirected. Read-only. */
  provisionedByOperator: boolean;
  /** Whether the client registered itself (RFC 7591). Read-only. */
  dynamicallyRegistered: boolean;
  /** The Client ID Metadata Document the client’s settings come from, or null. A client with one is read-only here: its document is where it is changed (ADR-012 Decision 3). Read-only. */
  metadataDocument: string | null;
  /** The owner’s switch. clients.enable turns it on for a client no developer owns. Read-only here. */
  enabled: boolean;
  /** Whether an operator suspended the client: it obtains no token until clients.enable lifts the suspension. Read-only here. */
  suspended: boolean;
  suspendedAt: string | null;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  backchannelLogoutUri: string | null;
  /** Who set the back-channel logout URI: client, its own registration or document; admin, an operator or an admin, whose URI the deployment egress allowlist may let reach a private address. Read-only. */
  backchannelLogoutUriSource: 'client' | 'admin' | null;
  backchannelLogoutSessionRequired: boolean;
  scopes: string[];
  /** The scopes the client_credentials grant may issue, out of scopes; null for any of them. */
  clientCredentialsScopes: string[] | null;
  grantTypes: Array<
    | 'authorization_code'
    | 'refresh_token'
    | 'client_credentials'
    | 'urn:ietf:params:oauth:grant-type:jwt-bearer'
    | 'urn:ietf:params:oauth:grant-type:token-exchange'
    | 'urn:ietf:params:oauth:grant-type:device_code'
  >;
  responseTypes: Array<'code'>;
  tokenEndpointAuthMethod:
    | 'client_secret_post'
    | 'client_secret_basic'
    | 'private_key_jwt'
    | 'none';
  /** The public keys of a private_key_jwt client, inline; public members only. */
  jwks: {
    keys: Array<{
      [key: string]: unknown;
    }>;
  } | null;
  jwksUri: string | null;
  requirePkce: boolean;
  /** Whether every access token of the client is bound to a DPoP key (RFC 9449). */
  dpopBoundAccessTokens: boolean;
  /** The environment the client declares (ADR-008); the realm’s ceiling may make it stricter. */
  environment: 'development' | 'staging' | 'production';
  isAgent: boolean;
  maxAgentMode: 'readonly' | 'admin' | 'exec' | null;
  /** The domain an operator verified for the client (ADR-019 Decision 6), which every screen that names the client shows first. */
  verifiedDomain: string | null;
  /** The first-party profile an operator set (ADR-017 Decision 2), or null when the client is not first party. */
  firstPartyProfile: 'web_redirect' | 'native_backend' | null;
  /** A native_backend client’s policy; null for any other. */
  firstPartyPolicy: AdminClientFirstPartyPolicy | null;
  /** The written reason for the first-party profile, exactly with one. */
  firstPartyReason: string | null;
  /** The client’s own access token lifetime, never longer than the realm’s; null for the realm’s. The token endpoint takes the shorter of the two. */
  accessTokenLifespanSeconds: number | null;
  /** The client’s own refresh token lifetime, never longer than the realm’s; null for the realm’s. */
  refreshTokenLifespanSeconds: number | null;
  /** The client’s own introspection budget: the most token introspection requests it may make per window of the deployment’s INTROSPECT_RATE_WINDOW, counted for the client whatever address it calls from; null for the deployment’s INTROSPECT_CLIENT_RATE_LIMIT. */
  introspectionRateLimit: number | null;
  /** OpenID Connect id_token_signed_response_alg: the algorithm the client’s ID tokens, and the logout tokens it is sent, are signed with, one the realm signs ID tokens with now; null for the realm’s own. An ML-DSA value gives a plain ML-DSA JWS (RFC 9964) with no classical signature. A token request the realm can no longer sign it for fails (server_error): no token of another algorithm is issued in its place. */
  idTokenSignedResponseAlg:
    | 'RS256'
    | 'ES384'
    | 'EdDSA'
    | 'ML-DSA-44'
    | 'ML-DSA-65'
    | 'ML-DSA-87'
    | null;
  /** The client’s own sign-in policy, never looser than the realm’s; null when it sets none. Every sign-in to the client is held to the stricter of the two, whatever the realm’s becomes later. */
  signInPolicy: AdminClientSignInPolicy | null;
  createdAt: string;
  updatedAt: string;
  /** When the client last obtained a token. Not part of the ETag. */
  lastUsedAt: string | null;
  /** The client secret of a client that authenticates with one, answered here once and never again. Absent for private_key_jwt and none. */
  clientSecret?: string;
}

export interface AdminClientPage {
  items: AdminClient[];
  nextCursor: string | null;
}

export interface AdminAddedClientSecret {
  /** The secret's id, as its events name it. */
  id: string;
  label: string;
  createdAt: string;
  /** When the secret last authenticated its client, to the minute; `null` when it never has. Tells which secret a deployment still uses before one is retired. */
  lastUsedAt: string | null;
  /** The new secret. In this answer once, and never again. */
  clientSecret: string;
}

export interface AdminClientServiceAccountRoles {
  /** The roles the client holds as itself, realm roles first, then client roles, by name. In a token only while the client may use the client_credentials grant. */
  roles: AdminRealmRoleReference[];
}

export interface AdminClientServiceAccountRoleResult {
  clientId: string;
  roleId: string;
  /** Whether the client holds the role now. */
  held: boolean;
  /** Whether the call changed it: false when the client already held it (assign) or did not (remove). */
  changed: boolean;
}

/** One event of the realm, as its envelope, whose JSON Schema is https://docs.qauth.dev/schemas/events/envelope.json: id, type, time, realm, category, actor, subject, client, request and data. An admin event's data holds the diff of the change, every secret masked. */
export type AdminEvent = {
  [key: string]: unknown;
};

/** A page of the realm’s events, oldest first, and the cursor to read on from. nextCursor is never null: a page with no event still answers where to read on from. */
export interface AdminEventPage {
  items: AdminEvent[];
  nextCursor: string;
}

/** An event type QAuth records, from its registry, which https://docs.qauth.dev/reference/events/ lists. */
export interface AdminEventType {
  /** The type, `urn:qauth:event:<name>:v<N>` or `:v<N>-rc.<M>`, as the events of the type carry it. */
  type: string;
  /** What happened, in a few readable words, such as `Signed in`: what an event viewer shows beside the type. No two types of different names share one. */
  title: string;
  /** When QAuth emits it, in one or two sentences. */
  description: string;
  /** `user`: an end user's own activity. `admin`: an administrator's change. */
  category: 'user' | 'admin';
  /** `info`: normal operation. `warning`: a refusal or a failure someone may need to look at. `critical`: a security incident, or an emergency action an operator took. */
  severity: 'info' | 'warning' | 'critical' | (string & {});
}

/** How long the realm keeps each category of its events, and the oldest event of each it still holds. A read from earliest starts after the newest event the retention deleted of the categories it covers, so it may not reach an older event the store still holds. */
export interface AdminEventRetention {
  user: {
    /** How many days the realm keeps its user events before the retention job deletes them, once every delivery destination has finished them: the realm policy retention.userEventDays. */
    retentionDays: number;
    /** The time of the oldest user event the realm still holds, as an RFC 3339 time in UTC; null when it holds none. */
    oldestEventTime: string | null;
  };
  admin: {
    /** How many days the realm keeps its admin events, never fewer than 90, before the retention job deletes the oldest of them: the realm policy retention.adminEventDays. */
    retentionDays: number;
    /** The time of the oldest admin event the realm still holds, as an RFC 3339 time in UTC; null when it holds none. */
    oldestEventTime: string | null;
  };
}

/** The realm file, format urn:qauth:realm-file:v1-rc.0, whose JSON Schema is https://docs.qauth.dev/schemas/realm-file-v1-rc.0.json: the realm's policies, a secret field left out, the clients the operator manages, the resources the operator registers, the realm's roles and groups, its token mappers, and its generic identity providers, in canonical order. */
export type AdminRealmFile = {
  [key: string]: unknown;
};

export interface AdminImportApplyResult {
  /** The realm the import targets. */
  realmId: string;
  /** Where the configuration the plan imports comes from. */
  source: {
    /** file: the request's realm file. sandbox: a promotion, the realm file of the live realm's paired sandbox, as realms.export answers it (ADR-019 Decision 11). */
    type: 'file' | 'sandbox';
    /** The sandbox realm a promotion reads; null for a file. */
    realmId: string | null;
    /** The environment-bound values of the sandbox the admin selected to promote, by path, as the request's source.select names them; empty for a file. */
    select: string[];
  };
  /** The realm's policies_version the plan was made against: the realm's ETag, without its quotes. */
  baseVersion: number;
  /** Whether items the realm has and the file leaves out are deleted. */
  prune: boolean;
  /** The SHA-256 digest, base64url, of the RFC 8785 form of the realm id, the base version, the prune flag and the changes as the plan shows them, a URL credential masked: the approval of the import binds to it, and the apply refuses a plan whose digest differs. */
  digest: string;
  /** The strictest class of the changes: security when any change is; write when none is, or when there is no change. */
  class: 'write' | 'security';
  /** Every effect of the security changes. */
  effects: Array<
    | 'credential-path'
    | 'token-content'
    | 'issue-for-other'
    | 'administration'
    | 'import'
    | 'federation-operator'
    | 'key-custody'
    | 'realm-lifecycle'
    | 'authority-tree-power'
    | 'posture-loosening'
    | 'bulk-revocation'
  >;
  /** Every admin permission the changes need; empty when there is no change. */
  permissions: string[];
  /** Every admin scope the changes need. */
  scopes: Array<
    'qauth:admin:read' | 'qauth:admin:write' | 'qauth:admin:security'
  >;
  /** Whether applying the plan needs an approval: exactly when it is security. */
  approvalRequired: boolean;
  /** The secret fields the file's choices need and the realm lacks, by path, such as mail.smtp.password or identityProviders.<alias>.client_secret: set on the realm itself, never by an import. */
  secretsToSet: string[];
  /** What the import does not stop on but says, such as a file written for a realm of another name, how many accounts an identity provider it deletes is linked to, or how many live agent nodes end with the clients it deletes or gives a lower agent mode. */
  warnings: string[];
  /** Every change, section by section in the order of the realm file, each section in its own order; empty when the import would change nothing. onlyInRealm says whether the realm has more than the file. */
  changes: AdminImportChange[];
  /** The items the realm has and the file leaves out, in the sections the file has: exactly those the same import would delete with prune true, by section in the order of the realm file and then by key. The import changes none of them and the digest does not cover them. Empty when the import prunes, since each is then a change. A role or a mapper of a client that is listed is not listed itself, nor is a mapper of such a scope. An item no realm file describes is never listed: a client a developer owns, one that registered itself, a CIMD client, the system client, the client of a service account, a client no operator provisioned, a resource server a developer registered, and an identity provider whose stored settings this release cannot read. Nor is a system scope, which no import removes. A promotion lists no item whose deletion it would withhold because it describes the environment. */
  onlyInRealm: Array<{
    /** The section of the realm file, as a change's. */
    section: string;
    /** The item's natural key in that section, as a change's; the user name and password of a URL in it show as ***. */
    key: string;
  }>;
  /** The environment-bound values of the sandbox that differ from the live realm's and that the promotion holds back because they were not selected, each with its path and why: the live realm keeps its own value for each, and a pruning promotion deletes nothing a withheld path names. Empty for a file. */
  withheld: Array<{
    /** The promotion path of the value: a JSON Pointer into the realm file, a client named by its client_id and a redirect URI by itself, such as /policies/posture/maxEnvironmentLaxity, /clients/web/environment or /clients/web/redirect_uris/http:~1~1localhost~1callback. source.select names it to promote it. */
    path: string;
    /** Why the value describes the environment. */
    reason: string;
  }>;
  /** The secret of each client the import created that authenticates with one (client_secret_basic, client_secret_post), in the order of the plan; empty when it created none. Never answered again: a lost secret is rotated. */
  createdClientSecrets: Array<{
    /** The client's id in the admin API. */
    id: string;
    /** The client's OAuth client_id. */
    client_id: string;
    /** The client secret, shown this once: only its hash is stored, and no log or audit row holds it. */
    clientSecret: string;
  }>;
}

/** update_password: choose a new password, after a code mailed to the account’s address when the password is its only factor. setup_mfa: set up an authenticator app (TOTP), unless the account holds a usable one or a passkey. setup_passkey: register a passkey, with no skip, unless the account holds one. complete_profile: check and fill in the fields of the realm’s user profile schema that the person edits; refused 409 while the schema has no such field. */
export type AdminRequiredActionName =
  | 'update_password'
  | 'setup_mfa'
  | 'setup_passkey'
  | 'complete_profile';

export type AdminRequiredActionRequester =
  | {
      /** A person's admin account. */
      type: 'user';
      userId: string;
    }
  | {
      /** A service account, by its client. */
      type: 'client';
      /** The OAuth client_id of the service account's client. */
      client_id: string;
    };

export interface AdminUserRequiredAction {
  action: AdminRequiredActionName;
  /** Who asked for it first. admin: an admin, through the admin API. user_report: the person, reporting a sign-in that was not theirs; only a new password clears it. */
  source: 'admin' | 'user_report';
  /** The admin who asked for it first; null when no admin did, or when a release before this one recorded it. */
  requestedBy: AdminRequiredActionRequester | null;
  /** When it was first asked for. */
  requestedAt: string;
}

export interface AdminUserRequiredActionList {
  items: AdminUserRequiredAction[];
  nextCursor: string | null;
}

export interface AdminUserRequiredActionAdded {
  action: AdminRequiredActionName;
  /** Who asked for it first. admin: an admin, through the admin API. user_report: the person, reporting a sign-in that was not theirs; only a new password clears it. */
  source: 'admin' | 'user_report';
  /** The admin who asked for it first; null when no admin did, or when a release before this one recorded it. */
  requestedBy: AdminRequiredActionRequester | null;
  /** When it was first asked for. */
  requestedAt: string;
  userId: string;
  /** Whether the call asked for it: false when the account owed it already, whose first request stands. */
  changed: boolean;
}

export interface AdminRequiredActionJob {
  id: string;
  groupId: string;
  action: AdminRequiredActionName;
  /** running: members are still being read. completed: every member was read once, and the counts are final. failed: a batch failed and the job stopped; asking again starts a new job, which adds only what is missing. */
  state: 'running' | 'completed' | 'failed';
  requestedBy: AdminRequiredActionRequester;
  /** The members of the group when the job started; once it completed, the members it read. */
  total: number;
  /** The members read so far. */
  processed: number;
  /** The members it asked the action of. */
  added: number;
  /** The members who owed the action already. */
  alreadyPending: number;
  /** The members no admin asks an action of: a service account's account, or an admin's. */
  skipped: number;
  createdAt: string;
  /** When a batch last moved it. A running job that has not moved for a minute stopped with its process: asking again takes it over from where it stopped. */
  updatedAt: string;
  finishedAt: string | null;
}

export interface AdminSessionLogoutDelivery {
  client: AdminUserClient;
  /** queued: the logout token is written, and no delivery node took it up yet; it stays so for a client that has no back-channel logout URI any more. pending: it is being delivered, and tried again after a failure. delivered: the client accepted it. failed: given up after the last attempt. */
  status: 'queued' | 'pending' | 'delivered' | 'failed';
  queuedAt: string;
  attempts: number;
  /** When the next attempt is due; null while it is queued and once it is over. */
  nextAttemptAt: string | null;
  /** The HTTP status the client last answered; null when it answered none. */
  lastStatusCode: number | null;
  /** Why the last attempt failed, as a short class such as timeout. */
  lastError: string | null;
  /** When it was delivered or given up. */
  finishedAt: string | null;
}

export interface AdminRealmSessionEnd {
  at: string;
  /** sign_out: the person signed out. sign_out_everywhere: they signed out of every device. admin: an admin ended it, alone, with the account’s others or with the whole realm’s. reset: the password was reset. key_retired: the key its tokens were signed with was retired in an emergency. browser_limit: a newer sign-in in the browser took its place. idle: it was not used for the realm’s idle limit. expired: it reached its longest lifespan. account_disabled: the account was disabled. */
  reason:
    | 'sign_out'
    | 'sign_out_everywhere'
    | 'admin'
    | 'reset'
    | 'key_retired'
    | 'browser_limit'
    | 'idle'
    | 'expired'
    | 'account_disabled';
  /** The clients the end was told to by back-channel logout, and where each delivery stands. A client without a backchannel_logout_uri is told nothing and is not here. */
  logoutDeliveries: AdminSessionLogoutDelivery[];
}

export interface AdminRealmSession {
  /** The session: the sid its ID tokens carry. */
  sessionId: string;
  state: 'live' | 'ended';
  user: {
    /** The user's id: the `sub` of the tokens the client was issued. */
    id: string;
    /** The first and last name an admin or an import gave the user, never the display name the user gave themselves; `null` when the account has neither, and, on the developer API, when the user has not shared their profile with the client: their consent to it does not hold the `profile` scope. */
    displayName: string | null;
  };
  /** browser: a browser's sign-in, held by its session cookie. registration and reset: the logout-only session a registration or a password reset left, which no browser holds and which signs nothing in; it exists so its clients can be told by back-channel logout when it ends. app_sign_in: the logout-only session of a sign-in at the authorization challenge endpoint, where a native app's backend signed the account in; no browser holds it either, and it signs nothing else in. It exists for the same logout, and a refresh family its code started ends with it. */
  kind: 'browser' | 'registration' | 'reset' | 'app_sign_in';
  /** When the account authenticated (auth_time). */
  signedInAt: string;
  createdAt: string;
  /** When the session was last used, as stored: a use is written at most once per SESSION_LAST_SEEN_INTERVAL. */
  lastSeenAt: string;
  /** When the session ends at the latest. */
  expiresAt: string;
  /** The clients a live session signed the user in to, oldest first; empty for an ended one, whose record of them goes with it. */
  clients: AdminUserSessionClient[];
  /** When and why it ended; null while it is live. */
  end: AdminRealmSessionEnd | null;
}

export interface AdminRealmSessionList {
  items: AdminRealmSession[];
  nextCursor: string | null;
}

export interface AdminRealmSessionRevocation {
  id: string;
  /** admin: realms.sessions.revokeAll started it. key_retired: keys.retire did, for the sessions the key served. */
  reason: 'admin' | 'key_retired';
  /** The kid of the retired key, for key_retired; null otherwise. */
  retiredKid: string | null;
  /** Only the sessions, refresh tokens and codes used since this time end; null for every one. */
  activeSince: string | null;
  /** running: sessions are still being ended. completed: no session it covers is left. A run whose server stops is taken over by another within two minutes; it never ends half way. */
  state: 'running' | 'completed';
  /** The sessions it covered when it started. */
  total: number;
  /** The sessions it ended so far. It may stay below total, when a session ended some other way first. */
  ended: number;
  /** The sign-ins whose refresh tokens it revoked: all of them at once when it started, and those a session opened before it was reached, as it completes. */
  refreshFamilies: number;
  /** The admin who asked for it. */
  requestedBy: AdminRequiredActionRequester;
  startedAt: string;
  /** When it last ended sessions. */
  updatedAt: string;
  finishedAt: string | null;
}

export interface AdminRealmKey {
  /** The key id: the kid of the tokens it signs. */
  kid: string;
  /** The key's algorithm, such as ES384 or ML-DSA-87. */
  algorithm: string;
  /** next: published and waiting, it signs nothing yet. active: it signs or encrypts. retired: it signs no more, and still verifies or decrypts until unpublishAt. compromised: retired in an emergency, out of the JWKS, and nothing it signed is accepted. */
  status: 'next' | 'active' | 'retired' | 'compromised';
  /** The hybrid set the key belongs to: keys of one set sign together and rotate together. null for a key outside any set. */
  setId: string | null;
  /** What a key that is not the whole realm’s belongs to: one webhook subscription, sign-in provider or upstream app; null for a key of the realm. */
  owner: string | null;
  createdAt: string;
  /** When its public half is published; null for a key that never is. */
  publishAt: string | null;
  /** When it started, or starts, to sign or encrypt; null for a next key whose moment is not fixed yet. */
  activateAt: string | null;
  /** When it stopped, or stops, signing. */
  retireAt: string | null;
  /** When a retired key leaves the JWKS and stops verifying or decrypting; null while it is not retired, and for one that is kept with no end. */
  unpublishAt: string | null;
  /** When it was retired in an emergency. */
  compromisedAt: string | null;
}

export interface AdminKeyRotationPlan {
  /** The keys that sign now and are replaced: one key, or a whole hybrid set. */
  activeKids: string[];
  /** The next keys that wait already; empty while the rotation has not begun. */
  nextKids: string[];
  /** When the next keys were, or are to be, created and published. */
  publishAt: string;
  /** The earliest moment the next keys sign in place of the active ones. The rotation job makes the switch at its first run after it. */
  signsAt: string;
}

export interface AdminKeyPurpose {
  /** What the keys are for, such as token_signing. */
  purpose: string;
  description: string;
  /** Whether the public halves are published, so a verifier outside QAuth has them. */
  published: boolean;
  /** Whether the keys are replaced on the rotation schedule, and so whether keys.rotate takes one. */
  automaticRotation: boolean;
  /** The next planned rotation of each active key; empty for a purpose nothing rotates on a schedule. */
  rotations: AdminKeyRotationPlan[];
  /** active first, then next, retired and compromised, the newest first in each. */
  keys: AdminRealmKey[];
}

/** The realm's JWK Set as its jwks_uri serves it: public keys only. */
export interface AdminRealmJwks {
  keys: Array<{
    kty: string;
    kid?: string;
    alg?: string;
    use?: string;
    [key: string]: unknown;
  }>;
}

/** The hybrid-signing state. Read only: both switches are deployment settings, set in the environment. */
export interface AdminHybridSigning {
  /** HYBRID_SIGNING_ENABLED: whether tokens carry a post-quantum signature too. */
  enabled: boolean;
  /** SIGNING_ALGORITHM_MODE: the key set a realm’s new token keys get. */
  algorithmMode: string;
  /** The algorithms of the realm's active token_signing keys. */
  tokenAlgorithms: string[];
}

/** The windows of the rotation schedule, which the deployment sets. */
export interface AdminKeyRotationSettings {
  /** KEY_ROTATION_PERIOD_DAYS. */
  periodDays: number;
  /** KEY_PREPUBLISH_DAYS. */
  prepublishDays: number;
  /** KEY_RETIRED_RETENTION_DAYS. */
  retiredRetentionDays: number;
}

export interface AdminRealmKeys {
  /** Every purpose the realm holds a key for. */
  purposes: AdminKeyPurpose[];
  jwks: AdminRealmJwks;
  hybridSigning: AdminHybridSigning;
  rotationSettings: AdminKeyRotationSettings;
}

/** What retiring the key would end now: every token it signed is refused, whatever its expiry, and the sessions and refresh tokens used since it began to sign end. The counts move while people sign in. */
export interface AdminKeyRetirementImpact {
  /** The keys that go: the one named, and the rest of its hybrid set. */
  kids: string[];
  /** Whether a new key signs in their place at once: true when one of them is the active key. */
  replaced: boolean;
  /** The earliest moment one of them may have signed. null when none ever signed: then no session ends. */
  signedSince: string | null;
  /** The live sessions used since then, which end. */
  sessions: number;
  /** The sign-ins whose refresh tokens were created or used since then, which are revoked. */
  refreshFamilies: number;
}

export interface AdminRealmKeyDetail {
  /** The key id: the kid of the tokens it signs. */
  kid: string;
  /** The key's algorithm, such as ES384 or ML-DSA-87. */
  algorithm: string;
  /** next: published and waiting, it signs nothing yet. active: it signs or encrypts. retired: it signs no more, and still verifies or decrypts until unpublishAt. compromised: retired in an emergency, out of the JWKS, and nothing it signed is accepted. */
  status: 'next' | 'active' | 'retired' | 'compromised';
  /** The hybrid set the key belongs to: keys of one set sign together and rotate together. null for a key outside any set. */
  setId: string | null;
  /** What a key that is not the whole realm’s belongs to: one webhook subscription, sign-in provider or upstream app; null for a key of the realm. */
  owner: string | null;
  createdAt: string;
  /** When its public half is published; null for a key that never is. */
  publishAt: string | null;
  /** When it started, or starts, to sign or encrypt; null for a next key whose moment is not fixed yet. */
  activateAt: string | null;
  /** When it stopped, or stops, signing. */
  retireAt: string | null;
  /** When a retired key leaves the JWKS and stops verifying or decrypting; null while it is not retired, and for one that is kept with no end. */
  unpublishAt: string | null;
  /** When it was retired in an emergency. */
  compromisedAt: string | null;
  purpose: string;
  /** The next planned rotation the key takes part in; null for a key that signs no more and for one nothing rotates on a schedule. */
  rotation: AdminKeyRotationPlan | null;
  /** Whether keys.rotate takes the key as it stands. */
  rotatable: boolean;
  /** What keys.retire would end; null for a key it does not take: one of another purpose than token_signing, or one compromised already. */
  retirement: AdminKeyRetirementImpact | null;
}

export interface AdminNamedKey {
  kid: string;
  algorithm: string;
}

export interface AdminKeyRotation {
  purpose: string;
  /** One entry per key, or hybrid set, that rotates. */
  rotations: Array<{
    /** The next key, or every key of the next hybrid set. */
    keys: AdminNamedKey[];
    /** Whether this call created it: false when it waited already. */
    created: boolean;
    /** The earliest moment it signs: once it has been published long enough. */
    signsAt: string;
  }>;
}

export interface AdminKeyRetirement {
  /** The keys that went: the one named, and the rest of its hybrid set. */
  retired: AdminNamedKey[];
  retiredAt: string;
  /** The keys that sign in their place; empty when none of them signed. */
  replacements: AdminNamedKey[];
  signedSince: string | null;
  /** The sign-out of the sessions used since then, which goes on after the answer: realms.sessionRevocations.get reads how far it is. null when the keys never signed. */
  sessionRevocation: AdminRealmSessionRevocation | null;
}

export interface AdminTokenMapperPage {
  items: AdminTokenMapper[];
  nextCursor: string | null;
}

export interface AdminPluginKey {
  kid: string;
  /** The key's JWS algorithm: the one the plugin's configuration asks for. */
  algorithm: 'RS256' | 'ES256' | 'EdDSA';
  /** active: it signs the plugin's client assertions now. next: it waits for plugins.keys.activate, and the active key signs until then. */
  status: 'active' | 'next';
}

export interface AdminPluginKeyActivation {
  /** The key that signs from now on. */
  activatedKid: string;
  /** The key that stopped signing, or null when the plugin had no active key. */
  retiredKid: string | null;
  activatedAt: string;
}

export interface AdminRealmHost {
  /** The host, as stored: lower case, ASCII (an IDN in its A-label form), no port. */
  host: string;
  /** primary: the realm's issuer host, permanent from the realm's creation, and the default passkey RP ID. endpoint: a name a server-to-server caller addresses the realm by, which answers no browser route. */
  kind: 'primary' | 'endpoint';
}

export interface AdminRealm {
  id: string;
  name: string;
  enabled: boolean;
  /** Whether this is the operator realm, whose admins may hold grants on other realms. */
  operator: boolean;
  createdAt: string;
  updatedAt: string;
  /** The realm's issuer, permanent once set (ADR-019 Decision 1): every token it issues names it. Null only for a realm created before realms had issuers, until its boot gives it one. */
  issuer: string | null;
  /** The hosts a request reaches the realm on: the issuer host first, then each endpoint host. Every host belongs to one realm. */
  hosts: AdminRealmHost[];
  /** The live realm this realm is the sandbox of (ADR-019 Decision 11), or null. Read-only. */
  sandboxOf: string | null;
  /** This realm's sandbox, or null. Read-only. */
  sandbox: string | null;
  /** The realm's passkey policy, read-only: set when the realm is created, and locked by its first passkey (#696). */
  passkeyRelyingParty: {
    /** The WebAuthn relying party ID (RP ID) the realm's passkeys are bound to: the domain an operator set, or the issuer's host. Null while the realm has none to take it from. */
    domain: string | null;
    /** When the first passkey bound the RP ID, from which time it never changes, or null while no passkey has. */
    lockedAt: string | null;
    /** Every passkey ceremony requires user verification (ADR-017 Decision 5). */
    userVerification: 'required';
  };
  /** The deployment's bot challenge provider (BOT_CHALLENGE_PROVIDER), read-only: the same for every realm; when the challenge is asked is the realm's `botChallenge` policy (#696). */
  botChallenge: {
    /** The provider of the bot challenge: the built-in proof of work (`pow`), or a hosted one (`hosted`). */
    provider: 'pow' | 'hosted';
    /** The name the hosted provider goes by, or null for the proof of work. */
    hostedName: string | null;
  };
  /** The version of the realm policy schema `policies` follows (ADR-018 §5). */
  policySchemaVersion: string;
  /** The realm policies, every field set; a secret field shows only whether it is set, as <name>Set. */
  policies: {
    tokens: {
      accessTokenLifespanSeconds: number;
      developmentAccessTokenLifespanSeconds: number;
      refreshTokenLifespanSeconds: number;
      adminAccessTokenLifespanSeconds: number;
    };
    sessions: {
      maxLifespanSeconds: number | null;
      idleTimeoutSeconds: number | null;
    };
    accounts: {
      requireVerifiedAccount: boolean;
      allowSignUp: boolean;
      allowIdentifierChange: boolean;
      allowSelfDeletion: boolean;
      newFactorWindowDays: number;
      consoleUrl: string | null;
    };
    signIn: {
      methods: Array<'password' | 'passkey' | 'wallet' | 'upstream'>;
      mfa: 'off' | 'optional' | 'required' | 'required_for_admins';
      passkeyFirst: boolean;
      stepUp: {
        freshSignInSeconds: number;
      };
    };
    password: {
      minLength: number;
      minScore: number;
      breachListSource: 'off' | 'local' | 'k_anonymity';
    };
    bruteForce: {
      maxAttempts: number;
      lockoutSeconds: number;
    };
    botChallenge: {
      requiredAtSignUp: boolean;
      difficulty: number;
    };
    passkeys: {
      offerAfterSignIn: boolean;
    };
    ceremonyApp: {
      errorPage: string | null;
    };
    registration: {
      dynamicRegistrationEnabled: boolean;
      dynamicRegistrationAllowedScopes: string[];
      cimd: {
        enabled: boolean;
        trustPolicy: 'accept-any-https' | 'allowlist';
        trustedDomains: string[];
        deniedDomains: string[];
      };
    };
    resourceServers: {
      approvalRequired: boolean;
    };
    mail: {
      provider: 'mock' | 'resend' | 'smtp';
      fromAddress: string | null;
      fromName: string;
      smtp: {
        host: string | null;
        port: number | null;
        secure: boolean;
        user: string | null;
        passwordSet: boolean;
      };
      resend: {
        apiKeySet: boolean;
      };
      verificationTokenExpirySeconds: number;
      invalidateExistingTokensOnResend: boolean;
    };
    notices: {
      newDevice: boolean;
      newAgentGrant: boolean;
      recoveryCodesFailed: boolean;
    };
    posture: {
      maxEnvironmentLaxity: 'development' | 'staging' | 'production';
    };
    retention: {
      userEventDays: number;
      adminEventDays: number;
    };
    brand: {
      colors: {
        light: {
          primary: string;
          background: string;
        } | null;
        dark: {
          primary: string;
          background: string;
        } | null;
      };
      font:
        | 'system'
        | 'inter'
        | 'noto_sans'
        | 'atkinson_hyperlegible'
        | 'ibm_plex_sans'
        | 'source_sans_3';
      darkMode: boolean;
      links: {
        terms: string | null;
        privacy: string | null;
        help: string | null;
      };
      strings: {
        [key: string]: {
          name?: string;
          title?: string;
          footer?: string;
        };
      };
    };
    localization: {
      overrides: {
        [key: string]: {
          [key: string]: string;
        };
      };
    };
    userProfile: {
      fields: Array<{
        name: string;
        label: string;
        help: string | null;
        type: 'text' | 'date' | 'choice';
        required: boolean;
        editor: 'user' | 'admin';
        validators: Array<
          | {
              kind: 'length';
              min: number;
              max: number;
            }
          | {
              kind: 'email';
            }
          | {
              kind: 'url';
            }
          | {
              kind: 'dateRange';
              min: string | null;
              max: string | null;
            }
          | {
              kind: 'options';
              options: Array<{
                value: string;
                label: string;
              }>;
            }
        >;
      }>;
    };
    admin: {
      twoAdminMandatoryOperations: string[];
      workloadIssuers: Array<{
        issuer: string;
        audience: string;
        subject: string;
        serviceAccount: string;
      }>;
    };
  };
}

export interface AdminRealmSummary {
  id: string;
  name: string;
  enabled: boolean;
  /** Whether this is the operator realm. */
  operator: boolean;
  createdAt: string;
  updatedAt: string;
  /** The realm's issuer, permanent once set (ADR-019 Decision 1): every token it issues names it. Null only for a realm created before realms had issuers, until its boot gives it one. */
  issuer: string | null;
  /** The hosts a request reaches the realm on: the issuer host first, then each endpoint host. Every host belongs to one realm. */
  hosts: AdminRealmHost[];
  /** The live realm this realm is the sandbox of, or null. */
  sandboxOf: string | null;
}

export interface AdminRealmPage {
  items: AdminRealmSummary[];
  nextCursor: string | null;
}

export interface AdminRealmCreated {
  id: string;
  name: string;
  enabled: boolean;
  /** Whether this is the operator realm, whose admins may hold grants on other realms. */
  operator: boolean;
  createdAt: string;
  updatedAt: string;
  /** The realm's issuer, permanent once set (ADR-019 Decision 1): every token it issues names it. Null only for a realm created before realms had issuers, until its boot gives it one. */
  issuer: string | null;
  /** The hosts a request reaches the realm on: the issuer host first, then each endpoint host. Every host belongs to one realm. */
  hosts: AdminRealmHost[];
  /** The live realm this realm is the sandbox of (ADR-019 Decision 11), or null. Read-only. */
  sandboxOf: string | null;
  /** This realm's sandbox, or null. Read-only. */
  sandbox: string | null;
  /** The realm's passkey policy, read-only: set when the realm is created, and locked by its first passkey (#696). */
  passkeyRelyingParty: {
    /** The WebAuthn relying party ID (RP ID) the realm's passkeys are bound to: the domain an operator set, or the issuer's host. Null while the realm has none to take it from. */
    domain: string | null;
    /** When the first passkey bound the RP ID, from which time it never changes, or null while no passkey has. */
    lockedAt: string | null;
    /** Every passkey ceremony requires user verification (ADR-017 Decision 5). */
    userVerification: 'required';
  };
  /** The deployment's bot challenge provider (BOT_CHALLENGE_PROVIDER), read-only: the same for every realm; when the challenge is asked is the realm's `botChallenge` policy (#696). */
  botChallenge: {
    /** The provider of the bot challenge: the built-in proof of work (`pow`), or a hosted one (`hosted`). */
    provider: 'pow' | 'hosted';
    /** The name the hosted provider goes by, or null for the proof of work. */
    hostedName: string | null;
  };
  /** The version of the realm policy schema `policies` follows (ADR-018 §5). */
  policySchemaVersion: string;
  /** The realm policies, every field set; a secret field shows only whether it is set, as <name>Set. */
  policies: {
    tokens: {
      accessTokenLifespanSeconds: number;
      developmentAccessTokenLifespanSeconds: number;
      refreshTokenLifespanSeconds: number;
      adminAccessTokenLifespanSeconds: number;
    };
    sessions: {
      maxLifespanSeconds: number | null;
      idleTimeoutSeconds: number | null;
    };
    accounts: {
      requireVerifiedAccount: boolean;
      allowSignUp: boolean;
      allowIdentifierChange: boolean;
      allowSelfDeletion: boolean;
      newFactorWindowDays: number;
      consoleUrl: string | null;
    };
    signIn: {
      methods: Array<'password' | 'passkey' | 'wallet' | 'upstream'>;
      mfa: 'off' | 'optional' | 'required' | 'required_for_admins';
      passkeyFirst: boolean;
      stepUp: {
        freshSignInSeconds: number;
      };
    };
    password: {
      minLength: number;
      minScore: number;
      breachListSource: 'off' | 'local' | 'k_anonymity';
    };
    bruteForce: {
      maxAttempts: number;
      lockoutSeconds: number;
    };
    botChallenge: {
      requiredAtSignUp: boolean;
      difficulty: number;
    };
    passkeys: {
      offerAfterSignIn: boolean;
    };
    ceremonyApp: {
      errorPage: string | null;
    };
    registration: {
      dynamicRegistrationEnabled: boolean;
      dynamicRegistrationAllowedScopes: string[];
      cimd: {
        enabled: boolean;
        trustPolicy: 'accept-any-https' | 'allowlist';
        trustedDomains: string[];
        deniedDomains: string[];
      };
    };
    resourceServers: {
      approvalRequired: boolean;
    };
    mail: {
      provider: 'mock' | 'resend' | 'smtp';
      fromAddress: string | null;
      fromName: string;
      smtp: {
        host: string | null;
        port: number | null;
        secure: boolean;
        user: string | null;
        passwordSet: boolean;
      };
      resend: {
        apiKeySet: boolean;
      };
      verificationTokenExpirySeconds: number;
      invalidateExistingTokensOnResend: boolean;
    };
    notices: {
      newDevice: boolean;
      newAgentGrant: boolean;
      recoveryCodesFailed: boolean;
    };
    posture: {
      maxEnvironmentLaxity: 'development' | 'staging' | 'production';
    };
    retention: {
      userEventDays: number;
      adminEventDays: number;
    };
    brand: {
      colors: {
        light: {
          primary: string;
          background: string;
        } | null;
        dark: {
          primary: string;
          background: string;
        } | null;
      };
      font:
        | 'system'
        | 'inter'
        | 'noto_sans'
        | 'atkinson_hyperlegible'
        | 'ibm_plex_sans'
        | 'source_sans_3';
      darkMode: boolean;
      links: {
        terms: string | null;
        privacy: string | null;
        help: string | null;
      };
      strings: {
        [key: string]: {
          name?: string;
          title?: string;
          footer?: string;
        };
      };
    };
    localization: {
      overrides: {
        [key: string]: {
          [key: string]: string;
        };
      };
    };
    userProfile: {
      fields: Array<{
        name: string;
        label: string;
        help: string | null;
        type: 'text' | 'date' | 'choice';
        required: boolean;
        editor: 'user' | 'admin';
        validators: Array<
          | {
              kind: 'length';
              min: number;
              max: number;
            }
          | {
              kind: 'email';
            }
          | {
              kind: 'url';
            }
          | {
              kind: 'dateRange';
              min: string | null;
              max: string | null;
            }
          | {
              kind: 'options';
              options: Array<{
                value: string;
                label: string;
              }>;
            }
        >;
      }>;
    };
    admin: {
      twoAdminMandatoryOperations: string[];
      workloadIssuers: Array<{
        issuer: string;
        audience: string;
        subject: string;
        serviceAccount: string;
      }>;
    };
  };
  /** What the operator does next, in English: the issuer host is permanent, and the operator points its DNS at this deployment and serves TLS for it, which QAuth does not do. */
  notices: string[];
}

export interface AdminOperatorRealmSplit {
  id: string;
  name: string;
  enabled: boolean;
  /** Whether this is the operator realm, whose admins may hold grants on other realms. */
  operator: boolean;
  createdAt: string;
  updatedAt: string;
  /** The realm's issuer, permanent once set (ADR-019 Decision 1): every token it issues names it. Null only for a realm created before realms had issuers, until its boot gives it one. */
  issuer: string | null;
  /** The hosts a request reaches the realm on: the issuer host first, then each endpoint host. Every host belongs to one realm. */
  hosts: AdminRealmHost[];
  /** The live realm this realm is the sandbox of (ADR-019 Decision 11), or null. Read-only. */
  sandboxOf: string | null;
  /** This realm's sandbox, or null. Read-only. */
  sandbox: string | null;
  /** The realm's passkey policy, read-only: set when the realm is created, and locked by its first passkey (#696). */
  passkeyRelyingParty: {
    /** The WebAuthn relying party ID (RP ID) the realm's passkeys are bound to: the domain an operator set, or the issuer's host. Null while the realm has none to take it from. */
    domain: string | null;
    /** When the first passkey bound the RP ID, from which time it never changes, or null while no passkey has. */
    lockedAt: string | null;
    /** Every passkey ceremony requires user verification (ADR-017 Decision 5). */
    userVerification: 'required';
  };
  /** The deployment's bot challenge provider (BOT_CHALLENGE_PROVIDER), read-only: the same for every realm; when the challenge is asked is the realm's `botChallenge` policy (#696). */
  botChallenge: {
    /** The provider of the bot challenge: the built-in proof of work (`pow`), or a hosted one (`hosted`). */
    provider: 'pow' | 'hosted';
    /** The name the hosted provider goes by, or null for the proof of work. */
    hostedName: string | null;
  };
  /** The version of the realm policy schema `policies` follows (ADR-018 §5). */
  policySchemaVersion: string;
  /** The realm policies, every field set; a secret field shows only whether it is set, as <name>Set. */
  policies: {
    tokens: {
      accessTokenLifespanSeconds: number;
      developmentAccessTokenLifespanSeconds: number;
      refreshTokenLifespanSeconds: number;
      adminAccessTokenLifespanSeconds: number;
    };
    sessions: {
      maxLifespanSeconds: number | null;
      idleTimeoutSeconds: number | null;
    };
    accounts: {
      requireVerifiedAccount: boolean;
      allowSignUp: boolean;
      allowIdentifierChange: boolean;
      allowSelfDeletion: boolean;
      newFactorWindowDays: number;
      consoleUrl: string | null;
    };
    signIn: {
      methods: Array<'password' | 'passkey' | 'wallet' | 'upstream'>;
      mfa: 'off' | 'optional' | 'required' | 'required_for_admins';
      passkeyFirst: boolean;
      stepUp: {
        freshSignInSeconds: number;
      };
    };
    password: {
      minLength: number;
      minScore: number;
      breachListSource: 'off' | 'local' | 'k_anonymity';
    };
    bruteForce: {
      maxAttempts: number;
      lockoutSeconds: number;
    };
    botChallenge: {
      requiredAtSignUp: boolean;
      difficulty: number;
    };
    passkeys: {
      offerAfterSignIn: boolean;
    };
    ceremonyApp: {
      errorPage: string | null;
    };
    registration: {
      dynamicRegistrationEnabled: boolean;
      dynamicRegistrationAllowedScopes: string[];
      cimd: {
        enabled: boolean;
        trustPolicy: 'accept-any-https' | 'allowlist';
        trustedDomains: string[];
        deniedDomains: string[];
      };
    };
    resourceServers: {
      approvalRequired: boolean;
    };
    mail: {
      provider: 'mock' | 'resend' | 'smtp';
      fromAddress: string | null;
      fromName: string;
      smtp: {
        host: string | null;
        port: number | null;
        secure: boolean;
        user: string | null;
        passwordSet: boolean;
      };
      resend: {
        apiKeySet: boolean;
      };
      verificationTokenExpirySeconds: number;
      invalidateExistingTokensOnResend: boolean;
    };
    notices: {
      newDevice: boolean;
      newAgentGrant: boolean;
      recoveryCodesFailed: boolean;
    };
    posture: {
      maxEnvironmentLaxity: 'development' | 'staging' | 'production';
    };
    retention: {
      userEventDays: number;
      adminEventDays: number;
    };
    brand: {
      colors: {
        light: {
          primary: string;
          background: string;
        } | null;
        dark: {
          primary: string;
          background: string;
        } | null;
      };
      font:
        | 'system'
        | 'inter'
        | 'noto_sans'
        | 'atkinson_hyperlegible'
        | 'ibm_plex_sans'
        | 'source_sans_3';
      darkMode: boolean;
      links: {
        terms: string | null;
        privacy: string | null;
        help: string | null;
      };
      strings: {
        [key: string]: {
          name?: string;
          title?: string;
          footer?: string;
        };
      };
    };
    localization: {
      overrides: {
        [key: string]: {
          [key: string]: string;
        };
      };
    };
    userProfile: {
      fields: Array<{
        name: string;
        label: string;
        help: string | null;
        type: 'text' | 'date' | 'choice';
        required: boolean;
        editor: 'user' | 'admin';
        validators: Array<
          | {
              kind: 'length';
              min: number;
              max: number;
            }
          | {
              kind: 'email';
            }
          | {
              kind: 'url';
            }
          | {
              kind: 'dateRange';
              min: string | null;
              max: string | null;
            }
          | {
              kind: 'options';
              options: Array<{
                value: string;
                label: string;
              }>;
            }
        >;
      }>;
    };
    admin: {
      twoAdminMandatoryOperations: string[];
      workloadIssuers: Array<{
        issuer: string;
        audience: string;
        subject: string;
        serviceAccount: string;
      }>;
    };
  };
  /** The realm split from: no longer the operator realm, it keeps its host, issuer, accounts, clients and keys, and its admins administer it alone. */
  formerOperatorRealm: {
    id: string;
    name: string;
  };
  /** The new operator realm's first admin: an account with no credential yet, with the security-admin role on every realm. */
  enrolment: {
    accountId: string;
    grantId: string;
    role: 'security-admin';
    /** The one-time enrolment URL, on the new operator realm’s issuer, whose fragment holds the enrolment token: shown this once, and never stored. Opening it registers the account’s first passkey. */
    url: string;
    expiresAt: string;
    /** The earliest time the account may approve a request: seven days after its grant (the two-admin rule, ADR-019 Decision 7). Registering its passkey is a security change, so it approves seven days after that registration, which is later. */
    approvesFrom: string;
  };
  /** The grants on every realm the former operator realm's accounts held, revoked by the split: they no longer grant anything. */
  revokedGrants: string[];
  /** The former operator realm's enabled service accounts, left as they are: a service account lives in the operator realm, so each is refused from now on until it is created again in the new operator realm. */
  stoppedServiceAccounts: Array<{
    id: string;
    name: string;
  }>;
  /** What the operator does next, in English: the issuer host is permanent and needs DNS and TLS, the enrolment URL is shown once, and the service accounts are created again. */
  notices: string[];
}

export interface AdminRealmEndpointHost {
  host: string;
  kind: 'endpoint';
  createdAt: string;
}

export interface AdminPairedRealm {
  id: string;
  name: string;
  issuer: string | null;
  enabled: boolean;
}

export interface AdminRealmSandboxPairing {
  /** The live realm: the realm the path names, or the realm it is the sandbox of. */
  live: AdminPairedRealm;
  /** The live realm's sandbox realm, or null when it has none. */
  sandbox: AdminPairedRealm | null;
}

export interface AdminUserPage {
  items: AdminUser[];
  nextCursor: string | null;
}

export interface AdminUserCopiedLink {
  /** The one-time link, its only copy: no later read, event or log line holds it. */
  url: string;
  expiresAt: string;
}

export interface AdminUserLinkCopied {
  user: AdminUser;
  link: AdminUserCopiedLink;
}

export interface AdminResourceServerPage {
  items: AdminResourceServer[];
  nextCursor: string | null;
}

export interface AdminGroupPage {
  items: AdminGroup[];
  nextCursor: string | null;
}

export interface AdminGroupMemberPage {
  items: AdminGroupMember[];
  nextCursor: string | null;
}

export interface AdminGroupRoleResult {
  groupId: string;
  roleId: string;
  /** Whether the group carries the role now. */
  carried: boolean;
  /** Whether the call changed it: false when the group already carried it (assign) or did not (remove). */
  changed: boolean;
}

export interface AdminGroupMemberResult {
  groupId: string;
  userId: string;
  /** Whether the account belongs to the group now. */
  member: boolean;
  /** Whether the call changed it: false when the account already belonged to it (add) or did not (remove). */
  changed: boolean;
}

export interface AdminRealmRolePage {
  items: AdminRealmRole[];
  nextCursor: string | null;
}

export interface AdminAccountRoleResult {
  userId: string;
  roleId: string;
  /** Whether the account holds the role directly now. */
  held: boolean;
  /** Whether the call changed it: false when the account already held it (assign) or did not (remove). */
  changed: boolean;
}

export interface AdminScopePage {
  items: AdminScope[];
  nextCursor: string | null;
}

export interface SearchUser {
  id: string;
  /** The first and last name; null for none. */
  name: string | null;
  /** The account's password address, or another credential's identifier; null for none. */
  identifier: string | null;
  enabled: boolean;
}

export interface SearchClient {
  id: string;
  client_id: string;
  name: string;
  enabled: boolean;
}

export interface AdminSearchSession {
  sid: string;
  /** live; revoked (ended by a sign-out, an admin or a revocation); or expired (it ran out: past its absolute end, the realm’s maximum lifespan or, for a browser session, the realm’s idle limit). The set may grow. */
  state: 'live' | 'revoked' | 'expired' | (string & {});
  expiresAt: string;
  userId: string;
}

export interface SearchToken {
  jti: string;
  /** The client the token was issued to. */
  client_id: string;
  /** Always true: only a revoked access token is found, on the denylist that holds it until it would have expired. */
  revoked: true;
}

/** The results, in groups, each in the order the palette shows it. More groups may be added; a client ignores one it does not know. */
export interface AdminSearchResult {
  users: SearchUser[];
  /** Absent for a caller without clients.read. */
  clients?: SearchClient[];
  /** The session whose sid the query is, when the realm holds one. */
  sessions: AdminSearchSession[];
  /** The revoked access token whose jti the query is, when the realm issued it. Absent for a caller without clients.read. */
  tokens?: SearchToken[];
}

export interface TokenInspection {
  issuedByRealm: true;
  /** access_token, id_token or logout_token, from the token’s signed `typ` and claims; unknown for any other token the realm’s keys signed. The set may grow. */
  tokenType:
    | 'access_token'
    | 'id_token'
    | 'logout_token'
    | 'id_jag'
    | 'unknown'
    | (string & {});
  /** The realm key whose signature verified. */
  key: {
    kid: string;
    algorithm: string;
    /** token_signing, or ml_dsa_token_signing for a plain ML-DSA token. */
    purpose: string;
    /** The key’s state: active, retired (rotated out: it verifies until its window ends), compromised (retired in an emergency: it verifies nothing any more) or next (published ahead: it verifies nothing yet). */
    state: 'next' | 'active' | 'retired' | 'compromised' | (string & {});
  };
  subject: string | null;
  /** The client it was issued to: its client_id claim, or an ID or logout token’s azp or only audience. */
  client_id: string | null;
  audience: string[];
  scopes: string[];
  jti: string | null;
  sid: string | null;
  /** The Authority Tree id (`tree_id`) of an agent’s token; null for any other token. */
  treeId: string | null;
  /** When it was issued (`iat`). */
  issuedAt: string | null;
  /** When it expires (`exp`). */
  expiresAt: string | null;
  expired: boolean;
  revocation: {
    /** Whether the token was revoked (its jti is on the denylist); null for a token nothing revokes by itself: not an access token, or no jti. */
    token: boolean | null;
    /** Whether the session its sid names was revoked: someone ended it (a sign-out, an admin, a reset). A session that ran out is not revoked. Null when it names none, or the realm holds no session by that id. */
    session: boolean | null;
    /** Whether the realm no longer verifies tokens with the key that signed it: compromised, retired past its window, or next. A key retired in a routine rotation still verifies until its window ends. */
    key: boolean;
  };
}

/** The realm did not issue the token: its signature verifies with none of the realm’s keys, its issuer is not the realm’s, or it is no JWT. Nothing of what it claims is answered. */
export interface TokenNotIssuedByRealm {
  issuedByRealm: false;
}

/** One deployment switch, read-only. */
export interface AdminDeploymentSwitch {
  /** The configuration key, such as `WEBAUTHN_ENABLED`. */
  name: string;
  /** Whether the node that served the call runs with it on. */
  enabled: boolean;
  /** Whether it is on when the deployment does not set it. */
  enabledByDefault: boolean;
  /** The configuration page's sentence for it. */
  description: string;
}

/** One experimental feature the deployment turns on (ADR-018 §4). */
export interface AdminExperimentalFeature {
  /** The experimental item, such as `plugin-api`. */
  feature: string;
  title: string;
  description: string;
  /** Its section of the experimental-features page. */
  docs: string;
}

/** What describes the whole deployment: its release, its deployment switches and its experimental features. */
export interface AdminServerInfo {
  /** The QAuth release the server was built from; `0.0.0-dev` for a build that is none. */
  version: string;
  /** Every deployment switch, in the configuration registry’s order. */
  switches: AdminDeploymentSwitch[];
  /** The experimental features the deployment turns on, in the registry’s order. */
  experimental: AdminExperimentalFeature[];
}

export interface AdminUpstreamProviderPage {
  items: AdminUpstreamProvider[];
  nextCursor: string | null;
}

export interface AdminUpstreamProviderOrderResult {
  providers: AdminUpstreamProvider[];
}

export interface AdminUpstreamProviderTest {
  /** Whether every check passed. */
  ok: boolean;
  /** The first check that failed, or null. invalid_config: the stored settings do not parse. address_refused: a host is or resolves to an address that is not public. host_unreachable: a host does not resolve or did not answer. discovery_failed: the issuer’s host answered with no discovery document. issuer_mismatch: the document names another issuer. invalid_document: the document lacks an endpoint, or does not support how the provider is set up. */
  finding:
    | 'invalid_config'
    | 'address_refused'
    | 'host_unreachable'
    | 'discovery_failed'
    | 'issuer_mismatch'
    | 'invalid_document'
    | null;
  /** The address the finding is about, or null. */
  target: 'issuer' | 'authorization' | 'token' | 'jwks' | 'userinfo' | null;
  /** The finding in a sentence, or null. */
  detail: string | null;
  /** The endpoints a sign-in would use, when every check passed. */
  endpoints: {
    source: 'discovery' | 'manual';
    authorization: string;
    token: string;
    jwks: string;
    userinfo: string | null;
  } | null;
  checkedAt: string;
}

export interface AdminUpstreamProviderMapperPage {
  items: AdminUpstreamProviderMapper[];
  nextCursor: string | null;
}

export interface AdminIdJagSubjectPlannedLink {
  userId: string;
  /** The issuer's canonical identifier: the one the link holds. */
  issuer: string;
  subject: string;
}

export interface AdminIdJagSubjectHeldLink {
  userId: string;
  /** The issuer's canonical identifier: the one the link holds. */
  issuer: string;
  subject: string;
  credentialId: string;
}

export interface AdminIdJagSubjectImportPlan {
  realmId: string;
  /** The SHA-256 digest, base64url, of the realm, the links the import makes and the version of each account it links: what the apply names in planDigest and If-Match, and what its approval binds to. An account that changes since moves it. */
  digest: string;
  /** The links the import makes, by account, then issuer, then subject. */
  changes: AdminIdJagSubjectPlannedLink[];
  /** The links of the request the realm holds already: they change nothing. */
  unchanged: AdminIdJagSubjectHeldLink[];
}

export interface AdminIdJagSubjectMadeLink {
  userId: string;
  /** The issuer's canonical identifier: the one the link holds. */
  issuer: string;
  subject: string;
  credentialId: string;
}

export interface AdminIdJagSubjectImportResult {
  realmId: string;
  digest: string;
  /** The links made, with the id of each one's credential, which unlinks it. */
  linked: AdminIdJagSubjectMadeLink[];
  unchanged: Array<{
    userId: string;
    /** The issuer's canonical identifier: the one the link holds. */
    issuer: string;
    subject: string;
    credentialId: string;
  }>;
}

export interface AdminAccountVerification {
  userId: string;
  /** When the operator verified the account. */
  verifiedAt: string;
  /** How it was verified: operator, an admin's approved users.verify; operator_cli, the verify-account command on the server host. The set may grow. */
  method: 'operator' | 'operator_cli';
  /** Who verified it: the admin account for operator, the operating-system user for operator_cli, or null when the host named none. */
  verifiedBy: string | null;
}

export interface AdminWebhookTestQueued {
  /** The test event's id, which its delivery carries as the webhook-id header and as the body's id. */
  eventId: string;
}

export interface AdminWebhookSubscriptionPage {
  items: AdminWebhookSubscriptionRead[];
  nextCursor: string | null;
}

export interface AdminWebhookDeliveryPage {
  items: AdminWebhookDelivery[];
  nextCursor: string | null;
}

export interface AdminWebhookRedeliveryQueued {
  /** The delivery, pending again. */
  deliveryId: string;
  /** Its event: the webhook-id of every attempt, the same as before. */
  eventId: string;
  /** When its first attempt is due. */
  nextAttemptAt: string;
}
