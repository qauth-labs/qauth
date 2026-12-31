import type { RealmFileClient } from '@qauth-labs/realm-file';
import {
  backchannelLogoutUriProblem,
  cimdUrlFindings,
  type ClientJwkSet,
  isIdTokenSignedResponseAlg,
} from '@qauth-labs/shared-validation';

import { clientKeyOf } from './client-key';
import { clientAttributeRule, clientRule } from './client-rules';
import type { KeycloakClient } from './export-model';
import {
  type ClientReport,
  elementOf,
  type Finding,
  type ReportLine,
} from './report';
import { isOff, Ledger, OFF } from './rules';
import { registrableUri, resolvedUri, type UriProblem } from './uris';
import {
  cut,
  filled,
  HOLDS_SECRET,
  holdsCredentials,
  holdsSecret,
  SECRET_PLACE,
  secretState,
  withholding,
} from './values';

/**
 * A client of the export (#1337): its entry in the realm file's `clients`,
 * and a line for each of its settings.
 *
 * An entry is written only when the import would take it, since the import
 * takes a file whole or not at all. A client QAuth cannot hold as it is, or
 * one left with no way to sign anybody in, stays out, and its lines say why.
 */

/** The clients Keycloak makes in every realm for itself. */
export const BUILT_IN_CLIENTS: ReadonlySet<string> = new Set([
  'account',
  'account-console',
  'admin-cli',
  'broker',
  'realm-management',
  'security-admin-console',
]);

const OIDC = 'openid-connect';
const DEVICE_CODE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

/** The `client_id` of QAuth's own system client, unless `SYSTEM_CLIENT_ID` says another. */
const SYSTEM_CLIENT_ID = 'system';

/** The bounds of a client's entry (`clientSpecSchema`). */
const MAX_CLIENT_ID_LENGTH = 255;
const MAX_NAME_LENGTH = 255;
const MAX_DESCRIPTION_LENGTH = 2000;

const SAME = 'The same in QAuth.';

/** A `clients` entry, before the realm file's parser reads it. */
export type ClientEntry = Pick<
  RealmFileClient,
  | 'client_id'
  | 'name'
  | 'description'
  | 'grant_types'
  | 'response_types'
  | 'redirect_uris'
  | 'post_logout_redirect_uris'
  | 'backchannel_logout_uri'
  | 'backchannel_logout_session_required'
  | 'id_token_signed_response_alg'
  | 'require_pkce'
  | 'token_endpoint_auth_method'
  | 'jwks_uri'
  | 'dpop_bound_access_tokens'
  | 'scopes'
> & { jwks?: ClientJwkSet };

/** What the rest of the realm says about its clients. */
export interface ClientContext {
  /** Keycloak's own client for its admin permissions (26). */
  readonly adminPermissionsClient: string | undefined;
  /** Whether the realm is `master`, which holds a client for each other realm. */
  readonly isMaster: boolean;
  /** The ids people keep as their `sub`, of those that are a `client_id` too. */
  readonly keptSubs: ReadonlySet<string>;
  /** Every secret of the export, whichever client's it is: no text of a client may hold one. */
  readonly secrets: readonly string[];
}

/** A client of the export, converted but for its scopes and mappers. */
export interface ConvertedClient {
  readonly client: KeycloakClient;
  /** Whether it is Keycloak's own: one line accounts for it whole, its roles and settings too. */
  readonly builtIn: boolean;
  /** Its entry in `realm.json`; `undefined` when it has none. */
  readonly entry: ClientEntry | undefined;
  /** The lines of its members: what converts its scopes and mappers adds those. */
  readonly lines: Ledger;
  /**
   * The lines the realm's part of the report has for it: what its own part
   * leaves out, since that goes to the people who run the app.
   */
  readonly forRealm: readonly ReportLine[];
  /**
   * Its part of the report, once every line is recorded. `more` are the lines
   * the rest of the realm has for it: its roles, the roles in its scope and its
   * service account's.
   */
  readonly report: (more: readonly ReportLine[]) => ClientReport;
}

/** The secrets of `client`. */
export const clientSecrets = (
  client: KeycloakClient
): (string | null | undefined)[] => [
  client.secret,
  client.attributes?.['client.secret.rotated'],
  client.attributes?.['jwt.credential.private.key'],
  client.registrationAccessToken,
];

/** Why `client` is Keycloak's own, if it is. */
function builtInFinding(
  client: KeycloakClient,
  context: ClientContext
): Finding | undefined {
  const own =
    BUILT_IN_CLIENTS.has(client.clientId) ||
    client.clientId === context.adminPermissionsClient ||
    (context.isMaster &&
      client.bearerOnly === true &&
      client.clientId.endsWith('-realm'));
  if (!own) return undefined;
  return {
    status: 'dropped',
    detail:
      'Keycloak’s own client, with its roles and settings. QAuth has its own consoles.',
  };
}

/**
 * Whether `client` looks as if it registered itself (#1872). Keycloak gives a
 * client that names no `client_id` its own id as one, and an app that registers
 * through OpenID Connect names none unless it chooses to. Its admin API can make
 * the same. The token is in exports of other tools alone.
 */
const looksSelfRegistered = (client: KeycloakClient): boolean =>
  client.id === client.clientId ||
  filled(client.registrationAccessToken) !== undefined;

/** What the operator decides about such a client, as the line of its `id`. */
const SELF_REGISTERED: Finding = {
  status: 'needs-operator',
  detail:
    'The client looks as if it registered itself in Keycloak: its `id` is its client_id, or it has a `registrationAccessToken`. An import stores every client of realm.json as one you set up, so QAuth sends the error of a failed authorization request to its redirect URI with no page in between. Check its redirect URIs, or leave the client out of realm.json.',
};

/** Why `client` cannot be a client of the realm file at all, if it cannot. */
function refusalOf(
  client: KeycloakClient,
  keptSubs: ReadonlySet<string>
): ReportLine | undefined {
  const protocol = filled(client.protocol) ?? OIDC;
  if (protocol !== OIDC) {
    return {
      element: 'protocol',
      status: 'unsupported',
      value: protocol,
      detail:
        protocol === 'saml'
          ? 'QAuth has no SAML. No issue adds it yet: ADR-018 puts it after 1.0. The app moves to OpenID Connect, or stays on Keycloak.'
          : 'QAuth speaks OpenID Connect only. No issue adds this protocol.',
    };
  }
  if (client.bearerOnly === true) {
    return {
      element: 'bearerOnly',
      status: 'needs-operator',
      value: true,
      detail:
        'An API that only checks tokens is no client in QAuth. Register it as a protected resource, in `resources` of realm.json.',
    };
  }
  if (client.enabled === false) {
    return {
      element: 'enabled',
      status: 'needs-operator',
      value: false,
      detail:
        'The client is off in Keycloak. A realm file cannot say so, and an import would turn it on. If the app is still needed, turn it on in Keycloak and convert again.',
    };
  }
  const refuseId = (detail: string): ReportLine => ({
    element: 'clientId',
    status: 'needs-operator',
    detail,
  });
  if (client.clientId.length > MAX_CLIENT_ID_LENGTH) {
    return refuseId(
      `QAuth takes a client_id of at most ${MAX_CLIENT_ID_LENGTH} characters. Give the app a shorter one.`
    );
  }
  if (holdsCredentials(client.clientId)) {
    return refuseId(
      'Its client_id is a URL with a user name or a password, which goes in no file, so this report names the client by its place in the export, counted from 0. Give the app another client_id.'
    );
  }
  if (client.clientId === SYSTEM_CLIENT_ID) {
    return refuseId(
      'QAuth keeps this client_id for its own client. Give the app another one.'
    );
  }
  if (keptSubs.has(client.clientId)) {
    return refuseId(
      'Somebody in the realm has this client_id as their id, and keeps it as their `sub`. The app’s own tokens have its client_id as their `sub`, so they would pass for that person’s. Give the app another client_id.'
    );
  }
  if (cimdUrlFindings(client.clientId).length === 0) {
    return refuseId(
      'QAuth reads this client_id as the URL of a client metadata document. Publish one there, or give the app another client_id.'
    );
  }
  return undefined;
}

/** The lines of a client that is not converted: why, and what it has that is a secret. */
function refusedClient(client: KeycloakClient, line: ReportLine): ReportLine[] {
  const lines: ReportLine[] = [
    {
      ...line,
      detail: `${line.detail} None of its settings are in realm.json.`,
    },
  ];
  if (secretState(client.secret) !== 'absent') {
    lines.push({
      element: 'secret',
      status: 'dropped',
      detail: `The client’s secret. ${SECRET_PLACE[secretState(client.secret)]} The client is not converted.`,
    });
  }
  if (looksSelfRegistered(client)) {
    lines.push({ element: 'id', ...SELF_REGISTERED });
  }
  return lines;
}

/** The conversion of one client: each method reads some of its members and writes some of its entry. */
class ClientConversion {
  readonly #client: KeycloakClient;
  readonly #members = new Ledger();
  readonly #attributes = new Ledger();
  readonly #forRealm: ReportLine[] = [];
  readonly #signsUsersIn: boolean;
  readonly #secrets: readonly string[];

  constructor(client: KeycloakClient, secrets: readonly string[]) {
    this.#client = client;
    this.#secrets = secrets;
    // A client of Keycloak has the code flow unless it says otherwise.
    this.#signsUsersIn = client.standardFlowEnabled !== false;
  }

  /** The value of the attribute `name`, unless it is blank. */
  #attribute(name: string): string | undefined {
    return filled(this.#client.attributes?.[name]);
  }

  /** Record what became of the attribute `name`. */
  #attributeLine(name: string, finding: Finding, suffix = ''): void {
    this.#attributes.add(
      name,
      finding,
      `${elementOf('attributes', name)}${suffix}`
    );
  }

  /**
   * What the client's part says of its URI `value` at `element`, which QAuth
   * cannot hold. The realm's part has the reason for one that no file may hold.
   */
  #refusedUri(element: string, value: string, problem: UriProblem): Finding {
    const isWithheld = this.#withhold(element, problem);
    return {
      status: 'needs-operator',
      // Not even a relative one, whose `rootUrl` is what no file may hold.
      ...(isWithheld ? {} : { value }),
      detail: problem.problem,
    };
  }

  /** Whether the URI at `element` is one that no file may hold: then the realm's part gets its reason. */
  #withhold(element: string, { withheld }: UriProblem): boolean {
    if (withheld === undefined) return false;
    this.#forRealm.push({
      element: `${elementOf('clients', this.#client.clientId)}.${element}`,
      status: 'needs-operator',
      detail: withheld,
    });
    return true;
  }

  #identity(): Pick<ClientEntry, 'client_id' | 'name' | 'description'> {
    const { clientId } = this.#client;
    const withSecret = (text: string | undefined) =>
      text !== undefined && holdsSecret(text, this.#secrets);
    let name = filled(this.#client.name);
    if (withSecret(name)) {
      name = undefined;
      this.#members.add('name', {
        status: 'changed',
        target: 'name',
        detail: `${HOLDS_SECRET} People see the client_id on the consent screen until you write another name.`,
      });
    } else if (name === undefined) {
      this.#members.add('name', {
        status: 'changed',
        target: 'name',
        detail:
          'The client has no name in Keycloak. People see its client_id on the consent screen until you write one.',
      });
    } else {
      const fits = name.length <= MAX_NAME_LENGTH;
      this.#members.add('name', {
        status: fits ? 'mapped' : 'changed',
        value: name,
        target: 'name',
        detail: fits ? SAME : `Cut to ${MAX_NAME_LENGTH} characters.`,
      });
    }
    let description = filled(this.#client.description);
    if (withSecret(description)) {
      description = undefined;
      this.#members.add('description', {
        status: 'dropped',
        detail: HOLDS_SECRET,
      });
    } else if (description === undefined) {
      if (this.#client.description !== undefined)
        this.#members.add('description', OFF);
    } else {
      const fits = description.length <= MAX_DESCRIPTION_LENGTH;
      this.#members.add('description', {
        status: fits ? 'mapped' : 'changed',
        target: 'description',
        detail: fits ? SAME : `Cut to ${MAX_DESCRIPTION_LENGTH} characters.`,
      });
    }
    return {
      client_id: clientId,
      name: cut(name ?? clientId, MAX_NAME_LENGTH),
      ...(description === undefined
        ? {}
        : { description: cut(description, MAX_DESCRIPTION_LENGTH) }),
    };
  }

  /** The client's authentication, or `undefined` when QAuth has no way for it to sign in as it does. */
  #authentication():
    | Pick<ClientEntry, 'token_endpoint_auth_method' | 'jwks' | 'jwks_uri'>
    | undefined {
    const client = this.#client;
    const type = filled(client.clientAuthenticatorType);
    if (client.publicClient === true) {
      this.#members.add('publicClient', {
        status: 'mapped',
        value: true,
        target: 'token_endpoint_auth_method',
        detail: SAME,
      });
      if (client.clientAuthenticatorType !== undefined) {
        this.#members.add('clientAuthenticatorType', {
          status: 'dropped',
          detail: 'A public client does not sign in itself.',
        });
      }
      this.#unusedSecret('A public client needs none.');
      return { token_endpoint_auth_method: 'none' };
    }
    if (typeof client.publicClient === 'boolean') {
      this.#members.add('publicClient', {
        status: 'mapped',
        value: false,
        target: 'token_endpoint_auth_method',
        detail: 'The client signs in: see `clientAuthenticatorType`.',
      });
    }
    switch (type) {
      case undefined:
      case 'client-secret':
        return this.#secretAuthentication(type);
      case 'client-jwt':
        return this.#keyAuthentication(type);
      default:
        this.#members.add('clientAuthenticatorType', {
          status: 'unsupported',
          value: type,
          ...(type === 'client-x509' ? { issue: 409 } : {}),
          detail: `${
            type === 'client-secret-jwt'
              ? 'QAuth takes no JWT signed with a secret.'
              : type === 'client-x509'
                ? 'QAuth takes no certificate for a client yet.'
                : 'QAuth has no such sign-in for a client.'
          }${type === 'client-x509' ? '' : ' No issue adds it.'} Change the app to a signed JWT (\`private_key_jwt\`) or a secret in Keycloak, and convert again.`,
        });
        this.#unusedSecret('The client is not converted.');
        return undefined;
    }
  }

  /** A line for a secret the client has and QAuth does not need. */
  #unusedSecret(why: string): void {
    const state = secretState(this.#client.secret);
    if (state === 'absent') return;
    this.#members.add('secret', {
      status: 'dropped',
      detail: `The client’s secret. ${SECRET_PLACE[state]} ${why}`,
    });
  }

  #secretAuthentication(
    type: string | undefined
  ): Pick<ClientEntry, 'token_endpoint_auth_method'> {
    const allowed = this.#attribute(
      'client.secret.authentication.allowed.method'
    );
    const method =
      allowed === 'client_secret_post' ? allowed : 'client_secret_basic';
    this.#members.add('clientAuthenticatorType', {
      status: 'mapped',
      ...(type === undefined ? {} : { value: type }),
      target: 'token_endpoint_auth_method',
      detail:
        method === 'client_secret_basic'
          ? 'The app sends its secret in the `Authorization` header (`client_secret_basic`). One that sends it in the body needs `client_secret_post` in its entry.'
          : SAME,
    });
    if (allowed !== undefined) {
      const known = allowed === method;
      this.#attributeLine('client.secret.authentication.allowed.method', {
        status: known ? 'mapped' : 'changed',
        target: 'token_endpoint_auth_method',
        detail: known
          ? SAME
          : 'QAuth has no such method, so this became `client_secret_basic`.',
      });
    }
    this.#members.add('secret', {
      status: 'needs-secret',
      detail: `The client’s secret. ${SECRET_PLACE[secretState(this.#client.secret)]} The import makes a new one and shows it once: give it to the app.`,
    });
    return { token_endpoint_auth_method: method };
  }

  #keyAuthentication(
    type: string
  ):
    | Pick<ClientEntry, 'token_endpoint_auth_method' | 'jwks' | 'jwks_uri'>
    | undefined {
    this.#unusedSecret('The app signs in with its key.');
    const key = clientKeyOf(this.#client, this.#secrets);
    if (key === undefined) {
      this.#members.add('clientAuthenticatorType', {
        status: 'needs-operator',
        value: type,
        detail:
          'The export names no key of the app. Give the client its key, or the URL of its key set, in Keycloak and convert again.',
      });
      return undefined;
    }
    if ('problem' in key) {
      this.#members.add('clientAuthenticatorType', {
        status: 'needs-operator',
        value: type,
        detail: `The app’s key cannot be carried over: see ${'`'}${key.attribute}${'`'}.`,
      });
      this.#withhold(elementOf('attributes', key.attribute), key);
      this.#attributeLine(key.attribute, {
        status: 'needs-operator',
        detail: key.problem,
      });
      return undefined;
    }
    this.#members.add('clientAuthenticatorType', {
      status: 'mapped',
      value: type,
      target: 'token_endpoint_auth_method',
      detail:
        'The app signs a JWT with its key (`private_key_jwt`). It goes on with the same key.',
    });
    const fromUrl = 'jwks_uri' in key;
    this.#attributeLine(key.attribute, {
      status: 'mapped',
      target: fromUrl ? 'jwks_uri' : 'jwks',
      detail: fromUrl ? SAME : 'The app’s public key, as a key set.',
    });
    return {
      token_endpoint_auth_method: 'private_key_jwt',
      ...(fromUrl ? { jwks_uri: key.jwks_uri } : { jwks: key.jwks }),
    };
  }

  /** The redirect URIs QAuth takes, with a line for each. */
  #redirectUris(): string[] {
    const uris = this.#client.redirectUris;
    if (uris === null || uris === undefined) return [];
    if (uris.length === 0) this.#members.add('redirectUris', OFF);
    const kept: string[] = [];
    uris.forEach((uri, index) => {
      const element = `redirectUris[${index}]`;
      const add = (finding: Finding) =>
        this.#members.add('redirectUris', finding, element);
      if (uri.trim() === '') return add(OFF);
      if (!this.#signsUsersIn) {
        return add({
          status: 'dropped',
          value: uri,
          detail: 'The client has no code flow, so it needs no redirect URI.',
        });
      }
      const outcome = registrableUri(uri, this.#client.rootUrl, this.#secrets, {
        authorizationResponse: true,
      });
      if ('problem' in outcome) {
        return add(this.#refusedUri(element, uri, outcome));
      }
      if (kept.includes(outcome.uri)) {
        return add({ status: 'dropped', value: uri, detail: 'Listed twice.' });
      }
      kept.push(outcome.uri);
      return add({
        status: 'mapped',
        value: uri,
        target: 'redirect_uris',
        detail: outcome.uri === uri ? SAME : 'Resolved against `rootUrl`.',
      });
    });
    return kept;
  }

  /** The grants QAuth has among the client's, with the entry's `response_types`. */
  #grants(
    redirectUris: readonly string[]
  ): Pick<ClientEntry, 'grant_types' | 'response_types'> | undefined {
    const client = this.#client;
    const grants: ClientEntry['grant_types'] = [];
    const refreshes = this.#attribute('use.refresh.tokens') !== 'false';

    const code = this.#signsUsersIn && redirectUris.length > 0;
    if (this.#signsUsersIn) {
      this.#members.add(
        'standardFlowEnabled',
        code
          ? {
              status: 'mapped',
              value: true,
              target: 'grant_types',
              detail: refreshes
                ? '`authorization_code` and `refresh_token`.'
                : '`authorization_code`, with no refresh token.',
            }
          : {
              status: 'needs-operator',
              value: true,
              detail:
                'None of the client’s redirect URIs could be carried over, and the code flow needs one. Fix them in Keycloak and convert again, or write the client’s entry yourself.',
            }
      );
    } else {
      this.#members.add('standardFlowEnabled', OFF);
    }

    const deviceAttribute = 'oauth2.device.authorization.grant.enabled';
    const device = this.#attribute(deviceAttribute) === 'true';
    if (device) {
      this.#attributeLine(deviceAttribute, {
        status: 'mapped',
        value: true,
        target: 'grant_types',
        detail: SAME,
      });
    } else if (this.#client.attributes?.[deviceAttribute] !== undefined) {
      this.#attributeLine(deviceAttribute, OFF);
    }

    if (code) grants.push('authorization_code');
    if ((code || device) && refreshes) grants.push('refresh_token');
    if (device) grants.push(DEVICE_CODE_GRANT);

    if (client.serviceAccountsEnabled === true) {
      const confidential = client.publicClient !== true;
      this.#members.add('serviceAccountsEnabled', {
        status: confidential ? 'changed' : 'needs-operator',
        value: true,
        ...(confidential ? { target: 'grant_types' } : {}),
        detail: confidential
          ? '`client_credentials`. The app must name a scope in its request, and its token names the app alone: no mapper writes a claim to it.'
          : 'QAuth gives a client a token of its own only when it signs in, which a public client does not.',
      });
      if (confidential) grants.push('client_credentials');
    } else if (client.serviceAccountsEnabled !== undefined) {
      this.#members.add('serviceAccountsEnabled', OFF);
    }

    if (grants.length === 0) return undefined;
    // Left out, `response_types` would be `code`, which needs the code flow.
    return { grant_types: grants, response_types: code ? ['code'] : [] };
  }

  /** PKCE: always on in QAuth, so an app without it needs a change. */
  #pkce(): void {
    if (!this.#signsUsersIn) return;
    const method = this.#attribute('pkce.code.challenge.method');
    this.#attributeLine('pkce.code.challenge.method', {
      status: method === 'S256' ? 'mapped' : 'changed',
      ...(method === undefined ? {} : { value: method }),
      target: 'require_pkce',
      detail:
        method === 'S256'
          ? 'QAuth always requires it.'
          : `Keycloak ${method === undefined ? 'does not require PKCE here' : 'takes this method'}. QAuth always requires PKCE with \`S256\`, so the app must send an S256 code challenge.`,
    });
  }

  #postLogoutRedirectUris(redirectUris: readonly string[]): string[] {
    if (!this.#signsUsersIn) return [];
    const name = 'post.logout.redirect.uris';
    const target = 'post_logout_redirect_uris';
    const value = this.#attribute(name);
    if (value === undefined) {
      this.#attributeLine(name, {
        status: 'mapped',
        target,
        detail:
          'Not set, so Keycloak takes the redirect URIs, and so does the entry.',
      });
      return [...redirectUris];
    }
    const entries = value.split('##').map((entry) => entry.trim());
    if (entries[0] === '-') {
      this.#attributeLine(name, {
        status: 'mapped',
        value: '-',
        target,
        detail: 'None, as in Keycloak.',
      });
      return [];
    }
    const kept = new Set<string>();
    entries.forEach((entry, index) => {
      const suffix = entries.length === 1 ? '' : `[${index}]`;
      const add = (finding: Finding) =>
        this.#attributeLine(name, finding, suffix);
      if (entry === '') return add(OFF);
      if (entry === '+') {
        for (const uri of redirectUris) kept.add(uri);
        return add({
          status: 'mapped',
          value: '+',
          target,
          detail: 'The redirect URIs that were carried over.',
        });
      }
      const outcome = registrableUri(
        entry,
        this.#client.rootUrl,
        this.#secrets,
        {
          authorizationResponse: false,
        }
      );
      if ('problem' in outcome) {
        return add(
          this.#refusedUri(
            `${elementOf('attributes', name)}${suffix}`,
            entry,
            outcome
          )
        );
      }
      kept.add(outcome.uri);
      return add({
        status: 'mapped',
        value: entry,
        target,
        detail: outcome.uri === entry ? SAME : 'Resolved against `rootUrl`.',
      });
    });
    return [...kept];
  }

  #backchannelLogout(): Pick<
    ClientEntry,
    'backchannel_logout_uri' | 'backchannel_logout_session_required'
  > {
    const urlName = 'backchannel.logout.url';
    const sessionName = 'backchannel.logout.session.required';
    const has = (name: string) => this.#client.attributes?.[name] !== undefined;
    const url = this.#attribute(urlName);
    const needsSession = this.#attribute(sessionName) === 'true';

    let uri: string | undefined;
    if (url === undefined) {
      if (has(urlName)) this.#attributeLine(urlName, OFF);
    } else {
      const outcome = resolvedUri(url, this.#client.rootUrl, this.#secrets);
      const problem =
        'uri' in outcome ? backchannelLogoutUriProblem(outcome.uri) : undefined;
      if ('problem' in outcome) {
        this.#attributeLine(
          urlName,
          this.#refusedUri(elementOf('attributes', urlName), url, outcome)
        );
      } else if (problem === undefined) {
        uri = outcome.uri;
        this.#attributeLine(urlName, {
          status: 'mapped',
          value: url,
          target: 'backchannel_logout_uri',
          detail:
            'QAuth calls it only at a public address, or one the deployment allows for its outgoing calls.',
        });
      } else {
        this.#attributeLine(urlName, {
          status: 'needs-operator',
          value: url,
          detail: `QAuth does not take this URL: it ${problem}. Without one, the app is not told of a logout.`,
        });
      }
    }
    if (uri === undefined) {
      if (has(sessionName)) {
        this.#attributeLine(sessionName, {
          status: 'dropped',
          detail: 'The entry has no back-channel logout URI.',
        });
      }
      return {};
    }
    if (has(sessionName)) {
      this.#attributeLine(sessionName, {
        status: 'mapped',
        value: needsSession,
        target: 'backchannel_logout_session_required',
        detail: SAME,
      });
    }
    return {
      backchannel_logout_uri: uri,
      backchannel_logout_session_required: needsSession,
    };
  }

  #tokens(): Pick<
    ClientEntry,
    'dpop_bound_access_tokens' | 'id_token_signed_response_alg'
  > {
    const dpopName = 'dpop.bound.access.tokens';
    const dpop = this.#attribute(dpopName) === 'true';
    if (dpop) {
      this.#attributeLine(dpopName, {
        status: 'needs-operator',
        value: true,
        target: 'dpop_bound_access_tokens',
        detail:
          'Carried over, but QAuth binds no token to a key until the deployment sets `DPOP_ENABLED=true`: without it, this app gets plain bearer tokens.',
      });
    } else if (this.#client.attributes?.[dpopName] !== undefined) {
      this.#attributeLine(dpopName, OFF);
    }

    const algorithmName = 'id.token.signed.response.alg';
    const algorithm = this.#attribute(algorithmName);
    const known = isIdTokenSignedResponseAlg(algorithm);
    if (algorithm !== undefined) {
      this.#attributeLine(algorithmName, {
        status: known ? 'needs-operator' : 'changed',
        value: algorithm,
        ...(known ? { target: 'id_token_signed_response_alg' } : {}),
        detail: known
          ? 'Carried over, but the realm must hold a signing key of this algorithm. Without one the whole import is refused, which `qauth realm diff` does not show. Add the key first, or take the member out of the entry: the client then gets the realm’s own algorithm.'
          : 'QAuth does not sign ID tokens with this algorithm. The client gets the realm’s, which the discovery document names, and the app must accept it.',
      });
    } else if (this.#client.attributes?.[algorithmName] !== undefined) {
      this.#attributeLine(algorithmName, OFF);
    }
    return {
      ...(dpop ? { dpop_bound_access_tokens: true } : {}),
      ...(known ? { id_token_signed_response_alg: algorithm } : {}),
    };
  }

  /** Consent, which concerns only a client people sign in to. */
  #consent(grants: Pick<ClientEntry, 'grant_types'> | undefined): void {
    const people =
      grants?.grant_types.some((grant) => grant !== 'client_credentials') ??
      true;
    if (this.#client.consentRequired === undefined || people) return;
    this.#members.add('consentRequired', {
      status: 'dropped',
      detail: 'Nobody signs in to this client, so nobody is asked.',
    });
  }

  /** The browser origins, which help the reader more than the rule's words alone. */
  #webOrigins(): void {
    const values = this.#client['webOrigins'];
    if (!Array.isArray(values) || values.every((value) => isOff(value))) return;
    const finding = clientRule('webOrigins')?.(values);
    if (finding !== undefined) {
      this.#members.add('webOrigins', {
        ...finding,
        value: (values as string[]).join(', '),
      });
    }
  }

  convert(): Pick<ConvertedClient, 'entry' | 'lines' | 'forRealm'> {
    if (looksSelfRegistered(this.#client)) {
      this.#members.add('id', SELF_REGISTERED);
    }
    const identity = this.#identity();
    const authentication = this.#authentication();
    const redirectUris = this.#redirectUris();
    const grants = this.#grants(redirectUris);
    this.#pkce();
    const postLogout = this.#postLogoutRedirectUris(redirectUris);
    const backchannel = this.#backchannelLogout();
    const tokens = this.#tokens();
    this.#consent(grants);
    this.#webOrigins();

    const entry: ClientEntry | undefined =
      authentication === undefined || grants === undefined
        ? undefined
        : {
            ...identity,
            ...grants,
            ...(redirectUris.length === 0
              ? {}
              : { redirect_uris: redirectUris }),
            ...(postLogout.length === 0
              ? {}
              : { post_logout_redirect_uris: postLogout }),
            ...backchannel,
            ...tokens,
            require_pkce: true,
            ...authentication,
          };

    this.#members.add(
      'clientId',
      entry !== undefined
        ? { status: 'mapped', target: 'client_id', detail: SAME }
        : {
            status: 'needs-operator',
            detail:
              authentication === undefined
                ? 'The client is not in realm.json: QAuth cannot let it sign in as it does. See `clientAuthenticatorType`.'
                : 'The client is not in realm.json: it is left with no grant that QAuth has. See `standardFlowEnabled` and its other grants.',
          }
    );
    this.#members.addAll(
      'attributes',
      this.#attributes.settle(
        this.#client.attributes ?? {},
        clientAttributeRule,
        (name) => elementOf('attributes', name)
      )
    );
    return { entry, lines: this.#members, forRealm: this.#forRealm };
  }
}

/** The line of a setting that was ready to be carried over, for a client that is not in `realm.json`. */
function notCarried(line: ReportLine): ReportLine {
  if (line.status !== 'mapped' && line.status !== 'changed') return line;
  const { element, value } = line;
  return {
    element,
    status: 'dropped',
    ...(value === undefined ? {} : { value }),
    detail: 'Not carried over: the client is not in realm.json.',
  };
}

/**
 * Convert `client`. `raw` is the client as the export holds it, with every
 * member, and `index` its place among the clients.
 */
export function convertClient(
  client: KeycloakClient,
  raw: Readonly<Record<string, unknown>>,
  index: number,
  context: ClientContext
): ConvertedClient {
  const { secrets } = context;
  // `refusalOf` keeps such a client out of realm.json, and the report must not name it.
  const client_id = holdsCredentials(client.clientId)
    ? `clients[${index}]`
    : client.clientId;
  /** One that is not in the file at all, for which `lines` say everything. */
  const outside = (
    own: readonly ReportLine[],
    builtIn: boolean
  ): ConvertedClient => ({
    client,
    builtIn,
    entry: undefined,
    lines: new Ledger(),
    forRealm: [],
    report: (more) => ({
      client_id,
      converted: false,
      lines: (builtIn ? own : [...own, ...more]).map(withholding(secrets)),
    }),
  });
  const builtIn = builtInFinding(client, context);
  if (builtIn !== undefined) {
    return outside([{ element: 'clientId', ...builtIn }], true);
  }
  const refusal = refusalOf(client, context.keptSubs);
  if (refusal !== undefined) {
    return outside(refusedClient(client, refusal), false);
  }
  const { entry, lines, forRealm } = new ClientConversion(
    client,
    secrets
  ).convert();
  return {
    client,
    builtIn: false,
    entry,
    lines,
    forRealm,
    report: (more) => {
      const settled = lines.settle(raw, clientRule);
      return {
        client_id,
        converted: entry !== undefined,
        lines: [
          ...(entry === undefined ? settled.map(notCarried) : settled),
          ...more,
        ].map(withholding(secrets)),
      };
    },
  };
}
