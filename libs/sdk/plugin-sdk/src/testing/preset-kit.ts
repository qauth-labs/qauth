import { isDeepStrictEqual } from 'node:util';

import { z } from 'zod';

import {
  configWithSchemaDefaults,
  resolveRef,
} from '../lib/config-json-schema.js';
import { AUTH_METHOD_TYPE_PATTERN } from '../lib/contract.js';
import { AuthMethodContractError } from '../lib/errors.js';
import {
  configMemberAt,
  configSchemaMembers,
  withConfigMembers,
  withoutConfigMembers,
} from '../lib/secret-members.js';
import {
  MAX_UPSTREAM_ASSERTION_ISSUER_LENGTH,
  MAX_UPSTREAM_RESPONSE_MEMBER_LENGTH,
  UPSTREAM_ID_TOKEN_ONLY_CLAIMS,
  UPSTREAM_PRESET_CLIENT_AUTHENTICATION_METHODS,
  UPSTREAM_SIGNED_CLIENT_SECRET,
  UPSTREAM_TENANT_PLACEHOLDER,
  UPSTREAM_VERIFIED_CLAIM_PAIRS,
  upstreamClientAssertionOf,
  type UpstreamOidcPreset,
  upstreamOidcPresetProblems,
} from '../lib/upstream-oidc-preset.js';
import { configWriteOnlyValues, manifestProblems } from './contract-kit.js';

/**
 * The preset kit (#671): what a preset's author calls, in any test runner, to
 * check an upstream OpenID Connect preset ({@link UpstreamOidcPreset}) without
 * the server. It checks what it can without the server's client:
 *
 * 1. the static checks the server's loader runs (`upstreamOidcPresetProblems`):
 *    the contract version, the id and type, the display data, the origins,
 *    the members' shapes;
 * 2. the config schema: each sample config parses, the schema renders as
 *    a JSON Schema object, and the manifest the package's build makes of the
 *    preset takes each sample config too;
 * 3. `upstreamConfig` on each sample config: it does not throw, its issuer,
 *    issuer template and endpoints are `https` URLs on the preset's origins,
 *    the template holds its placeholder once, in its path, and the client
 *    authentication is one the preset may use;
 * 4. the secret: a client secret is the value of a config member the schema
 *    marks `writeOnly`, and no such value is anywhere else in the provider
 *    config, where it would be sent and logged in the clear;
 * 5. what the admin side reads in place of `upstreamConfig` (#950):
 *    `clientAssertions` names the client, the assertion issuer and the
 *    algorithm of each provider config the signer signs for, and none for
 *    another; and no plain member outside `secretDestinationMembers` moves the
 *    issuer or the token endpoint when the kit leaves it out of a sample
 *    config or gives it another value the schema takes;
 * 6. the response members: each map takes the scenario's value without
 *    throwing, makes a value of at most 1024 characters or none, and gives
 *    its own output back unchanged, as the callback maps the value the bounce
 *    carried again;
 * 7. `identityClaims`: it sets no reserved claim, neither `sub`, nor a claim
 *    only the ID token carries, nor a claim the provider vouches for or its
 *    `*_verified` flag (a preset may remove those, never set one).
 *
 * The full sign-in, against the provider, is the plugin's end-to-end test
 * against the server.
 *
 * ```ts
 * import { checkUpstreamOidcPreset } from '@qauth-labs/plugin-sdk/testing';
 *
 * it('is a preset the server builds', () => {
 *   checkUpstreamOidcPreset(upstreamOidcPreset, {
 *     configs: [{ clientId: 'kit', clientSecret: 'kit-secret-value' }],
 *   });
 * });
 * ```
 *
 * EXPERIMENTAL, like the contract.
 *
 * @experimental
 */

/**
 * What {@link checkUpstreamOidcPreset} runs a preset on.
 *
 * @experimental
 */
export interface UpstreamOidcPresetKitScenario {
  /**
   * Configs as a realm's admin writes them: at least one. Give each secret a
   * realistic value (a dozen characters or more), so a short one does not
   * match another value by accident.
   */
  readonly configs: readonly unknown[];
  /**
   * The provider's claims `identityClaims` is handed; a sample with `sub`,
   * `iss`, `aud`, `email` and `email_verified` unless set.
   */
  readonly claims?: Readonly<Record<string, unknown>>;
  /**
   * The response members as the provider sends them, by name: each is put
   * through its map. A member the preset reads and this leaves out is not
   * checked.
   */
  readonly response?: Readonly<Record<string, string>>;
}

/**
 * What a passing run checked, in order.
 *
 * @experimental
 */
export interface UpstreamOidcPresetKitReport {
  readonly checks: readonly string[];
}

/** The claims `identityClaims` is handed unless the scenario sets its own. */
const SAMPLE_CLAIMS: Readonly<Record<string, unknown>> = Object.freeze({
  iss: 'https://idp.kit.invalid',
  sub: 'kit-subject',
  aud: 'kit-client',
  email: 'person@kit.invalid',
  email_verified: true,
});

/** Every claim a preset may not set: `sub`, the ID token's own and the vouched ones. */
const UNSETTABLE_CLAIMS: ReadonlySet<string> = new Set([
  'sub',
  ...UPSTREAM_ID_TOKEN_ONLY_CLAIMS,
  ...UPSTREAM_VERIFIED_CLAIM_PAIRS.flat(),
]);

/**
 * Check `preset` as the server's loader and client would take it.
 *
 * @throws AuthMethodContractError listing every failed check
 * @experimental
 */
export function checkUpstreamOidcPreset(
  preset: unknown,
  scenario: UpstreamOidcPresetKitScenario
): UpstreamOidcPresetKitReport {
  const subject = describeSubject(preset);
  const staticProblems = upstreamOidcPresetProblems(preset);
  if (staticProblems.length > 0)
    throw new AuthMethodContractError(subject, staticProblems);
  const checked = preset as UpstreamOidcPreset;
  const checks = ['static'];
  const problems: string[] = [];

  if (!Array.isArray(scenario.configs) || scenario.configs.length === 0) {
    throw new AuthMethodContractError(subject, [
      'the scenario must give at least one config',
    ]);
  }
  const parsed: unknown[] = [];
  scenario.configs.forEach((config, index) => {
    const result = checked.configSchema.safeParse(config);
    if (result.success) {
      parsed.push(result.data);
      return;
    }
    problems.push(
      `configs[${index}] does not pass configSchema at ${result.error.issues
        .map((issue) => issue.path.join('.') || '(root)')
        .join(', ')}`
    );
  });
  const firstSecrets = configWriteOnlyValues(checked.configSchema, parsed[0]);
  if (firstSecrets === undefined)
    problems.push('configSchema does not render as JSON Schema');
  if (problems.length > 0) throw new AuthMethodContractError(subject, problems);
  checks.push('config-schema');
  problems.push(
    ...manifestProblems({ upstreamOidcPreset: checked }, scenario.configs)
  );
  if (problems.length > 0) throw new AuthMethodContractError(subject, problems);
  checks.push('manifest');

  const origins = new Set(checked.origins);
  parsed.forEach((config, index) => {
    const at = `configs[${index}]`;
    let provider: unknown;
    try {
      provider = checked.upstreamConfig(config);
    } catch {
      problems.push(`upstreamConfig throws for ${at}`);
      return;
    }
    const secrets = (
      configWriteOnlyValues(checked.configSchema, config) ?? []
    ).filter((value) => value.length > 0);
    const found = [
      ...providerConfigProblems(provider, origins),
      ...secretProblems(provider, secrets),
    ];
    if (found.length === 0) {
      // Read only from a provider config the server takes.
      const sent = scenario.configs[index];
      found.push(...clientAssertionDrift(checked, sent, config, provider));
      found.push(...destinationProblems(checked, sent, provider));
    }
    problems.push(...found.map((problem) => `${at}: ${problem}`));
  });
  checks.push(
    'upstream-config',
    'secret',
    'client-assertions',
    'secret-destination'
  );

  const response: Record<string, string> = {};
  for (const [name, map] of Object.entries(checked.responseMembers ?? {})) {
    if (
      scenario.response === undefined ||
      !Object.hasOwn(scenario.response, name)
    )
      continue;
    const member = scenario.response[name];
    if (member === undefined) continue;
    let value: string | undefined;
    try {
      value = map(member);
    } catch {
      problems.push(`responseMembers.${name} throws for the scenario's value`);
      continue;
    }
    if (value === undefined) continue;
    if (typeof value !== 'string' || value.length === 0) {
      problems.push(`responseMembers.${name} must make a string or undefined`);
      continue;
    }
    if (value.length > MAX_UPSTREAM_RESPONSE_MEMBER_LENGTH) {
      problems.push(
        `responseMembers.${name} makes a value longer than ${MAX_UPSTREAM_RESPONSE_MEMBER_LENGTH} characters, which the bounce drops`
      );
      continue;
    }
    let again: string | undefined;
    try {
      again = map(value);
    } catch {
      again = undefined;
    }
    if (again !== value) {
      problems.push(
        `responseMembers.${name} does not give its own output back unchanged: the callback maps the value the bounce carried again`
      );
      continue;
    }
    response[name] = value;
  }
  checks.push('response-members');

  if (checked.identityClaims !== undefined) {
    const claims = scenario.claims ?? SAMPLE_CLAIMS;
    parsed.forEach((config, index) => {
      let made: unknown;
      try {
        made = checked.identityClaims?.({ claims, response, config });
      } catch {
        problems.push(`identityClaims throws for configs[${index}]`);
        return;
      }
      if (typeof made !== 'object' || made === null || Array.isArray(made)) {
        problems.push(
          `identityClaims must return an object of claims for configs[${index}]`
        );
        return;
      }
      for (const [name, value] of Object.entries(made)) {
        if (value !== undefined && UNSETTABLE_CLAIMS.has(name)) {
          problems.push(
            `identityClaims sets ${name}, which the client keeps as the provider's: a preset may remove a claim the provider vouches for, never set one, and sets neither sub nor a claim only the ID token carries`
          );
        }
      }
    });
  }
  checks.push('identity-claims');

  if (problems.length > 0) throw new AuthMethodContractError(subject, problems);
  return Object.freeze({ checks: Object.freeze(checks) });
}

/** The problems of a provider config's URLs and client authentication. */
function providerConfigProblems(
  provider: unknown,
  origins: ReadonlySet<string>
): string[] {
  if (typeof provider !== 'object' || provider === null) {
    return ['upstreamConfig must return a provider config object'];
  }
  const config = provider as Record<string, unknown>;
  const problems: string[] = [];
  const onOrigins = (name: string, value: unknown) => {
    const origin = httpsOrigin(value);
    if (origin === undefined) problems.push(`${name} must be an https URL`);
    else if (!origins.has(origin))
      problems.push(`${name} is off the preset's origins`);
  };
  onOrigins('issuer', config['issuer']);
  if (
    typeof config['clientId'] !== 'string' ||
    config['clientId'].length === 0
  ) {
    problems.push('clientId must be a string');
  }
  const authentication = config['clientAuthentication'];
  const method =
    typeof authentication === 'object' && authentication !== null
      ? (authentication as Record<string, unknown>)['method']
      : undefined;
  if (
    !(
      UPSTREAM_PRESET_CLIENT_AUTHENTICATION_METHODS as readonly unknown[]
    ).includes(method)
  ) {
    problems.push(
      `clientAuthentication.method must be one of ${UPSTREAM_PRESET_CLIENT_AUTHENTICATION_METHODS.join(', ')}`
    );
  }
  const assertionIssuer =
    typeof authentication === 'object' && authentication !== null
      ? (authentication as Record<string, unknown>)['assertionIssuer']
      : undefined;
  if (assertionIssuer !== undefined) {
    if (method !== UPSTREAM_SIGNED_CLIENT_SECRET) {
      problems.push(
        `clientAuthentication.assertionIssuer is taken only with ${UPSTREAM_SIGNED_CLIENT_SECRET}`
      );
    } else if (
      typeof assertionIssuer !== 'string' ||
      assertionIssuer.length === 0 ||
      assertionIssuer.length > MAX_UPSTREAM_ASSERTION_ISSUER_LENGTH ||
      // eslint-disable-next-line no-control-regex -- refusing control characters is the point
      /[\u0000-\u001f\u007f]/u.test(assertionIssuer)
    ) {
      problems.push(
        `clientAuthentication.assertionIssuer must be a string of 1 to ${MAX_UPSTREAM_ASSERTION_ISSUER_LENGTH} characters, no control character`
      );
    }
  }
  const endpoints = config['endpoints'];
  if (endpoints !== undefined) {
    if (typeof endpoints !== 'object' || endpoints === null) {
      problems.push('endpoints must be an object');
    } else {
      for (const [name, value] of Object.entries(endpoints)) {
        if (name !== 'issParameterSupported')
          onOrigins(`endpoints.${name}`, value);
      }
    }
  }
  const tenantIssuer = config['tenantIssuer'];
  if (tenantIssuer !== undefined) {
    const template =
      typeof tenantIssuer === 'object' && tenantIssuer !== null
        ? (tenantIssuer as Record<string, unknown>)['template']
        : undefined;
    if (
      typeof template !== 'string' ||
      template.split(UPSTREAM_TENANT_PLACEHOLDER).length !== 2
    ) {
      problems.push(
        `tenantIssuer.template must hold ${UPSTREAM_TENANT_PLACEHOLDER} once`
      );
    } else {
      const sample = template.replace(UPSTREAM_TENANT_PLACEHOLDER, 'tenant');
      const origin = httpsOrigin(sample);
      onOrigins('tenantIssuer.template', sample);
      if (
        origin !== undefined &&
        template.indexOf(UPSTREAM_TENANT_PLACEHOLDER) <= origin.length
      ) {
        problems.push(
          'tenantIssuer.template holds the tenant id outside its path'
        );
      }
    }
  }
  return problems;
}

/**
 * The problems of the provider config's secret: a client secret that is not
 * a `writeOnly` member's value, or a `writeOnly` value anywhere else.
 */
function secretProblems(
  provider: unknown,
  secrets: readonly string[]
): string[] {
  if (typeof provider !== 'object' || provider === null) return [];
  const config = provider as Record<string, unknown>;
  const authentication = config['clientAuthentication'];
  const clientSecret =
    typeof authentication === 'object' && authentication !== null
      ? (authentication as Record<string, unknown>)['clientSecret']
      : undefined;
  const problems: string[] = [];
  if (clientSecret !== undefined && !secrets.includes(clientSecret as string)) {
    problems.push(
      'the client secret is not the value of a config member the schema marks writeOnly, so the server would store it in the clear'
    );
  }
  for (const [path, value] of stringsOf(config, [])) {
    if (path === 'clientAuthentication.clientSecret') continue;
    if (secrets.some((secret) => value.includes(secret))) {
      problems.push(
        `the provider config carries the value of a writeOnly member at ${path}, which would be sent in the clear`
      );
    }
  }
  return problems;
}

/** The JSON Schema of the preset's config, as its manifest holds it. */
function configJsonSchema(
  preset: UpstreamOidcPreset
): Readonly<Record<string, unknown>> {
  return z.toJSONSchema(preset.configSchema as z.ZodType, { io: 'input' });
}

/** The algorithm the server signs with when `upstreamConfig` names none. */
const DEFAULT_ASSERTION_ALGORITHMS: Readonly<Record<string, string>> = {
  private_key_jwt: 'RS256',
  [UPSTREAM_SIGNED_CLIENT_SECRET]: 'ES256',
};

/**
 * Where the preset's `clientAssertions` and its `upstreamConfig` name another
 * client for the signer's assertions: for the config as an admin sends it,
 * which the admin side reads, and as the preset's schema parses it, which the
 * sign-in side checks again.
 */
function clientAssertionDrift(
  preset: UpstreamOidcPreset,
  sent: unknown,
  parsed: unknown,
  provider: unknown
): string[] {
  if (typeof provider !== 'object' || provider === null) return [];
  const { clientId, clientAuthentication } = provider as Record<
    string,
    unknown
  >;
  const { method, signingAlgorithm, assertionIssuer } = (clientAuthentication ??
    {}) as Record<string, unknown>;
  const made =
    typeof method === 'string' &&
    Object.hasOwn(DEFAULT_ASSERTION_ALGORITHMS, method)
      ? {
          clientId,
          ...(assertionIssuer === undefined ? {} : { assertionIssuer }),
          algorithm: signingAlgorithm ?? DEFAULT_ASSERTION_ALGORITHMS[method],
        }
      : undefined;
  const configs = [
    configWithSchemaDefaults(configJsonSchema(preset), sent),
    parsed,
  ];
  return configs.every((config) =>
    isDeepStrictEqual(
      upstreamClientAssertionOf(preset.clientAssertions ?? [], config),
      made
    )
  )
    ? []
    : [
        made === undefined
          ? 'clientAssertions names a client for a config whose client authenticates with a client secret'
          : 'clientAssertions does not name the client id, the assertionIssuer and the signing algorithm upstreamConfig makes, so the signer would not sign for this config',
      ];
}

/** The parts of a provider config that say where its client secret goes. */
function secretDestinationOf(provider: unknown): readonly unknown[] {
  return [
    configMemberAt(provider, 'issuer'),
    configMemberAt(provider, 'endpoints.token'),
  ];
}

/**
 * The plain members outside `secretDestinationMembers` that move the client
 * secret: each is given other values the schema takes ({@link otherValues}),
 * and is left out, and `upstreamConfig` must make the same issuer and token
 * endpoint. It finds what the sample configs and those values show, no more:
 * a member no value of it fits is not reported. A preset without the list
 * needs none: every member counts then.
 */
function destinationProblems(
  preset: UpstreamOidcPreset,
  sent: unknown,
  made: unknown
): string[] {
  const declared = preset.secretDestinationMembers;
  if (declared === undefined || typeof sent !== 'object' || sent === null)
    return [];
  const sample = sent as Readonly<Record<string, unknown>>;
  const schema = configJsonSchema(preset);
  const { members, secretMembers } = configSchemaMembers(schema);
  const moves = (config: Readonly<Record<string, unknown>>): boolean => {
    const parsed = preset.configSchema.safeParse(config);
    if (!parsed.success) return false;
    try {
      return !isDeepStrictEqual(
        secretDestinationOf(preset.upstreamConfig(parsed.data)),
        secretDestinationOf(made)
      );
    } catch {
      return false;
    }
  };
  return members
    .filter((path) => !secretMembers.includes(path))
    .filter(
      (path) =>
        !declared.some(
          (other) => path === other || path.startsWith(`${other}.`)
        )
    )
    .filter((path) => {
      const values = otherValues(
        schema,
        path,
        configMemberAt(sample, path),
        preset.origins
      );
      return [
        withoutConfigMembers(sample, [path]),
        // The values are of any type, and the copy holds each as it is.
        ...values.map((value) =>
          withConfigMembers(sample, new Map([[path, value as string]]))
        ),
      ].some(moves);
    })
    .map(
      (path) =>
        `${path} moves the issuer or the token endpoint, and secretDestinationMembers does not list it: a configure could send the stored secret elsewhere`
    );
}

/**
 * Values to give the member at `path` in place of `value`: each one its schema
 * lists, both booleans, a number beside it, and for a string a change at
 * either end and of its last character (for a pattern of a fixed length), or,
 * when the sample leaves it out, a word and a URL of each of the preset's
 * `origins`. The preset's own schema refuses those that do not fit.
 */
function otherValues(
  schema: Readonly<Record<string, unknown>>,
  path: string,
  value: unknown,
  origins: readonly string[]
): unknown[] {
  const parts = schemaPartsAt(schema, path);
  const types = new Set(parts.flatMap((part) => part['type']));
  const listed = parts.flatMap((part) => [
    ...(Array.isArray(part['enum']) ? (part['enum'] as unknown[]) : []),
    ...('const' in part ? [part['const']] : []),
  ]);
  const near = typeof value === 'number' ? [value + 1, value - 1] : [0, 1, 443];
  const text =
    typeof value === 'string'
      ? [
          `${value}x`,
          `x${value}`,
          ...['0', '1', 'a', 'b', 'A', 'B'].map(
            (last) => `${value.slice(0, -1)}${last}`
          ),
        ]
      : ['kit', ...origins.map((origin) => `${origin}/kit`)];
  return [
    ...listed,
    ...(types.has('boolean') ? [true, false] : []),
    ...(types.has('number') || types.has('integer') ? near : []),
    ...(types.has('string') ? text : []),
  ].filter((other) => !isDeepStrictEqual(other, value));
}

/** The parts of `schema` that describe the member at `path`, those of a union's branches included. */
function schemaPartsAt(
  schema: Readonly<Record<string, unknown>>,
  path: string
): Readonly<Record<string, unknown>>[] {
  type Part = Readonly<Record<string, unknown>>;
  const partsOf = (value: unknown, depth: number): Part[] => {
    if (typeof value !== 'object' || value === null || depth > 16) return [];
    const part = value as Part;
    return [
      part,
      ...[
        ...('$ref' in part ? [resolveRef(schema, part['$ref'])] : []),
        ...['anyOf', 'oneOf', 'allOf'].flatMap(
          (keyword) => (part[keyword] ?? []) as unknown[]
        ),
      ].flatMap((inner) => partsOf(inner, depth + 1)),
    ];
  };
  return path
    .split('.')
    .reduce<Part[]>(
      (parts, segment) =>
        parts.flatMap((part) =>
          partsOf(configMemberAt(part['properties'], segment), 0)
        ),
      partsOf(schema, 0)
    );
}

/** Every string of `value`, with its path. */
function stringsOf(
  value: unknown,
  path: readonly string[]
): [path: string, value: string][] {
  if (typeof value === 'string') return [[path.join('.'), value]];
  if (typeof value !== 'object' || value === null || path.length > 8) return [];
  return Object.entries(value).flatMap(([key, member]) =>
    stringsOf(member, [...path, key])
  );
}

/** The origin of an `https` URL, or `undefined`. */
function httpsOrigin(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' ? url.origin : undefined;
  } catch {
    return undefined;
  }
}

/** How the kit names a preset in its error. */
function describeSubject(value: unknown): string {
  const type =
    typeof value === 'object' && value !== null
      ? (value as Record<string, unknown>)['type']
      : undefined;
  return typeof type === 'string' && AUTH_METHOD_TYPE_PATTERN.test(type)
    ? `The upstream OpenID Connect preset ${type}`
    : 'An upstream OpenID Connect preset';
}
