import { z } from 'zod';

import type { AuthMethod } from './auth-method.js';
import { configJsonSchemaProblems } from './config-json-schema.js';
import {
  AUTH_METHOD_CONTRACT,
  AUTH_METHOD_ID_PATTERN,
  AUTH_METHOD_PLUGIN_EXPORT,
} from './contract.js';
import { AuthMethodContractError } from './errors.js';
import {
  authMethodSecretPaths,
  configSchemaMembers,
  MAX_AUTH_METHOD_SECRET_MEMBERS,
} from './secret-members.js';
import {
  clientAssertionProblems,
  UPSTREAM_OIDC_PRESET_EXPORT,
  type UpstreamClientAssertion,
  type UpstreamOidcPreset,
  upstreamOidcPresetProblems,
} from './upstream-oidc-preset.js';
import {
  authMethodProblems,
  authMethodTypeProblems,
  contractProblems,
  displayProblems,
  secretDestinationMemberProblems,
} from './validate.js';

/**
 * THE MANIFEST OF A PLUGIN PACKAGE (#950, EXPERIMENTAL): what a plugin is, as
 * data, written when the package is built and shipped beside its code as
 * `qauth-plugin.json`, at the package's root.
 *
 * A server process that serves the admin API reads it in place of the
 * plugin's code: the id a realm enables the plugin by, which members of its
 * config are secret, and the config's JSON Schema, which a configure is
 * checked against. That process may hold the signer's keys, so no code of a
 * plugin runs there: neither what the package runs as it is imported, nor a
 * refinement of its schema, which would see the realm's secrets. The process
 * that serves sign-in imports the package, and refuses to boot when the code
 * and the manifest disagree.
 *
 * @experimental
 */

/**
 * The file a plugin package ships its manifest in, at the package's root.
 *
 * @experimental
 */
export const AUTH_METHOD_PLUGIN_MANIFEST_FILE = 'qauth-plugin.json';

/**
 * The manifest's format id: a release candidate until QAuth 1.0.0
 * (ADR-018 §5).
 *
 * @experimental
 */
export const AUTH_METHOD_PLUGIN_MANIFEST_FORMAT =
  'qauth-plugin-manifest/1-rc.0';

/**
 * How a plugin's method is built (#671):
 *
 * - `auth-method`: by the package, which exports its `authMethod`;
 * - `upstream-oidc-preset`: by the server, on its own OpenID Connect client,
 *   from the preset the package exports. The client checks the provider's ID
 *   token itself, so claim resolution ranks the attributes such a method
 *   writes with an `oidc_*` provider's.
 *
 * @experimental
 */
export type AuthMethodPluginKind = 'auth-method' | 'upstream-oidc-preset';

/**
 * A plugin package's manifest. {@link authMethodPluginManifest} makes it from
 * the package's exports; none of it is written by hand.
 *
 * @experimental
 */
export interface AuthMethodPluginManifest {
  /** {@link AUTH_METHOD_PLUGIN_MANIFEST_FORMAT}. */
  readonly format: typeof AUTH_METHOD_PLUGIN_MANIFEST_FORMAT;
  /** The contract the plugin is written against: `AUTH_METHOD_CONTRACT`. */
  readonly contract: typeof AUTH_METHOD_CONTRACT;
  readonly kind: AuthMethodPluginKind;
  /** The method's `id`. */
  readonly id: string;
  /** The method's `type`. */
  readonly type: string;
  /** The method's `display.name`. */
  readonly displayName: string;
  /**
   * The JSON Schema (2020-12) of the config an admin sends, as Zod writes it
   * for the input of the method's `configSchema`.
   */
  readonly configSchema: Readonly<Record<string, unknown>>;
  /** The paths of the config's secret members, in schema order. */
  readonly secretPaths: readonly string[];
  /** The method's, or the preset's, `secretDestinationMembers`. */
  readonly secretDestinationMembers?: readonly string[];
  /** The preset's `clientAssertions`. */
  readonly clientAssertions?: readonly UpstreamClientAssertion[];
}

const MANIFEST_MEMBERS: ReadonlySet<string> = new Set([
  'format',
  'contract',
  'kind',
  'id',
  'type',
  'displayName',
  'configSchema',
  'secretPaths',
  'secretDestinationMembers',
  'clientAssertions',
]);

/**
 * The manifest of the plugin package whose exports are `plugin`: what its
 * build writes to `qauth-plugin.json`.
 *
 * ```ts
 * // build-manifest.ts, run once the package is compiled
 * import { writeFileSync } from 'node:fs';
 * import {
 *   AUTH_METHOD_PLUGIN_MANIFEST_FILE,
 *   authMethodPluginManifest,
 * } from '@qauth-labs/plugin-sdk';
 * import * as plugin from './index.js';
 *
 * writeFileSync(
 *   AUTH_METHOD_PLUGIN_MANIFEST_FILE,
 *   `${JSON.stringify(authMethodPluginManifest(plugin), null, 2)}\n`
 * );
 * ```
 *
 * @param plugin the package's exports, with its `authMethod` or its
 *   `upstreamOidcPreset`
 * @throws AuthMethodContractError when the method or the preset fails its
 *   static checks, or its config schema holds a part the server could not
 *   check from JSON Schema
 * @experimental
 */
export function authMethodPluginManifest(
  plugin: Readonly<Record<string, unknown>>
): AuthMethodPluginManifest {
  const exportedMethod = plugin[AUTH_METHOD_PLUGIN_EXPORT];
  const exportedPreset = plugin[UPSTREAM_OIDC_PRESET_EXPORT];
  if ((exportedMethod === undefined) === (exportedPreset === undefined)) {
    throw new AuthMethodContractError('The plugin package', [
      `it must export one of ${AUTH_METHOD_PLUGIN_EXPORT} and ${UPSTREAM_OIDC_PRESET_EXPORT}`,
    ]);
  }
  const isPreset = exportedPreset !== undefined;
  const problems = isPreset
    ? upstreamOidcPresetProblems(exportedPreset)
    : authMethodProblems(exportedMethod);
  if (problems.length > 0)
    throw new AuthMethodContractError('The plugin', problems);

  const described = (exportedPreset ?? exportedMethod) as
    | AuthMethod
    | UpstreamOidcPreset;
  const { id, type, display, configSchema, secretDestinationMembers } =
    described;
  const clientAssertions = isPreset
    ? (exportedPreset as UpstreamOidcPreset).clientAssertions
    : undefined;
  // First: it says which part of the schema has no JSON Schema form.
  const secretPaths = authMethodSecretPaths({
    type,
    configSchema,
  } as AuthMethod);
  // Zod writes a pattern's source alone.
  const flagged = new Set<string>();
  // As the file will hold it, whatever the metadata of the schema holds.
  const manifest = JSON.parse(
    JSON.stringify({
      format: AUTH_METHOD_PLUGIN_MANIFEST_FORMAT,
      contract: AUTH_METHOD_CONTRACT,
      kind: isPreset ? 'upstream-oidc-preset' : 'auth-method',
      id,
      type,
      displayName: display.name,
      configSchema: z.toJSONSchema(configSchema as z.ZodType, {
        io: 'input',
        override: ({ zodSchema }) => {
          for (const pattern of patternsOf(zodSchema)) {
            if (/[imsvy]/.test(pattern.flags)) flagged.add(String(pattern));
          }
        },
      }),
      secretPaths,
      secretDestinationMembers,
      clientAssertions,
    })
  ) as AuthMethodPluginManifest;
  const manifestProblems = [
    ...authMethodPluginManifestProblems(manifest),
    ...[...flagged].map(
      (pattern) =>
        `configSchema has the pattern ${pattern}, whose flags JSON Schema cannot carry: write it without them, such as [A-Za-z], or (?i:...) for i`
    ),
  ];
  if (manifestProblems.length > 0) {
    throw new AuthMethodContractError(
      `The manifest of ${type}`,
      manifestProblems
    );
  }
  return manifest;
}

/** The regular expressions `schema` itself holds a string to. */
function patternsOf(schema: unknown): RegExp[] {
  type Def = {
    readonly pattern?: unknown;
    readonly checks?: readonly unknown[];
  };
  const def = (value: unknown) =>
    (value as { _zod?: { def?: Def } } | undefined)?._zod?.def;
  const own = def(schema);
  return [
    own?.pattern,
    ...(own?.checks ?? []).map((check) => def(check)?.pattern),
  ].filter((pattern) => pattern instanceof RegExp);
}

/**
 * Every problem of `value`, the parsed `qauth-plugin.json` of a package, one
 * sentence each: a member it lacks or this server does not know, a config
 * schema it cannot enforce whole, a secret member the schema marks and the
 * manifest does not list, or a path that names no member of the schema.
 *
 * @experimental
 */
export function authMethodPluginManifestProblems(value: unknown): string[] {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return ['it is not an object'];
  }
  const manifest = value as Record<string, unknown>;
  if (manifest['format'] !== AUTH_METHOD_PLUGIN_MANIFEST_FORMAT) {
    return [`format must be ${AUTH_METHOD_PLUGIN_MANIFEST_FORMAT}`];
  }
  const problems = Object.keys(manifest)
    .filter((name) => !MANIFEST_MEMBERS.has(name))
    .map(
      (name) =>
        `it holds ${JSON.stringify(name.slice(0, 64))}, which is no member of a manifest`
    );
  problems.push(...contractProblems(manifest['contract']));
  const kind = manifest['kind'];
  if (kind !== 'auth-method' && kind !== 'upstream-oidc-preset') {
    problems.push('kind must be auth-method or upstream-oidc-preset');
  }
  const id = manifest['id'];
  if (typeof id !== 'string' || !AUTH_METHOD_ID_PATTERN.test(id)) {
    problems.push(`id must match ${AUTH_METHOD_ID_PATTERN.source}`);
  }
  problems.push(...authMethodTypeProblems(manifest['type']));
  problems.push(...displayProblems({ name: manifest['displayName'] }));

  const { secretPaths, secretDestinationMembers, clientAssertions } = manifest;
  const isPathList =
    Array.isArray(secretPaths) &&
    secretPaths.length <= MAX_AUTH_METHOD_SECRET_MEMBERS &&
    secretPaths.every((path) => typeof path === 'string') &&
    new Set(secretPaths).size === secretPaths.length;
  if (!isPathList) {
    problems.push(
      `secretPaths must list the paths of the secret members, at most ${MAX_AUTH_METHOD_SECRET_MEMBERS}, each once`
    );
  }
  const memberListProblems = [
    ...secretDestinationMemberProblems(secretDestinationMembers),
    ...clientAssertionProblems(clientAssertions),
  ];
  problems.push(...memberListProblems);
  if (clientAssertions !== undefined && kind !== 'upstream-oidc-preset') {
    problems.push(
      'clientAssertions is taken only with kind upstream-oidc-preset'
    );
  }
  const schemaProblems = configJsonSchemaProblems(manifest['configSchema']);
  problems.push(...schemaProblems);
  if (!isPathList || memberListProblems.length > 0 || schemaProblems.length > 0)
    return problems;

  problems.push(
    ...memberProblems(
      manifest['configSchema'] as Readonly<Record<string, unknown>>,
      secretPaths,
      (secretDestinationMembers ?? []) as readonly string[],
      (clientAssertions ?? []) as readonly UpstreamClientAssertion[]
    )
  );
  return problems;
}

/** The problems of the member paths a manifest names, against its config schema. */
function memberProblems(
  configSchema: Readonly<Record<string, unknown>>,
  secretPaths: readonly string[],
  destinationMembers: readonly string[],
  clientAssertions: readonly UpstreamClientAssertion[]
): string[] {
  const found = configSchemaMembers(configSchema);
  const problems = [...found.problems];
  const members = new Set(found.members);
  const strings = new Set(found.stringMembers);
  const secrets = new Set(secretPaths);
  for (const path of found.secretMembers) {
    // The one mistake that would store a secret in the clear.
    if (!secrets.has(path)) {
      problems.push(
        `configSchema marks ${path} writeOnly, and secretPaths does not list it`
      );
    }
  }
  for (const path of secretPaths) {
    if (!strings.has(path)) {
      problems.push(
        `secretPaths lists ${path}, which is no string member of configSchema`
      );
    }
  }
  for (const path of destinationMembers) {
    if (!members.has(path)) {
      problems.push(
        `secretDestinationMembers lists ${path}, which is no member of configSchema`
      );
    }
  }
  clientAssertions.forEach((entry, index) => {
    const at = `clientAssertions[${index}]`;
    for (const name of ['clientIdMember', 'assertionIssuerMember'] as const) {
      const path = entry[name];
      if (path === undefined) continue;
      if (!strings.has(path) || secrets.has(path)) {
        problems.push(
          `${at}.${name} names ${path}, which is no plain string member of configSchema`
        );
      }
    }
    for (const [path, wanted] of Object.entries(entry.when ?? {})) {
      if (!members.has(path)) {
        problems.push(
          `${at}.when names ${path}, which is no member of configSchema`
        );
      } else if (secrets.has(path) && wanted !== null) {
        problems.push(
          `${at}.when may give the secret member ${path} only null`
        );
      }
    }
  });
  return problems;
}
