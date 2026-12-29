import { readFileSync } from 'node:fs';

import { z } from 'zod';

import { VECTOR_FILE_ID_PATTERN } from './format';
import { loadVectors } from './load';
import {
  describeFailures,
  type FamilyRunReport,
  runVectorFile,
  type VectorAdapters,
} from './run';

/**
 * An SDK's vector claims (#597, ADR-018 §6): which vector families the SDK
 * runs. Every SDK keeps one claims file, `vectors/claims.json` in its own
 * directory, beside the adapter that runs those families. The file is plain
 * JSON so a runner in any language reads it; its JSON Schema
 * (`test-vectors/schema/sdk-claims.schema.json`) is generated from this one.
 *
 * A claim is a promise the CI job holds the SDK to: the SDK's adapter has a
 * function for every family it claims and passes every case of it. An
 * adapter function for a family the SDK does not claim is refused too, so the
 * claims file stays the true list.
 */

/** The format version every claims file names in its `schema` member. */
export const SDK_CLAIMS_SCHEMA_ID = 'qauth-vector-claims/1-rc.0';

/** Where an SDK keeps its claims file, from the SDK's directory. */
export const SDK_CLAIMS_PATH = 'vectors/claims.json';

const nonEmptyText = z.string().regex(/\S/, 'must not be blank');

/** The shape alone, without the cross-field rules; the JSON Schema is generated from it. */
export const sdkClaimsShapeSchema = z
  .strictObject({
    schema: z.literal(SDK_CLAIMS_SCHEMA_ID).meta({
      description:
        'The format version. A runner refuses a claims file whose version it does not know.',
    }),
    sdk: nonEmptyText.meta({
      description:
        'The SDK, by its package name, such as @qauth-labs/resource-guard.',
    }),
    language: z
      .string()
      .regex(/^[a-z][a-z0-9-]*$/)
      .meta({
        description:
          'The language the SDK and its adapter are written in, lower case, such as typescript or python. It picks the runner.',
      }),
    adapter: nonEmptyText.optional().meta({
      description:
        "Where the SDK's adapter is, relative to this file. Required when families is not empty. The runner of the language says what the adapter must provide.",
    }),
    families: z.array(z.string().regex(VECTOR_FILE_ID_PATTERN)).meta({
      description:
        'The vector families the SDK runs, each the id of a vector file under test-vectors/, such as jwt/access-token. Each appears once. Empty for an SDK that no family covers yet.',
    }),
    notes: nonEmptyText.optional().meta({
      description:
        'Why the SDK claims what it claims, or which families it will claim and when.',
    }),
  })
  .meta({
    title: SDK_CLAIMS_SCHEMA_ID,
    description:
      'The vector families a QAuth SDK runs. Two rules sit outside this schema and are checked by the runner: each family appears once, and adapter is present when families is not empty.',
  });

/** A claims file: the shape plus the two rules JSON Schema cannot state. */
export const sdkClaimsSchema = sdkClaimsShapeSchema.superRefine(
  (claims, ctx) => {
    const seen = new Set<string>();
    claims.families.forEach((family, index) => {
      if (seen.has(family)) {
        ctx.addIssue({
          code: 'custom',
          path: ['families', index],
          message: `family "${family}" is claimed twice`,
        });
      }
      seen.add(family);
    });
    if (claims.families.length > 0 && claims.adapter === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['adapter'],
        message: 'an SDK that claims a family must name its adapter',
      });
    }
  }
);

export type SdkClaims = z.infer<typeof sdkClaimsShapeSchema>;

/** Throws unless `value` is a valid claims file; returns it typed. */
export function parseSdkClaims(
  value: unknown,
  label = 'claims file'
): SdkClaims {
  const result = sdkClaimsSchema.safeParse(value);
  if (!result.success) {
    const lines = result.error.issues.map(
      (issue) => `  ${issue.path.join('.') || '(file)'}: ${issue.message}`
    );
    throw new Error(
      `${label} is not a valid claims file:\n${lines.join('\n')}`
    );
  }
  return result.data;
}

/** Read and parse a claims file. */
export function readSdkClaims(path: string): SdkClaims {
  return parseSdkClaims(JSON.parse(readFileSync(path, 'utf8')), path);
}

/**
 * What is wrong between an SDK's claims and its adapter, one sentence each:
 * a claimed family that is no vector file, a claimed family without an
 * adapter function, and an adapter function for a family not claimed.
 */
export function claimProblems(
  claims: SdkClaims,
  adapters: VectorAdapters,
  vectorFamilies: ReadonlySet<string>
): string[] {
  const problems: string[] = [];
  const claimed = new Set(claims.families);
  for (const family of claims.families) {
    if (!vectorFamilies.has(family)) {
      problems.push(
        `${claims.sdk} claims ${family}, which is not a vector file under test-vectors/`
      );
    }
    if (typeof adapters[family] !== 'function') {
      problems.push(
        `${claims.sdk} claims ${family}, but its adapter has no function for it`
      );
    }
  }
  for (const family of Object.keys(adapters)) {
    if (!claimed.has(family)) {
      problems.push(
        `${claims.sdk}'s adapter has a function for ${family}, which its claims file does not list`
      );
    }
  }
  return problems;
}

/** The outcome of running one SDK's claimed families. */
export interface SdkRunReport {
  readonly sdk: string;
  /** What is wrong between the claims and the adapter; see {@link claimProblems}. */
  readonly problems: readonly string[];
  /** One report per claimed family that has both a vector file and an adapter function. */
  readonly families: readonly FamilyRunReport[];
}

export interface RunSdkOptions {
  /** The ids of every vector file in the tree. */
  readonly vectorFamilies: ReadonlySet<string>;
  /** The repository root, for `loadVectors`. */
  readonly root?: string;
}

/**
 * Run every family an SDK claims through its adapter. A claim the adapter
 * cannot serve is a problem in the report, and the families it can serve
 * still run, so one report names everything that fails.
 */
export async function runSdkVectors(
  claims: SdkClaims,
  adapters: VectorAdapters,
  options: RunSdkOptions
): Promise<SdkRunReport> {
  const problems = claimProblems(claims, adapters, options.vectorFamilies);
  const families: FamilyRunReport[] = [];
  for (const family of claims.families) {
    const adapter = adapters[family];
    if (!options.vectorFamilies.has(family) || typeof adapter !== 'function')
      continue;
    families.push(
      await runVectorFile(loadVectors(family, { root: options.root }), adapter)
    );
  }
  return { sdk: claims.sdk, problems, families };
}

/** Every problem and every failing case of a run, one line each; empty when the SDK passes. */
export function sdkRunFailures(report: SdkRunReport): string[] {
  return [...report.problems, ...report.families.flatMap(describeFailures)];
}
