import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

import {
  readSdkClaims,
  runSdkVectors,
  SDK_CLAIMS_PATH,
  type SdkClaims,
  sdkRunFailures,
} from './claims';
import type { VectorAdapters } from './run';
import {
  findRepositoryRoot,
  listVectorFiles,
  vectorIdForPath,
} from './validate';

/**
 * The SDKs of this repository and the TypeScript runner's way of running
 * them (#597). An SDK is a project under `libs/sdk/` tagged `type:sdk`. Each
 * keeps its claims in `vectors/claims.json`; a TypeScript SDK's adapter is a
 * module that exports `adapters`, one function per claimed family.
 *
 * SDK libraries may import no other workspace project (`scope:sdk`), so the
 * runner reaches the adapter by its path, never the other way round.
 */

/** Where the SDKs live, from the repository root. */
export const SDK_DIR = 'libs/sdk';

/** The tag that makes a project an SDK. */
export const SDK_TAG = 'type:sdk';

/** The languages this repository has a vector runner for. */
export const RUNNER_LANGUAGES: readonly string[] = ['typescript'];

/** One SDK project. */
export interface SdkProject {
  /** The Nx project name, such as `resource-guard`. */
  readonly name: string;
  /** The SDK's directory, absolute. */
  readonly dir: string;
  /** Where its claims file is, absolute, whether or not it exists. */
  readonly claimsPath: string;
}

/** Every SDK project under `libs/sdk/`, sorted by directory. */
export function findSdkProjects(
  root: string = findRepositoryRoot()
): SdkProject[] {
  const base = join(root, SDK_DIR);
  if (!existsSync(base)) return [];
  const projects: SdkProject[] = [];
  for (const entry of readdirSync(base, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const dir = join(base, entry.name);
    const projectJson = join(dir, 'project.json');
    if (!existsSync(projectJson)) continue;
    const project = JSON.parse(readFileSync(projectJson, 'utf8')) as {
      name?: string;
      tags?: string[];
    };
    if (!project.tags?.includes(SDK_TAG)) continue;
    projects.push({
      name: project.name ?? entry.name,
      dir,
      claimsPath: join(dir, SDK_CLAIMS_PATH),
    });
  }
  return projects.sort((a, b) => a.dir.localeCompare(b.dir));
}

/** The id of every vector file in the tree. */
export function vectorFamilyIds(
  root: string = findRepositoryRoot()
): Set<string> {
  return new Set(listVectorFiles(root).map(vectorIdForPath));
}

/**
 * Import a TypeScript SDK's adapter module, named by its claims file, and
 * return its `adapters` export.
 */
export async function importTypeScriptAdapters(
  claimsPath: string,
  claims: SdkClaims
): Promise<VectorAdapters> {
  if (claims.adapter === undefined) return {};
  const path = resolve(dirname(claimsPath), claims.adapter);
  const module = (await import(path)) as { adapters?: unknown };
  const { adapters } = module;
  if (
    typeof adapters !== 'object' ||
    adapters === null ||
    Array.isArray(adapters)
  ) {
    throw new Error(
      `${path} does not export \`adapters\`, an object of one function per family`
    );
  }
  return adapters as VectorAdapters;
}

/** The outcome of checking one SDK. */
export interface SdkCheck {
  readonly project: SdkProject;
  /** The SDK's claims, when its claims file could be read. */
  readonly claims?: SdkClaims;
  /** Every problem and failing case, one line each; empty when the SDK passes. */
  readonly failures: readonly string[];
}

/**
 * Check one SDK the way the CI job does: it has a valid claims file, its
 * language has a runner here, its adapter has a function for exactly the
 * families it claims, and every case of those families passes.
 */
export async function checkSdk(
  project: SdkProject,
  options: { readonly root?: string } = {}
): Promise<SdkCheck> {
  const root = options.root ?? findRepositoryRoot();
  if (!existsSync(project.claimsPath)) {
    return {
      project,
      failures: [
        `${project.name} has no ${SDK_CLAIMS_PATH}: every SDK says which vector families it runs, even none (test-vectors/SDKS.md)`,
      ],
    };
  }
  let claims: SdkClaims;
  try {
    claims = readSdkClaims(project.claimsPath);
  } catch (error) {
    return { project, failures: [(error as Error).message] };
  }
  if (claims.families.length === 0) return { project, claims, failures: [] };
  if (!RUNNER_LANGUAGES.includes(claims.language)) {
    return {
      project,
      claims,
      failures: [
        `${project.name} is written in ${claims.language}, and this repository has no ${claims.language} vector runner: add one (test-vectors/SDKS.md) and list the language in RUNNER_LANGUAGES`,
      ],
    };
  }
  let adapters: VectorAdapters;
  try {
    adapters = await importTypeScriptAdapters(project.claimsPath, claims);
  } catch (error) {
    return {
      project,
      claims,
      failures: [
        `${project.name}'s adapter did not load: ${(error as Error).message}`,
      ],
    };
  }
  const report = await runSdkVectors(claims, adapters, {
    vectorFamilies: vectorFamilyIds(root),
    root,
  });
  return { project, claims, failures: sdkRunFailures(report) };
}
