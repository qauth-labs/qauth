import { join } from 'node:path';

import { serverFS } from 'typescript/fs';
import {
  API,
  DiagnosticCategory,
  flattenDiagnosticMessage,
} from 'typescript/sync';
import { beforeAll, describe, expect, it } from 'vitest';

/**
 * The acceptance criterion: the step union is exhaustive, so a step added to
 * the grammar without a mapper fails the type check. Vitest does not type
 * check, so this test runs the TypeScript compiler itself, with the library's
 * own compiler options, over samples that add a step `sample` to the union
 * and hand the real mapper tables to the extended table types. A sample with
 * the missing entries added must compile, so the failures are the missing
 * mappers' and nothing else.
 */

const HEADER = `
import { z } from 'zod';
import { FIPA_STEP_MAPPERS, type FipaMapperTable, INTERACTION_ONLY } from './fipa-mapper';
import { defineStep } from './grammar';
import { INTERACTION_STEP_MAPPERS, type InteractionMapperTable } from './interaction-mapper';
import type { GrammarStepUnion } from './steps';

const fipaStep = defineStep({
  name: 'sample',
  transports: ['interaction', 'fipa'],
  params: z.strictObject({ size: z.int().min(1).max(9) }),
  personal: z.strictObject({}),
  answer: z.strictObject({}),
  errors: [],
  amr: [],
});
const interactionOnlyStep = defineStep({ ...fipaStep, transports: ['interaction'] });
type WithFipaStep = GrammarStepUnion | typeof fipaStep;
type WithInteractionOnlyStep = GrammarStepUnion | typeof interactionOnlyStep;
void INTERACTION_ONLY;
`;

const SAMPLES = {
  complete: `
export const interaction: InteractionMapperTable<WithFipaStep> = { ...INTERACTION_STEP_MAPPERS, sample: (params) => params };
export const fipa: FipaMapperTable<WithFipaStep> = { ...FIPA_STEP_MAPPERS, sample: (params) => params };
export const fipaMarked: FipaMapperTable<WithInteractionOnlyStep> = { ...FIPA_STEP_MAPPERS, sample: INTERACTION_ONLY };
`,
  noInteractionMapper: `
export const interaction: InteractionMapperTable<WithFipaStep> = INTERACTION_STEP_MAPPERS;
`,
  noFipaMapper: `
export const fipa: FipaMapperTable<WithFipaStep> = FIPA_STEP_MAPPERS;
`,
  noFipaMarker: `
export const fipa: FipaMapperTable<WithInteractionOnlyStep> = FIPA_STEP_MAPPERS;
`,
  fipaMapperForInteractionOnlyStep: `
export const fipa: FipaMapperTable<WithInteractionOnlyStep> = { ...FIPA_STEP_MAPPERS, sample: (params: { size: number }) => params };
`,
  fipaStepMarkedInteractionOnly: `
export const fipa: FipaMapperTable<WithFipaStep> = { ...FIPA_STEP_MAPPERS, sample: INTERACTION_ONLY };
`,
  mapperOfTheWrongType: `
export const interaction: InteractionMapperTable<WithFipaStep> = { ...INTERACTION_STEP_MAPPERS, sample: () => ({ size: 'large' }) };
`,
} as const;

type Sample = keyof typeof SAMPLES;

const fileOf = (sample: Sample) =>
  join(__dirname, `exhaustive-sample-${sample}.ts`);

/** The error diagnostics of every sample, from one program. */
function compileSamples(): Record<Sample, string[]> {
  const samples = Object.keys(SAMPLES) as Sample[];
  const sources = new Map<string, string>(
    samples.map((sample) => [fileOf(sample), HEADER + SAMPLES[sample]])
  );
  // The samples are not on disk: the compiler asks for each file, and is told
  // to read the ones that are no sample itself.
  using compiler = new API({
    fs: {
      fileExists: (file) => sources.has(file) || serverFS.useOS,
      readFile: (file) => sources.get(file) ?? serverFS.useOS,
      directoryExists: serverFS.useOS,
      getAccessibleEntries: serverFS.useOS,
      realpath: serverFS.useOS,
      stat: serverFS.useOS,
      writeFile: serverFS.error,
      removeFile: serverFS.error,
    },
  });
  const config = compiler.parseConfigFile(
    join(__dirname, '..', '..', 'tsconfig.lib.json')
  );
  if (config.errors.length > 0) {
    throw new Error(
      config.errors
        .map((error) => flattenDiagnosticMessage(error, '\n'))
        .join('\n')
    );
  }
  const program = compiler.createProgram([...sources.keys()], {
    ...config.options,
    noEmit: true,
    composite: false,
    declaration: false,
    incremental: false,
    tsBuildInfoFile: undefined,
  });
  const ofProgram = [
    ...program.getProgramDiagnostics(),
    ...program.getGlobalDiagnostics(),
  ];
  return Object.fromEntries(
    samples.map((sample) => [
      sample,
      [
        ...ofProgram,
        ...program.getSyntacticDiagnostics(fileOf(sample)),
        ...program.getSemanticDiagnostics(fileOf(sample)),
      ]
        .filter(
          (diagnostic) => diagnostic.category === DiagnosticCategory.Error
        )
        .map((diagnostic) => flattenDiagnosticMessage(diagnostic, '\n')),
    ])
  ) as Record<Sample, string[]>;
}

describe('the mapper tables', () => {
  let errors: Record<Sample, string[]>;
  beforeAll(() => {
    errors = compileSamples();
  }, 120_000);

  it('compile with a new step once each transport has its entry', () => {
    expect(errors.complete).toEqual([]);
  });

  it('fail the type check for a new step without an Interaction API mapper', () => {
    expect(errors.noInteractionMapper.join('\n')).toMatch(
      /Property 'sample' is missing/
    );
  });

  it('fail the type check for a new step without a FiPA entry, whether a mapper or the Interaction-only marker', () => {
    expect(errors.noFipaMapper.join('\n')).toMatch(
      /Property 'sample' is missing/
    );
    expect(errors.noFipaMarker.join('\n')).toMatch(
      /Property 'sample' is missing/
    );
  });

  it('fail the type check for a FiPA mapper of a step only the Interaction API serves, and for the marker on a FiPA step', () => {
    expect(errors.fipaMapperForInteractionOnlyStep.join('\n')).toMatch(
      /is not assignable to type 'unique symbol'/
    );
    expect(errors.fipaStepMarkedInteractionOnly.join('\n')).toMatch(
      /^Type 'symbol' is not assignable to type 'FipaStepMapper<GrammarStep<"sample"/
    );
  });

  it('fail the type check for a mapper that returns params of another shape', () => {
    expect(errors.mapperOfTheWrongType.join('\n')).toMatch(
      /Type 'string' is not assignable to type 'number'/
    );
  });
});
