import { z } from 'zod';

/**
 * The JSON Schema (2020-12) of the config an operator or an admin writes, as
 * Zod writes it for the input of a plugin's `configSchema`: what the manifest
 * of a plugin package holds (#950, #1657). `problems` names each pattern of the
 * schema that JSON Schema cannot carry, since Zod writes a pattern's source
 * alone.
 *
 * @throws when a part of the schema has no JSON Schema form
 * @internal
 * @experimental
 */
export function configSchemaDocument(configSchema: z.ZodType): {
  readonly document: unknown;
  readonly problems: readonly string[];
} {
  const flagged = new Set<string>();
  const document = z.toJSONSchema(configSchema, {
    io: 'input',
    override: ({ zodSchema }) => {
      for (const pattern of patternsOf(zodSchema)) {
        if (/[imsvy]/.test(pattern.flags)) flagged.add(String(pattern));
      }
    },
  });
  return {
    document,
    problems: [...flagged].map(
      (pattern) =>
        `configSchema has the pattern ${pattern}, whose flags JSON Schema cannot carry: write it without them, such as [A-Za-z], or (?i:...) for i`
    ),
  };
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
